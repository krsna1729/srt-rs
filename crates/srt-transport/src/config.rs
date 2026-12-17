//! Layered application configuration for a complete SRT stack.
//!
//! The protocol core deliberately remains sans-I/O. This module composes its
//! raw [`ConnectionOptions`] with transport, admission, and caller-pool policy
//! without hiding those lower layers: every builder exposes `config_mut`, and
//! [`SessionConfig`] exposes the underlying protocol options directly.

use std::fmt;
use std::net::SocketAddr;
#[cfg(target_os = "linux")]
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, UdpSocket};
use std::num::{NonZeroU32, NonZeroU64, NonZeroUsize};
#[cfg(target_os = "linux")]
use std::os::fd::AsRawFd;
use std::time::Duration;

use srt_proto::crypto::{CipherMode, KeyLength};
use srt_proto::handshake::{GroupExtensionData, GroupType, SRTGROUP_MASK};
use srt_proto::{ConnectionOptions, SrtConnection, Timestamp};
use zeroize::Zeroize;

#[cfg(target_os = "linux")]
use crate::set_sock_bufs;
use crate::{
    AdmissionOptions, BondedInputPolicy, MAX_DENSE_SLOTS, OutputDrainBudget, PeerTable,
    PeerTableConfig,
};

const DEFAULT_MESSAGE_PAYLOAD: usize = 1_316;
const DEFAULT_CONNECT_DEADLINE: Duration = Duration::from_secs(15);
const DEFAULT_IDLE_TIMEOUT: Duration = Duration::from_secs(5);
const DEFAULT_BATCH_SIZE: usize = 32;
pub(crate) const DEFAULT_RECV_BATCH_CAPACITY: usize = 32;
pub(crate) const MAX_RECV_BATCH_CAPACITY: usize = 1024;
/// Default requested socket buffer size. On Linux the kernel doubles and
/// clamps the request, so the granted size can be smaller.
pub const SOCK_BUF_BYTES: usize = 16 << 20;

/// Per-wake bound on batched receive so a busy socket cannot starve
/// timers and sibling work. Both fields are enforced exactly (T02): a
/// drain never performs more than `max_rounds` `recvmmsg` calls, never
/// feeds more than `max_datagrams` datagrams to the protocol, and a
/// `recvmmsg` call itself never asks the kernel for more than the
/// remaining datagram budget. `0` in either field means "do no receive
/// work this call" -- not "at least one", so a caller that genuinely
/// wants to pause receiving gets that, truthfully, rather than a silently
/// forced minimum.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RecvBudget {
    /// Maximum number of `recvmmsg` syscalls. `0` performs none.
    pub max_rounds: usize,
    /// Maximum number of (non-truncated) datagrams fed to the protocol.
    /// `0` feeds none.
    pub max_datagrams: usize,
}

impl RecvBudget {
    #[must_use]
    pub const fn new(max_rounds: usize, max_datagrams: usize) -> Self {
        Self {
            max_rounds,
            max_datagrams,
        }
    }

    /// One readiness visit expressed as receive rounds of 32 datagrams.
    #[must_use]
    pub const fn from_rounds(rounds: usize) -> Self {
        Self::new(rounds, rounds.saturating_mul(DEFAULT_RECV_BATCH_CAPACITY))
    }

    /// Build a budget for a datagram quantum using the actual receive batch
    /// capacity. The syscall count is derived, so batching and non-batching
    /// paths expose the same maximum number of datagrams to the protocol.
    #[must_use]
    pub const fn for_datagrams(max_datagrams: usize, batch_capacity: usize) -> Self {
        let capacity = if batch_capacity == 0 {
            1
        } else {
            batch_capacity
        };
        let rounds = max_datagrams.saturating_add(capacity.saturating_sub(1)) / capacity;
        Self::new(rounds, max_datagrams)
    }
}

impl Default for RecvBudget {
    fn default() -> Self {
        Self::from_rounds(2)
    }
}

/// A configuration error found before sockets or protocol state are created.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ConfigError {
    field: &'static str,
    reason: String,
}

impl ConfigError {
    pub(crate) fn new(field: &'static str, reason: impl Into<String>) -> Self {
        Self {
            field,
            reason: reason.into(),
        }
    }

    /// Stable field name suitable for configuration diagnostics.
    #[must_use]
    pub fn field(&self) -> &'static str {
        self.field
    }

    /// Human-readable reason without the field prefix.
    #[must_use]
    pub fn reason(&self) -> &str {
        &self.reason
    }
}

impl fmt::Display for ConfigError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "invalid {}: {}", self.field, self.reason)
    }
}

impl std::error::Error for ConfigError {}

/// Failure to enqueue a session payload through the checked convenience API.
#[derive(Debug)]
pub enum SessionSendError {
    PayloadTooLarge { actual: usize, maximum: usize },
    Config(ConfigError),
    Protocol(srt_proto::Error),
}

impl fmt::Display for SessionSendError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::PayloadTooLarge { actual, maximum } => {
                write!(
                    f,
                    "payload is {actual} bytes; configured maximum is {maximum}"
                )
            }
            Self::Config(error) => error.fmt(f),
            Self::Protocol(error) => error.fmt(f),
        }
    }
}

impl std::error::Error for SessionSendError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::PayloadTooLarge { .. } => None,
            Self::Config(error) => Some(error),
            Self::Protocol(error) => Some(error),
        }
    }
}

impl From<srt_proto::Error> for SessionSendError {
    fn from(value: srt_proto::Error) -> Self {
        Self::Protocol(value)
    }
}

impl From<ConfigError> for SessionSendError {
    fn from(value: ConfigError) -> Self {
        Self::Config(value)
    }
}

/// Error while resolving configuration or constructing runtime-owned sockets.
#[derive(Debug)]
pub enum RuntimeBuildError {
    Config(ConfigError),
    Io(std::io::Error),
}

impl fmt::Display for RuntimeBuildError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Config(error) => error.fmt(f),
            Self::Io(error) => error.fmt(f),
        }
    }
}

impl std::error::Error for RuntimeBuildError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Config(error) => Some(error),
            Self::Io(error) => Some(error),
        }
    }
}

impl From<ConfigError> for RuntimeBuildError {
    fn from(value: ConfigError) -> Self {
        Self::Config(value)
    }
}

impl From<std::io::Error> for RuntimeBuildError {
    fn from(value: std::io::Error) -> Self {
        Self::Io(value)
    }
}

/// Typed pacing bandwidth. SRT always paces; `ProtocolDefault` selects the
/// libsrt-compatible 1 Gbit/s ceiling rather than disabling pacing.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum Bandwidth {
    #[default]
    ProtocolDefault,
    BytesPerSecond(NonZeroU64),
    BitsPerSecond(NonZeroU64),
    /// `SRTO_INPUTBW` with `SRTO_OHEADBW`: pace at the known source rate plus
    /// an allowance for retransmissions. `overhead_percent` must be 5..=100,
    /// matching libsrt's accepted range.
    InputBytesPerSecond {
        input: NonZeroU64,
        overhead_percent: u8,
    },
}

/// The protocol-level pacing settings a [`Bandwidth`] resolves to, in the
/// units `srt_proto::ConnectionOptions` states them in.
///
/// Exposed so a caller that builds `ConnectionOptions` by hand -- a
/// benchmark harness, say -- can both apply the policy and *record what
/// it resolved to*, without re-deriving MAXBW from a source rate itself.
/// A result row that only says "8000000" cannot later be read as either a
/// workload rate or a pacing ceiling.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ResolvedBandwidth {
    /// `SRTO_MAXBW`, bytes per second. `None` leaves the protocol default.
    pub max_bytes_per_sec: Option<u64>,
    /// `SRTO_INPUTBW`, bytes per second.
    pub input_bytes_per_sec: Option<u64>,
    /// `SRTO_OHEADBW`, percent. Only meaningful with `input_bytes_per_sec`.
    pub overhead_percent: u8,
}

impl Bandwidth {
    /// The protocol values this policy resolves to.
    #[must_use]
    pub fn resolve(self) -> ResolvedBandwidth {
        let (max_bytes_per_sec, input_bytes_per_sec, overhead_percent) =
            self.as_connection_values();
        ResolvedBandwidth {
            max_bytes_per_sec,
            input_bytes_per_sec,
            overhead_percent,
        }
    }

    /// Write this policy into raw protocol connection options.
    ///
    /// The one place a `Bandwidth` becomes MAXBW/INPUTBW/OHEADBW, so
    /// callers that construct `ConnectionOptions` directly cannot drift
    /// from the ones that go through [`SessionConfig`].
    pub fn apply_to(self, options: &mut srt_proto::ConnectionOptions) {
        let resolved = self.resolve();
        options.max_bandwidth_bytes_per_sec = resolved.max_bytes_per_sec;
        options.input_bandwidth_bytes_per_sec = resolved.input_bytes_per_sec;
        options.overhead_bandwidth_percent = resolved.overhead_percent;
    }

    fn as_connection_values(self) -> (Option<u64>, Option<u64>, u8) {
        match self {
            Self::ProtocolDefault => (None, None, 25),
            Self::BytesPerSecond(value) => (Some(value.get()), None, 25),
            Self::BitsPerSecond(value) => (Some(value.get().div_ceil(8)), None, 25),
            Self::InputBytesPerSecond {
                input,
                overhead_percent,
            } => (None, Some(input.get()), overhead_percent),
        }
    }

    fn from_connection_values(
        max_bandwidth_bytes_per_sec: Option<u64>,
        input_bandwidth_bytes_per_sec: Option<u64>,
        overhead_bandwidth_percent: u8,
    ) -> Self {
        if let Some(value) = max_bandwidth_bytes_per_sec.and_then(NonZeroU64::new) {
            return Self::BytesPerSecond(value);
        }
        input_bandwidth_bytes_per_sec
            .and_then(NonZeroU64::new)
            .map(|input| Self::InputBytesPerSecond {
                input,
                overhead_percent: overhead_bandwidth_percent,
            })
            .unwrap_or_default()
    }

    fn validate(self, field: &'static str) -> Result<(), ConfigError> {
        if let Self::InputBytesPerSecond {
            overhead_percent, ..
        } = self
            && !(5..=100).contains(&overhead_percent)
        {
            return Err(ConfigError::new(
                field,
                "overhead_percent must be 5 through 100 for libsrt interoperability",
            ));
        }
        Ok(())
    }
}

/// Encryption material for one session.
///
/// A caller defaults to AES-256-GCM. Use a unique, randomly generated
/// passphrase (for example, 32 random bytes encoded as 64 hex characters),
/// not a human-chosen password. A listener accepts the cipher and key length
/// in the caller's KM request.
///
/// Explicit salt and SEK are deterministic-test/interoperability escape hatches
/// and are never printed.
#[derive(Clone, PartialEq, Eq)]
pub struct EncryptionConfig {
    pub passphrase: String,
    pub key_length: KeyLength,
    /// `None` uses GCM, or CTR for an explicitly selected AES-192 key.
    pub cipher_mode: Option<CipherMode>,
    pub explicit_salt: Option<[u8; 16]>,
    pub explicit_sek: Option<Vec<u8>>,
}

impl fmt::Debug for EncryptionConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("EncryptionConfig")
            .field("passphrase", &"[REDACTED]")
            .field("key_length", &self.key_length)
            .field("cipher_mode", &self.cipher_mode)
            .field("explicit_salt", &self.explicit_salt.map(|_| "[REDACTED]"))
            .field(
                "explicit_sek",
                &self.explicit_sek.as_ref().map(|_| "[REDACTED]"),
            )
            .finish()
    }
}

impl Drop for EncryptionConfig {
    fn drop(&mut self) {
        self.passphrase.zeroize();
        if let Some(salt) = self.explicit_salt.as_mut() {
            salt.zeroize();
        }
        if let Some(sek) = self.explicit_sek.as_mut() {
            sek.zeroize();
        }
    }
}

impl EncryptionConfig {
    #[must_use]
    pub fn new(passphrase: impl Into<String>) -> Self {
        Self {
            passphrase: passphrase.into(),
            key_length: KeyLength::Aes256,
            cipher_mode: None,
            explicit_salt: None,
            explicit_sek: None,
        }
    }

    #[must_use]
    pub fn key_length(mut self, key_length: KeyLength) -> Self {
        self.key_length = key_length;
        self
    }

    /// Override the caller's cipher. Use CTR for peers without compatible
    /// GCM support. GCM requires AES-128 or AES-256.
    #[must_use]
    pub fn cipher_mode(mut self, cipher_mode: CipherMode) -> Self {
        self.cipher_mode = Some(cipher_mode);
        self
    }

    fn effective_cipher_mode(&self) -> CipherMode {
        self.cipher_mode.unwrap_or(match self.key_length {
            KeyLength::Aes192 => CipherMode::Ctr,
            KeyLength::Aes128 | KeyLength::Aes256 => CipherMode::Gcm,
        })
    }

    /// Supply deterministic crypto material. Prefer generated material in
    /// production; this method exists for controlled key management and tests.
    #[must_use]
    pub fn explicit_material(mut self, salt: [u8; 16], sek: Vec<u8>) -> Self {
        if let Some(old_salt) = self.explicit_salt.as_mut() {
            old_salt.zeroize();
        }
        if let Some(old_sek) = self.explicit_sek.as_mut() {
            old_sek.zeroize();
        }
        self.explicit_salt = Some(salt);
        self.explicit_sek = Some(sek);
        self
    }

    fn validate(&self) -> Result<(), ConfigError> {
        if self.passphrase.is_empty() {
            return Err(ConfigError::new(
                "session.encryption.passphrase",
                "must not be empty",
            ));
        }
        if !(10..=79).contains(&self.passphrase.len()) {
            return Err(ConfigError::new(
                "session.encryption.passphrase",
                "must be 10 through 79 bytes for libsrt interoperability",
            ));
        }
        if self.key_length == KeyLength::Aes192 && self.effective_cipher_mode() == CipherMode::Gcm {
            return Err(ConfigError::new(
                "session.encryption.cipher_mode",
                "AES-192 is not supported with GCM mode; use CTR or another key length",
            ));
        }
        if let Some(sek) = &self.explicit_sek
            && sek.len() != self.key_length.len()
        {
            return Err(ConfigError::new(
                "session.encryption.explicit_sek",
                format!("must contain {} bytes", self.key_length.len()),
            ));
        }
        if self.explicit_salt.is_some() != self.explicit_sek.is_some() {
            return Err(ConfigError::new(
                "session.encryption.explicit_material",
                "salt and SEK must be supplied together",
            ));
        }
        Ok(())
    }
}

/// Whether a per-peer listener policy inherits the prepared listener value or
/// deliberately replaces it. `Set(None)` is meaningful for optional values:
/// it explicitly disables the inherited feature.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub enum PolicyOverride<T> {
    #[default]
    Inherit,
    Set(T),
}

impl<T> PolicyOverride<T> {
    /// Replace this value only when `higher_priority` makes an explicit
    /// decision. This is the primitive used to compose independent policy
    /// layers without one layer resetting another to listener defaults.
    pub fn overlay(&mut self, higher_priority: Self) {
        if let Self::Set(value) = higher_priority {
            *self = Self::Set(value);
        }
    }
}

/// Secret selected by a listener admission resolver for one peer.
///
/// The value is redacted from diagnostics and zeroized on drop. Unlike
/// [`EncryptionConfig`], it intentionally has no explicit salt/SEK escape
/// hatch: a listener derives session keys from the caller's KM request.
#[derive(Clone, PartialEq, Eq)]
pub struct ListenerEncryptionConfig {
    passphrase: String,
    pub key_length: KeyLength,
}

impl ListenerEncryptionConfig {
    pub fn new(passphrase: impl Into<String>, key_length: KeyLength) -> Result<Self, ConfigError> {
        let value = Self {
            passphrase: passphrase.into(),
            key_length,
        };
        value.validate()?;
        Ok(value)
    }

    fn validate(&self) -> Result<(), ConfigError> {
        if !(10..=79).contains(&self.passphrase.len()) {
            return Err(ConfigError::new(
                "listener.policy.encryption.passphrase",
                "must be 10 through 79 bytes for libsrt interoperability",
            ));
        }
        Ok(())
    }
}

impl fmt::Debug for ListenerEncryptionConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ListenerEncryptionConfig")
            .field("passphrase", &"[REDACTED]")
            .field("key_length", &self.key_length)
            .finish()
    }
}

impl Drop for ListenerEncryptionConfig {
    fn drop(&mut self) {
        self.passphrase.zeroize();
    }
}

/// Typed overrides selected for a single listener peer after StreamID
/// extraction and cookie validation, but before the CONCLUSION is processed.
///
/// Every field defaults to `Inherit`, so independent policy components can
/// compose by changing only the values they own. For protocol features not
/// represented here, use `PeerTable::admit_with_connection_hook` and the
/// guarded pre-CONCLUSION setters on [`SrtConnection`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ListenerPeerPolicy {
    pub encryption: PolicyOverride<Option<ListenerEncryptionConfig>>,
    pub latency: PolicyOverride<Duration>,
    pub bandwidth: PolicyOverride<Bandwidth>,
    pub flow_control: PolicyOverride<FlowControlConfig>,
    pub group: PolicyOverride<Option<GroupConfig>>,
}

impl ListenerPeerPolicy {
    /// Overlay explicit decisions from a higher-priority policy layer.
    /// `Inherit` never erases an earlier decision.
    pub fn overlay(&mut self, higher_priority: Self) -> &mut Self {
        self.encryption.overlay(higher_priority.encryption);
        self.latency.overlay(higher_priority.latency);
        self.bandwidth.overlay(higher_priority.bandwidth);
        self.flow_control.overlay(higher_priority.flow_control);
        self.group.overlay(higher_priority.group);
        self
    }

    #[must_use]
    pub fn with_overlay(mut self, higher_priority: Self) -> Self {
        self.overlay(higher_priority);
        self
    }

    pub fn validate(&self) -> Result<(), ConfigError> {
        if let PolicyOverride::Set(Some(encryption)) = &self.encryption {
            encryption.validate()?;
        }
        if let PolicyOverride::Set(latency) = &self.latency {
            duration_millis_u16("listener.policy.latency", *latency)?;
        }
        if let PolicyOverride::Set(flow) = &self.flow_control
            && flow.receive_buffer_packets > flow.window_packets
        {
            return Err(ConfigError::new(
                "listener.policy.flow_control.receive_buffer_packets",
                "must not exceed the flow-control window",
            ));
        }
        if let PolicyOverride::Set(Some(group)) = &self.group {
            if group.group_id & SRTGROUP_MASK == 0 {
                return Err(ConfigError::new(
                    "listener.policy.group.group_id",
                    "must contain the SRT group marker; use GroupConfig::new",
                ));
            }
            if group.group_type == GroupType::Undefined {
                return Err(ConfigError::new(
                    "listener.policy.group.group_type",
                    "must be Broadcast or Backup",
                ));
            }
        }
        Ok(())
    }

    /// Apply all selected overrides atomically with respect to protocol input.
    /// This consumes the policy so its passphrase is moved directly into the
    /// connection and is not retained in resolver output.
    pub fn apply_to(mut self, connection: &mut SrtConnection) -> Result<(), ConfigError> {
        self.validate()?;
        if let PolicyOverride::Set(encryption) = &mut self.encryption {
            let (passphrase, key_length) = match encryption {
                Some(value) => {
                    value.validate()?;
                    (
                        Some(std::mem::take(&mut value.passphrase)),
                        value.key_length,
                    )
                }
                None => (None, KeyLength::Aes128),
            };
            connection
                .set_listener_encryption(passphrase, key_length)
                .map_err(|error| {
                    ConfigError::new("listener.policy.encryption", error.to_string())
                })?;
        }
        if let PolicyOverride::Set(latency) = self.latency {
            connection
                .set_listener_latency(duration_millis_u16("listener.policy.latency", latency)?)
                .map_err(|error| ConfigError::new("listener.policy.latency", error.to_string()))?;
        }
        if let PolicyOverride::Set(bandwidth) = self.bandwidth {
            bandwidth.validate("listener.policy.bandwidth")?;
            let (max_bandwidth, input_bandwidth, overhead_percent) =
                bandwidth.as_connection_values();
            connection
                .set_listener_bandwidth_options(max_bandwidth, input_bandwidth, overhead_percent)
                .map_err(|error| {
                    ConfigError::new("listener.policy.bandwidth", error.to_string())
                })?;
        }
        if let PolicyOverride::Set(flow) = self.flow_control {
            connection
                .set_listener_flow_control(
                    flow.window_packets.get(),
                    flow.receive_buffer_packets.get(),
                )
                .map_err(|error| {
                    ConfigError::new("listener.policy.flow_control", error.to_string())
                })?;
        }
        if let PolicyOverride::Set(group) = self.group {
            connection
                .set_listener_group_extension(group.map(Into::into))
                .map_err(|error| ConfigError::new("listener.policy.group", error.to_string()))?;
        }
        Ok(())
    }
}

/// Flow-control and receive-buffer windows, in packets.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct FlowControlConfig {
    pub window_packets: NonZeroU32,
    pub receive_buffer_packets: NonZeroU32,
}

impl Default for FlowControlConfig {
    fn default() -> Self {
        let window = NonZeroU32::new(srt_proto::handshake::DEFAULT_FLOW_WINDOW)
            .expect("protocol default flow window is non-zero");
        Self {
            window_packets: window,
            receive_buffer_packets: window,
        }
    }
}

/// Ergonomic SRT bonding metadata. `new` accepts an application-level group
/// number and applies the wire marker bit; `from_wire` preserves raw metadata.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct GroupConfig {
    pub group_id: u32,
    pub group_type: GroupType,
    pub flags: u8,
    pub weight: u16,
}

impl GroupConfig {
    #[must_use]
    pub fn new(group_id: u32, group_type: GroupType) -> Self {
        Self {
            group_id: group_id | SRTGROUP_MASK,
            group_type,
            flags: 0,
            weight: 0,
        }
    }

    #[must_use]
    pub fn from_wire(extension: GroupExtensionData) -> Self {
        extension.into()
    }
}

impl From<GroupConfig> for GroupExtensionData {
    fn from(value: GroupConfig) -> Self {
        Self {
            group_id: value.group_id,
            group_type: value.group_type,
            flags: value.flags,
            weight: value.weight,
        }
    }
}

impl From<GroupExtensionData> for GroupConfig {
    fn from(value: GroupExtensionData) -> Self {
        Self {
            group_id: value.group_id,
            group_type: value.group_type,
            flags: value.flags,
            weight: value.weight,
        }
    }
}

/// Retry cadence and protocol handshake timeout.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct HandshakeConfig {
    pub retry_interval: Duration,
    pub timeout: Duration,
}

/// Maximum UDP payload policy for one SRT data packet.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum PayloadSize {
    /// Conservative live-stream payload used by the benchmark and common SRT
    /// deployments, avoiding IP fragmentation on ordinary paths.
    #[default]
    Live,
    /// Derive a payload from a path MTU using IPv6 + UDP + SRT header overhead.
    PathMtu(NonZeroU32),
    /// Expert interoperability escape hatch.
    Exact(NonZeroUsize),
}

impl PayloadSize {
    pub fn resolve(self) -> Result<NonZeroUsize, ConfigError> {
        match self {
            Self::Live => Ok(
                NonZeroUsize::new(DEFAULT_MESSAGE_PAYLOAD).expect("default payload is non-zero")
            ),
            Self::Exact(size) => Ok(size),
            Self::PathMtu(mtu) => {
                // 40-byte IPv6 + 8-byte UDP + 16-byte SRT data header. IPv4
                // paths have at least as much room, so one policy is dual-stack safe.
                let payload = usize::try_from(mtu.get())
                    .expect("u32 fits usize on supported targets")
                    .checked_sub(64)
                    .and_then(NonZeroUsize::new)
                    .ok_or_else(|| {
                        ConfigError::new("session.payload_size", "path MTU must exceed 64 bytes")
                    })?;
                Ok(payload)
            }
        }
    }
}

impl Default for HandshakeConfig {
    fn default() -> Self {
        Self {
            retry_interval: Duration::from_micros(
                srt_proto::DEFAULT_HANDSHAKE_RETRY_INTERVAL_MICROS,
            ),
            timeout: Duration::from_micros(srt_proto::DEFAULT_HANDSHAKE_TIMEOUT_MICROS),
        }
    }
}

/// Pacing debt policy. Canonical owner of `SenderBuffer::repay_pacing_debt`.
///
/// `Off` (default) preserves the idle-gap contract: exactly one immediate
/// packet after silence. `RepayOneExtra` lets a late visit emit at most one
/// extra packet while app demand remains; remainder waits for later visits
/// so N=600 in one park cannot incast. Unbounded repay is not offered:
/// `600x4` hit 100% then tore down all 600. Bench does not set this;
/// `600x4` already offers 99.6% at four send workers without it.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum PacingPolicy {
    #[default]
    Off,
    RepayOneExtra,
}

/// Protocol/session configuration, independent of sockets and runtimes.
#[derive(Clone, Debug)]
pub struct SessionConfig {
    connection: ConnectionOptions,
    pub handshake: HandshakeConfig,
    pub payload_size: PayloadSize,
    pacing: PacingPolicy,
}

impl Default for SessionConfig {
    fn default() -> Self {
        Self {
            connection: ConnectionOptions::default(),
            handshake: HandshakeConfig::default(),
            payload_size: PayloadSize::Live,
            pacing: PacingPolicy::Off,
        }
    }
}

impl SessionConfig {
    #[must_use]
    pub fn from_connection_options(connection: ConnectionOptions) -> Self {
        let pacing = if connection.pacing_repay {
            PacingPolicy::RepayOneExtra
        } else {
            PacingPolicy::Off
        };
        Self {
            connection,
            pacing,
            ..Self::default()
        }
    }

    /// Complete sans-I/O protocol escape hatch.
    #[must_use]
    pub fn connection_options(&self) -> &ConnectionOptions {
        &self.connection
    }

    /// Encryption this session will actually carry, as
    /// `(cipher mode, resolved)`: `None` when no passphrase is configured, so
    /// a plain session is not charged an authentication tag.
    ///
    /// The mode is read from the same `ConnectionOptions` the protocol uses,
    /// which is what makes the Owner's wire-ceiling check cipher-exact
    /// instead of charging every AES-CTR session for AES-GCM's tag.
    #[must_use]
    pub fn resolved_cipher_mode(&self) -> Option<srt_proto::crypto::CipherMode> {
        self.connection
            .passphrase
            .as_ref()
            .map(|_| self.connection.cipher_mode)
    }

    #[must_use]
    pub fn into_connection_options(mut self) -> ConnectionOptions {
        std::mem::take(&mut self.connection)
    }

    #[must_use]
    pub fn latency(&self) -> Duration {
        Duration::from_millis(u64::from(self.connection.tsbpd_delay))
    }

    pub fn set_latency(&mut self, latency: Duration) -> Result<&mut Self, ConfigError> {
        self.connection.tsbpd_delay = duration_millis_u16("session.latency", latency)?;
        Ok(self)
    }

    pub fn with_latency(mut self, latency: Duration) -> Result<Self, ConfigError> {
        self.set_latency(latency)?;
        Ok(self)
    }

    #[must_use]
    pub fn bandwidth(&self) -> Bandwidth {
        Bandwidth::from_connection_values(
            self.connection.max_bandwidth_bytes_per_sec,
            self.connection.input_bandwidth_bytes_per_sec,
            self.connection.overhead_bandwidth_percent,
        )
    }

    pub fn set_bandwidth(&mut self, bandwidth: Bandwidth) -> &mut Self {
        let (max_bandwidth, input_bandwidth, overhead_percent) = bandwidth.as_connection_values();
        self.connection.max_bandwidth_bytes_per_sec = max_bandwidth;
        self.connection.input_bandwidth_bytes_per_sec = input_bandwidth;
        self.connection.overhead_bandwidth_percent = overhead_percent;
        self
    }
    /// Canonical pacing-debt switch. Single place that owns
    /// `SenderBuffer::repay_pacing_debt`; do not call that setter directly.
    /// Static enable only: runtime repay also requires dynamic demand via
    /// `SrtConnection::set_pacing_demand` (`enabled && demand`).
    pub fn set_pacing(&mut self, pacing: PacingPolicy) -> &mut Self {
        self.pacing = pacing;
        self.connection.pacing_repay = matches!(pacing, PacingPolicy::RepayOneExtra);
        self
    }

    /// Static pacing-repay enable. Dynamic demand still gates each instant;
    /// writing the field directly cannot desync `ConnectionOptions`.
    #[must_use]
    pub fn pacing(&self) -> PacingPolicy {
        self.pacing
    }
    /// Canonical initial-sequence setter for bonded legs sharing one
    /// group-wide sequence space.
    pub fn set_initial_seq(&mut self, seq: u32) -> &mut Self {
        self.connection.initial_seq = Some(seq & 0x7fff_ffff);
        self
    }

    /// Canonical socket-ID setter. Zero means auto-assign at `prepare()`.
    pub fn set_socket_id(&mut self, socket_id: u32) -> &mut Self {
        self.connection.socket_id = socket_id;
        self
    }

    pub fn set_stream_id(&mut self, stream_id: Option<String>) -> &mut Self {
        self.connection.stream_id = stream_id;
        self
    }

    pub fn set_group(&mut self, group: Option<GroupConfig>) -> &mut Self {
        self.connection.group_extension = group.map(Into::into);
        self
    }

    /// Canonical flow-control setter. Rejects `delivery_queue > receive_buffer`
    /// instead of silently clamping; call `set_delivery_queue_packets` first
    /// if you need a smaller queue.
    pub fn set_flow_control(&mut self, flow: FlowControlConfig) -> Result<&mut Self, ConfigError> {
        if self.connection.delivery_queue_packets > flow.receive_buffer_packets.get() {
            return Err(ConfigError::new(
                "session.delivery_queue_packets",
                "must not exceed receive_buffer; lower delivery_queue first",
            ));
        }
        self.connection.flow_window_packets = flow.window_packets.get();
        self.connection.receive_buffer_packets = flow.receive_buffer_packets.get();
        Ok(self)
    }

    /// Bound DATA events retained for the application. Unread events consume
    /// receive-window capacity, so this is both a memory limit and the
    /// portable replacement for a receiver that stops calling `recv`.
    pub fn set_delivery_queue_packets(&mut self, capacity: NonZeroU32) -> &mut Self {
        self.connection.delivery_queue_packets = capacity.get();
        self
    }

    /// Full ACK period. Default is Haivision `COMM_SYN` / RFC §3.2.4 (10 ms).
    ///
    /// Accepted range is 10–40 ms
    /// ([`srt_proto::receiver::MIN_ACK_INTERVAL_MICROS`]..=
    /// [`srt_proto::receiver::MAX_ACK_INTERVAL_MICROS`]). Values above 10 ms are
    /// **non-default / non-RFC-recommended** coalesce and do not retarget
    /// NAK/EXP. Coalescing ACKs does not coarsen TSBPD/TLPKTDROP: the
    /// protocol timer still ticks at `COMM_SYN`. High-fan-in evidence
    /// target: [`srt_proto::receiver::HIGH_FANIN_ACK_INTERVAL_MICROS`] (40 ms) —
    /// not a new default.
    pub fn set_ack_interval(&mut self, interval: Duration) -> Result<&mut Self, ConfigError> {
        let micros = duration_micros_u64(interval);
        if !(srt_proto::receiver::MIN_ACK_INTERVAL_MICROS
            ..=srt_proto::receiver::MAX_ACK_INTERVAL_MICROS)
            .contains(&micros)
        {
            return Err(ConfigError::new(
                "session.ack_interval",
                format!(
                    "must be {}..={} microseconds (Haivision COMM_SYN default and floor is {}; \
                     values above that are non-RFC-recommended coalesce)",
                    srt_proto::receiver::MIN_ACK_INTERVAL_MICROS,
                    srt_proto::receiver::MAX_ACK_INTERVAL_MICROS,
                    srt_proto::receiver::ACK_INTERVAL_MICROS
                ),
            ));
        }
        self.connection.ack_interval_micros = micros;
        Ok(self)
    }

    /// Light ACK packet cadence. Default is Haivision `SELF_CLOCK_INTERVAL`
    /// / RFC recommendation (64).
    ///
    /// Accepted range is 64–256
    /// ([`srt_proto::receiver::MIN_LIGHT_ACK_INTERVAL_PACKETS`]..=
    /// [`srt_proto::receiver::MAX_LIGHT_ACK_INTERVAL_PACKETS`]). Values above 64
    /// are **non-default / non-RFC-recommended** coalesce. High-fan-in
    /// evidence target:
    /// [`srt_proto::receiver::HIGH_FANIN_LIGHT_ACK_INTERVAL_PACKETS`] (256) — not
    /// a new default.
    pub fn set_light_ack_interval_packets(
        &mut self,
        packets: u32,
    ) -> Result<&mut Self, ConfigError> {
        if !(srt_proto::receiver::MIN_LIGHT_ACK_INTERVAL_PACKETS
            ..=srt_proto::receiver::MAX_LIGHT_ACK_INTERVAL_PACKETS)
            .contains(&packets)
        {
            return Err(ConfigError::new(
                "session.light_ack_interval_packets",
                format!(
                    "must be {}..={} packets (Haivision/RFC default and floor is {}; \
                     values above that are non-RFC-recommended coalesce)",
                    srt_proto::receiver::MIN_LIGHT_ACK_INTERVAL_PACKETS,
                    srt_proto::receiver::MAX_LIGHT_ACK_INTERVAL_PACKETS,
                    srt_proto::receiver::LIGHT_ACK_INTERVAL_PACKETS
                ),
            ));
        }
        self.connection.light_ack_interval_packets = packets;
        Ok(self)
    }

    pub fn set_encryption(&mut self, encryption: Option<EncryptionConfig>) -> &mut Self {
        self.clear_owned_secrets();
        match encryption {
            Some(mut encryption) => {
                self.connection.passphrase = Some(std::mem::take(&mut encryption.passphrase));
                self.connection.key_length = encryption.key_length;
                self.connection.cipher_mode = encryption.effective_cipher_mode();
                self.connection.advertise_listener_key_length = false;
                self.connection.crypto_salt = encryption.explicit_salt.take();
                self.connection.crypto_sek = encryption.explicit_sek.take();
            }
            None => {
                self.connection.passphrase = None;
                self.connection.crypto_salt = None;
                self.connection.crypto_sek = None;
            }
        }
        self
    }

    #[must_use]
    pub fn encryption(&self) -> Option<EncryptionConfig> {
        self.connection
            .passphrase
            .clone()
            .map(|passphrase| EncryptionConfig {
                passphrase,
                key_length: self.connection.key_length,
                cipher_mode: Some(self.connection.cipher_mode),
                explicit_salt: self.connection.crypto_salt,
                explicit_sek: self.connection.crypto_sek.clone(),
            })
    }

    fn validate_ack_coalesce(&self) -> Result<(), ConfigError> {
        if !(srt_proto::receiver::MIN_ACK_INTERVAL_MICROS
            ..=srt_proto::receiver::MAX_ACK_INTERVAL_MICROS)
            .contains(&self.connection.ack_interval_micros)
        {
            return Err(ConfigError::new(
                "session.ack_interval",
                format!(
                    "must be {}..={} microseconds (Haivision COMM_SYN default and floor; \
                     values above that are non-RFC-recommended coalesce)",
                    srt_proto::receiver::MIN_ACK_INTERVAL_MICROS,
                    srt_proto::receiver::MAX_ACK_INTERVAL_MICROS
                ),
            ));
        }
        if !(srt_proto::receiver::MIN_LIGHT_ACK_INTERVAL_PACKETS
            ..=srt_proto::receiver::MAX_LIGHT_ACK_INTERVAL_PACKETS)
            .contains(&self.connection.light_ack_interval_packets)
        {
            return Err(ConfigError::new(
                "session.light_ack_interval_packets",
                format!(
                    "must be {}..={} packets (Haivision/RFC default and floor; \
                     values above that are non-RFC-recommended coalesce)",
                    srt_proto::receiver::MIN_LIGHT_ACK_INTERVAL_PACKETS,
                    srt_proto::receiver::MAX_LIGHT_ACK_INTERVAL_PACKETS
                ),
            ));
        }
        Ok(())
    }

    pub fn validate(&self) -> Result<(), ConfigError> {
        self.bandwidth().validate("session.bandwidth")?;
        if self.connection.flow_window_packets == 0 {
            return Err(ConfigError::new(
                "session.flow_window_packets",
                "must be non-zero",
            ));
        }
        if self.connection.receive_buffer_packets == 0 {
            return Err(ConfigError::new(
                "session.receive_buffer_packets",
                "must be non-zero",
            ));
        }
        if self.connection.receive_buffer_packets > self.connection.flow_window_packets {
            return Err(ConfigError::new(
                "session.receive_buffer_packets",
                "must not exceed the flow-control window",
            ));
        }
        if self.connection.delivery_queue_packets == 0 {
            return Err(ConfigError::new(
                "session.delivery_queue_packets",
                "must be non-zero",
            ));
        }
        if self.connection.delivery_queue_packets > self.connection.receive_buffer_packets {
            return Err(ConfigError::new(
                "session.delivery_queue_packets",
                "must not exceed the receive buffer",
            ));
        }
        self.validate_ack_coalesce()?;
        if self
            .connection
            .stream_id
            .as_ref()
            .is_some_and(|stream_id| stream_id.len() > 512)
        {
            return Err(ConfigError::new(
                "session.stream_id",
                "must not exceed 512 bytes",
            ));
        }
        if let Some(group) = self.connection.group_extension {
            if group.group_id & SRTGROUP_MASK == 0 {
                return Err(ConfigError::new(
                    "session.group.group_id",
                    "must contain the SRT group marker; use GroupConfig::new",
                ));
            }
            if group.group_type == GroupType::Undefined {
                return Err(ConfigError::new(
                    "session.group.group_type",
                    "must be Broadcast or Backup",
                ));
            }
        }
        if let Some(encryption) = self.encryption() {
            encryption.validate()?;
        } else if self.connection.crypto_salt.is_some() || self.connection.crypto_sek.is_some() {
            return Err(ConfigError::new(
                "session.encryption",
                "explicit key material requires a passphrase",
            ));
        }
        validate_nonzero_duration(
            "session.handshake.retry_interval",
            self.handshake.retry_interval,
        )?;
        validate_nonzero_duration("session.handshake.timeout", self.handshake.timeout)?;
        if self.handshake.timeout < self.handshake.retry_interval {
            return Err(ConfigError::new(
                "session.handshake.timeout",
                "must not be shorter than retry_interval",
            ));
        }
        self.payload_size.resolve()?;
        Ok(())
    }

    fn materialized_options(&self) -> Result<ConnectionOptions, ConfigError> {
        self.validate()?;
        let socket_id = if self.connection.socket_id == 0 {
            random_nonzero_u32("session.socket_id")?
        } else {
            self.connection.socket_id
        };
        let initial_seq = match self.connection.initial_seq {
            Some(initial_seq) => Some(initial_seq),
            None => Some(random_u32("session.initial_seq")? & 0x7fff_ffff),
        };
        let mut options = self.connection.clone();
        options.socket_id = socket_id;
        options.initial_seq = initial_seq;
        Ok(options)
    }

    /// Materialize and retain the caller's initial sequence number. Bonded
    /// callers use this once, then copy it to every physical leg so peers see
    /// one group-wide sequence space from the handshake onward.
    pub fn ensure_initial_seq(&mut self) -> Result<u32, ConfigError> {
        if self.connection.initial_seq.is_none() {
            self.connection.initial_seq = Some(random_u32("session.initial_seq")? & 0x7fff_ffff);
        }
        Ok(self
            .connection
            .initial_seq
            .expect("initial sequence was set"))
    }

    fn clear_owned_secrets(&mut self) {
        if let Some(passphrase) = self.connection.passphrase.as_mut() {
            passphrase.zeroize();
        }
        if let Some(salt) = self.connection.crypto_salt.as_mut() {
            salt.zeroize();
        }
        if let Some(sek) = self.connection.crypto_sek.as_mut() {
            sek.zeroize();
        }
    }

    /// A copy of the effective settings with owned crypto secrets zeroized,
    /// safe to log, display or hand to a diagnostics endpoint. The live
    /// `session` a [`PreparedListener`]/[`PreparedCaller`] actually drives
    /// connections with keeps the real secret -- this is for introspection,
    /// not construction.
    #[must_use]
    pub fn redacted(&self) -> Self {
        let mut copy = self.clone();
        copy.clear_owned_secrets();
        copy
    }

    fn apply_handshake(&self, connection: &mut SrtConnection) {
        connection.set_handshake_timing(
            duration_micros_u64(self.handshake.retry_interval),
            duration_micros_u64(self.handshake.timeout),
        );
    }

    /// Create a caller protocol core, generating identity/sequence values
    /// when their raw options are left at the default sentinel values.
    pub fn caller(&self, now: Timestamp) -> Result<SrtConnection, ConfigError> {
        let mut connection = SrtConnection::new_caller(self.materialized_options()?);
        self.apply_handshake(&mut connection);
        connection
            .connect(now)
            .map_err(|error| ConfigError::new("session.caller", error.to_string()))?;
        Ok(connection)
    }

    /// Create a listener protocol core. Shared listeners normally use
    /// [`PreparedListener::admission_options`] instead.
    pub fn listener(&self) -> Result<SrtConnection, ConfigError> {
        let mut connection = SrtConnection::new_listener(self.materialized_options()?);
        self.apply_handshake(&mut connection);
        Ok(connection)
    }

    /// Enqueue one payload after checking the resolved path/live size. The raw
    /// [`SrtConnection::send`] method remains available when an application
    /// intentionally owns fragmentation or uses a nonstandard wire contract.
    pub fn send(
        &self,
        connection: &mut SrtConnection,
        payload: &[u8],
        now: Timestamp,
    ) -> Result<(), SessionSendError> {
        // The resolved path/live size is a policy choice; it can exceed what
        // `connection.send` (one wire packet, no fragmentation) can actually
        // carry once the current cipher's AEAD tag is accounted for. Report
        // that as this same, typed error rather than letting a
        // larger-than-1484-ish `PathMtu`/`Exact` configuration reach
        // `connection.send` and fail there with an untyped protocol error.
        let maximum = self
            .payload_size
            .resolve()?
            .get()
            .min(connection.effective_max_payload_size());
        if payload.len() > maximum {
            return Err(SessionSendError::PayloadTooLarge {
                actual: payload.len(),
                maximum,
            });
        }
        connection.send(payload, now)?;
        Ok(())
    }
}

impl Drop for SessionConfig {
    fn drop(&mut self) {
        self.clear_owned_secrets();
    }
}

/// How many workers (listeners, acceptors) a transport runs. `Auto` takes the
/// process's available parallelism ([`TransportCapabilities`]); `Count` is the
/// application's choice and is used as given, because the transport cannot
/// know which CPUs the application will run those workers on.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum WorkerCount {
    #[default]
    Auto,
    Count(NonZeroUsize),
}

impl WorkerCount {
    fn resolve(self, available: NonZeroUsize) -> NonZeroUsize {
        match self {
            Self::Auto => available,
            Self::Count(count) => count,
        }
    }
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum ListenerTopology {
    #[default]
    Auto,
    PerPort,
    SharedPool {
        listeners: WorkerCount,
    },
    ReusePortMulti {
        acceptors: WorkerCount,
    },
    ReusePortSingle {
        workers: WorkerCount,
    },
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum BatchingPolicy {
    #[default]
    Auto,
    Disabled,
    MaxDatagrams(NonZeroUsize),
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum PromotionPolicy {
    #[default]
    Auto,
    Never,
    Relocate,
    Bonded,
    All,
}

impl PromotionPolicy {
    fn resolve(self, topology: ResolvedListenerTopology) -> srt_lifecycle::Promotion {
        match self {
            Self::Auto if matches!(topology, ResolvedListenerTopology::ReusePortMulti { .. }) => {
                srt_lifecycle::Promotion::Relocate
            }
            Self::Auto => srt_lifecycle::Promotion::Never,
            Self::Never => srt_lifecycle::Promotion::Never,
            Self::Relocate => srt_lifecycle::Promotion::Relocate,
            Self::Bonded => srt_lifecycle::Promotion::Bonded,
            Self::All => srt_lifecycle::Promotion::All,
        }
    }
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum CookieRoutingPolicy {
    #[default]
    Auto,
    Enabled,
    Disabled,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum SocketBufferConfig {
    #[default]
    Auto,
    SystemDefault,
    Bytes(NonZeroUsize),
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum TransportProfile {
    #[default]
    Default,
    LowLatency,
    HighDensity,
}

/// Which side owns the UDP 4-tuple. Symmetric for caller and listener.
///
/// `Exclusive` = one SRT session per UDP tuple (per-connection caller,
/// per-port listener). Private `connect()` sockets are legal and promotion
/// may create them. `Shared` = N sessions on one tuple (shared-socket
/// caller, shared listener). `connect()` would steal handshakes, so the
/// only legal steady state is `StayOnListener` + socket-ID demux.
/// This is the `exclusive_udp_tuple` bool in `decide_promotion` made
/// type-safe and checked at `prepare()`, not mid-run.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum SocketOwnership {
    #[default]
    Exclusive,
    Shared,
}

/// Symmetric socket plan for one endpoint (caller or listener).
///
/// Canonical replacement for bench `Ingress + Egress + promotion` triple.
/// Both sides construct the same type; `resolve()` rejects illegal
/// combinations once instead of scattering `if !exclusive` guards.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct EndpointSocketPlan {
    pub topology: ListenerTopology,
    pub ownership: SocketOwnership,
    pub promotion: PromotionPolicy,
}

impl EndpointSocketPlan {
    #[must_use]
    pub fn new(
        topology: ListenerTopology,
        ownership: SocketOwnership,
        promotion: PromotionPolicy,
    ) -> Self {
        Self {
            topology,
            ownership,
            promotion,
        }
    }

    /// Thin convenience wrapper (K01): delegates entirely to
    /// [`TransportConfig::resolve`], the one canonical resolver
    /// `ListenerConfig`, `CallerConfig` and this type all funnel through.
    /// Kept as a separate constructor because benchmark/pool code builds
    /// a plan from ownership-first arguments rather than a `TransportConfig`
    /// value; the validation itself lives in exactly one place.
    pub fn resolve(
        self,
        capabilities: TransportCapabilities,
        workers: WorkerCount,
        batching: BatchingPolicy,
        socket_buffers: SocketBufferConfig,
        output_drain: OutputDrainBudget,
        recv_budget: RecvBudget,
    ) -> Result<ResolvedEndpointPlan, ConfigError> {
        let cfg = TransportConfig {
            topology: self.topology,
            workers,
            batching,
            promotion: self.promotion,
            socket_buffers,
            output_drain,
            recv_budget,
            ownership: self.ownership,
            receive_timestamps: false,
            receive_gro: false,
        };
        let resolved = cfg.resolve(capabilities)?;
        Ok(ResolvedEndpointPlan {
            topology: resolved.topology,
            promotion: resolved.promotion,
            exclusive: resolved.exclusive,
            socket_buffer_bytes: resolved.socket_buffer_bytes,
            batch_size: resolved.batch_size,
            workers: resolved.workers,
            output_drain: resolved.output_drain,
            recv_budget: resolved.recv_budget,
        })
    }
}

/// Resolved symmetric plan. `exclusive=false` forces `promotion=Never`
/// and socket-ID demux; callers must not `connect()` promoted sockets.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ResolvedEndpointPlan {
    pub topology: ResolvedListenerTopology,
    pub promotion: srt_lifecycle::Promotion,
    pub exclusive: bool,
    pub socket_buffer_bytes: usize,
    pub batch_size: Option<NonZeroUsize>,
    pub workers: NonZeroUsize,
    pub output_drain: OutputDrainBudget,
    pub recv_budget: RecvBudget,
}

/// Runtime facts used to resolve `Auto`. Applications with custom adapters can
/// construct this directly instead of pretending to be a built-in runtime.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct TransportCapabilities {
    pub available_parallelism: NonZeroUsize,
    pub reuse_port: bool,
    pub receive_batching: bool,
}

impl Default for TransportCapabilities {
    /// `available_parallelism` is read once per process: the affinity mask
    /// (and cgroup quota) of the first thread that resolves a transport. The
    /// standard library reads the *calling thread's* mask, so a fresh read on
    /// every `prepare` let two callers of one shared Owner resolve different
    /// `workers` when the application pins its threads apart (or re-pins one
    /// later), and [`PreparedCaller::validate_shared_compatibility`] then
    /// refused every caller after the first. Only [`WorkerCount::Auto`] reads
    /// it. An application that pins threads should resolve before pinning,
    /// or pass explicit counts or [`RuntimeFlavor::Custom`].
    fn default() -> Self {
        static PARALLELISM: std::sync::OnceLock<NonZeroUsize> = std::sync::OnceLock::new();
        Self {
            available_parallelism: *PARALLELISM
                .get_or_init(|| std::thread::available_parallelism().unwrap_or(NonZeroUsize::MIN)),
            reuse_port: cfg!(unix),
            receive_batching: cfg!(target_os = "linux"),
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RuntimeFlavor {
    Mio,
    Tokio,
    Compio,
    Custom(TransportCapabilities),
}

impl RuntimeFlavor {
    #[must_use]
    pub fn capabilities(self) -> TransportCapabilities {
        if let Self::Custom(capabilities) = self {
            return capabilities;
        }
        // `RecvBatch`/batch.rs's recvmmsg-based batching is shared by the
        // readiness-based adapters (Mio, Tokio); the completion-based Compio
        // adapter uses native one-buffer I/O and has no batched receive path.
        TransportCapabilities {
            receive_batching: cfg!(target_os = "linux") && matches!(self, Self::Mio | Self::Tokio),
            ..TransportCapabilities::default()
        }
    }
}

#[derive(Clone, Debug)]
pub struct TransportConfig {
    pub topology: ListenerTopology,
    pub workers: WorkerCount,
    pub batching: BatchingPolicy,
    pub promotion: PromotionPolicy,
    pub socket_buffers: SocketBufferConfig,
    pub output_drain: OutputDrainBudget,
    /// Per-visit receive-side work budget (K02). Constructed drivers must
    /// store this and drive with it, not silently substitute
    /// `RecvBudget::default()` on every call.
    pub recv_budget: RecvBudget,
    /// Which side owns the UDP 4-tuple (K01). Defaults to `Exclusive`,
    /// matching every caller of this config before this field existed:
    /// one SRT session per UDP tuple, socket safe to `connect()`. Set
    /// `Shared` for N sessions demultiplexed by destination socket ID on
    /// one tuple -- `resolve()` then rejects any promotion policy that
    /// would `connect()` the socket and steal a later handshake.
    pub ownership: SocketOwnership,
    /// Stamp each datagram's kernel arrival (`SO_TIMESTAMPNS`) and feed the
    /// protocol that time instead of the moment the runtime got to it, so
    /// socket-queue backlog does not distort receive timing. Costs about a
    /// tenth more per received datagram, hence off by default. Mio and Tokio
    /// only; Compio rejects it.
    pub receive_timestamps: bool,
    /// Accept GRO-coalesced datagrams (`UDP_GRO`) on sockets the readiness
    /// runtimes drain zero-copy: a Tokio [`crate::tokio::Conn`] and the
    /// listener and promoted sockets of a Mio or Tokio Owner. Their batch
    /// keeps a 64 KiB receive slot per entry and copies each message once
    /// into its chunk. Owner caller sides and bonded legs keep per-datagram
    /// receive. Off by default; Compio rejects it.
    pub receive_gro: bool,
}

impl Default for TransportConfig {
    fn default() -> Self {
        Self {
            topology: ListenerTopology::Auto,
            workers: WorkerCount::Auto,
            batching: BatchingPolicy::Auto,
            promotion: PromotionPolicy::Auto,
            socket_buffers: SocketBufferConfig::Auto,
            output_drain: OutputDrainBudget::default(),
            recv_budget: RecvBudget::default(),
            ownership: SocketOwnership::Exclusive,
            receive_timestamps: false,
            receive_gro: false,
        }
    }
}

impl TransportConfig {
    #[must_use]
    pub fn for_profile(profile: TransportProfile) -> Self {
        let mut config = Self::default();
        config.apply_profile(profile);
        config
    }

    /// Apply a preset, then freely override individual fields.
    pub fn apply_profile(&mut self, profile: TransportProfile) -> &mut Self {
        *self = match profile {
            TransportProfile::Default => Self::default(),
            TransportProfile::LowLatency => Self {
                topology: ListenerTopology::Auto,
                workers: WorkerCount::Auto,
                batching: BatchingPolicy::Auto,
                promotion: PromotionPolicy::All,
                socket_buffers: SocketBufferConfig::SystemDefault,
                output_drain: OutputDrainBudget::new(32, 16, 128 * 1024),
                recv_budget: RecvBudget::default(),
                ownership: SocketOwnership::Exclusive,
                receive_timestamps: false,
                receive_gro: false,
            },
            TransportProfile::HighDensity => Self {
                topology: ListenerTopology::ReusePortMulti {
                    acceptors: WorkerCount::Auto,
                },
                workers: WorkerCount::Auto,
                batching: BatchingPolicy::Auto,
                promotion: PromotionPolicy::Relocate,
                socket_buffers: SocketBufferConfig::Bytes(
                    NonZeroUsize::new(SOCK_BUF_BYTES).expect("socket buffer default is non-zero"),
                ),
                output_drain: OutputDrainBudget::new(128, 64, 512 * 1024),
                recv_budget: RecvBudget::default(),
                ownership: SocketOwnership::Exclusive,
                receive_timestamps: false,
                receive_gro: false,
            },
        };
        self
    }

    /// Canonical resolve (K01): topology + ownership + promotion checked
    /// together, the one path `ListenerConfig`, `CallerConfig` and
    /// [`EndpointSocketPlan`] (kept as a thin, ownership-first-argument
    /// convenience for benchmark/pool construction) all funnel through.
    /// Rejects explicit `All`/`Bonded`/`Relocate` promotion with `Shared`
    /// ownership (first `connect()` would steal a later handshake; use
    /// `Never` + socket-ID demux) and `ReusePortSingle` with `Shared`.
    /// `Auto` + `Shared` normalizes to `Never` by construction. No
    /// successful `Shared` resolve ever carries `promotion != Never`
    /// (checked again after resolving, as a post-condition).
    pub fn resolve(
        &self,
        capabilities: TransportCapabilities,
    ) -> Result<ResolvedTransportConfig, ConfigError> {
        let exclusive = matches!(self.ownership, SocketOwnership::Exclusive);
        let effective_promotion = match (self.promotion, self.ownership) {
            (
                PromotionPolicy::All | PromotionPolicy::Bonded | PromotionPolicy::Relocate,
                SocketOwnership::Shared,
            ) => {
                return Err(ConfigError::new(
                    "transport.promotion",
                    "Shared UDP tuple cannot promote: first connect() steals later handshakes; use Never + socket-ID demux",
                ));
            }
            (PromotionPolicy::Auto, SocketOwnership::Shared) => PromotionPolicy::Never,
            (promotion, _) => promotion,
        };
        if matches!(self.topology, ListenerTopology::ReusePortSingle { .. }) && !exclusive {
            return Err(ConfigError::new(
                "transport.topology",
                "ReusePortSingle ConnectedWorkers requires Exclusive tuple; Shared must use UnconnectedListener (ReusePortMulti{1})",
            ));
        }
        validate_output_budget(self.output_drain)?;
        validate_recv_budget(self.recv_budget)?;
        let workers = self.workers.resolve(capabilities.available_parallelism);
        let topology = self.resolve_topology(capabilities, workers)?;
        let shared_listener = !matches!(topology, ResolvedListenerTopology::PerPort);
        let batch_size = self.resolve_batch_size(shared_listener, capabilities)?;
        for (requested, field) in [
            (self.receive_timestamps, "transport.receive_timestamps"),
            (self.receive_gro, "transport.receive_gro"),
        ] {
            if requested && !capabilities.receive_batching {
                return Err(ConfigError::new(
                    field,
                    "needs the batched readiness receive path (Mio or Tokio on Linux)",
                ));
            }
        }
        let promotion = effective_promotion.resolve(topology);
        let socket_buffer_bytes = self.resolve_socket_buffer(shared_listener)?;
        if !exclusive && promotion != srt_lifecycle::Promotion::Never {
            return Err(ConfigError::new(
                "transport.promotion",
                "Shared UDP tuple resolved to promotion != Never; use Never + socket-ID demux",
            ));
        }
        Ok(ResolvedTransportConfig {
            topology,
            workers,
            batch_size,
            promotion,
            socket_buffer_bytes,
            output_drain: self.output_drain,
            recv_budget: self.recv_budget,
            exclusive,
            receive_timestamps: self.receive_timestamps,
            receive_gro: self.receive_gro,
        })
    }

    fn resolve_topology(
        &self,
        capabilities: TransportCapabilities,
        workers: NonZeroUsize,
    ) -> Result<ResolvedListenerTopology, ConfigError> {
        match self.topology {
            ListenerTopology::Auto if capabilities.reuse_port && workers.get() > 1 => {
                Ok(ResolvedListenerTopology::ReusePortMulti { acceptors: workers })
            }
            ListenerTopology::Auto => Ok(ResolvedListenerTopology::SharedPool {
                listeners: NonZeroUsize::MIN,
            }),
            ListenerTopology::PerPort => Ok(ResolvedListenerTopology::PerPort),
            ListenerTopology::SharedPool { listeners } => {
                Ok(ResolvedListenerTopology::SharedPool {
                    listeners: listeners.resolve(capabilities.available_parallelism),
                })
            }
            ListenerTopology::ReusePortMulti { acceptors } => {
                if !capabilities.reuse_port {
                    return Err(ConfigError::new(
                        "transport.topology",
                        "ReusePortMulti is unsupported by this adapter/platform",
                    ));
                }
                Ok(ResolvedListenerTopology::ReusePortMulti {
                    acceptors: acceptors.resolve(capabilities.available_parallelism),
                })
            }
            ListenerTopology::ReusePortSingle { workers } => {
                if !capabilities.reuse_port {
                    return Err(ConfigError::new(
                        "transport.topology",
                        "ReusePortSingle is unsupported by this adapter/platform",
                    ));
                }
                Ok(ResolvedListenerTopology::ReusePortSingle {
                    workers: workers.resolve(capabilities.available_parallelism),
                })
            }
        }
    }

    fn resolve_batch_size(
        &self,
        shared_listener: bool,
        capabilities: TransportCapabilities,
    ) -> Result<Option<NonZeroUsize>, ConfigError> {
        match self.batching {
            BatchingPolicy::Auto if shared_listener && capabilities.receive_batching => {
                Ok(NonZeroUsize::new(DEFAULT_BATCH_SIZE))
            }
            BatchingPolicy::Auto | BatchingPolicy::Disabled => Ok(None),
            BatchingPolicy::MaxDatagrams(_) if !shared_listener => Err(ConfigError::new(
                "transport.batching",
                "receive batching requires a shared-listener topology",
            )),
            BatchingPolicy::MaxDatagrams(_) if !capabilities.receive_batching => {
                Err(ConfigError::new(
                    "transport.batching",
                    "the selected runtime adapter has no batched receive implementation",
                ))
            }
            BatchingPolicy::MaxDatagrams(count) if count.get() > MAX_RECV_BATCH_CAPACITY => {
                Err(ConfigError::new(
                    "transport.batching",
                    format!("must not exceed {MAX_RECV_BATCH_CAPACITY} datagrams"),
                ))
            }
            BatchingPolicy::MaxDatagrams(count) => Ok(Some(count)),
        }
    }

    fn resolve_socket_buffer(&self, shared_listener: bool) -> Result<usize, ConfigError> {
        // Explicit `All` stays valid on Mio (readiness-based, no task
        // scheduler of its own): promotion still yields connected sockets
        // there, so it is deliberately not rejected.
        let socket_buffer_bytes = match self.socket_buffers {
            SocketBufferConfig::SystemDefault => 0,
            SocketBufferConfig::Bytes(bytes) => bytes.get(),
            SocketBufferConfig::Auto if shared_listener => SOCK_BUF_BYTES,
            SocketBufferConfig::Auto => 0,
        };
        if socket_buffer_bytes > i32::MAX as usize {
            return Err(ConfigError::new(
                "transport.socket_buffers",
                "exceeds the OS socket-option range",
            ));
        }
        Ok(socket_buffer_bytes)
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ResolvedListenerTopology {
    PerPort,
    SharedPool { listeners: NonZeroUsize },
    ReusePortMulti { acceptors: NonZeroUsize },
    ReusePortSingle { workers: NonZeroUsize },
}

impl ResolvedListenerTopology {
    #[must_use]
    pub fn listener_socket_count(self) -> NonZeroUsize {
        match self {
            Self::PerPort | Self::ReusePortSingle { .. } => NonZeroUsize::MIN,
            Self::SharedPool { listeners } => listeners,
            Self::ReusePortMulti { acceptors } => acceptors,
        }
    }

    #[must_use]
    pub fn uses_reuse_port(self) -> bool {
        matches!(
            self,
            Self::ReusePortMulti { .. } | Self::ReusePortSingle { .. }
        )
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ResolvedTransportConfig {
    pub topology: ResolvedListenerTopology,
    pub workers: NonZeroUsize,
    pub batch_size: Option<NonZeroUsize>,
    pub promotion: srt_lifecycle::Promotion,
    /// Zero means preserve the operating-system default.
    pub socket_buffer_bytes: usize,
    pub output_drain: OutputDrainBudget,
    pub recv_budget: RecvBudget,
    /// `false` (Shared) forces `promotion == Never` above and socket-ID
    /// demux; callers must not `connect()` a socket built for this plan
    /// (K01). The Linux socket-binding helpers honor this plan.
    pub exclusive: bool,
    /// See [`TransportConfig::receive_timestamps`].
    pub receive_timestamps: bool,
    /// See [`TransportConfig::receive_gro`].
    pub receive_gro: bool,
}

impl ResolvedTransportConfig {
    /// Number of receive scratch slots a readiness driver should allocate for
    /// this resolved plan. A disabled batch policy still gets one slot so
    /// the same driver can use the bounded receive helper without inventing a
    /// second capacity convention.
    #[must_use]
    pub const fn recv_batch_capacity(self) -> usize {
        match self.batch_size {
            Some(size) => size.get(),
            None => 1,
        }
    }
}

/// Listener resource and lifecycle policy.
#[derive(Clone, Debug)]
pub struct AdmissionConfig {
    pub limits: PeerTableConfig,
    pub cookie_routing: CookieRoutingPolicy,
    /// Bonded publishers are rejected unless the listener explicitly opts in.
    pub bonded_inputs: BondedInputPolicy,
    pub idle_timeout: Duration,
    /// Aggregate requested socket-buffer memory budget. `None` leaves resource
    /// accounting to the application/container.
    ///
    /// This budget caps the conservative requested allocation (Linux doubles
    /// SO_RCVBUF and SO_SNDBUF requests, so 4 × requested bytes per socket).
    /// It is checked during listener preparation and enforced by shared `Owner`
    /// drivers when binding shared caller sockets so combined listener and
    /// caller socket requests cannot bypass the declared budget.
    ///
    /// Kernel-granted effective bounds are observable via
    /// [`crate::advanced::platform::socket_buffer_stats`], which tracks
    /// the actual OS-granted SO_RCVBUF/SO_SNDBUF sizes across all sockets in the process.
    pub socket_memory_budget: Option<NonZeroUsize>,
}

impl Default for AdmissionConfig {
    fn default() -> Self {
        Self {
            limits: PeerTableConfig::default(),
            cookie_routing: CookieRoutingPolicy::Auto,
            bonded_inputs: BondedInputPolicy::Reject,
            idle_timeout: DEFAULT_IDLE_TIMEOUT,
            socket_memory_budget: None,
        }
    }
}

impl AdmissionConfig {
    pub fn validate(&self) -> Result<(), ConfigError> {
        if self.limits.max_peers > MAX_DENSE_SLOTS {
            return Err(ConfigError::new(
                "admission.max_peers",
                format!("must not exceed {MAX_DENSE_SLOTS} peers"),
            ));
        }
        if self.limits.max_peers == 0 {
            return Err(ConfigError::new("admission.max_peers", "must be non-zero"));
        }
        if self.limits.max_half_open_peers == 0 {
            return Err(ConfigError::new(
                "admission.max_half_open_peers",
                "must be non-zero",
            ));
        }
        if self.limits.max_established_peers == 0 {
            return Err(ConfigError::new(
                "admission.max_established_peers",
                "must be non-zero",
            ));
        }
        if self.limits.max_peers_per_ip == 0 {
            return Err(ConfigError::new(
                "admission.max_peers_per_ip",
                "must be non-zero",
            ));
        }
        if self.limits.max_half_open_peers > self.limits.max_peers {
            return Err(ConfigError::new(
                "admission.max_half_open_peers",
                "must not exceed max_peers",
            ));
        }
        if self.limits.max_established_peers > self.limits.max_peers {
            return Err(ConfigError::new(
                "admission.max_established_peers",
                "must not exceed max_peers",
            ));
        }
        if self.limits.max_peers_per_ip > self.limits.max_peers {
            return Err(ConfigError::new(
                "admission.max_peers_per_ip",
                "must not exceed max_peers",
            ));
        }
        validate_nonzero_duration("admission.half_open_timeout", self.limits.half_open_timeout)?;
        validate_nonzero_duration("admission.idle_timeout", self.idle_timeout)?;
        Ok(())
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ConnectConfig {
    pub max_in_flight: NonZeroUsize,
    pub attempt_deadline: Duration,
}

impl Default for ConnectConfig {
    fn default() -> Self {
        Self {
            max_in_flight: NonZeroUsize::MIN,
            attempt_deadline: DEFAULT_CONNECT_DEADLINE,
        }
    }
}

impl ConnectConfig {
    fn validate(self) -> Result<(), ConfigError> {
        validate_nonzero_duration("connect.attempt_deadline", self.attempt_deadline)
    }
}

#[derive(Clone, Debug)]
pub struct ListenerConfig {
    pub bind: SocketAddr,
    pub session: SessionConfig,
    pub transport: TransportConfig,
    pub admission: AdmissionConfig,
}

impl ListenerConfig {
    #[must_use]
    pub fn builder(bind: SocketAddr) -> ListenerBuilder {
        ListenerBuilder {
            config: Self {
                bind,
                session: SessionConfig::default(),
                transport: TransportConfig::default(),
                admission: AdmissionConfig::default(),
            },
        }
    }

    pub fn prepare(&self, runtime: RuntimeFlavor) -> Result<PreparedListener, ConfigError> {
        self.session.validate()?;
        self.admission.validate()?;
        let transport = self.transport.resolve(runtime.capabilities())?;
        check_socket_memory_budget(&self.admission, transport)?;
        let mut session = self.session.clone();
        let options = match session.materialized_options() {
            Ok(options) => options,
            Err(error) => {
                session.clear_owned_secrets();
                return Err(error);
            }
        };
        session.clear_owned_secrets();
        session.connection = options;
        let cookie_routing = match self.admission.cookie_routing {
            CookieRoutingPolicy::Auto => transport.topology.uses_reuse_port(),
            CookieRoutingPolicy::Enabled => true,
            CookieRoutingPolicy::Disabled => false,
        };
        Ok(PreparedListener {
            bind: self.bind,
            session,
            transport,
            admission: self.admission.clone(),
            cookie_routing,
        })
    }
}

pub struct ListenerBuilder {
    config: ListenerConfig,
}

impl ListenerBuilder {
    pub fn latency(mut self, latency: Duration) -> Result<Self, ConfigError> {
        self.config.session.set_latency(latency)?;
        Ok(self)
    }

    #[must_use]
    pub fn bandwidth(mut self, bandwidth: Bandwidth) -> Self {
        self.config.session.set_bandwidth(bandwidth);
        self
    }

    #[must_use]
    pub fn encryption(mut self, encryption: EncryptionConfig) -> Self {
        self.config.session.set_encryption(Some(encryption));
        self
    }

    #[must_use]
    pub fn stream_id(mut self, stream_id: impl Into<String>) -> Self {
        self.config.session.set_stream_id(Some(stream_id.into()));
        self
    }

    #[must_use]
    pub fn group(mut self, group: GroupConfig) -> Self {
        self.config.session.set_group(Some(group));
        self
    }

    /// Explicitly choose whether this listener accepts bonded publishers.
    #[must_use]
    pub fn bonded_inputs(mut self, policy: BondedInputPolicy) -> Self {
        self.config.admission.bonded_inputs = policy;
        self
    }

    #[must_use]
    pub fn topology(mut self, topology: ListenerTopology) -> Self {
        self.config.transport.topology = topology;
        self
    }

    /// Which side owns the UDP 4-tuple (K01). Defaults to `Exclusive`.
    #[must_use]
    pub fn ownership(mut self, ownership: SocketOwnership) -> Self {
        self.config.transport.ownership = ownership;
        self
    }

    #[must_use]
    pub fn max_peers(mut self, max_peers: NonZeroUsize) -> Self {
        let max_peers = max_peers.get();
        self.config.admission.limits.max_peers = max_peers;
        self.config.admission.limits.max_half_open_peers = self
            .config
            .admission
            .limits
            .max_half_open_peers
            .min(max_peers);
        self.config.admission.limits.max_established_peers = self
            .config
            .admission
            .limits
            .max_established_peers
            .min(max_peers);
        self.config.admission.limits.max_peers_per_ip =
            self.config.admission.limits.max_peers_per_ip.min(max_peers);
        self
    }

    #[must_use]
    pub fn session(mut self, session: SessionConfig) -> Self {
        self.config.session = session;
        self
    }

    #[must_use]
    pub fn transport(mut self, transport: TransportConfig) -> Self {
        self.config.transport = transport;
        self
    }

    #[must_use]
    pub fn admission(mut self, admission: AdmissionConfig) -> Self {
        self.config.admission = admission;
        self
    }

    #[must_use]
    pub fn profile(mut self, profile: TransportProfile) -> Self {
        self.config.transport.apply_profile(profile);
        self
    }

    #[must_use]
    pub fn configure_session(mut self, configure: impl FnOnce(&mut SessionConfig)) -> Self {
        configure(&mut self.config.session);
        self
    }

    #[must_use]
    pub fn configure_transport(mut self, configure: impl FnOnce(&mut TransportConfig)) -> Self {
        configure(&mut self.config.transport);
        self
    }

    #[must_use]
    pub fn configure_admission(mut self, configure: impl FnOnce(&mut AdmissionConfig)) -> Self {
        configure(&mut self.config.admission);
        self
    }

    pub fn config_mut(&mut self) -> &mut ListenerConfig {
        &mut self.config
    }

    #[must_use]
    pub fn into_config(self) -> ListenerConfig {
        self.config
    }

    pub fn build(self) -> Result<ListenerConfig, ConfigError> {
        self.config.session.validate()?;
        self.config.admission.validate()?;
        Ok(self.config)
    }
}

#[derive(Clone, Debug)]
pub struct CallerConfig {
    pub remote: SocketAddr,
    pub local_bind: Option<SocketAddr>,
    pub session: SessionConfig,
    pub transport: TransportConfig,
    pub connect: ConnectConfig,
}

impl CallerConfig {
    #[must_use]
    pub fn builder(remote: SocketAddr) -> CallerBuilder {
        CallerBuilder {
            config: Self {
                remote,
                local_bind: None,
                session: SessionConfig::default(),
                transport: TransportConfig::default(),
                connect: ConnectConfig::default(),
            },
        }
    }

    pub fn prepare(&self, runtime: RuntimeFlavor) -> Result<PreparedCaller, ConfigError> {
        self.session.validate()?;
        self.connect.validate()?;
        let transport = self.transport.resolve(runtime.capabilities())?;
        Ok(PreparedCaller {
            remote: self.remote,
            local_bind: self.local_bind,
            session: self.session.clone(),
            transport,
            connect: self.connect,
        })
    }
}

pub struct CallerBuilder {
    config: CallerConfig,
}

impl CallerBuilder {
    pub fn latency(mut self, latency: Duration) -> Result<Self, ConfigError> {
        self.config.session.set_latency(latency)?;
        Ok(self)
    }

    /// Which side owns the UDP 4-tuple (K01). Defaults to `Exclusive`; see
    /// the Linux caller socket bind for what `Shared` does and does not
    /// give you out of the box.
    #[must_use]
    pub fn ownership(mut self, ownership: SocketOwnership) -> Self {
        self.config.transport.ownership = ownership;
        self
    }

    #[must_use]
    pub fn bandwidth(mut self, bandwidth: Bandwidth) -> Self {
        self.config.session.set_bandwidth(bandwidth);
        self
    }

    #[must_use]
    pub fn encryption(mut self, encryption: EncryptionConfig) -> Self {
        self.config.session.set_encryption(Some(encryption));
        self
    }

    #[must_use]
    pub fn stream_id(mut self, stream_id: impl Into<String>) -> Self {
        self.config.session.set_stream_id(Some(stream_id.into()));
        self
    }

    #[must_use]
    pub fn group(mut self, group: GroupConfig) -> Self {
        self.config.session.set_group(Some(group));
        self
    }

    #[must_use]
    pub fn connect_concurrency(mut self, max_in_flight: NonZeroUsize) -> Self {
        self.config.connect.max_in_flight = max_in_flight;
        self
    }

    #[must_use]
    pub fn local_bind(mut self, local_bind: SocketAddr) -> Self {
        self.config.local_bind = Some(local_bind);
        self
    }

    #[must_use]
    pub fn session(mut self, session: SessionConfig) -> Self {
        self.config.session = session;
        self
    }

    #[must_use]
    pub fn transport(mut self, transport: TransportConfig) -> Self {
        self.config.transport = transport;
        self
    }

    #[must_use]
    pub fn connect(mut self, connect: ConnectConfig) -> Self {
        self.config.connect = connect;
        self
    }

    /// This caller's own connect attempt deadline: how long, once ADMITTED
    /// (queue wait never counts), it may spend establishing before it is
    /// retired. Independent of any shared pool capacity.
    #[must_use]
    pub fn connect_deadline(mut self, attempt_deadline: Duration) -> Self {
        self.config.connect.attempt_deadline = attempt_deadline;
        self
    }

    #[must_use]
    pub fn profile(mut self, profile: TransportProfile) -> Self {
        self.config.transport.apply_profile(profile);
        self
    }

    #[must_use]
    pub fn configure_session(mut self, configure: impl FnOnce(&mut SessionConfig)) -> Self {
        configure(&mut self.config.session);
        self
    }

    #[must_use]
    pub fn configure_transport(mut self, configure: impl FnOnce(&mut TransportConfig)) -> Self {
        configure(&mut self.config.transport);
        self
    }

    #[must_use]
    pub fn configure_connect(mut self, configure: impl FnOnce(&mut ConnectConfig)) -> Self {
        configure(&mut self.config.connect);
        self
    }

    pub fn config_mut(&mut self) -> &mut CallerConfig {
        &mut self.config
    }

    #[must_use]
    pub fn into_config(self) -> CallerConfig {
        self.config
    }

    pub fn build(self) -> Result<CallerConfig, ConfigError> {
        self.config.session.validate()?;
        self.config.connect.validate()?;
        Ok(self.config)
    }
}

/// Validated, auto-resolved listener configuration. Runtime adapters may use
/// the socket/protocol parts directly; this type intentionally owns no loop.
#[derive(Clone, Debug)]
pub struct PreparedListener {
    pub bind: SocketAddr,
    pub session: SessionConfig,
    pub transport: ResolvedTransportConfig,
    pub admission: AdmissionConfig,
    cookie_routing: bool,
}

impl PreparedListener {
    #[must_use]
    pub fn cookie_routing(&self) -> bool {
        self.cookie_routing
    }

    #[must_use]
    pub fn peer_table(&self) -> PeerTable {
        PeerTable::with_config(self.admission.limits)
    }

    #[must_use]
    pub fn admission_options(&self) -> AdmissionOptions {
        let options = self.session.connection_options();
        AdmissionOptions {
            socket_id: options.socket_id,
            tsbpd_delay: options.tsbpd_delay,
            cookie_routing: self.cookie_routing,
            bonded_inputs: self.admission.bonded_inputs,
            connection_template: Some(options.clone()),
            handshake_retry_interval: self.session.handshake.retry_interval,
            handshake_timeout: self.session.handshake.timeout,
        }
    }

    /// Bind all ingress sockets described by the resolved topology. SharedPool
    /// advances the port for each listener; reuseport variants share one addr.
    #[cfg(target_os = "linux")]
    pub fn bind_sockets(&self) -> std::io::Result<Vec<UdpSocket>> {
        let count = self.transport.topology.listener_socket_count().get();
        let reuse_port = self.transport.topology.uses_reuse_port();
        let mut sockets: Vec<UdpSocket> = Vec::with_capacity(count);
        for index in 0..count {
            let address = if reuse_port && index > 0 && self.bind.port() == 0 {
                sockets[0].local_addr()?
            } else if matches!(
                self.transport.topology,
                ResolvedListenerTopology::SharedPool { .. }
            ) {
                let offset = u16::try_from(index).map_err(|_| {
                    std::io::Error::new(
                        std::io::ErrorKind::InvalidInput,
                        "shared-pool listener count exceeds port range",
                    )
                })?;
                SocketAddr::new(
                    self.bind.ip(),
                    self.bind.port().checked_add(offset).ok_or_else(|| {
                        std::io::Error::new(
                            std::io::ErrorKind::InvalidInput,
                            "shared-pool address range exceeds port 65535",
                        )
                    })?,
                )
            } else {
                self.bind
            };
            sockets.push(bind_udp(address, reuse_port, &self.transport)?);
        }
        Ok(sockets)
    }

    /// Bind ONE socket at `address` with this topology's reuseport setting:
    /// the socket of a single Owner in a multi-Owner layout (one reuseport
    /// group member, or one port of a shared pool), whose sibling Owners bind
    /// their own sockets on their own threads.
    #[cfg(target_os = "linux")]
    pub fn bind_owner_socket(&self, address: SocketAddr) -> std::io::Result<UdpSocket> {
        bind_udp(
            address,
            self.transport.topology.uses_reuse_port(),
            &self.transport,
        )
    }

    /// Conservative requested buffer allocation across every listener socket,
    /// accounting for Linux kernel doubling of SO_RCVBUF and SO_SNDBUF (4 × buffer_bytes × sockets).
    #[must_use]
    pub fn requested_socket_memory_bytes(&self) -> usize {
        self.transport
            .socket_buffer_bytes
            .saturating_mul(4)
            .saturating_mul(self.transport.topology.listener_socket_count().get())
    }
}

/// One physical leg of a [`BondedCallerConfig`]: the same typed caller
/// configuration a direct caller uses (remote, session, transport, connect
/// policy), plus this leg's weight inside its group.
#[derive(Clone, Debug)]
pub struct BondedLegConfig {
    pub caller: CallerConfig,
    /// Group weight of this leg. It is used for the local Backup selection
    /// and is also what the leg advertises in its GROUP handshake extension.
    pub weight: u16,
}

/// Typed configuration for one bonded (Broadcast or Backup) outbound caller.
///
/// Applications hand this to the runtime's production attach path (for the
/// Compio Owner, `Owner::connect_bonded`) and get back one logical caller.
/// Nothing here exposes the caller table, so group identity, member IDs and
/// the sequence space are always assigned consistently by [`Self::prepare`].
#[derive(Clone, Debug)]
pub struct BondedCallerConfig {
    /// Group identity and mode. `group.group_type` must be Broadcast or
    /// Backup; [`GroupConfig::new`] supplies the required wire marker bit.
    pub group: GroupConfig,
    /// Physical legs, `1..=`[`srt_proto::MAX_GROUP_MEMBERS`].
    pub legs: Vec<BondedLegConfig>,
}

impl BondedCallerConfig {
    #[must_use]
    pub fn new(group: GroupConfig) -> Self {
        Self {
            group,
            legs: Vec::new(),
        }
    }

    /// Append one physical leg.
    #[must_use]
    pub fn leg(mut self, caller: CallerConfig, weight: u16) -> Self {
        self.legs.push(BondedLegConfig { caller, weight });
        self
    }

    /// Validate every leg exactly as [`CallerConfig::prepare`] would for a
    /// direct caller, then stamp the group-wide identity on each of them:
    /// the GROUP extension (with the leg's own weight), a distinct member ID
    /// (`1..=n` in leg order) and ONE initial sequence number shared by every
    /// leg so the group has a single sequence space from the handshake on.
    ///
    /// A leg's own `initial_seq` and group extension are overridden by the
    /// group's. Nothing is allocated per leg until the leg count has been
    /// bounded, so an oversized request is rejected without partial state.
    pub fn prepare(&self, runtime: RuntimeFlavor) -> Result<PreparedBondedCaller, ConfigError> {
        if self.legs.is_empty() {
            return Err(ConfigError::new(
                "bonded.legs",
                "a bonded caller needs at least one leg",
            ));
        }
        if self.legs.len() > srt_proto::MAX_GROUP_MEMBERS {
            return Err(ConfigError::new(
                "bonded.legs",
                format!(
                    "{} legs exceeds the protocol limit of {}",
                    self.legs.len(),
                    srt_proto::MAX_GROUP_MEMBERS
                ),
            ));
        }
        if self.group.group_id & SRTGROUP_MASK == 0 {
            return Err(ConfigError::new(
                "bonded.group.group_id",
                "must contain the SRT group marker; use GroupConfig::new",
            ));
        }
        let mode =
            srt_proto::GroupMode::from_group_type(self.group.group_type).ok_or_else(|| {
                ConfigError::new("bonded.group.group_type", "must be Broadcast or Backup")
            })?;
        // A bonded logical caller is ONE connect request: one attempt
        // deadline. Refuse legs that disagree rather than pick one.
        let attempt_deadline = self.legs[0].caller.connect.attempt_deadline;
        if let Some(index) = self
            .legs
            .iter()
            .position(|leg| leg.caller.connect.attempt_deadline != attempt_deadline)
        {
            return Err(ConfigError::new(
                "bonded.legs.connect.attempt_deadline",
                format!("leg {index} differs from leg 0; a bonded caller has one attempt deadline"),
            ));
        }
        let initial_seq = self.legs[0].caller.session.clone().ensure_initial_seq()?;
        let mut legs = Vec::with_capacity(self.legs.len());
        for (index, leg) in self.legs.iter().enumerate() {
            let mut caller = leg.caller.clone();
            caller.session.set_group(Some(GroupConfig {
                weight: leg.weight,
                ..self.group
            }));
            caller.session.set_initial_seq(initial_seq);
            legs.push(PreparedBondedLeg {
                member_id: u32::try_from(index + 1).expect("bounded by MAX_GROUP_MEMBERS"),
                weight: leg.weight,
                caller: caller.prepare(runtime)?,
            });
        }
        Ok(PreparedBondedCaller {
            group_id: self.group.group_id,
            mode,
            legs,
        })
    }
}

/// One validated physical leg of a [`PreparedBondedCaller`].
#[derive(Clone, Debug)]
pub struct PreparedBondedLeg {
    pub member_id: u32,
    pub weight: u16,
    pub caller: PreparedCaller,
}

/// Validated bonded caller: group identity and mode, plus fully prepared
/// legs that already carry their GROUP extension and shared initial sequence.
#[derive(Clone, Debug)]
pub struct PreparedBondedCaller {
    pub group_id: u32,
    pub mode: srt_proto::GroupMode,
    pub legs: Vec<PreparedBondedLeg>,
}

/// Validated, auto-resolved caller and caller-pool configuration.
#[derive(Clone, Debug)]
pub struct PreparedCaller {
    pub remote: SocketAddr,
    pub local_bind: Option<SocketAddr>,
    pub session: SessionConfig,
    pub transport: ResolvedTransportConfig,
    pub connect: ConnectConfig,
}

/// Runtime-native sockets plus the resolved policy that drives their loop.
/// Fields stay public so applications can replace any generated loop/pool.
pub struct RuntimeListener<S> {
    pub prepared: PreparedListener,
    pub sockets: Vec<S>,
}

impl PreparedCaller {
    /// Require the connected socket contract used by the built-in native
    /// caller adapters. Shared callers intentionally remain unconnected and
    /// must be driven by a destination-aware owner.
    pub fn require_exclusive(&self) -> Result<(), ConfigError> {
        if self.transport.exclusive {
            Ok(())
        } else {
            Err(ConfigError::new(
                "transport.ownership",
                "this caller adapter requires Exclusive socket ownership; Shared callers need a destination-aware driver",
            ))
        }
    }

    /// Check the settings that must agree when several prepared callers share
    /// one owner. Remote endpoint, session identity, and per-connection
    /// policy remain leg-specific. Pass `Some(first.connect)` when the owner
    /// wants connect policies to match; pass `None` when it explicitly
    /// replaces that policy with its own pool setting. Keeping the comparison
    /// values separate means an owner need not retain the first caller's
    /// session (and its crypto material) merely for compatibility checks.
    pub fn validate_shared_compatibility(
        &self,
        local_bind: Option<SocketAddr>,
        transport: ResolvedTransportConfig,
        connect: Option<ConnectConfig>,
    ) -> Result<(), ConfigError> {
        if self.local_bind != local_bind {
            return Err(ConfigError::new(
                "caller.local_bind",
                "shared callers must use the same local bind address",
            ));
        }
        if self.transport != transport {
            return Err(ConfigError::new(
                "caller.transport",
                "shared callers must use the same resolved transport settings",
            ));
        }
        // Only the shared pool CAPACITY must agree: `max_in_flight` bounds one
        // pool that every caller on the socket joins. `attempt_deadline` is
        // each request's own policy and may differ freely.
        if let Some(connect) = connect
            && self.connect.max_in_flight != connect.max_in_flight
        {
            return Err(ConfigError::new(
                "caller.connect.max_in_flight",
                "shared callers must use the same connect concurrency (pool capacity)",
            ));
        }
        Ok(())
    }

    /// Bind and connect a nonblocking standard UDP socket. Convert it to the
    /// selected runtime's native type, or keep it for a custom adapter.
    /// `connect()`s the socket to `remote` for `Exclusive` ownership (the
    /// default, and every caller of this method before K01). For `Shared`
    /// ownership the socket is deliberately left unconnected -- K01's
    /// `resolve()` already rejects any promotion policy that would need
    /// this socket to `connect()`, so calling it here regardless would
    /// silently defeat that guarantee (a connected socket can no longer
    /// receive from, or safely fan traffic out to, any peer but `remote`,
    /// which is exactly the handshake-stealing failure mode `resolve()`
    /// exists to reject). Note that this crate's own bundled native
    /// runtime adapters (`runtimes::*::Conn`) are all built around a
    /// connected socket's fast send path and do not yet drive an
    /// unconnected `Shared` caller socket themselves; a `Shared` caller
    /// needs a custom driver using `send_to`, the same pattern this
    /// crate's listener side already uses for its own unconnected sockets.
    #[cfg(target_os = "linux")]
    pub fn bind_socket(&self) -> std::io::Result<UdpSocket> {
        let local = self
            .local_bind
            .unwrap_or_else(|| unspecified_for(self.remote));
        let socket = bind_udp(local, false, &self.transport)?;
        if self.transport.exclusive {
            socket.connect(self.remote)?;
        }
        Ok(socket)
    }

    /// Build a fresh caller core. Auto identity means each call gets a new
    /// socket ID and initial sequence number, which makes this caller-pool safe.
    pub fn connection(&self, now: Timestamp) -> Result<SrtConnection, ConfigError> {
        let mut connection = self.session.caller(now)?;
        // Before the CONCLUSION response arrives: the peer MSS is turned into
        // a datagram budget for this path's family there, and the remote IP
        // fills the handshake's peer-IP field.
        connection.set_peer_address(self.remote);
        Ok(connection)
    }

    /// Conservative requested buffer allocation for this caller's socket,
    /// accounting for Linux kernel doubling of SO_RCVBUF and SO_SNDBUF (4 × buffer_bytes).
    #[must_use]
    pub fn requested_socket_memory_bytes(&self) -> usize {
        self.transport.socket_buffer_bytes.saturating_mul(4)
    }
}

/// A promoted session's own socket: a member of the listener's
/// `SO_REUSEPORT` group at `address`, `connect()`ed to `peer` so the kernel
/// delivers that 4-tuple to it alone. The listener side drains it zero-copy,
/// so it takes `receive_gro` too.
#[cfg(target_os = "linux")]
pub(crate) fn bind_promoted_socket(
    address: SocketAddr,
    transport: &ResolvedTransportConfig,
    peer: SocketAddr,
) -> std::io::Result<UdpSocket> {
    let socket = bind_udp(address, true, transport)?;
    if transport.receive_gro {
        crate::socket_io::enable_udp_gro(socket.as_raw_fd())?;
    }
    socket.connect(peer)?;
    Ok(socket)
}

#[cfg(target_os = "linux")]
fn bind_udp(
    address: SocketAddr,
    reuse_port: bool,
    transport: &ResolvedTransportConfig,
) -> std::io::Result<UdpSocket> {
    let domain = if address.is_ipv4() {
        socket2::Domain::IPV4
    } else {
        socket2::Domain::IPV6
    };
    let socket = socket2::Socket::new(domain, socket2::Type::DGRAM, Some(socket2::Protocol::UDP))?;
    if reuse_port {
        socket.set_reuse_port(true)?;
    }
    socket.set_nonblocking(true)?;
    socket.bind(&address.into())?;
    set_sock_bufs(socket.as_raw_fd(), transport.socket_buffer_bytes)?;
    if transport.receive_timestamps {
        crate::socket_io::enable_receive_timestamps(socket.as_raw_fd())?;
    }
    Ok(socket.into())
}

#[cfg(target_os = "linux")]
fn unspecified_for(remote: SocketAddr) -> SocketAddr {
    match remote.ip() {
        IpAddr::V4(_) => SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 0),
        IpAddr::V6(_) => SocketAddr::new(IpAddr::V6(Ipv6Addr::UNSPECIFIED), 0),
    }
}

fn check_socket_memory_budget(
    admission: &AdmissionConfig,
    transport: ResolvedTransportConfig,
) -> Result<(), ConfigError> {
    let Some(budget) = admission.socket_memory_budget else {
        return Ok(());
    };
    // Linux may double both SO_RCVBUF and SO_SNDBUF requests. Budget against
    // that conservative effective allocation across every listener socket.
    let requested = transport
        .socket_buffer_bytes
        .saturating_mul(4)
        .saturating_mul(transport.topology.listener_socket_count().get());
    if requested > budget.get() {
        return Err(ConfigError::new(
            "admission.socket_memory_budget",
            format!("{requested} bytes requested for listener send/receive buffers"),
        ));
    }
    Ok(())
}

pub(crate) fn validate_output_budget(budget: OutputDrainBudget) -> Result<(), ConfigError> {
    if budget.max_actions == 0 || budget.max_packets == 0 || budget.max_bytes == 0 {
        return Err(ConfigError::new(
            "transport.output_drain",
            "all action, packet, and byte limits must be non-zero",
        ));
    }
    Ok(())
}

fn validate_recv_budget(budget: RecvBudget) -> Result<(), ConfigError> {
    if budget.max_rounds == 0 || budget.max_datagrams == 0 {
        return Err(ConfigError::new(
            "transport.recv_budget",
            "all receive round and datagram limits must be non-zero",
        ));
    }
    Ok(())
}

fn validate_nonzero_duration(field: &'static str, duration: Duration) -> Result<(), ConfigError> {
    if duration.is_zero() {
        Err(ConfigError::new(field, "must be non-zero"))
    } else {
        Ok(())
    }
}

fn duration_millis_u16(field: &'static str, duration: Duration) -> Result<u16, ConfigError> {
    let rounded_up_millis = duration.as_micros().div_ceil(1_000);
    u16::try_from(rounded_up_millis)
        .map_err(|_| ConfigError::new(field, format!("must not exceed {} milliseconds", u16::MAX)))
}

fn duration_micros_u64(duration: Duration) -> u64 {
    u64::try_from(duration.as_micros()).unwrap_or(u64::MAX)
}

fn random_u32(field: &'static str) -> Result<u32, ConfigError> {
    let mut bytes = [0_u8; 4];
    getrandom::fill(&mut bytes)
        .map_err(|error| ConfigError::new(field, format!("random generation failed: {error}")))?;
    Ok(u32::from_ne_bytes(bytes))
}

fn random_nonzero_u32(field: &'static str) -> Result<u32, ConfigError> {
    for _ in 0..2 {
        let value = random_u32(field)?;
        if value != 0 {
            return Ok(value);
        }
    }
    Err(ConfigError::new(
        field,
        "random generator returned zero twice",
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn address(port: u16) -> SocketAddr {
        SocketAddr::from(([127, 0, 0, 1], port))
    }

    #[test]
    fn explicit_material_replacement_keeps_latest_material() {
        let first_salt: [u8; 16] = std::array::from_fn(|i| (i + 1) as u8);
        let first_sek: Vec<u8> = (0..32).map(|i| (i + 2) as u8).collect();
        let second_salt: [u8; 16] = std::array::from_fn(|i| (i + 3) as u8);
        let second_sek: Vec<u8> = (0..32).map(|i| (i + 4) as u8).collect();
        let encryption = EncryptionConfig::new("production-secret")
            .explicit_material(first_salt, first_sek)
            .explicit_material(second_salt, second_sek.clone());
        assert_eq!(encryption.explicit_salt, Some(second_salt));
        assert_eq!(encryption.explicit_sek, Some(second_sek));
    }

    #[test]
    fn encryption_debug_redacts_every_secret() {
        let encryption =
            EncryptionConfig::new("production-secret").explicit_material([7; 16], vec![9; 32]);
        let debug = format!("{encryption:?}");
        assert!(!debug.contains("production-secret"));
        assert!(!debug.contains("7, 7"));
        assert!(!debug.contains("9, 9"));
    }

    #[test]
    fn typed_encryption_defaults_to_aes256_gcm_without_changing_plaintext() {
        let mut session = SessionConfig::default();
        assert_eq!(session.resolved_cipher_mode(), None);

        session.set_encryption(Some(EncryptionConfig::new("test-passphrase")));
        assert_eq!(session.resolved_cipher_mode(), Some(CipherMode::Gcm));
        assert_eq!(session.connection_options().key_length, KeyLength::Aes256);
        assert!(!session.connection_options().advertise_listener_key_length);
        session.validate().expect("valid default encryption");

        session.set_encryption(None);
        assert_eq!(session.resolved_cipher_mode(), None);
        session.validate().expect("plaintext is still valid");
    }

    #[test]
    fn typed_encryption_preserves_legacy_ctr_options() {
        let mut session = SessionConfig::default();
        for key_length in [KeyLength::Aes128, KeyLength::Aes192, KeyLength::Aes256] {
            session.set_encryption(Some(
                EncryptionConfig::new("test-passphrase")
                    .cipher_mode(CipherMode::Ctr)
                    .key_length(key_length),
            ));
            session.validate().expect("valid CTR key length");
            assert_eq!(session.resolved_cipher_mode(), Some(CipherMode::Ctr));
            assert_eq!(session.connection_options().key_length, key_length);
        }

        let aes192 = EncryptionConfig::new("test-passphrase").key_length(KeyLength::Aes192);
        session.set_encryption(Some(aes192.clone()));
        session.validate().expect("AES-192 alone selects CTR");
        assert_eq!(session.resolved_cipher_mode(), Some(CipherMode::Ctr));

        session.set_encryption(Some(aes192.cipher_mode(CipherMode::Gcm)));
        assert!(
            session
                .validate()
                .unwrap_err()
                .to_string()
                .contains("AES-192")
        );
    }

    #[test]
    fn caller_auto_identity_is_fresh_but_raw_override_is_respected() {
        let session = SessionConfig::default();
        let first = session.caller(Timestamp::default()).expect("first caller");
        let second = session.caller(Timestamp::default()).expect("second caller");
        assert_ne!(first.socket_id(), 0);
        assert_ne!(first.socket_id(), second.socket_id());

        let mut explicit = SessionConfig::default();
        explicit.set_socket_id(42);
        explicit.set_initial_seq(99);
        let caller = explicit.caller(Timestamp::default()).expect("caller");
        assert_eq!(caller.socket_id(), 42);
    }

    #[test]
    fn redacted_session_zeroizes_owned_secrets_but_keeps_other_settings() {
        let mut session = SessionConfig::default();
        session.set_encryption(Some(EncryptionConfig::new("production-secret-value")));
        session.set_socket_id(42);

        let redacted = session.redacted();

        assert_eq!(
            redacted.connection_options().passphrase,
            Some(String::new())
        );
        assert_eq!(
            session.connection_options().passphrase,
            Some("production-secret-value".to_string()),
            "redacted() must not mutate the live session it was cloned from"
        );
        assert_eq!(redacted.connection_options().socket_id, 42);
    }

    #[test]
    fn readiness_based_runtimes_report_batching_completion_based_ones_do_not() {
        let batching = |flavor: RuntimeFlavor| flavor.capabilities().receive_batching;
        // Mio and Tokio share the recvmmsg-based `RecvBatch`/batch.rs pump.
        assert_eq!(batching(RuntimeFlavor::Mio), cfg!(target_os = "linux"));
        assert_eq!(batching(RuntimeFlavor::Tokio), cfg!(target_os = "linux"));
        // Compio drives one buffer at a time through native completion I/O.
        assert!(!batching(RuntimeFlavor::Compio));
    }

    #[test]
    fn tokio_batching_is_not_rejected_solely_because_the_runtime_is_not_mio() {
        let config = TransportConfig {
            topology: ListenerTopology::SharedPool {
                listeners: WorkerCount::Count(NonZeroUsize::new(2).expect("non-zero")),
            },
            batching: BatchingPolicy::MaxDatagrams(NonZeroUsize::new(16).expect("non-zero")),
            ..TransportConfig::default()
        };
        let resolved = config
            .resolve(RuntimeFlavor::Tokio.capabilities())
            .expect("Tokio shares the batched receive implementation");
        assert_eq!(resolved.batch_size, NonZeroUsize::new(16));
    }

    #[test]
    fn explicit_unsupported_batching_fails_instead_of_becoming_a_noop() {
        let config = TransportConfig {
            topology: ListenerTopology::SharedPool {
                listeners: WorkerCount::Count(NonZeroUsize::new(2).expect("non-zero")),
            },
            batching: BatchingPolicy::MaxDatagrams(NonZeroUsize::new(16).expect("non-zero")),
            ..TransportConfig::default()
        };
        let capabilities = TransportCapabilities {
            receive_batching: false,
            ..TransportCapabilities::default()
        };
        let error = config
            .resolve(capabilities)
            .expect_err("unsupported batching");
        assert_eq!(error.field(), "transport.batching");
    }

    #[test]
    fn receive_stamps_and_gro_are_opt_in_on_the_batched_readiness_path() {
        for flavor in [
            RuntimeFlavor::Mio,
            RuntimeFlavor::Tokio,
            RuntimeFlavor::Compio,
        ] {
            let resolved = TransportConfig::default()
                .resolve(flavor.capabilities())
                .expect("default resolves");
            assert!(!resolved.receive_timestamps && !resolved.receive_gro);
        }
        let stamps = TransportConfig {
            receive_timestamps: true,
            ..TransportConfig::default()
        };
        let gro = TransportConfig {
            receive_gro: true,
            ..TransportConfig::default()
        };
        for (config, field) in [
            (&stamps, "transport.receive_timestamps"),
            (&gro, "transport.receive_gro"),
        ] {
            let error = config
                .resolve(RuntimeFlavor::Compio.capabilities())
                .expect_err("Compio has no batched receive path");
            assert_eq!(error.field(), field);
        }
        let tokio = |config: &TransportConfig| {
            config
                .resolve(RuntimeFlavor::Tokio.capabilities())
                .expect("Tokio has the batched receive path")
        };
        assert!(tokio(&stamps).receive_timestamps);
        assert!(tokio(&gro).receive_gro);
    }

    #[test]
    fn explicit_batching_above_scratch_cap_is_rejected() {
        let config = TransportConfig {
            topology: ListenerTopology::SharedPool {
                listeners: WorkerCount::Count(NonZeroUsize::MIN),
            },
            batching: BatchingPolicy::MaxDatagrams(
                NonZeroUsize::new(MAX_RECV_BATCH_CAPACITY + 1).expect("non-zero batch capacity"),
            ),
            ..TransportConfig::default()
        };
        let capabilities = TransportCapabilities {
            receive_batching: true,
            ..TransportCapabilities::default()
        };
        let error = config
            .resolve(capabilities)
            .expect_err("batching must fit the bounded receive scratch arena");
        assert_eq!(error.field(), "transport.batching");
    }

    #[test]
    fn resolved_receive_settings_expose_batch_capacity_and_reject_zero_budget() {
        let config = TransportConfig {
            topology: ListenerTopology::SharedPool {
                listeners: WorkerCount::Count(NonZeroUsize::MIN),
            },
            batching: BatchingPolicy::MaxDatagrams(
                NonZeroUsize::new(7).expect("non-zero batch capacity"),
            ),
            recv_budget: RecvBudget::new(3, 11),
            ..TransportConfig::default()
        };
        let resolved = config
            .resolve(RuntimeFlavor::Mio.capabilities())
            .expect("resolved receive settings");
        assert_eq!(resolved.recv_batch_capacity(), 7);
        assert_eq!(resolved.recv_budget, RecvBudget::new(3, 11));

        let mut invalid = config;
        invalid.recv_budget = RecvBudget::new(0, 11);
        let error = invalid
            .resolve(RuntimeFlavor::Mio.capabilities())
            .expect_err("zero receive rounds");
        assert_eq!(error.field(), "transport.recv_budget");
    }

    #[test]
    fn prepared_caller_exclusive_and_shared_compatibility_checks_are_explicit() {
        let first = CallerConfig::builder(address(9))
            .local_bind(address(0))
            .build()
            .expect("caller config")
            .prepare(RuntimeFlavor::Mio)
            .expect("prepared caller");
        first
            .require_exclusive()
            .expect("default caller is exclusive");
        first
            .validate_shared_compatibility(first.local_bind, first.transport, Some(first.connect))
            .expect("matching shared owner settings");

        let second = CallerConfig::builder(address(10))
            .local_bind(address(1))
            .build()
            .expect("caller config")
            .prepare(RuntimeFlavor::Mio)
            .expect("prepared caller");
        let error = second
            .validate_shared_compatibility(first.local_bind, first.transport, Some(first.connect))
            .expect_err("different local bind");
        assert_eq!(error.field(), "caller.local_bind");

        let shared = CallerConfig::builder(address(9))
            .ownership(SocketOwnership::Shared)
            .build()
            .expect("shared caller config")
            .prepare(RuntimeFlavor::Mio)
            .expect("prepared shared caller");
        let error = shared
            .require_exclusive()
            .expect_err("shared caller has no connected-only contract");
        assert_eq!(error.field(), "transport.ownership");
    }

    /// An application that pins its threads apart (one CPU for control, a set
    /// for the Owners) prepares callers of one shared Owner on threads with
    /// different affinity masks. They must still resolve the same transport.
    #[cfg(target_os = "linux")]
    #[test]
    fn shared_callers_prepared_under_different_thread_affinity_stay_compatible() {
        let prepare = || {
            CallerConfig::builder(address(9))
                .ownership(SocketOwnership::Shared)
                .build()
                .expect("shared caller config")
                .prepare(RuntimeFlavor::Compio)
                .expect("prepared shared caller")
        };
        if crate::cpu::available_cpus() < 2 {
            eprintln!("skipped: needs two CPUs to pin a thread to fewer than the process has");
            return;
        }
        let first = prepare();
        let pinned = std::thread::spawn(move || {
            let one_cpu = [crate::cpu::parse_cpu_spec(&crate::cpu::current_cpu_spec().unwrap())[0]];
            crate::cpu::restrict_to_cpu_list(&one_cpu).expect("pin this thread to one CPU");
            prepare()
        })
        .join()
        .expect("pinned thread");
        pinned
            .validate_shared_compatibility(first.local_bind, first.transport, Some(first.connect))
            .expect("a pinned thread's caller joins the same Owner");
    }

    #[test]
    fn payload_policy_is_path_derived_with_an_explicit_escape_hatch() {
        assert_eq!(PayloadSize::Live.resolve().expect("live size").get(), 1_316);
        assert_eq!(
            PayloadSize::PathMtu(NonZeroU32::new(1_500).expect("mtu"))
                .resolve()
                .expect("path payload")
                .get(),
            1_436
        );
        assert_eq!(
            PayloadSize::Exact(NonZeroUsize::new(1_200).expect("size"))
                .resolve()
                .expect("exact payload")
                .get(),
            1_200
        );
    }

    /// `payload_size` is a policy choice independent of what
    /// `SrtConnection::send` (one wire packet, no fragmentation) can
    /// actually carry once the current cipher's AEAD tag is accounted for.
    /// A configuration resolving larger than that (a jumbo-frame `PathMtu`,
    /// or an explicit `Exact` above it) must still fail with this crate's
    /// typed `PayloadTooLarge` -- reporting the connection's real ceiling
    /// as `maximum` -- rather than reach `connection.send` and fail there
    /// with an untyped protocol error instead.
    #[test]
    fn send_clamps_configured_payload_size_to_the_connections_real_ceiling() {
        let mut session = SessionConfig::default();
        session.payload_size = PayloadSize::Exact(NonZeroUsize::new(5_000).expect("size"));
        let mut connection = session.caller(Timestamp::default()).expect("caller");
        let ceiling = connection.effective_max_payload_size();
        assert!(
            ceiling < 5_000,
            "the connection's real ceiling must be smaller than the configured 5000"
        );

        let payload = vec![0xEE; ceiling + 1];
        let error = session
            .send(&mut connection, &payload, Timestamp::default())
            .expect_err("payload exceeding the real ceiling is rejected");
        match error {
            SessionSendError::PayloadTooLarge { actual, maximum } => {
                assert_eq!(actual, ceiling + 1);
                assert_eq!(
                    maximum, ceiling,
                    "reported maximum must be the connection's ceiling, not the configured 5000"
                );
            }
            other => panic!("expected PayloadTooLarge, got {other:?}"),
        }

        // A payload at (not over) the real ceiling must pass the size check
        // -- the connection isn't handshaken here, so it still errors, but
        // it must not be `PayloadTooLarge`.
        let ok_payload = vec![0xEE; ceiling];
        let error = session
            .send(&mut connection, &ok_payload, Timestamp::default())
            .expect_err("an unconnected caller still fails, just not on size");
        assert!(!matches!(error, SessionSendError::PayloadTooLarge { .. }));
    }

    #[test]
    fn presets_are_plain_configs_and_remain_overrideable() {
        let mut config = TransportConfig::for_profile(TransportProfile::HighDensity);
        config.promotion = PromotionPolicy::Never;
        config.socket_buffers = SocketBufferConfig::SystemDefault;
        let resolved = config
            .resolve(RuntimeFlavor::Mio.capabilities())
            .expect("resolved profile");
        assert_eq!(resolved.promotion, srt_lifecycle::Promotion::Never);
        assert_eq!(resolved.socket_buffer_bytes, 0);
    }

    #[test]
    fn prepared_listener_carries_full_session_template_into_admission() {
        let mut session = SessionConfig::default();
        session
            .set_encryption(Some(EncryptionConfig::new("ten-characters")))
            .set_stream_id(Some("publish/live".to_owned()));
        let config = ListenerConfig::builder(address(0))
            .session(session)
            .build()
            .expect("listener config");
        let prepared = config.prepare(RuntimeFlavor::Mio).expect("prepared");
        let admission = prepared.admission_options();
        let template = admission
            .connection_template
            .as_ref()
            .expect("session template");
        assert_eq!(template.passphrase.as_deref(), Some("ten-characters"));
        assert_eq!(template.stream_id.as_deref(), Some("publish/live"));
        assert_ne!(template.socket_id, 0);
        assert_eq!(admission.bonded_inputs, BondedInputPolicy::Reject);
    }

    #[test]
    fn listener_requires_an_explicit_bonded_input_opt_in() {
        let config = ListenerConfig::builder(address(0))
            .bonded_inputs(BondedInputPolicy::Accept)
            .build()
            .expect("listener config");
        let prepared = config.prepare(RuntimeFlavor::Mio).expect("prepared");
        assert_eq!(
            prepared.admission_options().bonded_inputs,
            BondedInputPolicy::Accept
        );
    }

    #[test]
    fn socket_budget_accounts_for_both_directions_and_all_listeners() {
        let mut listener = ListenerConfig::builder(address(0)).into_config();
        listener.transport.topology = ListenerTopology::ReusePortMulti {
            acceptors: WorkerCount::Count(NonZeroUsize::new(2).expect("non-zero")),
        };
        listener.transport.socket_buffers =
            SocketBufferConfig::Bytes(NonZeroUsize::new(1_024).expect("non-zero"));
        listener.admission.socket_memory_budget = NonZeroUsize::new(4_095);
        let error = listener
            .prepare(RuntimeFlavor::Mio)
            .expect_err("over budget");
        assert_eq!(error.field(), "admission.socket_memory_budget");
    }

    /// An explicit acceptor count is the application's choice: it holds on a
    /// process whose parallelism is lower (a pinned first resolver must not
    /// cap every later listener).
    #[test]
    fn explicit_acceptor_count_is_not_capped_by_available_parallelism() {
        let config = TransportConfig {
            topology: ListenerTopology::ReusePortMulti {
                acceptors: WorkerCount::Count(NonZeroUsize::new(4).expect("non-zero")),
            },
            ..TransportConfig::default()
        };
        let one_cpu = TransportCapabilities {
            available_parallelism: NonZeroUsize::MIN,
            ..RuntimeFlavor::Mio.capabilities()
        };
        let resolved = config.resolve(one_cpu).expect("resolved");
        assert_eq!(
            resolved.topology,
            ResolvedListenerTopology::ReusePortMulti {
                acceptors: NonZeroUsize::new(4).expect("non-zero"),
            }
        );
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn reuseport_ephemeral_bind_keeps_every_acceptor_on_one_port() {
        let mut listener = ListenerConfig::builder(address(0)).into_config();
        listener.transport.topology = ListenerTopology::ReusePortMulti {
            acceptors: WorkerCount::Count(NonZeroUsize::new(2).expect("non-zero")),
        };
        listener.transport.socket_buffers = SocketBufferConfig::SystemDefault;
        let prepared = listener.prepare(RuntimeFlavor::Mio).expect("prepared");
        let sockets = prepared.bind_sockets().expect("reuseport sockets");
        assert_eq!(sockets.len(), 2);
        assert_ne!(sockets[0].local_addr().expect("address").port(), 0);
        assert_eq!(
            sockets[0].local_addr().expect("first address"),
            sockets[1].local_addr().expect("second address")
        );
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn opted_in_listener_sockets_stamp_arrivals() {
        use std::os::fd::AsRawFd;
        let stamped = |flavor, receive_timestamps| {
            let mut listener = ListenerConfig::builder(address(0)).into_config();
            listener.transport.socket_buffers = SocketBufferConfig::SystemDefault;
            listener.transport.receive_timestamps = receive_timestamps;
            let prepared = listener.prepare(flavor).expect("prepared");
            let socket = prepared.bind_sockets().expect("socket").remove(0);
            socket.set_nonblocking(true).expect("nonblocking");
            let sender = UdpSocket::bind(address(0)).expect("sender");
            sender
                .send_to(b"x", socket.local_addr().expect("address"))
                .expect("send");
            let mut batch =
                crate::BytesRecvBatch::for_transport(socket.as_raw_fd(), &prepared.transport)
                    .expect("runtime batch");
            assert_eq!(batch.recv(socket.as_raw_fd(), 1).expect("recv"), 1);
            let (_, _, _, meta) = batch.take().next().expect("datagram");
            meta.arrival_realtime.is_some()
        };
        assert!(stamped(RuntimeFlavor::Mio, true));
        assert!(stamped(RuntimeFlavor::Tokio, true));
        assert!(!stamped(RuntimeFlavor::Tokio, false));
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn prepared_caller_binds_and_connects_standard_socket() {
        let receiver = UdpSocket::bind(address(0)).expect("receiver");
        let config = CallerConfig::builder(receiver.local_addr().expect("receiver address"))
            .configure_transport(|transport| {
                transport.socket_buffers = SocketBufferConfig::SystemDefault;
            })
            .build()
            .expect("caller config");
        let prepared = config.prepare(RuntimeFlavor::Mio).expect("prepared caller");
        let socket = prepared.bind_socket().expect("caller socket");
        assert_eq!(
            socket.peer_addr().expect("peer"),
            receiver.local_addr().expect("receiver")
        );
    }

    /// K01: `CallerConfig::prepare` must reject the same Shared+forbidden
    /// promotion combination `EndpointSocketPlan::resolve` already
    /// rejected -- before this fix, `CallerConfig`/`ListenerConfig` had no
    /// `ownership` field at all, so `TransportConfig::resolve` (the path
    /// `prepare()` actually calls) could not even express this check,
    /// meaning a real application's caller could silently build a Shared
    /// caller that promotion would still try to `connect()`.
    #[test]
    fn caller_prepare_rejects_shared_ownership_with_forbidden_promotion() {
        let config = CallerConfig::builder(address(0))
            .ownership(SocketOwnership::Shared)
            .configure_transport(|transport| {
                transport.promotion = PromotionPolicy::All;
            })
            .build()
            .expect("caller config builds");
        let error = config.prepare(RuntimeFlavor::Mio).expect_err(
            "Shared + All promotion must be rejected at prepare(), not silently accepted",
        );
        assert_eq!(error.field(), "transport.promotion");
    }

    /// K01: same as the caller version above, for `ListenerConfig::prepare`.
    #[test]
    fn listener_prepare_rejects_shared_ownership_with_forbidden_promotion() {
        let config = ListenerConfig::builder(address(0))
            .ownership(SocketOwnership::Shared)
            .topology(ListenerTopology::ReusePortMulti {
                acceptors: WorkerCount::Count(NonZeroUsize::MIN),
            })
            .configure_transport(|transport| {
                transport.promotion = PromotionPolicy::Bonded;
            })
            .into_config();
        let error = config.prepare(RuntimeFlavor::Mio).expect_err(
            "Shared + Bonded promotion must be rejected at prepare(), not silently accepted",
        );
        assert_eq!(error.field(), "transport.promotion");
    }

    /// K01: a `Shared` caller's socket must not be `connect()`-ed --
    /// `resolve()`'s whole Shared+promotion safety guarantee assumes this
    /// socket stays free to receive from (and, for a custom send_to-based
    /// driver, send to) more than just `remote`.
    #[cfg(target_os = "linux")]
    #[test]
    fn prepared_caller_leaves_shared_socket_unconnected() {
        let receiver = UdpSocket::bind(address(0)).expect("receiver");
        let config = CallerConfig::builder(receiver.local_addr().expect("receiver address"))
            .ownership(SocketOwnership::Shared)
            .configure_transport(|transport| {
                transport.socket_buffers = SocketBufferConfig::SystemDefault;
            })
            .build()
            .expect("caller config");
        let prepared = config.prepare(RuntimeFlavor::Mio).expect("prepared caller");
        assert!(!prepared.transport.exclusive);
        let socket = prepared.bind_socket().expect("caller socket");
        assert!(
            socket.peer_addr().is_err(),
            "a Shared caller's socket must stay unconnected, not silently connect() anyway"
        );
    }

    #[test]
    fn listener_policy_layers_overlay_only_explicit_decisions() {
        let base = ListenerPeerPolicy {
            latency: PolicyOverride::Set(Duration::from_millis(120)),
            bandwidth: PolicyOverride::Set(Bandwidth::BytesPerSecond(
                NonZeroU64::new(10_000_000).expect("bandwidth"),
            )),
            ..ListenerPeerPolicy::default()
        };
        let tenant = ListenerPeerPolicy {
            latency: PolicyOverride::Set(Duration::from_millis(40)),
            ..ListenerPeerPolicy::default()
        };
        let combined = base.with_overlay(tenant);

        assert_eq!(
            combined.latency,
            PolicyOverride::Set(Duration::from_millis(40))
        );
        assert!(matches!(
            combined.bandwidth,
            PolicyOverride::Set(Bandwidth::BytesPerSecond(_))
        ));
    }

    #[test]
    fn input_bandwidth_materializes_as_source_rate_plus_overhead() {
        let mut session = SessionConfig::default();
        let input = NonZeroU64::new(1_000_000).expect("input bandwidth");
        let configured = Bandwidth::InputBytesPerSecond {
            input,
            overhead_percent: 25,
        };
        session.set_bandwidth(configured);

        assert_eq!(session.bandwidth(), configured);
        let options = session.materialized_options().expect("session options");
        assert_eq!(options.max_bandwidth_bytes_per_sec, None);
        assert_eq!(options.input_bandwidth_bytes_per_sec, Some(input.get()));
        assert_eq!(options.overhead_bandwidth_percent, 25);
    }

    #[test]
    fn input_bandwidth_rejects_out_of_range_overhead() {
        let mut session = SessionConfig::default();
        session.set_bandwidth(Bandwidth::InputBytesPerSecond {
            input: NonZeroU64::new(1).expect("input bandwidth"),
            overhead_percent: 101,
        });

        let error = session.validate().expect_err("invalid overhead");
        assert_eq!(error.field(), "session.bandwidth");
    }

    #[test]
    fn admission_rejects_capacity_above_dense_arena_limit() {
        let config = ListenerConfig::builder(address(0))
            .configure_admission(|admission| {
                admission.limits.max_peers = MAX_DENSE_SLOTS + 1;
            })
            .into_config();
        let error = config
            .prepare(RuntimeFlavor::Mio)
            .expect_err("an arena-sized capacity is the hard admission limit");
        assert_eq!(error.field(), "admission.max_peers");
    }

    #[test]
    fn ack_coalesce_setters_accept_high_fanin_and_reject_out_of_range() {
        let mut session = SessionConfig::default();
        session
            .set_ack_interval(Duration::from_micros(
                srt_proto::receiver::HIGH_FANIN_ACK_INTERVAL_MICROS,
            ))
            .expect("40ms is in range")
            .set_light_ack_interval_packets(
                srt_proto::receiver::HIGH_FANIN_LIGHT_ACK_INTERVAL_PACKETS,
            )
            .expect("256 packets is in range");
        assert_eq!(
            session.connection_options().ack_interval_micros,
            srt_proto::receiver::HIGH_FANIN_ACK_INTERVAL_MICROS
        );
        assert_eq!(
            session.connection_options().light_ack_interval_packets,
            srt_proto::receiver::HIGH_FANIN_LIGHT_ACK_INTERVAL_PACKETS
        );

        let error = session
            .set_ack_interval(Duration::from_millis(1))
            .expect_err("1ms is below the COMM_SYN floor");
        assert_eq!(error.field(), "session.ack_interval");
        let error = session
            .set_ack_interval(Duration::from_millis(250))
            .expect_err("250ms is above the Contabo 4× ceiling");
        assert_eq!(error.field(), "session.ack_interval");
        let error = session
            .set_light_ack_interval_packets(4)
            .expect_err("below the Haivision/RFC floor");
        assert_eq!(error.field(), "session.light_ack_interval_packets");
        let error = session
            .set_light_ack_interval_packets(1024)
            .expect_err("above the Contabo 4× ceiling");
        assert_eq!(error.field(), "session.light_ack_interval_packets");
    }
    #[test]
    fn shared_auto_normalizes_to_never_on_reuseport_multi() {
        let plan = EndpointSocketPlan::new(
            ListenerTopology::ReusePortMulti {
                acceptors: WorkerCount::Count(NonZeroUsize::MIN),
            },
            SocketOwnership::Shared,
            PromotionPolicy::Auto,
        );
        let resolved = plan
            .resolve(
                TransportCapabilities::default(),
                WorkerCount::Count(NonZeroUsize::MIN),
                BatchingPolicy::Disabled,
                SocketBufferConfig::SystemDefault,
                OutputDrainBudget::default(),
                RecvBudget::default(),
            )
            .expect("Shared+Auto resolves");
        assert!(!resolved.exclusive);
        assert_eq!(resolved.promotion, srt_lifecycle::Promotion::Never);
    }

    #[test]
    fn shared_topologies_never_resolve_to_promotion() {
        let topologies = [
            ListenerTopology::PerPort,
            ListenerTopology::SharedPool {
                listeners: WorkerCount::Count(NonZeroUsize::MIN),
            },
            ListenerTopology::ReusePortMulti {
                acceptors: WorkerCount::Count(NonZeroUsize::MIN),
            },
            ListenerTopology::Auto,
        ];
        let promotions = [
            PromotionPolicy::Auto,
            PromotionPolicy::Never,
            PromotionPolicy::Relocate,
            PromotionPolicy::Bonded,
            PromotionPolicy::All,
        ];
        for topology in topologies {
            for promotion in promotions {
                let plan = EndpointSocketPlan::new(topology, SocketOwnership::Shared, promotion);
                let result = plan.resolve(
                    TransportCapabilities::default(),
                    WorkerCount::Count(NonZeroUsize::MIN),
                    BatchingPolicy::Disabled,
                    SocketBufferConfig::SystemDefault,
                    OutputDrainBudget::default(),
                    RecvBudget::default(),
                );
                match promotion {
                    PromotionPolicy::Auto | PromotionPolicy::Never => {
                        let resolved = result.expect("Shared Auto/Never resolves");
                        assert_eq!(
                            resolved.promotion,
                            srt_lifecycle::Promotion::Never,
                            "Shared {topology:?}+{promotion:?} must stay Never"
                        );
                    }
                    _ => {
                        result.expect_err("explicit Shared promote must reject");
                    }
                }
            }
        }
    }

    fn bonded_leg(port: u16) -> CallerConfig {
        CallerConfig::builder(SocketAddr::from(([127, 0, 0, 1], port)))
            .ownership(SocketOwnership::Shared)
            .build()
            .expect("leg")
    }

    #[test]
    fn bonded_prepare_stamps_group_identity_on_every_leg() {
        let config = BondedCallerConfig::new(GroupConfig::new(0x42, GroupType::Backup))
            .leg(bonded_leg(9001), 5)
            .leg(bonded_leg(9002), 3)
            .leg(bonded_leg(9003), 1);
        let prepared = config.prepare(RuntimeFlavor::Compio).expect("prepared");

        assert_eq!(prepared.mode, srt_proto::GroupMode::Backup);
        assert_eq!(prepared.group_id, 0x42 | SRTGROUP_MASK);
        let members: Vec<u32> = prepared.legs.iter().map(|leg| leg.member_id).collect();
        assert_eq!(members, vec![1, 2, 3], "distinct member IDs in leg order");
        let seqs: std::collections::HashSet<_> = prepared
            .legs
            .iter()
            .map(|leg| leg.caller.session.connection.initial_seq)
            .collect();
        assert_eq!(seqs.len(), 1, "one group-wide initial sequence");
        assert!(seqs.iter().all(Option::is_some));
        for (leg, weight) in prepared.legs.iter().zip([5u16, 3, 1]) {
            let extension = leg
                .caller
                .session
                .connection
                .group_extension
                .expect("GROUP extension on every leg");
            assert_eq!(extension.group_id, prepared.group_id, "same group identity");
            assert_eq!(extension.group_type, GroupType::Backup);
            assert_eq!(extension.weight, weight, "the leg's own weight");
            assert_eq!(leg.weight, weight);
        }
    }

    #[test]
    fn bonded_prepare_rejects_bad_shapes_without_building_legs() {
        let group = GroupConfig::new(1, GroupType::Broadcast);
        let empty = BondedCallerConfig::new(group);
        assert!(empty.prepare(RuntimeFlavor::Compio).is_err(), "zero legs");

        let mut over = BondedCallerConfig::new(group);
        for _ in 0..=srt_proto::MAX_GROUP_MEMBERS {
            over = over.leg(bonded_leg(9100), 1);
        }
        assert!(
            over.prepare(RuntimeFlavor::Compio).is_err(),
            "> MAX_GROUP_MEMBERS"
        );
        let mut exact = BondedCallerConfig::new(group);
        for _ in 0..srt_proto::MAX_GROUP_MEMBERS {
            exact = exact.leg(bonded_leg(9100), 1);
        }
        assert_eq!(
            exact
                .prepare(RuntimeFlavor::Compio)
                .expect("exactly MAX_GROUP_MEMBERS")
                .legs
                .len(),
            srt_proto::MAX_GROUP_MEMBERS
        );

        let undefined = BondedCallerConfig::new(GroupConfig::new(1, GroupType::Undefined))
            .leg(bonded_leg(9101), 1);
        assert!(
            undefined.prepare(RuntimeFlavor::Compio).is_err(),
            "no such mode"
        );

        let mut unmarked = GroupConfig::new(1, GroupType::Broadcast);
        unmarked.group_id = 1;
        let unmarked = BondedCallerConfig::new(unmarked).leg(bonded_leg(9102), 1);
        assert!(
            unmarked.prepare(RuntimeFlavor::Compio).is_err(),
            "marker bit"
        );
    }

    #[test]
    fn bonded_prepare_uses_the_direct_caller_validation_per_leg() {
        let mut bad = bonded_leg(9200);
        bad.connect.attempt_deadline = Duration::ZERO;
        let config = BondedCallerConfig::new(GroupConfig::new(1, GroupType::Broadcast))
            .leg(bonded_leg(9201), 1)
            .leg(bad, 1);
        assert!(
            config.prepare(RuntimeFlavor::Compio).is_err(),
            "a leg the direct path would refuse is refused"
        );
    }
}
