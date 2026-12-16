#![warn(missing_debug_implementations)]

/// Count `units` of loop work under a `test_support::WorkCounters`
/// counter. Expands to nothing outside this crate's own unit tests, so
/// production builds, benches and dependents' tests (even with
/// `test-support`) measure uncounted code.
macro_rules! count_work {
    ($counter:ident) => {
        count_work!($counter, 1)
    };
    ($counter:ident, $units:expr) => {
        #[cfg(test)]
        $crate::test_support::work::add(
            $crate::test_support::work::Counter::$counter,
            ($units) as u64,
        );
    };
}

pub(crate) mod adaptive_receiver_packet_window;
pub(crate) mod sender_packet_window;

#[cfg_attr(
    not(any(test, feature = "raw-codec")),
    expect(
        dead_code,
        reason = "the full codec set is public only under raw-codec"
    )
)]
mod buf;
#[path = "crypto.rs"]
mod crypto_impl;
mod error;
mod message_assembler;
mod range_bitset;
mod received_payload;
mod sender_rto;
mod srt_connection;
mod srt_group;
mod srt_handshake;
mod srt_packet;
mod srt_receiver;
mod srt_sender;
mod stats;
pub mod stream_id;
/// Test-only support: the strict wire checker for black-box fixtures.
/// Built for this crate's tests and behind the opt-in `test-support`
/// feature; production builds carry none of it.
#[cfg(any(test, feature = "test-support"))]
pub mod test_support;
mod time;

/// Supported sender-side SRT protocol component APIs.
pub mod sender {
    pub use super::sender_rto::{COMM_SYN_MICROS, MAX_RTO_MICROS, RtoArm, SenderRto};
    pub use super::srt_sender::{
        DEFAULT_MAX_BANDWIDTH_BYTES_PER_SEC, DroppedMessage, InvalidNak,
        MAX_NAK_POSITIONS_PER_VISIT, NakProgress, NakReceipt, SenderBuffer, SenderStats,
    };
}

/// Supported receiver-side SRT protocol component APIs.
pub mod receiver {
    pub use super::srt_receiver::{
        ACK_INTERVAL_MICROS, AckPacket, DropRangeSummary, HIGH_FANIN_ACK_INTERVAL_MICROS,
        HIGH_FANIN_LIGHT_ACK_INTERVAL_PACKETS, LIGHT_ACK_INTERVAL_PACKETS, LossRange,
        MAX_ACK_INTERVAL_MICROS, MAX_EXPIRED_GAPS_PER_VISIT, MAX_LIGHT_ACK_INTERVAL_PACKETS,
        MIN_ACK_INTERVAL_MICROS, MIN_LIGHT_ACK_INTERVAL_PACKETS, NakPacket, ReceiveTransition,
        ReceiverBuffer, ReceiverLossCounters, ReceiverStats, clamp_ack_interval_micros,
        clamp_light_ack_interval_packets,
    };
}

/// Supported handshake and extension protocol component APIs.
pub mod handshake {
    pub use super::srt_handshake::{
        DEFAULT_FLOW_WINDOW, DEFAULT_MTU, ExtensionType, GFLAG_SYNCONMSG, GroupExtensionData,
        GroupType, HS_VERSION_4, HS_VERSION_5, HandshakeExtension, HandshakePacket, HandshakeState,
        HandshakeType, HsExtensionData, IP_UDP_HEADER_SIZE_IPV4, IP_UDP_HEADER_SIZE_IPV6, IpFamily,
        KmError, KmMessage, MAX_CONGESTION_NAME_BYTES, MAX_FLOW_WINDOW, MAX_PEER_MSS,
        SRT_REJ_CONGESTION, SRT_REJ_CRYPTO, SRT_REJ_FILTER, SRT_REJ_GROUP, SRT_REJ_MESSAGEAPI,
        SRT_REJ_RESOURCE, SRT_REJ_ROGUE, SRT_REJ_VERSION, SRTGROUP_MASK, extension_flags,
        peek_handshake, srt_flags,
    };
}

/// Supported key-management and encryption protocol component APIs.
pub mod crypto {
    pub use super::crypto_impl::{
        CipherMode, CryptoContext, GCM_TAG_LEN, KeyFlag, KeyLength, KmKeySelection, KmRefreshState,
        RxKeyUpdate, TxCryptoStamp,
    };
}

/// Supported SRT wire-model APIs. Untyped cursor helpers remain behind the
/// opt-in `raw-codec` feature at the crate root.
pub mod wire {
    pub use super::srt_packet::{
        ControlPacket, ControlType, DataHeader, DataPacket, MAX_DATAGRAM_SIZE, PacketPosition,
        PacketType, SRT_HEADER_SIZE, SrtPacket, peek_destination_socket_id,
    };
}

/// Supported bonded-group protocol component APIs.
pub mod group {
    pub use super::srt_group::{
        BACKUP_MIN_STABILITY_TIMEOUT_MICROS, GroupDataPoll, GroupEvent, GroupMemberState,
        GroupMode, GroupPacket, MAX_BACKUP_HISTORY, MAX_GROUP_MEMBERS, PeerGroupCollision,
        SrtGroup, SrtGroupMember,
    };
}

#[cfg(feature = "raw-codec")]
pub use buf::{
    read_bytes, read_u8, read_u16, read_u32, read_u64, read_utf8, write_bytes, write_u8, write_u16,
    write_u32, write_u64,
};

pub use error::{Error, ErrorKind};
pub use received_payload::{PayloadChunks, PayloadRetirement, ReceivedPayload};
pub use srt_connection::{
    ConnectionEvent, ConnectionOptions, ConnectionOutput, ConnectionRetirement, ConnectionRole,
    ConnectionState, DEFAULT_HANDSHAKE_RETRY_INTERVAL_MICROS, DEFAULT_HANDSHAKE_TIMEOUT_MICROS,
    DisconnectReason, FULL_ACK_CONTROL_INFO_BYTES, KEEPALIVE_INTERVAL_MICROS,
    LIBSRT_COMPAT_PADDING_BYTES, LIGHT_ACK_CONTROL_INFO_BYTES, MAX_EVENT_QUEUE_ACTIONS,
    MAX_OUTPUT_QUEUE_ACTIONS, MAX_OUTPUT_QUEUE_BYTES, MIN_FLOW_WINDOW_PACKETS, NAK_RANGE_BYTES,
    OutputInto, OutputMeta, PERIODIC_NAK_INTERVAL_MICROS, SrtConnection, TimerId,
};
pub use srt_group::{
    GroupDataPoll, GroupEvent, GroupMemberState, GroupMode, GroupRetirement, MAX_GROUP_MEMBERS,
    PeerGroupCollision, SrtGroup,
};
pub use srt_packet::DatagramClass;
pub use stats::{
    ConnectionStats, ConnectionStatsInterval, CounterDelta, ReceiverStatsInterval,
    SenderStatsInterval, TimerStats, TimerStatsInterval,
};
pub use time::Timestamp;

pub use bytes::Bytes;
