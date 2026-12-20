//! Live libsrt behavioral/conformance regression matrix (issue #72).
//!
//! Each cell drives a real libsrt endpoint (`srt-live-transmit`,
//! `srt-file-transmit`, or a small C fixture using the public `libsrt` API)
//! against this workspace's pure-Rust protocol implementation and asserts
//! observable SRT semantics, not only payload bytes: wire handshake fields,
//! state transitions, rejection reasons, sequence/ACK progression, ordering,
//! retransmission, TSBPD/TLPKTDROP timing, stats directionality and teardown.
//!
//! Tests skip cleanly when libsrt tools are absent locally. Setting
//! `SRT_REQUIRE_INTEROP=1` turns a missing tool into a failure;
//! `SRT_REQUIRE_GCM=1` makes the GCM capability gate fail closed instead of
//! skipping when the libsrt on PATH was built without AEAD preview support.
//! `SRT_INTEROP_PKG_CONFIG` selects an explicit C fixture SDK package, e.g.
//! `robotweax-srt`. An explicitly selected SDK never falls back to system libsrt.
//!
//! Test names are grouped for CI:
//! - `mandatory_*`: small conformance subset run on every change.
//! - `extended_*`: larger scheduled matrix (including slow timing/group cells).
//!
//! Classifications used by `docs/interop-matrix.md`:
//! - SRT spec requirement (wire/state behavior required by the draft)
//! - libsrt interoperability quirk (behavior of libsrt versions we mirror)
//! - intentional srt-rs implementation/resource limit (e.g. 65,536 packet
//!   flow window; rendezvous handshake is not implemented)

use srt_proto::crypto::{CipherMode, KeyLength};
use srt_proto::handshake::{HandshakePacket, HandshakeType, KmError, peek_handshake, srt_flags};
use srt_proto::wire::{ControlType, PacketPosition, SrtPacket};
use srt_proto::{
    ConnectionEvent, ConnectionOptions, ConnectionOutput, ConnectionState, ConnectionStats,
    ReceivedPayload, SrtConnection, TimerId, Timestamp,
};
use srt_transport::advanced::admission::{
    AdmissionOptions, AdmissionResolution, BondedInputPolicy, PeerTable, RejectionReason,
};
use srt_transport::advanced::telemetry::IngressTelemetry;
use std::collections::HashMap;
use std::net::{SocketAddr, UdpSocket};
use std::process::{Child, Command, Output, Stdio};
use std::sync::{
    Arc, Mutex, MutexGuard, OnceLock,
    atomic::{AtomicBool, AtomicU64, Ordering},
};
use std::time::{Duration, Instant};

static MATRIX_TEMP_DIR_ID: AtomicU64 = AtomicU64::new(0);

fn matrix_test_lock() -> MutexGuard<'static, ()> {
    static LOCK: OnceLock<Mutex<()>> = OnceLock::new();
    LOCK.get_or_init(|| Mutex::new(()))
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
}

fn command_available(binary: &str) -> bool {
    Command::new(binary)
        .arg("-h")
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .is_ok()
}

fn require_tool(binary: &str, cell: &str) -> bool {
    if command_available(binary) {
        return true;
    }
    if std::env::var_os("SRT_REQUIRE_INTEROP").is_some() {
        panic!(
            "{cell}: required libsrt tool `{binary}` is not on PATH (SRT_REQUIRE_INTEROP is set)"
        );
    }
    eprintln!("INTEROP_CELL cell={cell} status=skip reason=missing-{binary}");
    false
}

fn cell_skipped(cell: &str, reason: &str) {
    eprintln!("INTEROP_CELL cell={cell} status=skip reason={reason}");
}

fn cell_passed(cell: &str) {
    eprintln!("INTEROP_CELL cell={cell} status=pass");
}

/// libsrt built with AEAD preview and an OpenSSL-EVP/Botan backend exposes the
/// `cryptomode` URI option; distro GnuTLS builds do not.
fn libsrt_supports_gcm() -> bool {
    let Some(path) = Command::new("which")
        .arg("srt-live-transmit")
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .output()
        .ok()
        .and_then(|output| String::from_utf8(output.stdout).ok())
        .map(|path| path.trim().to_owned())
    else {
        return false;
    };
    let Ok(strings) = Command::new("strings").arg(&path).output() else {
        return false;
    };
    String::from_utf8_lossy(&strings.stdout).contains("cryptomode")
}

fn free_port() -> u16 {
    UdpSocket::bind(("127.0.0.1", 0))
        .expect("reserve loopback port")
        .local_addr()
        .expect("read reserved address")
        .port()
}

fn spawn_with_free_udp_port(label: &str, mut spawn: impl FnMut(u16) -> Child) -> (Child, u16) {
    let mut last_stderr = String::new();
    for _ in 0..3 {
        let port = free_port();
        let mut child = spawn(port);
        std::thread::sleep(Duration::from_millis(50));
        match child.try_wait().expect("poll libsrt startup") {
            None => return (child, port),
            Some(_) => {
                let output = child
                    .wait_with_output()
                    .expect("collect failed libsrt startup");
                last_stderr = String::from_utf8_lossy(&output.stderr).into_owned();
            }
        }
    }
    panic!("{label} exited during startup after three dynamic-port attempts: {last_stderr}");
}

fn wait_for_child_with_timeout(mut child: Child, binary: &str, timeout: Duration) -> Output {
    let deadline = Instant::now() + timeout;
    loop {
        if child.try_wait().expect("poll libsrt process").is_some() {
            return child
                .wait_with_output()
                .unwrap_or_else(|e| panic!("collect {binary} output: {e}"));
        }
        if Instant::now() >= deadline {
            child.kill().expect("kill stuck libsrt child");
            let output = child.wait_with_output().expect("collect killed child");
            panic!(
                "{binary} did not exit within {}s; stderr: {}",
                timeout.as_secs(),
                String::from_utf8_lossy(&output.stderr)
            );
        }
        std::thread::sleep(Duration::from_millis(10));
    }
}

fn stop_child(mut child: Child) -> Output {
    if child.try_wait().expect("poll child").is_none() {
        let _ = child.kill();
    }
    child.wait_with_output().expect("collect stopped child")
}

fn test_payload_bytes(len: usize) -> Vec<u8> {
    (0..len).map(|i| (i % 256) as u8).collect()
}

fn flatten_payloads(payloads: &[ReceivedPayload]) -> Vec<u8> {
    payloads
        .iter()
        .flat_map(|payload| payload.chunks().flat_map(|chunk| chunk.iter().copied()))
        .collect()
}

#[derive(Debug, Clone)]
struct DataObservation {
    sequence_number: u32,
    timestamp: u32,
    retransmitted: bool,
    position: PacketPosition,
    wire_bytes: usize,
}

fn observe_data(datagram: &[u8]) -> Option<DataObservation> {
    if datagram.len() < 16 || datagram[0] & 0x80 != 0 {
        return None;
    }
    let SrtPacket::Data(packet) = SrtPacket::decode(datagram).ok()? else {
        return None;
    };
    Some(DataObservation {
        sequence_number: packet.sequence_number,
        timestamp: packet.timestamp,
        retransmitted: packet.retransmitted,
        position: packet.position,
        wire_bytes: datagram.len(),
    })
}

#[derive(Debug, Clone)]
struct ControlObservation {
    control_type: ControlType,
    ack_sequence: Option<u32>,
}

#[derive(Debug, Clone)]
struct DeliveryObservation {
    sequence_number: u32,
    message_number: u32,
    packet_count: u32,
    at: Instant,
}

#[derive(Default)]
struct Trace {
    connected: bool,
    states: Vec<ConnectionState>,
    events: Vec<String>,
    received: Vec<ReceivedPayload>,
    deliveries: Vec<DeliveryObservation>,
    peer_handshakes: Vec<(HandshakePacket, Instant)>,
    rust_handshakes: Vec<(HandshakePacket, Instant)>,
    peer_data: Vec<(DataObservation, Instant)>,
    rust_data: Vec<(DataObservation, Instant)>,
    peer_controls: Vec<(ControlObservation, Instant)>,
    rust_controls: Vec<(ControlObservation, Instant)>,
    first_peer_data_at: Option<Instant>,
    disconnected: Option<String>,
    last_stats: Option<ConnectionStats>,
}

impl Trace {
    fn event(&mut self, event: &ConnectionEvent, at: Instant) {
        match event {
            ConnectionEvent::Connected => {
                self.connected = true;
                self.events.push("Connected".to_string());
            }
            ConnectionEvent::StateChanged(state) => {
                self.states.push(*state);
                self.events.push(format!("StateChanged({state:?})"));
            }
            ConnectionEvent::DataReceived {
                payload,
                sequence_number,
                message_number,
                packet_count,
                ..
            } => {
                self.deliveries.push(DeliveryObservation {
                    sequence_number: *sequence_number,
                    message_number: *message_number,
                    packet_count: *packet_count,
                    at,
                });
                self.events.push(format!("DataReceived({})", payload.len()));
                self.received.push(payload.clone());
            }
            ConnectionEvent::Disconnected { reason } => {
                self.disconnected = Some(reason.to_string());
                self.events.push(format!("Disconnected: {reason}"));
            }
            ConnectionEvent::Error(message) => {
                self.events.push(format!("Error: {message}"));
            }
            other => self.events.push(format!("{other:?}")),
        }
    }

    fn observe(&mut self, datagram: &[u8], from_rust: bool, at: Instant) {
        if let Some(handshake) = peek_handshake(datagram) {
            if from_rust {
                self.rust_handshakes.push((handshake, at));
            } else {
                self.peer_handshakes.push((handshake, at));
            }
            return;
        }
        match SrtPacket::decode(datagram) {
            Ok(SrtPacket::Data(packet)) => {
                let summary = DataObservation {
                    sequence_number: packet.sequence_number,
                    timestamp: packet.timestamp,
                    retransmitted: packet.retransmitted,
                    position: packet.position,
                    wire_bytes: datagram.len(),
                };
                if from_rust {
                    self.rust_data.push((summary, at));
                } else {
                    if self.first_peer_data_at.is_none() {
                        self.first_peer_data_at = Some(at);
                    }
                    self.peer_data.push((summary, at));
                }
            }
            Ok(SrtPacket::Control(packet)) => {
                let ack_sequence = (packet.control_type == ControlType::Ack
                    && packet.control_info.len() >= 4)
                    .then(|| {
                        u32::from_be_bytes([
                            packet.control_info[0],
                            packet.control_info[1],
                            packet.control_info[2],
                            packet.control_info[3],
                        ])
                    });
                let observation = ControlObservation {
                    control_type: packet.control_type,
                    ack_sequence,
                };
                if from_rust {
                    self.rust_controls.push((observation, at));
                } else {
                    self.peer_controls.push((observation, at));
                }
            }
            Err(_) => {}
        }
    }

    fn peer_conclusion(&self) -> Option<&HandshakePacket> {
        self.peer_handshakes.iter().rev().find_map(|(hs, _)| {
            (hs.handshake_type == HandshakeType::Conclusion && hs.get_km_response().is_ok())
                .then_some(hs)
                .or_else(|| (hs.handshake_type == HandshakeType::Conclusion).then_some(hs))
        })
    }

    fn rust_conclusion(&self) -> Option<&HandshakePacket> {
        self.rust_handshakes.iter().rev().find_map(|(hs, _)| {
            (hs.handshake_type == HandshakeType::Conclusion
                || hs.handshake_type == HandshakeType::Rejected)
                .then_some(hs)
        })
    }
}

fn drain_trace_outputs(
    conn: &mut SrtConnection,
    socket: &UdpSocket,
    connected_socket: bool,
    peer: Option<SocketAddr>,
    timers: &mut HashMap<TimerId, Timestamp>,
    now: Timestamp,
    trace: &mut Trace,
) {
    while let Some(output) = conn.poll_output().expect("materialize protocol output") {
        match output {
            ConnectionOutput::SendPacket(bytes) => {
                trace.observe(&bytes, true, Instant::now());
                if connected_socket {
                    let _ = socket.send(&bytes);
                } else if let Some(peer) = peer {
                    let _ = socket.send_to(&bytes, peer);
                }
            }
            ConnectionOutput::SetTimer {
                id,
                duration_micros,
            } => {
                timers.insert(id, now.add_micros(duration_micros));
            }
            ConnectionOutput::ClearTimer { id } => {
                timers.remove(&id);
            }
        }
    }
}

/// Drive one sans-I/O connection against a real UDP socket while recording
/// wire fields, state transitions, deliveries and stats. `on_tick` runs after
/// each service pass; returning `true` ends the loop early.
#[expect(
    clippy::cognitive_complexity,
    reason = "one bounded drive loop must poll timers, socket events, outputs and callbacks in a fixed order"
)]
fn drive_connection(
    conn: &mut SrtConnection,
    socket: &UdpSocket,
    connected_socket: bool,
    start: Instant,
    deadline: Duration,
    trace: &mut Trace,
    mut on_tick: impl FnMut(&mut SrtConnection, &mut Trace, Timestamp, Instant) -> bool,
) {
    socket
        .set_read_timeout(Some(Duration::from_millis(20)))
        .expect("set socket read timeout");
    let mut timers: HashMap<TimerId, Timestamp> = HashMap::new();
    let now_of = |start: Instant| Timestamp::from_micros(start.elapsed().as_micros() as u64);
    let mut peer = None;
    let initial = conn.state();
    if trace.states.is_empty() {
        trace.states.push(initial);
    }
    drain_trace_outputs(
        conn,
        socket,
        connected_socket,
        peer,
        &mut timers,
        now_of(start),
        trace,
    );
    let mut buf = [0u8; 2048];
    while start.elapsed() < deadline && trace.disconnected.is_none() {
        let now = now_of(start);
        match socket.recv_from(&mut buf) {
            Ok((size, from)) => {
                if peer.is_none() || connected_socket {
                    peer.get_or_insert(from);
                } else if peer != Some(from) {
                    // A listener on one fixed port: track the newest peer so
                    // reconnect tests can reuse the same bound socket.
                    peer = Some(from);
                }
                let at = Instant::now();
                trace.observe(&buf[..size], false, at);
                if let Err(error) = conn.feed_recv_buf(&buf[..size], now) {
                    trace.events.push(format!("feed_error: {error}"));
                }
            }
            Err(error)
                if matches!(
                    error.kind(),
                    std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut
                ) => {}
            Err(error)
                if matches!(
                    error.kind(),
                    std::io::ErrorKind::ConnectionRefused | std::io::ErrorKind::ConnectionReset
                ) => {}
            Err(error) => {
                trace.events.push(format!("recv_error: {error}"));
                break;
            }
        }
        let now = now_of(start);
        let due: Vec<TimerId> = timers
            .iter()
            .filter(|(_, at)| now.as_micros() >= at.as_micros())
            .map(|(id, _)| *id)
            .collect();
        for id in due {
            timers.remove(&id);
            if let Err(error) = conn.handle_timer(id, now) {
                trace.events.push(format!("timer_error({id:?}): {error}"));
            }
        }
        drain_trace_outputs(
            conn,
            socket,
            connected_socket,
            peer,
            &mut timers,
            now,
            trace,
        );
        while let Some(event) = conn.poll_event() {
            trace.event(&event, Instant::now());
        }
        trace.last_stats = Some(conn.stats());
        if on_tick(conn, trace, now, Instant::now()) {
            break;
        }
        drain_trace_outputs(
            conn,
            socket,
            connected_socket,
            peer,
            &mut timers,
            now,
            trace,
        );
        while let Some(event) = conn.poll_event() {
            trace.event(&event, Instant::now());
        }
        trace.last_stats = Some(conn.stats());
    }
}

struct LibsrtCaller {
    child: Child,
    source: std::thread::JoinHandle<()>,
}

fn spawn_libsrt_live_caller(
    listener_port: u16,
    uri_options: Option<&str>,
    timeout_secs: u8,
    chunks: Vec<(Vec<u8>, Duration)>,
) -> LibsrtCaller {
    let mut output_uri = format!("srt://127.0.0.1:{listener_port}");
    if let Some(options) = uri_options {
        output_uri.push('?');
        output_uri.push_str(options);
    }
    let (child, source_port) =
        spawn_with_free_udp_port("matrix srt-live-transmit caller", |source_port| {
            Command::new("srt-live-transmit")
                .args(["-q", &format!("-timeout:{timeout_secs}")])
                .arg(format!("udp://127.0.0.1:{source_port}"))
                .arg(&output_uri)
                .stdout(Stdio::null())
                .stderr(Stdio::piped())
                .spawn()
                .unwrap_or_else(|error| panic!("spawn srt-live-transmit caller: {error}"))
        });
    let source = std::thread::spawn(move || {
        std::thread::sleep(Duration::from_millis(500));
        let source_socket = UdpSocket::bind(("127.0.0.1", 0)).expect("bind UDP payload source");
        for (chunk, delay) in chunks {
            if let Err(error) = source_socket.send_to(&chunk, ("127.0.0.1", source_port)) {
                eprintln!("matrix UDP source send stopped: {error}");
                break;
            }
            if !delay.is_zero() {
                std::thread::sleep(delay);
            }
        }
    });
    LibsrtCaller { child, source }
}

impl LibsrtCaller {
    fn finish(self, timeout: Duration) -> Output {
        self.source
            .join()
            .expect("libsrt UDP source sender panicked");
        wait_for_child_with_timeout(self.child, "srt-live-transmit", timeout)
    }

    fn stop(self) -> Output {
        self.source
            .join()
            .expect("libsrt UDP source sender panicked");
        stop_child(self.child)
    }
}

fn stream_options(latency_ms: Option<u16>, stream_id: Option<&str>, extra: Option<&str>) -> String {
    let mut parts = Vec::new();
    if let Some(latency) = latency_ms {
        parts.push(format!("latency={latency}"));
        parts.push(format!("peerlatency={latency}"));
    }
    if let Some(stream_id) = stream_id {
        parts.push(format!("streamid={stream_id}"));
    }
    if let Some(extra) = extra {
        parts.push(extra.to_string());
    }
    parts.join("&")
}

#[derive(Default)]
struct ProxyObservation {
    data_from_caller: Vec<DataObservation>,
    dropped: usize,
    target_drop_sequence: Option<u32>,
    data_index: u32,
}

struct Proxy {
    addr: SocketAddr,
    stop: Arc<AtomicBool>,
    observation: Arc<Mutex<ProxyObservation>>,
    thread: Option<std::thread::JoinHandle<()>>,
}

impl Drop for Proxy {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Relaxed);
        if let Some(thread) = self.thread.take() {
            let _ = thread.join();
        }
    }
}

fn spawn_proxy(
    listener: SocketAddr,
    transform: impl FnMut(&[u8], &mut ProxyObservation) -> Vec<Vec<u8>> + Send + 'static,
) -> Proxy {
    spawn_proxy_with_outage(listener, transform, || false, None)
}

fn spawn_proxy_with_outage(
    listener: SocketAddr,
    mut transform: impl FnMut(&[u8], &mut ProxyObservation) -> Vec<Vec<u8>> + Send + 'static,
    path_is_cut: impl Fn() -> bool + Send + 'static,
    cut_reverse_path: Option<bool>,
) -> Proxy {
    let socket = UdpSocket::bind(("127.0.0.1", 0)).expect("bind UDP proxy");
    let addr = socket.local_addr().expect("read proxy address");
    let stop = Arc::new(AtomicBool::new(false));
    let observation = Arc::new(Mutex::new(ProxyObservation::default()));
    let thread_stop = Arc::clone(&stop);
    let thread_observation = Arc::clone(&observation);
    let thread = std::thread::spawn(move || {
        socket
            .set_read_timeout(Some(Duration::from_millis(20)))
            .expect("set proxy timeout");
        let mut caller: Option<SocketAddr> = None;
        let mut buf = [0u8; 2048];
        let mut last_ack = Vec::new();
        let mut next_ack = Instant::now();
        while !thread_stop.load(Ordering::Relaxed) {
            let cut = path_is_cut();
            // Keep reverse traffic deterministic: repeat the peer's ACK for
            // the delivered prefix, never an ACK for the dropped tail.
            if cut
                && cut_reverse_path == Some(false)
                && let Some(caller) = caller
                && !last_ack.is_empty()
                && Instant::now() >= next_ack
            {
                socket
                    .send_to(&last_ack, caller)
                    .expect("repeat prefix ACK");
                next_ack = Instant::now() + Duration::from_millis(15);
            }
            let (size, from) = match socket.recv_from(&mut buf) {
                Ok(packet) => packet,
                Err(error)
                    if matches!(
                        error.kind(),
                        std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut
                    ) =>
                {
                    continue;
                }
                Err(error) => {
                    eprintln!("matrix proxy receive error: {error}");
                    break;
                }
            };
            let cut = path_is_cut();
            if from == listener {
                if let Some(caller) = caller.filter(|_| !(cut && cut_reverse_path == Some(true))) {
                    if !cut
                        && cut_reverse_path == Some(false)
                        && matches!(SrtPacket::decode(&buf[..size]), Ok(SrtPacket::Control(packet)) if packet.control_type == ControlType::Ack)
                    {
                        last_ack.clear();
                        last_ack.extend_from_slice(&buf[..size]);
                    }
                    let _ = socket.send_to(&buf[..size], caller);
                }
            } else {
                caller = Some(from);
                let mut observation = thread_observation
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                if let Some(data) = observe_data(&buf[..size]) {
                    if cut {
                        observation
                            .target_drop_sequence
                            .get_or_insert(data.sequence_number);
                    }
                    observation.data_from_caller.push(data);
                }
                if cut {
                    observation.dropped += 1;
                    continue;
                }
                let outputs = transform(&buf[..size], &mut observation);
                drop(observation);
                for packet in outputs {
                    let _ = socket.send_to(&packet, listener);
                }
            }
        }
    });
    Proxy {
        addr,
        stop,
        observation,
        thread: Some(thread),
    }
}

fn forward_dropping_one_sequence_forever(
    datagram: &[u8],
    observation: &mut ProxyObservation,
) -> Vec<Vec<u8>> {
    let Some(data) = observe_data(datagram) else {
        return vec![datagram.to_vec()];
    };
    let target = *observation
        .target_drop_sequence
        .get_or_insert_with(|| data.sequence_number.wrapping_add(1));
    if data.sequence_number == target {
        observation.dropped += 1;
        return Vec::new();
    }
    vec![datagram.to_vec()]
}

const WRAP_TIMESTAMP_BASE: u32 = 0xFFFF_F000;
const WRAP_TIMESTAMP_STEP: u32 = 1_000;

fn forward_rewriting_timestamps(
    datagram: &[u8],
    observation: &mut ProxyObservation,
) -> Vec<Vec<u8>> {
    if datagram.len() < 16 {
        return vec![datagram.to_vec()];
    }
    if peek_handshake(datagram).is_some() {
        let mut packet = datagram.to_vec();
        packet[8..12].copy_from_slice(&WRAP_TIMESTAMP_BASE.to_be_bytes());
        return vec![packet];
    }
    if datagram[0] & 0x80 == 0 {
        observation.data_index += 1;
        let timestamp =
            WRAP_TIMESTAMP_BASE.wrapping_add(observation.data_index * WRAP_TIMESTAMP_STEP);
        let mut packet = datagram.to_vec();
        packet[8..12].copy_from_slice(&timestamp.to_be_bytes());
        return vec![packet];
    }
    vec![datagram.to_vec()]
}

fn listener_socket() -> (UdpSocket, u16) {
    let socket = UdpSocket::bind(("127.0.0.1", 0)).expect("bind Rust listener socket");
    let port = socket.local_addr().expect("read listener address").port();
    (socket, port)
}

fn single_chunk_payload(size: usize) -> Vec<(Vec<u8>, Duration)> {
    test_payload_bytes(size)
        .chunks(1_000)
        .map(|chunk| (chunk.to_vec(), Duration::ZERO))
        .collect()
}

// ---------------------------------------------------------------------------
// Mandatory cells
// ---------------------------------------------------------------------------

#[test]
#[expect(
    clippy::cognitive_complexity,
    reason = "one end-to-end cell records wire, state, stats and teardown assertions for a fixed scenario"
)]
fn mandatory_caller_listener_wire_state_stats_teardown() {
    let _guard = matrix_test_lock();
    let cell = "caller-listener-plaintext-semantics";
    if !require_tool("srt-live-transmit", cell) {
        return;
    }
    let (socket, port) = listener_socket();
    let payload = test_payload_bytes(12_000);
    let chunks = single_chunk_payload(payload.len());
    let chunk_count = chunks.len();
    let caller = spawn_libsrt_live_caller(
        port,
        Some(&stream_options(
            Some(150),
            Some("matrix/caller"),
            Some("congestion=live"),
        )),
        3,
        chunks,
    );
    let start = Instant::now();
    let mut conn = SrtConnection::new_listener(ConnectionOptions {
        socket_id: 0x2000_0101,
        syn_cookie: Some(11),
        congestion_control: "live".to_string(),
        tsbpd_delay: 150,
        ..Default::default()
    });
    let mut trace = Trace::default();
    let mut disconnect_requested = false;
    let mut stats_at_disconnect = None;
    drive_connection(
        &mut conn,
        &socket,
        false,
        start,
        Duration::from_secs(8),
        &mut trace,
        |conn, trace, now, _| {
            if trace.connected
                && flatten_payloads(&trace.received).len() >= payload.len()
                && !disconnect_requested
            {
                stats_at_disconnect = Some(conn.stats());
                disconnect_requested = true;
                conn.disconnect(now);
                trace.events.push("local disconnect requested".to_string());
            }
            trace.disconnected.is_some()
        },
    );
    let output = caller.finish(Duration::from_secs(5));
    let stderr = String::from_utf8_lossy(&output.stderr).into_owned();

    assert!(
        trace.connected,
        "listener never connected: {:?} {stderr}",
        trace.events
    );
    assert_eq!(
        flatten_payloads(&trace.received),
        payload,
        "payload not delivered byte-exact in order; events {:?} {stderr}",
        trace.events
    );
    assert!(
        trace.states.contains(&ConnectionState::Listening),
        "missing initial Listening state: {:?}",
        trace.states
    );
    assert!(
        trace.states.contains(&ConnectionState::Connected),
        "missing Connected state: {:?}",
        trace.states
    );
    assert!(disconnect_requested, "disconnect was never requested");
    assert!(
        trace.states.contains(&ConnectionState::Closing),
        "local disconnect did not enter Closing: {:?}",
        trace.states
    );
    assert!(
        trace.disconnected.is_some(),
        "connection did not reach Disconnected after shutdown: {:?}",
        trace.events
    );
    assert!(
        trace
            .rust_controls
            .iter()
            .any(|(control, _)| control.control_type == ControlType::Shutdown),
        "Rust listener never emitted SHUTDOWN: {:?}",
        trace.rust_controls
    );

    let peer_conclusion = trace
        .peer_conclusion()
        .expect("libsrt caller CONCLUSION was not observed");
    let hs = peer_conclusion
        .get_hs_extension()
        .expect("libsrt CONCLUSION lacked HSREQ");
    assert!(
        hs.srt_version >= 0x0001_0300,
        "unexpected libsrt SRT version {:#x}",
        hs.srt_version
    );
    assert!(
        hs.srt_flags & (srt_flags::TSBPDSND | srt_flags::TSBPDRCV)
            == srt_flags::TSBPDSND | srt_flags::TSBPDRCV,
        "libsrt HSREQ did not advertise TSBPD send/receive: {:#x}",
        hs.srt_flags
    );
    assert_eq!(hs.recv_tsbpd_delay, 150, "libsrt receive TSBPD delay");
    assert_eq!(hs.send_tsbpd_delay, 150, "libsrt send TSBPD delay");
    // libsrt 1.5.4 omits a CONGCTL extension when its value is the default
    // "live"; newer/pinned builds may include it. Either way it must never
    // declare something else, and the Rust listener's own HSRSP declares live.
    assert!(
        matches!(
            peer_conclusion.get_congestion_extension().as_deref(),
            None | Some("live")
        ),
        "libsrt caller declared an unexpected congestion control mode"
    );
    assert_eq!(
        peer_conclusion.get_sid_extension().as_deref(),
        Some("matrix/caller"),
        "libsrt caller StreamID missing from wire"
    );
    assert_eq!(
        peer_conclusion.flow_window, 8192,
        "libsrt default flow window changed"
    );
    let rust_conclusion = trace
        .rust_conclusion()
        .expect("Rust listener CONCLUSION response was not observed");
    assert_eq!(rust_conclusion.handshake_type, HandshakeType::Conclusion);
    let rsp = rust_conclusion
        .get_hs_extension()
        .expect("Rust CONCLUSION response lacked HSRSP");
    assert_eq!(
        rsp.recv_tsbpd_delay, 150,
        "negotiated receiver TSBPD delay mismatch"
    );
    assert_eq!(
        rsp.send_tsbpd_delay, 150,
        "negotiated sender TSBPD delay mismatch"
    );
    assert_eq!(
        rust_conclusion.get_congestion_extension().as_deref(),
        Some("live"),
        "Rust listener congestion declaration missing"
    );
    assert_eq!(conn.peer_stream_id(), Some("matrix/caller"));
    // libsrt 1.5.4 omits a default "live" CONGCTL extension; accept its
    // absence while still requiring no conflicting declaration.
    assert!(matches!(
        conn.peer_congestion_control(),
        None | Some("live")
    ));

    assert_eq!(trace.peer_data.len(), chunk_count, "unexpected DATA count");
    for pair in trace.peer_data.windows(2) {
        assert_eq!(
            pair[1].0.sequence_number,
            pair[0].0.sequence_number.wrapping_add(1) & 0x7fff_ffff,
            "libsrt DATA sequence gap: {:?}",
            pair
        );
    }
    let last_peer_seq = trace.peer_data.last().unwrap().0.sequence_number;
    let ack_positions: Vec<u32> = trace
        .rust_controls
        .iter()
        .filter(|(control, _)| control.control_type == ControlType::Ack)
        .filter_map(|(control, _)| control.ack_sequence)
        .collect();
    assert!(
        !ack_positions.is_empty(),
        "Rust listener emitted no ACK control packets"
    );
    assert_eq!(
        *ack_positions.last().unwrap(),
        last_peer_seq.wrapping_add(1) & 0x7fff_ffff,
        "final ACK position did not advance past the last received DATA"
    );

    let stats = stats_at_disconnect.expect("stats snapshot missing");
    let receiver = stats.receiver.expect("receiver stats missing");
    let sender = stats.sender.expect("sender stats missing");
    assert_eq!(
        receiver.total_received, chunk_count as u64,
        "receiver unique packet count mismatch"
    );
    assert_eq!(receiver.total_retransmitted, 0, "unexpected retransmits");
    assert_eq!(receiver.total_dropped, 0, "unexpected receiver drops");
    assert!(
        receiver.total_acks_sent > 0,
        "receiver ACK counter did not advance"
    );
    assert_eq!(
        sender.total_sent, 0,
        "sender stats counted data in the receive-only direction"
    );
    assert_eq!(
        sender.total_bytes_sent, 0,
        "sender byte counter counted data in the receive-only direction"
    );
    cell_passed(cell);
}

fn receive_with_connection_options(
    cell: &str,
    listener_options: ConnectionOptions,
    caller_options: Option<&str>,
    chunks: Vec<(Vec<u8>, Duration)>,
    expected_len: usize,
    timeout: Duration,
) -> (Trace, Output, SrtConnection) {
    let (socket, port) = listener_socket();
    let caller = spawn_libsrt_live_caller(port, caller_options, 3, chunks);
    let start = Instant::now();
    let mut conn = SrtConnection::new_listener(listener_options);
    let mut trace = Trace::default();
    drive_connection(
        &mut conn,
        &socket,
        false,
        start,
        timeout,
        &mut trace,
        |_conn, trace, _, _| {
            trace.connected
                && (flatten_payloads(&trace.received).len() >= expected_len
                    || (trace.disconnected.is_some() && !trace.received.is_empty()))
        },
    );
    let output = caller.stop();
    eprintln!("cell {cell} events: {:?}", trace.events);
    (trace, output, conn)
}

#[test]
fn mandatory_encryption_passphrase_fail_closed() {
    let _guard = matrix_test_lock();
    let cell = "passphrase-wrong-missing-fail-closed";
    if !require_tool("srt-live-transmit", cell) {
        return;
    }

    // Wrong passphrase: Rust listener returns a KM failure response
    // (BADSECRET) and never transitions to Connected.
    let payload = b"must never be delivered".to_vec();
    let options = ConnectionOptions {
        socket_id: 0x2000_0201,
        syn_cookie: Some(12),
        passphrase: Some("interop-passphrase".to_string()),
        key_length: KeyLength::Aes128,
        cipher_mode: CipherMode::Ctr,
        ..Default::default()
    };
    let (trace, output, _conn) = receive_with_connection_options(
        cell,
        options,
        Some("passphrase=wrong-matrix-passphrase&pbkeylen=16"),
        vec![(payload.clone(), Duration::ZERO)],
        payload.len(),
        Duration::from_secs(5),
    );
    assert!(
        !trace.connected,
        "wrong passphrase connected: {:?}",
        trace.events
    );
    assert!(trace.received.is_empty(), "wrong passphrase admitted data");
    let response = trace
        .rust_conclusion()
        .expect("Rust did not send candidate CONCLUSION/KM response");
    assert_eq!(
        response.get_km_response(),
        Err(KmError::BadSecret),
        "wrong passphrase did not return BADSECRET KMRSP"
    );
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        stderr.contains("BADSECRET") || stderr.contains("Incorrect passphrase"),
        "libsrt did not surface BADSECRET: {stderr}"
    );

    // Missing passphrase on the caller: Rust listener answers NoSecret and
    // does not silently downgrade to plaintext.
    let options = ConnectionOptions {
        socket_id: 0x2000_0202,
        syn_cookie: Some(13),
        passphrase: Some("interop-passphrase".to_string()),
        key_length: KeyLength::Aes128,
        cipher_mode: CipherMode::Ctr,
        ..Default::default()
    };
    let (trace, _output, _conn) = receive_with_connection_options(
        cell,
        options,
        None,
        vec![(payload.clone(), Duration::ZERO)],
        payload.len(),
        Duration::from_secs(5),
    );
    assert!(
        !trace.connected,
        "plaintext caller connected to encrypted listener"
    );
    assert!(
        trace.received.is_empty(),
        "plaintext data admitted to encrypted listener"
    );
    let response = trace
        .rust_conclusion()
        .expect("Rust did not send KM failure response for missing passphrase");
    assert_eq!(
        response.get_km_response(),
        Err(KmError::NoSecret),
        "missing passphrase did not return NoSecret KMRSP"
    );

    // Rust plaintext caller against an encrypted libsrt listener: libsrt must
    // reject and deliver no data either.
    let (child, port) = spawn_with_free_udp_port("matrix encrypted listener", |port| {
        Command::new("srt-live-transmit")
            .args(["-q", "-timeout:3"])
            .arg(format!(
                "srt://:{port}?mode=listener&passphrase=interop-passphrase&pbkeylen=16"
            ))
            .arg("file://con")
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .expect("spawn encrypted libsrt listener")
    });
    std::thread::sleep(Duration::from_millis(100));
    let socket = UdpSocket::bind(("127.0.0.1", 0)).expect("bind Rust caller socket");
    socket
        .connect(("127.0.0.1", port))
        .expect("connect Rust caller");
    let start = Instant::now();
    let mut caller = SrtConnection::new_caller(ConnectionOptions {
        socket_id: 0x2000_0203,
        congestion_control: "live".to_string(),
        cipher_mode: CipherMode::Ctr,
        ..Default::default()
    });
    caller
        .connect(Timestamp::from_micros(0))
        .expect("start handshake");
    let mut trace = Trace::default();
    drive_connection(
        &mut caller,
        &socket,
        true,
        start,
        Duration::from_secs(5),
        &mut trace,
        |conn, trace, now, _| {
            if trace.connected && trace.rust_data.is_empty() {
                let _ = conn.send(&payload, now);
            }
            trace.disconnected.is_some()
        },
    );
    let output = wait_for_child_with_timeout(child, "srt-live-transmit", Duration::from_secs(5));
    assert!(
        !trace.connected,
        "plaintext Rust caller connected to encrypted libsrt listener: {:?}",
        trace.events
    );
    assert!(
        output.stdout.is_empty(),
        "encrypted libsrt listener emitted data"
    );
    cell_passed(cell);
}

#[test]
#[expect(
    clippy::cognitive_complexity,
    reason = "one cell drives StreamID, congestion declaration and several rejection reasons through real libsrt"
)]
fn mandatory_stream_id_congestion_and_rejection_reasons() {
    let _guard = matrix_test_lock();
    let cell = "streamid-congestion-rejection-reasons";
    if !require_tool("srt-live-transmit", cell) {
        return;
    }
    if !require_tool("srt-file-transmit", cell) {
        return;
    }
    let payload = test_payload_bytes(3_000);
    let chunks: Vec<(Vec<u8>, Duration)> = payload
        .chunks(1_000)
        .map(|chunk| (chunk.to_vec(), Duration::ZERO))
        .collect();

    // Accepted caller: verify StreamID + congestion declaration on the wire
    // and that the shared PeerTable admitted exactly one logical peer.
    let socket = UdpSocket::bind(("127.0.0.1", 0)).expect("bind PeerTable listener");
    let port = socket.local_addr().unwrap().port();
    socket
        .set_read_timeout(Some(Duration::from_millis(20)))
        .unwrap();
    let caller = spawn_libsrt_live_caller(
        port,
        Some("streamid=matrix/allowed&latency=120&peerlatency=120"),
        3,
        chunks.clone(),
    );
    let start = Instant::now();
    let mut table = PeerTable::new();
    let mut options = AdmissionOptions::basic(0x2000_0301, 120, true);
    options.bonded_inputs = BondedInputPolicy::Accept;
    let telemetry = IngressTelemetry::new();
    let mut outbound = Vec::new();
    let mut events = Vec::new();
    let mut received = Vec::new();
    let mut saw_request = None;
    let mut accepted_ids = Vec::new();
    let mut accepted_connected = false;
    let mut accepted_states = Vec::new();
    let mut accepted_response = None;
    let mut buf = [0u8; 2048];
    while start.elapsed() < Duration::from_secs(8) {
        let now = Timestamp::from_micros(start.elapsed().as_micros() as u64);
        if let Ok((size, peer)) = socket.recv_from(&mut buf) {
            table.admit_with_resolver(
                peer,
                &buf[..size],
                now,
                &options,
                0,
                1,
                &telemetry,
                |request| {
                    if saw_request.is_none() {
                        saw_request = Some(request.handshake.clone());
                    }
                    if request.claimed_identity.stream_id.as_deref() == Some("matrix/allowed") {
                        AdmissionResolution::Accept
                    } else {
                        AdmissionResolution::Reject {
                            reason: RejectionReason::UNAUTHORIZED,
                        }
                    }
                },
            );
        }
        let now = Timestamp::from_micros(start.elapsed().as_micros() as u64);
        table.poll_outbound(now, &mut outbound);
        for (peer, packet) in outbound.drain(..) {
            if let Some(handshake) = peek_handshake(&packet)
                && handshake.handshake_type == HandshakeType::Conclusion
                && handshake.get_hs_extension().is_some()
            {
                accepted_response = Some(handshake);
            }
            socket
                .send_to(&packet, peer)
                .expect("send PeerTable output");
        }
        table.poll_events(&mut events);
        for event in events.drain(..) {
            if !accepted_ids.contains(&event.logical_peer) {
                // Generation-stamped logical IDs are stable for one peer.
                if matches!(event.event, ConnectionEvent::Connected) {
                    accepted_ids.push(event.logical_peer);
                }
            }
            match &event.event {
                ConnectionEvent::Connected => accepted_connected = true,
                ConnectionEvent::StateChanged(state) => accepted_states.push(*state),
                ConnectionEvent::DataReceived { payload, .. } => {
                    for chunk in payload.chunks() {
                        received.extend_from_slice(chunk);
                    }
                }
                _ => {}
            }
        }
        if accepted_connected && received.len() >= payload.len() {
            break;
        }
    }
    let output = caller.finish(Duration::from_secs(5));
    assert_eq!(
        accepted_ids.len(),
        1,
        "accepted StreamID admitted duplicate logical peers: {accepted_ids:?}"
    );
    let request = saw_request.expect("admission never saw a CONCLUSION");
    assert_eq!(
        request.get_sid_extension().as_deref(),
        Some("matrix/allowed"),
        "StreamID missing from admission request"
    );
    assert!(
        matches!(
            request.get_congestion_extension().as_deref(),
            None | Some("live")
        ),
        "libsrt admission request declared unexpected congestion mode"
    );
    assert_eq!(
        accepted_response
            .expect("PeerTable did not send CONCLUSION response")
            .get_congestion_extension()
            .as_deref(),
        Some("live"),
        "Rust listener response did not declare live congestion control"
    );
    assert!(
        accepted_connected,
        "allowed StreamID did not reach Connected: {:?}",
        accepted_states
    );
    assert_eq!(received, payload, "accepted caller payload mismatch");
    assert!(output.status.success(), "allowed libsrt caller failed");

    // Denied StreamID: exact UNAUTHORIZED wire reason (1401), no Connect.
    let socket = UdpSocket::bind(("127.0.0.1", 0)).expect("bind rejecting listener");
    let port = socket.local_addr().unwrap().port();
    socket
        .set_read_timeout(Some(Duration::from_millis(20)))
        .unwrap();
    let caller = spawn_libsrt_live_caller(
        port,
        Some("streamid=matrix/denied&latency=120&peerlatency=120"),
        3,
        chunks,
    );
    let start = Instant::now();
    let mut table = PeerTable::new();
    let options = AdmissionOptions::basic(0x2000_0302, 120, true);
    let telemetry = IngressTelemetry::new();
    let mut outbound = Vec::new();
    let mut events = Vec::new();
    let mut rejected_reason = None;
    let mut rejected_packets = Vec::new();
    let mut denied_connected = false;
    let mut denied_data = false;
    let mut buf = [0u8; 2048];
    while start.elapsed() < Duration::from_secs(5) {
        let now = Timestamp::from_micros(start.elapsed().as_micros() as u64);
        if let Ok((size, peer)) = socket.recv_from(&mut buf) {
            table.admit_with_resolver(
                peer,
                &buf[..size],
                now,
                &options,
                0,
                1,
                &telemetry,
                |_request| {
                    rejected_reason = Some(RejectionReason::UNAUTHORIZED.get());
                    AdmissionResolution::Reject {
                        reason: RejectionReason::UNAUTHORIZED,
                    }
                },
            );
        }
        let now = Timestamp::from_micros(start.elapsed().as_micros() as u64);
        table.poll_outbound(now, &mut outbound);
        for (peer, packet) in outbound.drain(..) {
            rejected_packets.push(packet.clone());
            socket.send_to(&packet, peer).expect("send rejection");
        }
        table.poll_events(&mut events);
        for event in events.drain(..) {
            if matches!(event.event, ConnectionEvent::Connected) {
                denied_connected = true;
            }
            if matches!(event.event, ConnectionEvent::DataReceived { .. }) {
                denied_data = true;
            }
        }
        if rejected_packets.iter().any(|packet| {
            peek_handshake(packet).is_some_and(|hs| hs.handshake_type == HandshakeType::Rejected)
        }) {
            std::thread::sleep(Duration::from_millis(100));
            break;
        }
    }
    let output = caller.stop();
    let expected_reason = rejected_reason.expect("resolver never ran");
    assert_eq!(expected_reason, 1401);
    let wire_reason = rejected_packets
        .iter()
        .find_map(|packet| {
            let hs = peek_handshake(packet)?;
            (hs.handshake_type == HandshakeType::Rejected).then_some(hs.reject_reason)
        })
        .flatten();
    assert_eq!(
        wire_reason,
        Some(1401),
        "wire rejection reason was not SRT_REJX_UNAUTHORIZED (1401): {:?}",
        rejected_packets
            .iter()
            .filter_map(|packet| peek_handshake(packet))
            .collect::<Vec<_>>()
    );
    assert!(!denied_connected, "denied StreamID reached Connected");
    assert!(!denied_data, "denied StreamID delivered DATA");
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        stderr.contains("REJECT")
            || stderr.contains("rejection")
            || stderr.contains("Unauthorized"),
        "libsrt caller did not report rejection: {stderr}"
    );

    // File congestion declaration from srt-file-transmit is observed as
    // "file" on the wire (matching connection options are required).
    if require_tool("srt-file-transmit", cell) {
        let dir = std::env::temp_dir().join(format!(
            "srt-matrix-file-{}-{}",
            std::process::id(),
            MATRIX_TEMP_DIR_ID.fetch_add(1, Ordering::Relaxed)
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let payload = test_payload_bytes(2_048);
        let path = dir.join("payload.bin");
        std::fs::write(&path, &payload).unwrap();
        let socket = UdpSocket::bind(("127.0.0.1", 0)).expect("bind file listener");
        let port = socket.local_addr().unwrap().port();
        socket
            .set_read_timeout(Some(Duration::from_millis(20)))
            .unwrap();
        let child = Command::new("srt-file-transmit")
            .arg(format!("file://{}", path.display()))
            .arg(format!("srt://127.0.0.1:{port}"))
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .expect("spawn srt-file-transmit");
        let start = Instant::now();
        let mut conn = SrtConnection::new_listener(ConnectionOptions {
            socket_id: 0x2000_0303,
            syn_cookie: Some(14),
            congestion_control: "file".to_string(),
            ..Default::default()
        });
        let mut trace = Trace::default();
        drive_connection(
            &mut conn,
            &socket,
            false,
            start,
            Duration::from_secs(8),
            &mut trace,
            |_conn, trace, _, _| {
                trace.connected && flatten_payloads(&trace.received).len() >= payload.len()
            },
        );
        // Wait for the fixture to finish its own send/close path instead of
        // killing it the instant the last byte is observed. On some packaged
        // builds libsrt exits non-zero after printing both completion markers.
        let output =
            wait_for_child_with_timeout(child, "srt-file-transmit", Duration::from_secs(8));
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert!(
            output.status.success()
                || (stderr.contains("File sent") && stderr.contains("Buffers flushed")),
            "srt-file-transmit did not complete: {stderr}"
        );
        let _ = std::fs::remove_dir_all(&dir);
        assert!(
            trace.connected,
            "file caller did not connect: {:?}",
            trace.events
        );
        assert_eq!(conn.peer_congestion_control(), Some("file"));
        assert_eq!(flatten_payloads(&trace.received), payload);
        let conclusion = trace
            .peer_conclusion()
            .expect("file caller CONCLUSION missing");
        assert_eq!(
            conclusion.get_congestion_extension().as_deref(),
            Some("file"),
            "file congestion declaration missing on wire"
        );
    }
    cell_passed(cell);
}

#[test]
#[expect(
    clippy::cognitive_complexity,
    reason = "one cell checks shutdown and reconnect in both directions with fresh sequence and listener reuse"
)]
fn mandatory_shutdown_and_reconnect_both_directions() {
    let _guard = matrix_test_lock();
    let cell = "shutdown-reconnect";
    if !require_tool("srt-live-transmit", cell) {
        return;
    }

    // Rust listener: two sequential libsrt callers on one bound UDP port.
    let (socket, port) = listener_socket();
    let mut previous_first_seq = None;
    for round in 0..2 {
        // Drain any stale datagrams left in the fixed listener socket from
        // the previous connection's teardown before starting the next peer.
        socket.set_nonblocking(true).unwrap();
        let mut stale = [0u8; 2048];
        while socket.recv_from(&mut stale).is_ok() {}
        socket.set_nonblocking(false).unwrap();
        let payload = test_payload_bytes(2_000 + round * 500);
        let chunks: Vec<(Vec<u8>, Duration)> = payload
            .chunks(1_000)
            .map(|chunk| (chunk.to_vec(), Duration::ZERO))
            .collect();
        let caller = spawn_libsrt_live_caller(
            port,
            Some("latency=120&peerlatency=120&streamid=matrix/reconnect"),
            3,
            chunks,
        );
        let start = Instant::now();
        let mut conn = SrtConnection::new_listener(ConnectionOptions {
            socket_id: 0x2000_0401 + round as u32,
            syn_cookie: Some(20 + round as u32),
            congestion_control: "live".to_string(),
            tsbpd_delay: 120,
            ..Default::default()
        });
        let mut trace = Trace::default();
        let mut disconnected_locally = false;
        drive_connection(
            &mut conn,
            &socket,
            false,
            start,
            Duration::from_secs(8),
            &mut trace,
            |conn, trace, now, _| {
                if trace.connected
                    && flatten_payloads(&trace.received).len() >= payload.len()
                    && !disconnected_locally
                {
                    disconnected_locally = true;
                    conn.disconnect(now);
                }
                trace.disconnected.is_some()
            },
        );
        let output = caller.finish(Duration::from_secs(5));
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert!(
            trace.connected,
            "round {round}: never connected: {:?} {stderr}",
            trace.events
        );
        assert_eq!(
            flatten_payloads(&trace.received),
            payload,
            "round {round}: payload mismatch"
        );
        assert!(
            trace.states.contains(&ConnectionState::Closing),
            "round {round}: no Closing state: {:?}",
            trace.states
        );
        assert!(
            trace.disconnected.is_some(),
            "round {round}: no Disconnected: {:?}",
            trace.events
        );
        let first_seq = trace.peer_data.first().unwrap().0.sequence_number;
        if let Some(previous) = previous_first_seq {
            // Each new connection negotiates its own starting sequence;
            // reconnect must not reuse the previous connection's ISN.
            assert_ne!(
                first_seq, previous,
                "round {round}: reconnect reused previous starting sequence"
            );
        }
        previous_first_seq = Some(first_seq);
        assert!(
            trace
                .rust_controls
                .iter()
                .any(|(control, _)| control.control_type == ControlType::Shutdown),
            "round {round}: Rust listener did not emit SHUTDOWN"
        );
    }

    // Rust caller: connect, send, disconnect; repeat against a fresh libsrt
    // listener to prove both graceful teardown and a clean second handshake.
    for round in 0..2 {
        let payload = test_payload_bytes(3_000);
        let (child, port) = spawn_with_free_udp_port("matrix reconnect listener", |port| {
            Command::new("srt-live-transmit")
                .args(["-q", "-timeout:3"])
                .arg(format!(
                    "srt://:{port}?mode=listener&latency=120&peerlatency=120"
                ))
                .arg("file://con")
                .stdout(Stdio::piped())
                .stderr(Stdio::piped())
                .spawn()
                .expect("spawn reconnect listener")
        });
        std::thread::sleep(Duration::from_millis(100));
        let socket = UdpSocket::bind(("127.0.0.1", 0)).expect("bind Rust caller");
        socket.connect(("127.0.0.1", port)).unwrap();
        let start = Instant::now();
        let mut conn = SrtConnection::new_caller(ConnectionOptions {
            socket_id: 0x2000_0410 + round as u32,
            congestion_control: "live".to_string(),
            tsbpd_delay: 120,
            ..Default::default()
        });
        conn.connect(Timestamp::from_micros(0))
            .expect("start caller");
        let mut trace = Trace::default();
        let mut sent = false;
        let mut disconnect_done = false;
        let mut sent_at = None;
        drive_connection(
            &mut conn,
            &socket,
            true,
            start,
            Duration::from_secs(8),
            &mut trace,
            |conn, trace, now, _| {
                if trace.connected && !sent {
                    for chunk in payload.chunks(1_000) {
                        conn.send(chunk, now).expect("send payload");
                    }
                    sent = true;
                    sent_at = Some(now);
                }
                if sent
                    && !disconnect_done
                    && sent_at
                        .is_some_and(|at| now.as_micros().saturating_sub(at.as_micros()) >= 400_000)
                {
                    disconnect_done = true;
                    conn.disconnect(now);
                }
                trace.disconnected.is_some()
            },
        );
        let output =
            wait_for_child_with_timeout(child, "srt-live-transmit", Duration::from_secs(5));
        assert!(
            trace.connected,
            "caller round {round} never connected: {:?}",
            trace.events
        );
        assert!(sent, "caller round {round} never sent payload");
        assert!(
            trace.states.contains(&ConnectionState::Closing),
            "caller round {round} missing Closing: {:?}",
            trace.states
        );
        assert!(
            trace.disconnected.is_some(),
            "caller round {round} missing Disconnected: {:?}",
            trace.events
        );
        assert!(
            output.status.success(),
            "caller round {round} libsrt listener failed: {}",
            String::from_utf8_lossy(&output.stderr)
        );
        assert_eq!(
            output.stdout, payload,
            "caller round {round} payload mismatch"
        );
        let sender = trace
            .last_stats
            .and_then(|stats| stats.sender)
            .expect("sender stats missing");
        assert_eq!(
            sender.total_sent,
            payload.len().div_ceil(1_000) as u64,
            "caller round {round} sender unique count mismatch"
        );
        assert!(
            sender.total_acks_received > 0,
            "caller never received peer ACKs"
        );
    }
    cell_passed(cell);
}

// ---------------------------------------------------------------------------
// Extended cells (scheduled full matrix)
// ---------------------------------------------------------------------------

fn rust_caller_to_libsrt_listener(
    listener_uri_suffix: &str,
    caller_options: ConnectionOptions,
    payload: &[u8],
    deadline: Duration,
) -> (Trace, Output) {
    let (child, port) = spawn_with_free_udp_port("matrix srt-live-transmit listener", |port| {
        Command::new("srt-live-transmit")
            .args(["-q", "-timeout:3"])
            .arg(format!("srt://:{port}?mode=listener{listener_uri_suffix}"))
            .arg("file://con")
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .expect("spawn libsrt listener")
    });
    std::thread::sleep(Duration::from_millis(100));
    let socket = UdpSocket::bind(("127.0.0.1", 0)).expect("bind Rust caller socket");
    socket
        .connect(("127.0.0.1", port))
        .expect("connect Rust caller");
    let start = Instant::now();
    let mut caller = SrtConnection::new_caller(caller_options);
    caller
        .connect(Timestamp::from_micros(0))
        .expect("start Rust caller");
    let mut trace = Trace::default();
    let mut sent_at = None;
    let mut disconnected = false;
    drive_connection(
        &mut caller,
        &socket,
        true,
        start,
        deadline,
        &mut trace,
        |conn, trace, now, _| {
            if trace.connected && sent_at.is_none() {
                for chunk in payload.chunks(1_000) {
                    conn.send(chunk, now).expect("send Rust payload");
                }
                sent_at = Some(now);
            }
            if sent_at.is_some_and(|at| now.as_micros().saturating_sub(at.as_micros()) >= 500_000)
                && !disconnected
            {
                disconnected = true;
                conn.disconnect(now);
            }
            trace.disconnected.is_some()
        },
    );
    let output = wait_for_child_with_timeout(child, "srt-live-transmit", Duration::from_secs(5));
    (trace, output)
}

fn assert_gcm_data_accounting(
    packets: &[(DataObservation, Instant)],
    payload_bytes: usize,
    packet_count: usize,
    reported_srt_bytes: u64,
) {
    let original_packets = packets.iter().filter(|(data, _)| !data.retransmitted);
    let mut count = 0;
    let mut original_wire_bytes = 0;
    for (data, _) in original_packets {
        count += 1;
        original_wire_bytes += data.wire_bytes;
    }
    assert_eq!(count, packet_count, "number of original DATA packets");
    assert_eq!(
        original_wire_bytes,
        payload_bytes + packet_count * (16 + 16),
        "each DATA packet must carry the 16-byte SRT header and 16-byte GCM tag"
    );
    let all_wire_bytes: usize = packets.iter().map(|(data, _)| data.wire_bytes).sum();
    assert_eq!(
        reported_srt_bytes, all_wire_bytes as u64,
        "DATA stats must match the observed datagram lengths, excluding IP/UDP"
    );
}

#[test]
fn extended_gcm_interop_or_fail_closed_gate() {
    let _guard = matrix_test_lock();
    let cell = "gcm-interop-fail-closed-gate";
    if !require_tool("srt-live-transmit", cell) {
        return;
    }
    let payload = test_payload_bytes(3_000);
    let caller_options = ConnectionOptions {
        socket_id: 0x2000_0501,
        congestion_control: "live".to_string(),
        passphrase: Some("interop-passphrase".to_string()),
        key_length: KeyLength::Aes128,
        cipher_mode: CipherMode::Gcm,
        srt_version: 0x0001_0504,
        ..Default::default()
    };
    if !libsrt_supports_gcm() {
        if std::env::var_os("SRT_REQUIRE_GCM").is_some() {
            panic!(
                "{cell}: SRT_REQUIRE_GCM is set but the libsrt on PATH lacks ENABLE_AEAD_API_PREVIEW/OpenSSL-EVP"
            );
        }
        // Fail-closed check: a GCM-required Rust caller must not silently
        // downgrade when the peer lacks AEAD; the session must not connect
        // and no plaintext/CTR data may be delivered.
        let (trace, output) = rust_caller_to_libsrt_listener(
            "&passphrase=interop-passphrase&pbkeylen=16",
            caller_options,
            &payload,
            Duration::from_secs(6),
        );
        assert!(
            !trace.connected,
            "GCM caller connected to a libsrt without AEAD support: {:?}",
            trace.events
        );
        assert!(
            output.stdout.is_empty(),
            "libsrt emitted data after failing a GCM session"
        );
        let rust_kmreq = trace
            .rust_handshakes
            .iter()
            .find_map(|(hs, _)| hs.get_km_request())
            .expect("Rust caller did not send KMREQ");
        let km = rust_kmreq.expect("Rust KMREQ failed to decode");
        assert_eq!(
            CipherMode::from_km(&km),
            Some(CipherMode::Gcm),
            "Rust caller did not advertise GCM in KMREQ"
        );
        eprintln!(
            "INTEROP_CELL cell={cell} status=skip reason=libsrt-no-aead fail-closed-verified"
        );
        return;
    }

    let (trace, output) = rust_caller_to_libsrt_listener(
        "&passphrase=interop-passphrase&pbkeylen=16",
        caller_options,
        &payload,
        Duration::from_secs(8),
    );
    assert!(
        trace.connected,
        "Rust GCM caller did not connect: {:?}",
        trace.events
    );
    assert!(
        output.status.success(),
        "libsrt GCM listener failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert_eq!(
        output.stdout, payload,
        "libsrt did not decrypt Rust GCM payload"
    );
    let km = trace
        .rust_handshakes
        .iter()
        .find_map(|(hs, _)| hs.get_km_request())
        .expect("Rust GCM caller did not send KMREQ")
        .expect("Rust GCM KMREQ decode");
    assert_eq!(CipherMode::from_km(&km), Some(CipherMode::Gcm));
    let sender = trace.last_stats.and_then(|stats| stats.sender).unwrap();
    assert_gcm_data_accounting(
        &trace.rust_data,
        payload.len(),
        3,
        sender.total_srt_bytes_sent,
    );

    // Reverse: libsrt GCM caller -> Rust listener.
    let (socket, port) = listener_socket();
    let caller = spawn_libsrt_live_caller(
        port,
        Some("passphrase=interop-passphrase&pbkeylen=16&cryptomode=2&latency=120&peerlatency=120"),
        3,
        single_chunk_payload(payload.len()),
    );
    let start = Instant::now();
    let mut listener = SrtConnection::new_listener(ConnectionOptions {
        socket_id: 0x2000_0502,
        syn_cookie: Some(31),
        congestion_control: "live".to_string(),
        passphrase: Some("interop-passphrase".to_string()),
        key_length: KeyLength::Aes128,
        ..Default::default()
    });
    let mut listener_trace = Trace::default();
    drive_connection(
        &mut listener,
        &socket,
        false,
        start,
        Duration::from_secs(8),
        &mut listener_trace,
        |_conn, trace, _, _| flatten_payloads(&trace.received).len() >= payload.len(),
    );
    let output = caller.finish(Duration::from_secs(5));
    assert!(listener_trace.connected, "{:?}", listener_trace.events);
    assert_eq!(flatten_payloads(&listener_trace.received), payload);
    assert_eq!(
        listener_trace
            .peer_conclusion()
            .and_then(|hs| hs.get_km_request())
            .and_then(Result::ok)
            .and_then(|km| CipherMode::from_km(&km)),
        Some(CipherMode::Gcm),
        "libsrt caller KMREQ was not GCM"
    );
    assert!(
        output.status.success(),
        "libsrt GCM caller failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    let receiver = listener_trace
        .last_stats
        .and_then(|stats| stats.receiver)
        .unwrap();
    assert_gcm_data_accounting(
        &listener_trace.peer_data,
        payload.len(),
        3,
        receiver.total_srt_bytes_received,
    );
    cell_passed(cell);
}

const STARTUP_ONE_WAY_DELAY: Duration = Duration::from_millis(100);

struct DelayedStartupLink {
    socket: UdpSocket,
    caller: SocketAddr,
    listener: SocketAddr,
    pending: std::collections::VecDeque<(Instant, SocketAddr, Vec<u8>)>,
    first_reply_at: Option<Instant>,
    dropped_data: Option<DataObservation>,
}

impl DelayedStartupLink {
    fn poll(&mut self) {
        let mut buf = [0; 2048];
        loop {
            let (size, from) = match self.socket.recv_from(&mut buf) {
                Ok(packet) => packet,
                Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => break,
                Err(error) => panic!("receive delayed startup datagram: {error}"),
            };
            let at = Instant::now();
            let to = if from == self.listener {
                self.first_reply_at.get_or_insert(at);
                if self.dropped_data.is_none()
                    && let Some(data) = observe_data(&buf[..size])
                {
                    self.dropped_data = Some(data);
                    continue;
                }
                self.caller
            } else {
                assert_eq!(from, self.caller, "unexpected startup relay source");
                self.listener
            };
            self.pending
                .push_back((at + STARTUP_ONE_WAY_DELAY, to, buf[..size].to_vec()));
        }
        while let Some((due, to, bytes)) = self.pending.front() {
            if Instant::now() < *due {
                break;
            }
            self.socket
                .send_to(bytes, to)
                .expect("forward delayed startup datagram");
            self.pending.pop_front();
        }
    }
}

#[test]
fn extended_encrypted_listener_sender_startup_under_delay_and_loss() {
    use std::io::{BufRead, BufReader};

    let _guard = matrix_test_lock();
    let cell = "encrypted-listener-sender-startup-under-delay-and-loss";
    let Some(fixture) = compile_libsrt_fixture("libsrt_encrypted_listener_sender") else {
        cell_skipped(cell, "fixture-unavailable");
        return;
    };
    let mut child = Command::new(fixture)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn encrypted libsrt listener");
    let mut ready = String::new();
    BufReader::new(child.stdout.take().expect("listener stdout"))
        .read_line(&mut ready)
        .expect("read encrypted listener readiness");
    let Ok(port @ 1..=u16::MAX) = ready.trim().parse::<u16>() else {
        let output = stop_child(child);
        panic!(
            "encrypted listener did not report a bound port ({ready:?}): {}",
            String::from_utf8_lossy(&output.stderr)
        );
    };

    let (socket, _) = listener_socket();
    let (relay, _) = listener_socket();
    socket
        .connect(relay.local_addr().expect("relay address"))
        .expect("connect Rust caller to delayed relay");
    relay.set_nonblocking(true).expect("nonblocking relay");
    let mut link = DelayedStartupLink {
        socket: relay,
        caller: socket.local_addr().expect("Rust caller address"),
        listener: SocketAddr::from(([127, 0, 0, 1], port)),
        pending: Default::default(),
        first_reply_at: None,
        dropped_data: None,
    };

    let payload = test_payload_bytes(3_000);
    let mut caller = SrtConnection::new_caller(ConnectionOptions {
        congestion_control: "live".to_string(),
        passphrase: Some("interop-passphrase".to_string()),
        key_length: KeyLength::Aes128,
        cipher_mode: CipherMode::Ctr,
        tsbpd_delay: 1_000,
        ..Default::default()
    });
    let start = Instant::now();
    caller
        .connect(Timestamp::from_micros(0))
        .expect("start encrypted Rust caller");
    let mut trace = Trace::default();
    drive_connection(
        &mut caller,
        &socket,
        true,
        start,
        Duration::from_secs(6),
        &mut trace,
        |_conn, trace, _, _| {
            link.poll();
            trace
                .received
                .iter()
                .map(ReceivedPayload::len)
                .sum::<usize>()
                >= payload.len()
        },
    );
    drop(child.stdin.take());
    let output =
        wait_for_child_with_timeout(child, "encrypted libsrt listener", Duration::from_secs(3));
    assert!(
        output.status.success(),
        "encrypted listener/sender failed ({}): {}; Rust events: {:?}",
        output.status,
        String::from_utf8_lossy(&output.stderr),
        trace.events
    );
    assert!(trace.connected, "Rust caller not ready: {:?}", trace.events);
    assert_eq!(flatten_payloads(&trace.received), payload);

    let (sent, sent_at) = trace
        .rust_handshakes
        .first()
        .expect("Rust induction request");
    let (reply, reply_at) = trace.peer_handshakes.first().expect("C induction response");
    assert_eq!(sent.handshake_type, HandshakeType::Induction);
    assert_eq!(reply.handshake_type, HandshakeType::Induction);
    let relay_reply_at = link.first_reply_at.expect("C response at relay");
    let outbound = relay_reply_at.duration_since(*sent_at);
    let inbound = reply_at.duration_since(relay_reply_at);
    assert!(
        outbound >= STARTUP_ONE_WAY_DELAY && inbound >= STARTUP_ONE_WAY_DELAY,
        "induction request/response bypassed link delay: {outbound:?} / {inbound:?}"
    );
    let dropped = link
        .dropped_data
        .expect("relay did not drop the first DATA");
    assert!(!dropped.retransmitted);
    assert!(
        trace.peer_data.iter().any(|(data, _)| {
            data.sequence_number == dropped.sequence_number && data.retransmitted
        }),
        "C sender did not retransmit the dropped DATA: {dropped:?}"
    );
    cell_passed(cell);
}

#[test]
fn extended_tsbpd_delivery_timing() {
    let _guard = matrix_test_lock();
    let cell = "tsbpd-delivery-timing";
    if !require_tool("srt-live-transmit", cell) {
        return;
    }
    let payload = test_payload_bytes(3_000);
    let chunks: Vec<(Vec<u8>, Duration)> = payload
        .chunks(1_000)
        .map(|chunk| (chunk.to_vec(), Duration::from_millis(80)))
        .collect();
    let options = ConnectionOptions {
        socket_id: 0x2000_0601,
        syn_cookie: Some(41),
        congestion_control: "live".to_string(),
        tsbpd_delay: 300,
        ..Default::default()
    };
    let (trace, _output, _conn) = receive_with_connection_options(
        cell,
        options,
        Some(&stream_options(Some(300), None, None)),
        chunks,
        payload.len(),
        Duration::from_secs(5),
    );
    assert!(trace.connected, "{:?}", trace.events);
    assert_eq!(flatten_payloads(&trace.received), payload);
    let first_arrival = trace.first_peer_data_at.expect("no DATA arrival recorded");
    let first_delivery = trace.deliveries.first().expect("no delivery recorded").at;
    let delay = first_delivery.saturating_duration_since(first_arrival);
    assert!(
        (150..=1_200).contains(&delay.as_millis()),
        "TSBPD delivery delay {delay:?} outside tolerance for 300ms latency"
    );
    for pair in trace.deliveries.windows(2) {
        assert!(
            pair[0].at <= pair[1].at,
            "TSBPD deliveries were not ordered in time: {:?}",
            trace.deliveries
        );
    }
    let receiver = trace.last_stats.and_then(|stats| stats.receiver).unwrap();
    assert!(
        receiver.tsbpd_delay_micros >= 300_000,
        "negotiated receiver TSBPD delay {}us is below configured 300ms",
        receiver.tsbpd_delay_micros
    );
    cell_passed(cell);
}

#[test]
fn extended_tlpktdrop_late_packet_semantics() {
    let _guard = matrix_test_lock();
    let cell = "tlpktdrop-late-packet";
    if !require_tool("srt-live-transmit", cell) {
        return;
    }
    let payload = test_payload_bytes(10_000);
    let chunks: Vec<(Vec<u8>, Duration)> = payload
        .chunks(1_000)
        .map(|chunk| (chunk.to_vec(), Duration::from_millis(40)))
        .collect();
    let (socket, _port) = listener_socket();
    let listener_addr = socket.local_addr().unwrap();
    let proxy = spawn_proxy(listener_addr, forward_dropping_one_sequence_forever);
    let caller = spawn_libsrt_live_caller(
        proxy.addr.port(),
        Some("latency=120&peerlatency=120"),
        4,
        chunks,
    );
    let start = Instant::now();
    let mut conn = SrtConnection::new_listener(ConnectionOptions {
        socket_id: 0x2000_0701,
        syn_cookie: Some(51),
        congestion_control: "live".to_string(),
        tsbpd_delay: 120,
        ..Default::default()
    });
    let mut trace = Trace::default();
    let start_snapshot = Instant::now();
    drive_connection(
        &mut conn,
        &socket,
        false,
        start,
        Duration::from_secs(4),
        &mut trace,
        |_conn, trace, _, _| {
            let received = flatten_payloads(&trace.received);
            let stats = trace.last_stats.and_then(|stats| stats.receiver);
            received.len() + 1_000 >= payload.len()
                && stats.is_some_and(|stats| stats.total_dropped > 0)
                || start_snapshot.elapsed() > Duration::from_secs(3)
        },
    );
    let _ = caller.stop();
    drop(proxy);
    assert!(
        trace.connected,
        "listener did not connect: {:?}",
        trace.events
    );
    let received = flatten_payloads(&trace.received);
    let mut expected = payload[..1_000].to_vec();
    expected.extend_from_slice(&payload[2_000..]);
    assert_eq!(
        received, expected,
        "TLPKTDROP did not skip exactly the unrecoverable sequence"
    );
    let seqs: Vec<u32> = trace
        .deliveries
        .iter()
        .map(|delivery| delivery.sequence_number)
        .collect();
    assert!(
        seqs.windows(2)
            .all(|pair| pair[1] == pair[0].wrapping_add(1) & 0x7fff_ffff
                || pair[1] == pair[0].wrapping_add(2) & 0x7fff_ffff),
        "delivery sequence order invalid across dropped gap: {seqs:?}"
    );
    assert!(
        seqs.windows(2)
            .any(|pair| pair[1] == pair[0].wrapping_add(2) & 0x7fff_ffff),
        "expected a visible dropped sequence gap, got {seqs:?}"
    );
    let receiver = trace.last_stats.and_then(|stats| stats.receiver).unwrap();
    assert!(
        receiver.total_dropped >= 1,
        "receiver TLPKTDROP counter did not advance: {receiver:?}"
    );
    assert!(
        receiver.total_lost >= 1,
        "receiver loss counter did not advance"
    );
    cell_passed(cell);
}

#[test]
fn extended_loss_reorder_retransmit_semantics() {
    let _guard = matrix_test_lock();
    let cell = "loss-reorder-retransmit";
    if !require_tool("srt-live-transmit", cell) {
        return;
    }
    let payload = test_payload_bytes(24_000);
    let chunks: Vec<(Vec<u8>, Duration)> = payload
        .chunks(1_000)
        .map(|chunk| (chunk.to_vec(), Duration::from_millis(2)))
        .collect();
    let (socket, _port) = listener_socket();
    let listener_addr = socket.local_addr().unwrap();
    let proxy = spawn_proxy(listener_addr, {
        let mut held: Option<Vec<u8>> = None;
        move |datagram: &[u8], observation: &mut ProxyObservation| {
            if datagram.len() < 16 || datagram[0] & 0x80 != 0 {
                return vec![datagram.to_vec()];
            }
            observation.data_index += 1;
            let index = observation.data_index;
            if index.is_multiple_of(12) {
                observation.dropped += 1;
                return Vec::new();
            }
            if index == 4 {
                held = Some(datagram.to_vec());
                return Vec::new();
            }
            if index == 5 {
                let current = datagram.to_vec();
                let prior = held.take().unwrap_or_default();
                return if prior.is_empty() {
                    vec![current]
                } else {
                    vec![current, prior]
                };
            }
            vec![datagram.to_vec()]
        }
    });
    let caller = spawn_libsrt_live_caller(
        proxy.addr.port(),
        Some("latency=500&peerlatency=500"),
        6,
        chunks,
    );
    let start = Instant::now();
    let mut conn = SrtConnection::new_listener(ConnectionOptions {
        socket_id: 0x2000_0801,
        syn_cookie: Some(61),
        congestion_control: "live".to_string(),
        tsbpd_delay: 500,
        ..Default::default()
    });
    let mut trace = Trace::default();
    drive_connection(
        &mut conn,
        &socket,
        false,
        start,
        Duration::from_secs(8),
        &mut trace,
        |_conn, trace, _, _| flatten_payloads(&trace.received).len() >= payload.len(),
    );
    let _ = caller.stop();
    let observation = proxy.observation.lock().unwrap().clone_or_default();
    drop(proxy);
    assert!(trace.connected, "{:?}", trace.events);
    assert_eq!(
        flatten_payloads(&trace.received),
        payload,
        "loss/reorder path did not recover payload byte-exact in order"
    );
    assert!(observation.dropped > 0, "proxy did not drop any DATA");
    assert!(
        observation
            .data_from_caller
            .iter()
            .any(|data| data.retransmitted),
        "libsrt never retransmitted a dropped packet"
    );
    let mut unique_seqs = std::collections::HashSet::new();
    for data in &observation.data_from_caller {
        unique_seqs.insert(data.sequence_number);
    }
    assert!(
        observation.data_from_caller.len() > unique_seqs.len() || observation.dropped > 0,
        "expected retransmission activity"
    );
    assert!(
        trace
            .deliveries
            .windows(2)
            .all(|pair| pair[1].sequence_number
                == pair[0].sequence_number.wrapping_add(1) & 0x7fff_ffff),
        "deliveries were not strictly sequence-ordered"
    );
    let receiver = trace.last_stats.and_then(|stats| stats.receiver).unwrap();
    assert!(receiver.total_lost > 0, "receiver did not record loss");
    assert!(
        receiver.total_retransmitted > 0,
        "receiver did not accept any retransmission: {receiver:?}"
    );
    assert!(receiver.total_naks_sent > 0, "receiver never sent NAK");
    let ack_sequences: Vec<u32> = trace
        .rust_controls
        .iter()
        .filter(|(control, _)| control.control_type == ControlType::Ack)
        .filter_map(|(control, _)| control.ack_sequence)
        .collect();
    assert!(
        !ack_sequences.is_empty(),
        "loss/reorder cell observed no Rust ACK packets"
    );
    let first_ack = ack_sequences[0];
    let last_ack = *ack_sequences
        .last()
        .expect("ACK sequence list is non-empty");
    let ack_progress = last_ack.wrapping_sub(first_ack) & 0x7fff_ffff;
    assert!(
        ack_progress > 0 && ack_progress < 0x4000_0000,
        "ACK sequence did not progress past its first value: {ack_sequences:?}"
    );
    cell_passed(cell);
}

#[test]
fn extended_timestamp_wrap_semantics() {
    let _guard = matrix_test_lock();
    let cell = "timestamp-wrap";
    if !require_tool("srt-live-transmit", cell) {
        return;
    }
    let payload = test_payload_bytes(10_000);
    let chunks: Vec<(Vec<u8>, Duration)> = payload
        .chunks(1_000)
        .map(|chunk| (chunk.to_vec(), Duration::from_millis(10)))
        .collect();
    let (socket, _port) = listener_socket();
    let listener_addr = socket.local_addr().unwrap();
    let proxy = spawn_proxy(listener_addr, forward_rewriting_timestamps);
    let caller = spawn_libsrt_live_caller(
        proxy.addr.port(),
        Some("latency=500&peerlatency=500"),
        4,
        chunks,
    );
    let start = Instant::now();
    let mut conn = SrtConnection::new_listener(ConnectionOptions {
        socket_id: 0x2000_0901,
        syn_cookie: Some(71),
        congestion_control: "live".to_string(),
        tsbpd_delay: 500,
        ..Default::default()
    });
    let mut trace = Trace::default();
    drive_connection(
        &mut conn,
        &socket,
        false,
        start,
        Duration::from_secs(6),
        &mut trace,
        |_conn, trace, _, _| flatten_payloads(&trace.received).len() >= payload.len(),
    );
    let _ = caller.stop();
    drop(proxy);
    assert!(trace.connected, "{:?}", trace.events);
    assert_eq!(
        flatten_payloads(&trace.received),
        payload,
        "payload not delivered in order across 32-bit timestamp wrap"
    );
    let wire_timestamps: Vec<u32> = trace
        .peer_data
        .iter()
        .map(|(data, _)| data.timestamp)
        .collect();
    assert!(
        wire_timestamps.windows(2).any(|pair| pair[1] < pair[0]),
        "proxy did not produce a timestamp wrap: {wire_timestamps:?}"
    );
    assert!(
        trace
            .deliveries
            .windows(2)
            .all(|pair| pair[1].sequence_number
                == pair[0].sequence_number.wrapping_add(1) & 0x7fff_ffff),
        "deliveries out of order across wrap"
    );
    let receiver = trace.last_stats.and_then(|stats| stats.receiver).unwrap();
    assert_eq!(receiver.total_dropped, 0, "wrap caused receiver drops");
    assert_eq!(receiver.total_lost, 0, "wrap caused receiver loss");
    cell_passed(cell);
}

fn fixture_link_flags(package: Option<&std::ffi::OsStr>) -> Vec<Vec<String>> {
    let Some(package) = package else {
        return ["-lsrt", "-lsrt-gnutls", "-lsrt-openssl"]
            .map(|flag| vec![flag.to_owned()])
            .into();
    };
    let output = Command::new("pkg-config")
        .args(["--cflags", "--libs"])
        .arg(package)
        .output()
        .expect("explicit interop SDK requires pkg-config");
    assert!(
        output.status.success(),
        "pkg-config could not resolve interop SDK {package:?}: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    let flags = String::from_utf8(output.stdout).expect("interop SDK flags are not UTF-8");
    vec![flags.split_ascii_whitespace().map(str::to_owned).collect()]
}

fn compile_libsrt_fixture(name: &str) -> Option<std::path::PathBuf> {
    static COMPILED: OnceLock<Mutex<HashMap<String, std::path::PathBuf>>> = OnceLock::new();
    let compiled = COMPILED.get_or_init(Mutex::default);
    if let Some(path) = compiled
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .get(name)
    {
        return Some(path.clone());
    }
    let source =
        std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join(format!("tests/fixtures/{name}.c"));
    let dir = std::path::Path::new(env!("CARGO_TARGET_TMPDIR")).join("libsrt-matrix-fixtures");
    std::fs::create_dir_all(&dir).expect("create fixture dir");
    // Concurrent runs can select different SDKs in the same Cargo target dir.
    let output = dir.join(format!("{name}.{}", std::process::id()));
    let staging = output.with_extension(format!("{}.tmp", std::process::id()));
    let package = std::env::var_os("SRT_INTEROP_PKG_CONFIG");
    let mut diagnostics = Vec::new();
    for flags in fixture_link_flags(package.as_deref()) {
        let result = Command::new("cc")
            .args(["-std=c11", "-Wall", "-Wextra", "-Werror"])
            .arg(&source)
            .arg("-o")
            .arg(&staging)
            .args(&flags)
            .output();
        match result {
            Ok(result) if result.status.success() => {
                std::fs::rename(&staging, &output).expect("install fixture");
                compiled
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner)
                    .insert(name.to_owned(), output.clone());
                return Some(output);
            }
            Ok(result) => diagnostics.push(format!(
                "{flags:?}: {}",
                String::from_utf8_lossy(&result.stderr).trim()
            )),
            Err(error) => diagnostics.push(format!("{flags:?}: {error}")),
        }
    }
    let _ = std::fs::remove_file(&staging);
    let message = format!(
        "C compiler and libsrt development library are required ({})",
        diagnostics.join("; ")
    );
    if package.is_some()
        || std::env::var_os("SRT_REQUIRE_BONDING").is_some()
        || std::env::var_os("SRT_REQUIRE_INTEROP").is_some()
    {
        panic!("{message}");
    }
    eprintln!("skipping fixture {name}: {message}");
    None
}

fn run_group_fixture(
    fixture: &str,
    payload: &[u8],
    expected_mode: srt_proto::group::GroupMode,
) -> Option<(String, usize, usize, usize, bool, bool, bool)> {
    let caller = compile_libsrt_fixture(fixture)?;
    let socket = UdpSocket::bind(("127.0.0.1", 0)).expect("bind group listener");
    let port = socket.local_addr().unwrap().port();
    socket
        .set_read_timeout(Some(Duration::from_millis(20)))
        .unwrap();
    let mut child = Command::new(&caller)
        .args(["127.0.0.1", &port.to_string()])
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn group fixture");
    let start = Instant::now();
    let mut table = PeerTable::new();
    let mut options = AdmissionOptions::basic(0x2000_0a01, 120, true);
    options.bonded_inputs = BondedInputPolicy::Accept;
    let telemetry = IngressTelemetry::new();
    let mut outbound = Vec::new();
    let mut events = Vec::new();
    let mut received = Vec::new();
    let mut group_mode = None;
    let mut legs = 0;
    let mut active_legs = 0;
    let mut standby_legs = 0;
    let mut saw_split_backup = false;
    let mut saw_dual_active_broadcast = false;
    let mut group_extension_type = None;
    let mut buffer = [0_u8; 2048];
    while start.elapsed() < Duration::from_secs(15) {
        if child.try_wait().expect("poll group fixture").is_some() {
            break;
        }
        let now = Timestamp::from_micros(start.elapsed().as_micros() as u64);
        if let Ok((size, peer)) = socket.recv_from(&mut buffer) {
            table.admit_with_connection_hook(
                peer,
                &buffer[..size],
                now,
                &options,
                0,
                1,
                &telemetry,
                |request, connection| {
                    if let Some(group) = request.handshake.get_group_extension() {
                        if group_extension_type.is_none() {
                            group_extension_type = Some(group.group_type);
                        }
                        connection
                            .set_group_extension(group)
                            .expect("echo libsrt GROUP metadata");
                    }
                    AdmissionResolution::Accept
                },
            );
        }
        let now = Timestamp::from_micros(start.elapsed().as_micros() as u64);
        table.poll_outbound(now, &mut outbound);
        for (peer, packet) in outbound.drain(..) {
            socket.send_to(&packet, peer).expect("send group output");
        }
        table.poll_events(&mut events);
        for event in events.drain(..) {
            if let ConnectionEvent::DataReceived { payload: data, .. } = event.event {
                for chunk in data.chunks() {
                    received.extend_from_slice(chunk);
                }
            }
        }
        if let Some(stats) = table.bonded_stats().first() {
            group_mode = Some(stats.connection.mode);
            let current_legs = stats.connection.legs.len();
            let current_active = stats.connection.aggregate.active_legs;
            let current_standby = stats.connection.aggregate.standby_legs;
            legs = legs.max(current_legs);
            active_legs = active_legs.max(current_active);
            standby_legs = standby_legs.max(current_standby);
            // Member states move to Unstable/Broken while the fixture tears
            // down; assert the topology observed while both legs were live,
            // not the final post-close snapshot.
            saw_split_backup |= current_legs == 2 && current_active == 1 && current_standby == 1;
            saw_dual_active_broadcast |=
                current_legs == 2 && current_active == 2 && current_standby == 0;
        }
    }
    // The fixture drains its sender buffer and exits cleanly after the last
    // payload; keep servicing its socket until it exits rather than killing
    // it the instant our payload assertion becomes observable.
    let output = stop_child(child);
    if output.status.code() == Some(77) && std::env::var_os("SRT_REQUIRE_BONDING").is_none() {
        eprintln!(
            "skipping group fixture {fixture}: {}",
            String::from_utf8_lossy(&output.stderr).trim()
        );
        return None;
    }
    assert!(
        output.status.success(),
        "group fixture {fixture} failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert_eq!(
        received, payload,
        "group fixture {fixture} payload mismatch"
    );
    assert_eq!(
        group_mode,
        Some(expected_mode),
        "group mode mismatch for {fixture}"
    );
    let ext_type = group_extension_type.expect("group extension missing from handshake");
    let expected_wire_type = match expected_mode {
        srt_proto::group::GroupMode::Broadcast => 1,
        srt_proto::group::GroupMode::Backup => 2,
    };
    assert_eq!(
        ext_type.to_u8(),
        expected_wire_type,
        "wire GROUP type did not match {expected_mode:?}"
    );
    Some((
        String::from_utf8_lossy(&output.stderr).into_owned(),
        legs,
        active_legs,
        standby_legs,
        saw_split_backup,
        saw_dual_active_broadcast,
        !received.is_empty(),
    ))
}

#[test]
fn extended_broadcast_group_semantics() {
    let _guard = matrix_test_lock();
    let cell = "broadcast-group";
    let Some((
        _stderr,
        legs,
        active_legs,
        standby_legs,
        _saw_split_backup,
        saw_dual_active_broadcast,
        delivered,
    )) = run_group_fixture(
        "libsrt_bonded_caller",
        b"libsrt-bonded-group-payload",
        srt_proto::group::GroupMode::Broadcast,
    )
    else {
        cell_skipped(cell, "fixture-or-bonding-unavailable");
        return;
    };
    assert_eq!(legs, 2, "broadcast group did not establish two legs");
    assert_eq!(
        active_legs, 2,
        "broadcast group lost an active leg (standby peak: {standby_legs})"
    );
    assert!(
        saw_dual_active_broadcast,
        "broadcast group never observed both legs active together"
    );
    assert!(delivered, "broadcast group delivered no logical payload");
    cell_passed(cell);
}

#[test]
fn extended_backup_group_semantics() {
    let _guard = matrix_test_lock();
    let cell = "backup-group";
    let Some((
        stderr,
        legs,
        active_legs,
        standby_legs,
        saw_split_backup,
        _saw_dual_active_broadcast,
        delivered,
    )) = run_group_fixture(
        "libsrt_backup_caller",
        b"libsrt-backup-group-payload",
        srt_proto::group::GroupMode::Backup,
    )
    else {
        cell_skipped(cell, "fixture-or-bonding-unavailable");
        return;
    };
    assert_eq!(legs, 2, "backup group did not establish two legs");
    assert_eq!(
        active_legs, 1,
        "backup group must have exactly one active leg"
    );
    assert_eq!(standby_legs, 1, "backup group must keep one standby leg");
    assert!(
        saw_split_backup,
        "backup group never observed one active and one standby leg together"
    );
    assert!(
        delivered,
        "backup group delivered no logical payload: {stderr}"
    );
    cell_passed(cell);
}

#[cfg(target_os = "linux")]
struct BackupListener {
    child: Option<Child>,
    reader: Option<std::thread::JoinHandle<Vec<u8>>>,
}

#[cfg(target_os = "linux")]
impl BackupListener {
    fn finish(&mut self) -> (Output, Vec<u8>) {
        let output = stop_child(self.child.take().expect("Backup listener child"));
        let received = self
            .reader
            .take()
            .unwrap()
            .join()
            .expect("read Backup listener output");
        (output, received)
    }
}

#[cfg(target_os = "linux")]
impl Drop for BackupListener {
    fn drop(&mut self) {
        if let Some(child) = &mut self.child {
            let _ = child.kill();
            let _ = child.wait();
        }
        if let Some(reader) = self.reader.take() {
            let _ = reader.join();
        }
    }
}

#[cfg(target_os = "linux")]
fn spawn_backup_listener(cell: &str) -> Option<(BackupListener, u16)> {
    use std::io::{BufRead, BufReader, Read};

    let Some(listener) = compile_libsrt_fixture("libsrt_bonded_listener") else {
        cell_skipped(cell, "fixture-or-bonding-unavailable");
        return None;
    };
    let mut child = Command::new(listener)
        .args(["0", "backup-replay"])
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn Backup listener");
    let mut stdout = BufReader::new(child.stdout.take().expect("piped listener stdout"));
    let (ready_tx, ready_rx) = std::sync::mpsc::channel();
    let reader = std::thread::spawn(move || {
        let mut line = String::new();
        stdout
            .read_line(&mut line)
            .expect("read Backup listener port");
        let _ = ready_tx.send(line);
        let mut received = Vec::new();
        stdout
            .read_to_end(&mut received)
            .expect("collect Backup payloads");
        received
    });
    let mut listener = BackupListener {
        child: Some(child),
        reader: Some(reader),
    };
    let line = ready_rx
        .recv_timeout(Duration::from_secs(5))
        .unwrap_or_default();
    let Some(port) = line
        .trim()
        .strip_prefix("listening ")
        .and_then(|p| p.parse::<u16>().ok().filter(|&port| port != 0))
    else {
        let (output, _) = listener.finish();
        if output.status.code() == Some(77) && std::env::var_os("SRT_REQUIRE_BONDING").is_none() {
            cell_skipped(cell, "bonding-unavailable");
            return None;
        }
        panic!(
            "Backup listener did not announce a port: {}",
            String::from_utf8_lossy(&output.stderr)
        );
    };
    Some((listener, port))
}

#[cfg(target_os = "linux")]
#[test]
fn extended_backup_group_idle_replay() {
    run_backup_group_idle_replay("backup-group-idle-replay", true);
}

#[cfg(target_os = "linux")]
#[test]
fn extended_backup_group_forward_outage() {
    run_backup_group_idle_replay("backup-group-forward-outage", false);
}

#[cfg(target_os = "linux")]
fn run_backup_group_idle_replay(cell: &str, cut_reverse_path: bool) {
    use srt_proto::{GroupMemberState, handshake::GroupType};
    use srt_transport::advanced::driver::OutputDrainBudget;
    use srt_transport::advanced::group::{GroupCallerLeg, GroupConn, GroupDriveReport};
    use srt_transport::{CallerConfig, GroupConfig, RuntimeFlavor};

    let _guard = matrix_test_lock();
    let Some((mut listener, port)) = spawn_backup_listener(cell) else {
        return;
    };
    let remote = SocketAddr::from(([127, 0, 0, 1], port));
    let cut_leg = Arc::new(AtomicU64::new(0));
    let proxies = [1, 2].map(|id| {
        let cut_leg = Arc::clone(&cut_leg);
        spawn_proxy_with_outage(
            remote,
            |datagram, _| vec![datagram.to_vec()],
            move || cut_leg.load(Ordering::Relaxed) == id,
            Some(cut_reverse_path),
        )
    });
    let legs = [1, 2].map(|id| {
        let caller = CallerConfig::builder(proxies[id as usize - 1].addr)
            .latency(Duration::from_millis(800))
            .expect("configure Backup receiver latency")
            .build()
            .expect("configure Backup leg");
        GroupCallerLeg::new(id, id as u16, caller)
    });
    let mut group = GroupConn::caller(
        GroupConfig::new(0x1234, GroupType::Backup),
        legs,
        RuntimeFlavor::Mio,
        Timestamp::default(),
    )
    .expect("build Backup caller");

    let start = Instant::now();
    let mut report = GroupDriveReport::default();
    let mut old_id = None;
    let mut takeover_acks = None;
    let mut acks_at_cut = 0;
    const PREFIX: &[u8] = b"acknowledged-prefix";
    while start.elapsed() < Duration::from_secs(8) {
        if listener
            .child
            .as_mut()
            .unwrap()
            .try_wait()
            .expect("poll Backup listener")
            .is_some()
        {
            break;
        }
        let now = Timestamp::from_micros(start.elapsed().as_micros() as u64);
        group
            .drive(now, OutputDrainBudget::default(), &mut report)
            .expect("drive Backup caller");
        let stats = group.stats();
        if let Some(old_id) = old_id {
            let old = stats
                .legs
                .iter()
                .find(|leg| leg.member_id == old_id)
                .unwrap();
            let new = stats
                .legs
                .iter()
                .find(|leg| leg.member_id != old_id)
                .unwrap();
            let sender = old.connection.sender.as_ref().expect("old sender stats");
            if stats.aggregate.logical_payloads_sent == 1
                && sender.total_bytes_acked >= PREFIX.len() as u64
                && sender.total_dropped == 0
                && sender.packets_in_buffer == 0
            {
                // Only the acknowledged prefix has crossed the old leg. Cut
                // it before submitting a different, now-outstanding message.
                acks_at_cut = sender.total_acks_received;
                cut_leg.store(u64::from(old_id), Ordering::Relaxed);
                assert_eq!(group.send(b"outstanding-tail", now).expect("send tail"), 1);
            }
            // No application writes after the tail: drive alone must replay it.
            if old.state == GroupMemberState::Unstable && new.state == GroupMemberState::Active {
                takeover_acks.get_or_insert(sender.total_acks_received);
            }
        } else if stats.aggregate.active_legs == 1 && stats.aggregate.standby_legs == 1 {
            old_id = stats
                .legs
                .iter()
                .find(|leg| leg.state == GroupMemberState::Active)
                .map(|leg| leg.member_id);
            assert_eq!(group.send(PREFIX, now).expect("send prefix"), 1);
        }
        std::thread::sleep(Duration::from_millis(2));
    }
    let (output, received) = listener.finish();
    let [first, second] = proxies
        .each_ref()
        .map(|proxy| proxy.observation.lock().unwrap());
    let stats = group.stats();
    let diagnostics = format!(
        "peer: {}; received: {:?}; old leg: {old_id:?}; ACKs at takeover: {takeover_acks:?}; \
         wire DATA: {:?} / {:?}; dropped caller datagrams: {} / {}; stats: {:?}",
        String::from_utf8_lossy(&output.stderr),
        String::from_utf8_lossy(&received),
        first.data_from_caller,
        second.data_from_caller,
        first.dropped,
        second.dropped,
        stats.aggregate,
    );
    assert!(output.status.success(), "{diagnostics}");
    assert_eq!(
        received, b"acknowledged-prefix\noutstanding-tail\n",
        "{diagnostics}"
    );
    assert_eq!(stats.aggregate.logical_payloads_sent, 2, "{diagnostics}");
    let takeover_acks = takeover_acks.expect(&diagnostics);
    assert!(
        cut_reverse_path || takeover_acks > acks_at_cut,
        "old leg must receive reverse ACK traffic before takeover: {diagnostics}"
    );
    assert_backup_replay_on_wire([&first, &second], old_id, &diagnostics);
    cell_passed(cell);
}

#[cfg(target_os = "linux")]
fn assert_backup_replay_on_wire(
    [first, second]: [&ProxyObservation; 2],
    old_id: Option<u32>,
    diagnostics: &str,
) {
    let (old, new) = if old_id == Some(1) {
        (first, second)
    } else {
        (second, first)
    };
    let prefix = old.data_from_caller.first().expect(diagnostics);
    let tail = old.target_drop_sequence.expect(diagnostics);
    assert_eq!(
        tail,
        prefix.sequence_number.wrapping_add(1) & 0x7fff_ffff,
        "{diagnostics}"
    );
    assert!(!new.data_from_caller.is_empty(), "{diagnostics}");
    assert!(
        new.data_from_caller
            .iter()
            .all(|packet| packet.sequence_number == tail),
        "new leg must carry only the original outstanding sequence: {diagnostics}"
    );
}

#[test]
fn extended_message_and_stream_semantics() {
    let _guard = matrix_test_lock();
    let cell = "message-and-stream";
    // Real libsrt message-API fixture: sends 3 distinct messages and expects
    // one reassembled 2500-byte message from Rust.
    let Some(caller) = compile_libsrt_fixture("libsrt_message_caller") else {
        cell_skipped(cell, "missing-libsrt-message-fixture");
        return;
    };
    let (socket, port) = listener_socket();
    let child = Command::new(caller)
        .arg(port.to_string())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn message fixture");
    let start = Instant::now();
    let mut conn = SrtConnection::new_listener(ConnectionOptions {
        socket_id: 0x2000_0b01,
        syn_cookie: Some(81),
        congestion_control: "live".to_string(),
        tsbpd_delay: 120,
        ..Default::default()
    });
    let mut trace = Trace::default();
    let reply: Vec<u8> = (0..2_500).map(|i| (i % 251) as u8).collect();
    let mut replied = false;
    drive_connection(
        &mut conn,
        &socket,
        false,
        start,
        Duration::from_secs(8),
        &mut trace,
        |conn, trace, now, _| {
            if trace.deliveries.len() >= 3 && !replied {
                replied = true;
                conn.send_message(&reply, now)
                    .expect("send fragmented Rust message");
            }
            trace.disconnected.is_some() && replied
        },
    );
    let output =
        wait_for_child_with_timeout(child, "libsrt_message_caller", Duration::from_secs(8));
    assert!(trace.connected, "{:?}", trace.events);
    let expected = [b"alpha".as_slice(), b"bravo", b"charlie-msg"];
    assert_eq!(
        trace.received.len(),
        3,
        "message boundaries were not preserved: {:?}",
        trace
            .received
            .iter()
            .map(|payload| payload.len())
            .collect::<Vec<_>>()
    );
    for (index, expected_payload) in expected.iter().enumerate() {
        assert_eq!(
            flatten_payloads(std::slice::from_ref(&trace.received[index])),
            *expected_payload,
            "message {index} payload mismatch"
        );
        assert_eq!(
            trace.deliveries[index].packet_count, 1,
            "message {index} was unexpectedly fragmented"
        );
    }
    assert!(
        trace
            .deliveries
            .windows(2)
            .all(|pair| pair[1].message_number == pair[0].message_number.wrapping_add(1)),
        "message numbers did not advance per message: {:?}",
        trace.deliveries
    );
    assert_eq!(
        output.status.code(),
        Some(0),
        "libsrt message caller rejected reassembled Rust message: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert_eq!(output.stdout, b"message-ok");
    // Wire DATA positions for the three single-packet libsrt messages are
    // Single; the two Rust fragments of the 2500-byte message carry First
    // and Last positions (or more fragments if max payload shrinks).
    assert!(
        trace
            .peer_data
            .iter()
            .all(|(data, _)| data.position == PacketPosition::Single),
        "libsrt message API did not mark small messages single-packet"
    );
    assert!(
        trace
            .rust_data
            .iter()
            .any(|(data, _)| data.position == PacketPosition::First),
        "Rust fragmented message did not start with a First packet: {:?}",
        trace.rust_data
    );
    assert!(
        trace
            .rust_data
            .iter()
            .any(|(data, _)| data.position == PacketPosition::Last),
        "Rust fragmented message did not end with a Last packet: {:?}",
        trace.rust_data
    );
    cell_passed(cell);
}

#[test]
fn extended_rendezvous_handler_is_fail_closed() {
    let cell = "rendezvous-unsupported-fail-closed";
    // Documented srt-rs implementation scope: rendezvous (WAVEAHAND) is not
    // implemented. A listener must not mistake it for a caller INDUCTION.
    let mut listener = SrtConnection::new_listener(ConnectionOptions {
        socket_id: 0x2000_0c01,
        syn_cookie: Some(91),
        congestion_control: "live".to_string(),
        ..Default::default()
    });
    let mut waveahand = HandshakePacket::new_induction_request(0x2000_0c02);
    waveahand.handshake_type = HandshakeType::Waveahand;
    let control = waveahand.encode(0, 0);
    let mut datagram = Vec::new();
    SrtPacket::Control(control)
        .encode(&mut datagram)
        .expect("encode WAVEAHAND");
    listener
        .feed_recv_buf(&datagram, Timestamp::from_micros(1_000))
        .expect("listener ignores unsupported handshake type");
    assert_ne!(
        listener.state(),
        ConnectionState::Connected,
        "listener must not accept rendezvous WAVEAHAND"
    );
    assert_eq!(
        listener
            .poll_output()
            .expect("poll output for rendezvous packet"),
        None,
        "listener must not answer rendezvous WAVEAHAND"
    );
    cell_passed(cell);
}

// helper extension used only by test proxy observation extraction
trait CloneOrDefault {
    fn clone_or_default(&self) -> ProxyObservation;
}
impl CloneOrDefault for ProxyObservation {
    fn clone_or_default(&self) -> ProxyObservation {
        ProxyObservation {
            data_from_caller: self.data_from_caller.clone(),
            dropped: self.dropped,
            target_drop_sequence: self.target_drop_sequence,
            data_index: self.data_index,
        }
    }
}
