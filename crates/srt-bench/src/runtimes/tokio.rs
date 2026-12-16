//! tokio adapter: task-per-connection via `tokio::task::spawn_local` on a
//! `current_thread` runtime + `LocalSet` (Conn's native timers are !Send)
//! for `Ingress::PerPort`. Native `tokio::time::Sleep` timers live inside
//! `srt_transport`'s Conn.
//!
//! `Ingress::ReuseportMulti(K)` (#4) balances two needs that would
//! otherwise fight tokio's idiom if forced into one shape: bond affinity
//! needs a *deterministic* owner -- a stable, addressable unit of
//! execution a handoff channel can target -- but tokio's normal
//! multi-threaded runtime freely migrates tasks between worker threads,
//! so "the task that promoted this connection" isn't a stable identity.
//! The fix is the same one mio already uses: K independent OS threads,
//! each running its own `current_thread` runtime (a standard, supported
//! tokio pattern -- thread-per-core servers do exactly this), gives
//! `worker_index` real, stable thread identity for the registry/handoff
//! mechanism.
//!
//! *Within* each acceptor thread, though, a connection only ever gets its
//! own `spawn_local` task -- and its own socket -- if it actually has to
//! relocate to a different acceptor's owner thread for bond affinity. The
//! common case (unbonded, or bonded but already on its owner) is serviced
//! straight off the shared listener socket, dispatched by peer address,
//! same as `SharedPool`. This isn't optional style: promoting *every*
//! connection to its own `bind_reuseport`+`connect` socket, even ones that
//! never move, was measured to cost 5-6x listener CPU-sys time and
//! nonzero retransmits at 150 connections, because every new socket
//! joining the reuseport group can reroute some other still-pending
//! flow's next datagram to a different acceptor mid-handshake. See
//! `run_acceptor`'s doc for the full explanation -- it's the identical
//! fix and identical reasoning as mio's `run_pool_acceptor`.

use crate::{Aggregate, BenchConfig, BondMode, ConnStats};
use srt_proto::{ConnectionEvent, ConnectionOptions, SrtConnection};
use srt_transport::advanced::driver::RecvBudget;
use srt_transport::advanced::handoff::{Handoff, WorkerMessage};
use srt_transport::advanced::native_io::RecvBatch;
use srt_transport::tokio_transport::{self, Conn};
use std::net::SocketAddr;
use std::sync::{Arc, Mutex, mpsc};
use std::time::{Duration, Instant};

/// How long a connected task may go without a datagram from its peer
/// before it's retired as stalled. Mirrors mio's `IDLE_GRACE`.
const IDLE_GRACE: Duration = Duration::from_secs(10);
const TIMER_TICK: Duration = Duration::from_millis(10);

/// Send queued datagrams via the library destined-batch path. Accepted
/// datagrams drain; the configured policy decides whether a `WouldBlock`
/// tail stays for retry.
fn flush_outbound(fd: std::os::fd::RawFd, outbound: &mut crate::scheduling::RetryQueue) {
    if let Err(error) =
        outbound.flush_with(|batch| srt_transport::advanced::native_io::sendmsg_batch(fd, batch))
    {
        eprintln!("tokio flush_outbound: dropping retained datagrams: {error}");
        outbound.discard_all();
    }
}

/// Receive datagrams via the reusable Tokio batch adapter. Bounded so
/// sustained ingress cannot starve timers and sibling tasks.
fn drain_recv(
    sock: &tokio::net::UdpSocket,
    batch: &mut RecvBatch,
    max_rounds: usize,
    stats: &mut crate::scheduling::RecvSchedulingStats,
    mut on_datagram: impl FnMut(SocketAddr, &[u8]),
) {
    match tokio_transport::drain_readable(
        sock,
        batch,
        RecvBudget::for_datagrams(max_rounds, batch.capacity()),
        srt_proto::Timestamp::from_micros(0),
        |addr, data, _| {
            if let Some(peer) = addr {
                on_datagram(peer, data);
            }
        },
    ) {
        Ok(report) => {
            stats.packets = stats.packets.saturating_add(report.datagrams as u64);
            stats.syscalls = stats.syscalls.saturating_add(report.syscalls as u64);
        }
        Err(error) => eprintln!("tokio drain_recv: {error}"),
    }
}

async fn drain_outputs(driver: &mut Conn, now: srt_proto::Timestamp) {
    super::report_drain_error("tokio", driver.drain_outputs(now).await);
}

/// Give one established connection its own connected socket, so the kernel
/// matches its packets by exact 4-tuple and an independent task can drive
/// it instead of the shared per-peer maintenance loop. `None` if the
/// socket could not be created.
fn promote_locally(
    port: u16,
    sock_buf_bytes: usize,
    peer: SocketAddr,
    conn: SrtConnection,
) -> Option<Conn> {
    let std_socket =
        srt_transport::advanced::platform::bind_reuseport(port, sock_buf_bytes).ok()?;
    std_socket.connect(peer).ok()?;
    let sock = tokio::net::UdpSocket::from_std(std_socket).ok()?;
    Some(Conn::new(conn, sock))
}

pub fn run(cfg: BenchConfig) {
    if cfg.mode == crate::Mode::Sender && cfg.egress == crate::Egress::SharedSocket {
        let start = Instant::now();
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .expect("tokio runtime");
        let (stats, cc_peak) = rt.block_on(run_shared_sender(&cfg, start));
        let mut agg = Aggregate::new(cfg);
        agg.cc_peak = cc_peak;
        for stat in stats {
            agg.add(stat);
        }
        agg.print(start);
        if !agg.any_connected {
            std::process::exit(1);
        }
        return;
    }
    if crate::dispatch_ingress(
        &cfg,
        "tokio",
        run_reuseport_multi,
        run_shared_pool,
        run_reuseport_single,
    ) {
        return;
    }
    let start = Instant::now();
    let limiter = std::sync::Arc::new(std::sync::Mutex::new(crate::ConnectLimiter::new(
        cfg.connect_concurrency,
    )));
    let limiter2 = limiter.clone();

    let stats = crate::run_workers(&cfg, move |cfg, mine| {
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .expect("tokio runtime");
        rt.block_on(tokio::task::LocalSet::new().run_until(drive(
            cfg,
            mine,
            start,
            limiter2.clone(),
        )))
    });

    let mut agg = Aggregate::new(cfg);
    for s in stats {
        agg.add(s);
    }
    agg.cc_peak = limiter.lock().unwrap().peak();
    agg.print(start);
    if !agg.any_connected {
        std::process::exit(1);
    }
}

async fn run_shared_sender(cfg: &BenchConfig, start: Instant) -> (Vec<ConnStats>, usize) {
    let socket = tokio::net::UdpSocket::from_std(
        crate::bind_shared_sender_socket(cfg.sock_buf_bytes).expect("bind shared sender socket"),
    )
    .expect("register shared sender socket");
    let indices = (0..cfg.connections).collect::<Vec<_>>();
    let limiter = std::sync::Arc::new(std::sync::Mutex::new(crate::ConnectLimiter::new(
        cfg.connect_concurrency,
    )));
    let mut sender = crate::SharedSender::new(cfg, &indices, start, limiter);
    let mut generated = Vec::new();
    let mut outbound =
        crate::scheduling::RetryQueue::new(cfg.would_block, cfg.outbound_retry_capacity());
    let mut buffer = [0_u8; 65_536];
    let fd = {
        use std::os::fd::AsRawFd;
        socket.as_raw_fd()
    };
    loop {
        sender.tick(cfg, &mut generated);
        outbound.append(&mut generated);
        flush_outbound(fd, &mut outbound);
        if sender.done() && outbound.is_empty() {
            break;
        }
        tokio::select! {
            received = socket.recv_from(&mut buffer) => {
                if let Ok((size, peer)) = received {
                    sender.feed(peer, &buffer[..size]);
                }
            }
            _ = tokio::time::sleep(sender.next_wait()) => {}
        }
    }
    let cc_peak = sender.cc_peak();
    let mut stats = sender.finish();
    if let Some(first) = stats.first_mut() {
        first.outbound_retry.merge(outbound.stats());
    }
    (stats, cc_peak)
}

/// Drive one worker's share of the connections on this thread's runtime.
async fn drive(
    cfg: BenchConfig,
    mine: Vec<usize>,
    start: Instant,
    limiter: std::sync::Arc<std::sync::Mutex<crate::ConnectLimiter>>,
) -> Vec<crate::ConnStats> {
    let mut handles = Vec::with_capacity(mine.len());
    for i in mine {
        let endpoint = cfg.addr_for(i);
        let c2 = cfg.clone();
        let lim = if c2.mode == crate::Mode::Sender {
            Some(limiter.clone())
        } else {
            None
        };
        handles.push(tokio::task::spawn_local(async move {
            match c2.mode {
                crate::Mode::Sender => sender_task(c2, i, endpoint, start, lim).await,
                crate::Mode::Receiver => receiver_task(c2, endpoint.port(), start).await,
            }
        }));
    }

    let mut out = Vec::with_capacity(handles.len());
    for h in handles {
        if let Ok(stats) = h.await {
            out.push(stats);
        }
    }
    out
}

fn drain_sender_packets(driver: &mut Conn, start: Instant, recv_rounds: usize) {
    let now = crate::now_ts(start);
    let _ = driver.recv_nonblocking(
        now,
        RecvBudget::for_datagrams(recv_rounds, RecvBatch::DEFAULT_CAPACITY),
    );
}

fn handle_sender_events(
    cfg: &BenchConfig,
    driver: &mut Conn,
    stats: &mut ConnStats,
    stream_deadline: &mut Option<Instant>,
) {
    while let Some(event) = driver.protocol_mut().poll_event() {
        match event {
            ConnectionEvent::Connected => {
                stats.connected = true;
                if cfg.verbose() {
                    println!("CONNECTED");
                }
                if stream_deadline.is_none() {
                    *stream_deadline =
                        Some(Instant::now() + Duration::from_secs_f64(cfg.duration_secs));
                }
            }
            ConnectionEvent::Disconnected { reason } => {
                eprintln!("[bench-tokio] disconnected: {reason}");
                stats.torn_down |= !crate::is_ordered_close(&reason);
                *stream_deadline = Some(Instant::now());
            }
            ConnectionEvent::Error(message) => {
                eprintln!("[bench-tokio] error: {message}");
            }
            _ => {}
        }
    }
}

/// Offer the application source's pending payload to SRT.
///
/// The source clock, not SRT's pacing, decides how much payload exists;
/// SRT only decides how much of it gets through. Draining "while SRT
/// allows" -- which is what this used to do -- made the workload rate and
/// the pacing ceiling the same quantity.
async fn send_paced_payload(
    driver: &mut Conn,
    payload: &[u8],
    now: srt_proto::Timestamp,
    stats: &mut ConnStats,
    source: &mut crate::source::SourceClock,
) {
    let mut accepted = 0;
    while source.pending() > accepted {
        match driver.send_paced(payload, now).await {
            srt_transport::advanced::driver::PacedSendOutcome::Sent => {
                stats.data_events += 1;
                accepted += 1;
            }
            // S02/S03: `send()` already succeeded by the time either of
            // these is observed, so the protocol has admitted and retained
            // this payload regardless of whether it fully drained. Treating
            // either as a pacing refusal would leave the opportunity
            // pending and resend the same bytes as a brand-new, separately
            // sequenced packet next call -- a real duplicate on the wire,
            // not merely a bench accounting quirk.
            srt_transport::advanced::driver::PacedSendOutcome::Accepted => {
                stats.data_events += 1;
                accepted += 1;
                break;
            }
            srt_transport::advanced::driver::PacedSendOutcome::NotDue => {
                source.refused();
                break;
            }
            srt_transport::advanced::driver::PacedSendOutcome::Rejected(error) => {
                eprintln!("[bench-tokio] send_paced rejected (not a pacing refusal): {error}");
                source.refused();
                break;
            }
            srt_transport::advanced::driver::PacedSendOutcome::DriverError(error) => {
                eprintln!("[bench-tokio] send_paced driver error: {error}");
                stats.data_events += 1;
                accepted += 1;
                break;
            }
        }
    }
    for _ in 0..accepted {
        source.accepted();
    }
}

async fn wait_for_sender(
    driver: &mut Conn,
    connected: bool,
    buffer: &mut [u8; 2048],
    start: Instant,
    source: &crate::source::SourceClock,
) {
    let wait = if connected {
        // Two clocks gate the next send: SRT's pacing and the application
        // source. Whichever is binding is the one worth waiting for.
        let elapsed = start.elapsed();
        let pacing = driver.protocol().time_until_send(crate::now_ts(start));
        Duration::from_micros(source.wait_micros(elapsed, pacing)).min(crate::MAX_WAIT)
    } else {
        crate::MAX_WAIT
    };
    let block_for = wait.saturating_sub(crate::TAIL_SPIN);
    if block_for > Duration::ZERO {
        tokio::select! {
            result = driver.socket().recv(buffer) => {
                if let Ok(size) = result {
                    let now = crate::now_ts(start);
                    let _ = driver.protocol_mut().feed_recv_buf(&buffer[..size], now);
                }
            }
            _ = tokio::time::sleep(block_for) => {}
        }
    }
}

async fn send_sender_payload_if_due(
    driver: &mut Conn,
    payload: &[u8],
    stats: &mut ConnStats,
    stream_deadline: Option<Instant>,
    start: Instant,
    source: &mut crate::source::SourceClock,
) {
    if stats.connected && !crate::shutdown::past(stream_deadline) {
        source.tick(start.elapsed());
        let now = crate::now_ts(start);
        send_paced_payload(driver, payload, now, stats, source).await;
    }
}

fn record_sender_stats(driver: &Conn, stats: &mut ConnStats) {
    if let Some(sender) = driver.protocol().sender_stats() {
        stats.has_stats = true;
        stats.core_total = sender.total_sent;
        stats.secondary_a = sender.total_retransmits;
        stats.secondary_b = sender.packets_in_loss_list as u64;
    }
}

async fn sender_task(
    cfg: BenchConfig,
    index: usize,
    endpoint: std::net::SocketAddr,
    start: Instant,
    limiter: Option<std::sync::Arc<std::sync::Mutex<crate::ConnectLimiter>>>,
) -> ConnStats {
    // Park until a permit is free rather than polling on a timer: with
    // `--connect-concurrency 1` and 1000 connections, all 1000 tasks exist
    // from the start, and a periodic re-check here would cost ~1000 timer
    // wakeups per millisecond of the admission phase.
    let mut permit = crate::HandshakeAdmission::acquire_optional(limiter.as_ref()).await;
    let socket = tokio::net::UdpSocket::from_std(
        crate::bind_configured_socket(SocketAddr::from(([0, 0, 0, 0], 0)), cfg.sock_buf_bytes)
            .expect("bind"),
    )
    .expect("register socket");
    socket.connect(endpoint).await.expect("connect");

    let mut options = ConnectionOptions {
        socket_id: cfg.caller_socket_id_for(index),
        tsbpd_delay: cfg.latency_ms,
        ..Default::default()
    };
    // One resolution point for every runtime: the pacing policy comes
    // from the config, not from a local `bitrate / 8` that would make the
    // workload rate and the pacing ceiling the same number again.
    cfg.apply_protocol_options(&mut options);
    let mut conn = SrtConnection::new_caller(options);
    conn.connect(crate::now_ts(start))
        .expect("connect() should queue INDUCTION");

    let mut driver = Conn::new(conn, socket);
    drain_outputs(&mut driver, crate::now_ts(start)).await;

    let payload = vec![0x42u8; crate::PAYLOAD_SIZE];
    let mut source = cfg.source_clock();
    let mut stats = ConnStats::default();
    let mut stream_deadline: Option<Instant> = None;
    let handshake_started = Instant::now();
    let connect_deadline = handshake_started + crate::CONNECT_TIMEOUT;
    let mut buf = [0u8; 2048];

    loop {
        if !stats.connected && Instant::now() >= connect_deadline {
            eprintln!(
                "[bench-tokio] connect timed out, state={:?}",
                driver.protocol().state()
            );
            break;
        }
        if crate::shutdown::past(stream_deadline) {
            break;
        }

        wait_for_sender(&mut driver, stats.connected, &mut buf, start, &source).await;

        drain_sender_packets(&mut driver, start, cfg.recv_rounds);

        let t = crate::now_ts(start);
        driver.fire_expired(t);
        drain_outputs(&mut driver, t).await;

        let was_connected = stats.connected;
        handle_sender_events(&cfg, &mut driver, &mut stats, &mut stream_deadline);
        if stats.connected && !was_connected {
            crate::HandshakePermit::settle(&mut permit, true);
        }

        // The send helper samples the clock once so pacing cannot turn this
        // loop into an unbounded busy section past the configured window.
        send_sender_payload_if_due(
            &mut driver,
            &payload,
            &mut stats,
            stream_deadline,
            start,
            &mut source,
        )
        .await;
    }

    // Ordered close at the protocol level: tell the peer we are done
    // instead of just vanishing. `disconnect` emits an SRT SHUTDOWN,
    // which on the listener flushes its receive buffer *ignoring TSBPD*
    // and raises `Disconnected { peer shutdown }` -- so pending data is
    // delivered rather than aged out, and the listener learns the stream
    // ended instead of inferring it from five seconds of silence.
    crate::HandshakePermit::settle(&mut permit, stats.connected);
    let t = crate::now_ts(start);
    driver.protocol_mut().disconnect(t);
    drain_outputs(&mut driver, t).await;
    record_sender_stats(&driver, &mut stats);
    stats.source = source.stats();
    stats.has_source = true;
    stats
}

/// One connection's receive step.
///
/// `recv_rounds` bounds the post-wakeup drain for the same reason it
/// bounds the shared `recvmmsg` path: an unbounded `while try_recv()`
/// hands the whole loop to whichever peer is sending fastest, and the
/// connection stops firing protocol timers for as long as that lasts.
/// The cap was previously applied only to the shared-socket path, so the
/// ordinary per-connection loops -- the ones every non-pooled cell uses
/// -- had no bound at all.
async fn receive_receiver_packets(
    driver: &mut Conn,
    peer: &mut Option<SocketAddr>,
    buffer: &mut [u8; 2048],
    start: Instant,
    recv_rounds: usize,
) -> bool {
    if peer.is_none() {
        let received =
            tokio::time::timeout(crate::MAX_WAIT, driver.socket().recv_from(buffer)).await;
        if let Ok(Ok((size, addr))) = received {
            if let Err(error) = driver.socket().connect(addr).await {
                eprintln!("[bench-tokio] connect to peer failed: {error}");
                return false;
            }
            *peer = Some(addr);
            let now = crate::now_ts(start);
            let _ = driver.protocol_mut().feed_recv_buf(&buffer[..size], now);
        }
    } else {
        tokio::select! {
            result = driver.socket().recv(buffer) => {
                if let Ok(size) = result {
                    let now = crate::now_ts(start);
                    let _ = driver.protocol_mut().feed_recv_buf(&buffer[..size], now);
                }
            }
            _ = tokio::time::sleep(crate::MAX_WAIT) => {}
        }
        let now = crate::now_ts(start);
        let _ = driver.recv_nonblocking(
            now,
            RecvBudget::for_datagrams(recv_rounds, RecvBatch::DEFAULT_CAPACITY),
        );
    }
    true
}

fn handle_receiver_event(
    diag: &mut Option<crate::qual_payload::DiagStats>,
    cfg: &BenchConfig,
    stats: &mut ConnStats,
    stream_deadline: &mut Option<Instant>,
    event: ConnectionEvent,
) {
    match event {
        ConnectionEvent::Connected => {
            stats.connected = true;
            if cfg.verbose() {
                println!("CONNECTED");
            }
            if stream_deadline.is_none() {
                *stream_deadline =
                    Some(Instant::now() + Duration::from_secs_f64(cfg.duration_secs));
            }
        }
        ConnectionEvent::DataReceived { payload, .. } => {
            // Canonical path accounting counts every delivered payload event
            // independently of diagnostic payload classification.
            stats.data_events += 1;
            if diag.is_some() {
                let _ = crate::qual_payload::note_received_payload(&payload, diag);
            }
        }
        ConnectionEvent::Disconnected { reason } => {
            eprintln!("[bench-tokio] disconnected: {reason}");
            stats.torn_down |= !crate::is_ordered_close(&reason);
            *stream_deadline = Some(Instant::now());
        }
        ConnectionEvent::Error(message) => {
            eprintln!("[bench-tokio] error: {message}");
        }
        _ => {}
    }
}

fn handle_receiver_events(
    diag: &mut Option<crate::qual_payload::DiagStats>,
    cfg: &BenchConfig,
    driver: &mut Conn,
    stats: &mut ConnStats,
    stream_deadline: &mut Option<Instant>,
) {
    while let Some(event) = driver.protocol_mut().poll_event() {
        handle_receiver_event(diag, cfg, stats, stream_deadline, event);
    }
}

fn record_receiver_stats(driver: &Conn, stats: &mut ConnStats) {
    if let Some(receiver) = driver.protocol().receiver_stats() {
        stats.has_stats = true;
        stats.core_total = receiver.total_received;
        stats.secondary_a = receiver.total_lost;
        stats.secondary_b = receiver.total_duplicates;
        stats.rtt_us = receiver.rtt as u64;
    }
}

async fn receiver_task(cfg: BenchConfig, listen_port: u16, start: Instant) -> ConnStats {
    let socket = tokio::net::UdpSocket::from_std(
        crate::bind_configured_socket(
            SocketAddr::from(([0, 0, 0, 0], listen_port)),
            cfg.sock_buf_bytes,
        )
        .expect("bind"),
    )
    .expect("register socket");

    let mut options = ConnectionOptions {
        socket_id: std::process::id(),
        tsbpd_delay: cfg.latency_ms,
        ..Default::default()
    };
    cfg.apply_protocol_options(&mut options);
    let conn = SrtConnection::new_listener(options);
    let mut driver = Conn::new(conn, socket);

    let mut stats = ConnStats::default();
    let mut stream_deadline: Option<Instant> = None;
    // Same first-contact arming as the compio receiver: spawn-relative
    // deadlines expire idle later listeners under connect_cc=1.
    let mut connect_deadline: Option<Instant> = None;
    let process_backstop = Instant::now() + 3 * crate::CONNECT_TIMEOUT;
    let mut peer: Option<SocketAddr> = None;
    let mut buf = [0u8; 2048];
    let mut diag = cfg
        .diag_expected_ticks
        .map(crate::qual_payload::DiagStats::new);

    loop {
        if !stats.connected
            && let Some(deadline) = connect_deadline
            && Instant::now() >= deadline
        {
            eprintln!(
                "[bench-tokio] connect timed out, state={:?}",
                driver.protocol().state()
            );
            break;
        }
        if Instant::now() >= process_backstop {
            if !stats.connected {
                eprintln!("[bench-tokio] connect timed out (process backstop)");
            }
            break;
        }
        if crate::shutdown::past(stream_deadline) {
            break;
        }
        if peer.is_some() && connect_deadline.is_none() {
            connect_deadline = Some(Instant::now() + crate::CONNECT_TIMEOUT);
        }

        if !receive_receiver_packets(&mut driver, &mut peer, &mut buf, start, cfg.recv_rounds).await
        {
            continue;
        }

        let t = crate::now_ts(start);
        driver.fire_expired(t);
        drain_outputs(&mut driver, t).await;

        handle_receiver_events(
            &mut diag,
            &cfg,
            &mut driver,
            &mut stats,
            &mut stream_deadline,
        );
    }

    crate::qual_payload::finish_diag_stats(&mut diag, &mut stats);
    record_receiver_stats(&driver, &mut stats);
    stats
}

// ---------------------------------------------------------------------------
// #4: ReuseportMulti -- K deterministic acceptor threads, per-connection
// spawn_local tasks for steady state.
// ---------------------------------------------------------------------------

fn run_reuseport_multi(cfg: BenchConfig, k: usize) {
    let worker_count = k.min(cfg.connections);
    let start = Instant::now();
    println!("LISTENING");
    let router: crate::SharedWorkerRouter =
        Arc::new(Mutex::new(srt_lifecycle::WorkerRouter::new(worker_count)));
    // One set of counters for every acceptor thread; see
    // `srt_transport::advanced::telemetry::IngressTelemetry`.
    let telemetry = Arc::new(srt_transport::advanced::telemetry::IngressTelemetry::new());

    // All channels exist before any thread spawns -- see the identical
    // mio bug this avoids: cloning a partially-built `Vec<Sender>` mid-loop
    // hands early threads a truncated view and panics on out-of-bounds
    // indexing the first time a handoff resolves to a later worker.
    let (senders, receivers): (Vec<_>, Vec<_>) = (0..worker_count)
        .map(|_| mpsc::channel::<WorkerMessage>())
        .unzip();
    let handoff_diagnostics = crate::runtimes::new_handoff_diagnostics();

    let mut handles = Vec::with_capacity(worker_count);
    for (worker_index, rx) in receivers.into_iter().enumerate() {
        let cfg = cfg.clone();
        let router = router.clone();
        let telemetry = telemetry.clone();
        let all_senders = senders.clone();
        let handoff_diagnostics = handoff_diagnostics.clone();
        handles.push(
            std::thread::Builder::new()
                .name(format!("srt-acceptor-{worker_index}"))
                .spawn(move || {
                    let rt = tokio::runtime::Builder::new_current_thread()
                        .enable_all()
                        .build()
                        .expect("tokio current_thread runtime");
                    rt.block_on(tokio::task::LocalSet::new().run_until(run_acceptor(
                        cfg,
                        worker_index,
                        start,
                        router,
                        all_senders,
                        rx,
                        telemetry,
                        handoff_diagnostics,
                    )))
                })
                .expect("spawn acceptor"),
        );
    }

    let mut agg = Aggregate::new(cfg.clone());
    for handle in handles {
        for stats in handle.join().expect("acceptor panicked") {
            agg.add(stats);
        }
    }
    eprintln!("{}", telemetry.report("tokio"));
    agg.print(start);
    if !agg.any_connected {
        eprintln!("[bench-tokio] pool receiver admitted no connections");
        std::process::exit(1);
    }
}

/// One acceptor thread's whole life: admits handshakes on its reuseport
/// listener socket, drives every tracked peer to completion, and only
/// ever creates a *second* socket for the rare case where a bonded leg
/// must physically relocate to a different acceptor's owner thread.
///
/// The common case -- unbonded, or bonded but already on its group's
/// owner thread -- is serviced straight off this thread's existing
/// listener socket, dispatched by peer address, never spawning a task or
/// binding anything new: this is the same fix as mio's `run_pool_acceptor`
/// (see its module doc for why -- every *new* socket bound into this
/// port's reuseport group can reroute some other pending flow's next
/// datagram to a different acceptor, measured at 5-6x listener CPU-sys
/// time and non-zero retransmits when every connection got promoted).
/// Only a leg that actually needs to relocate gets `spawn_local`'d as its
/// own task, via a handoff -- tokio's ordinary task-per-connection idiom
/// stays exactly right for that genuinely-independent case, just not for
/// the common one anymore.
struct AcceptorContext<'a> {
    cfg: &'a BenchConfig,
    handoff_diag: &'a crate::runtimes::HandoffDiagnostics,
    worker_index: usize,
    start: Instant,
    admission: &'a srt_transport::advanced::admission::AdmissionOptions,
    router: &'a crate::SharedWorkerRouter,
    senders: &'a [mpsc::Sender<WorkerMessage>],
    telemetry: &'a srt_transport::advanced::telemetry::IngressTelemetry,
    tasks: &'a mut Vec<tokio::task::JoinHandle<ConnStats>>,
}

async fn wait_for_acceptor_input(
    listener: &tokio::net::UdpSocket,
    tick: &mut tokio::time::Interval,
    recv_batch: &mut RecvBatch,
    scheduling: &mut crate::scheduling::RecvSchedulingStats,
    peers: &mut srt_transport::advanced::admission::PeerTable,
    context: &AcceptorContext<'_>,
) {
    tokio::select! {
        _ = listener.readable() => {
            drain_recv(listener, recv_batch, context.cfg.recv_rounds, scheduling, |peer, data| {
                peers.admit_and_forward(
                    peer,
                    data,
                    crate::now_ts(context.start),
                    context.admission,
                    context.worker_index,
                    context.senders,
                    context.telemetry,
                );
            });
        }
        scheduled = tick.tick() => {
            scheduling.record_lateness(tokio::time::Instant::now().saturating_duration_since(scheduled));
        }
    }
}

fn promotion_decision(
    context: &AcceptorContext<'_>,
    peer: SocketAddr,
) -> srt_lifecycle::PromotionDecision {
    crate::decide_promotion_for(
        context.cfg,
        context.router,
        context.worker_index,
        peer,
        None,
    )
}

fn promote_connected_peers(
    context: &mut AcceptorContext<'_>,
    peers: &mut srt_transport::advanced::admission::PeerTable,
    diagnostics: &mut crate::qual_payload::ListenerDiagnostics,
    stream_len: Duration,
) {
    let mut connected = Vec::new();
    peers.drain_events_observed(stream_len, &mut connected, |event| {
        diagnostics.note_event(event.logical_peer, &event.event);
    });
    for connected in connected {
        let peer = connected.representative_peer;
        if peers
            .logical_peer(&connected.logical_peer)
            .and_then(|logical| logical.group_affinity())
            .is_some()
        {
            continue;
        }
        let decision = promotion_decision(context, peer);
        if matches!(decision, srt_lifecycle::PromotionDecision::StayOnListener) {
            continue;
        }
        let Some(srt_transport::advanced::admission::RemovedLogicalPeer::Direct(p)) =
            peers.remove(connected.logical_peer)
        else {
            continue;
        };
        let initial = diagnostics.remove(&connected.logical_peer);
        match decision {
            srt_lifecycle::PromotionDecision::RelocateTo(owner) => relocate_to_owner(
                context.cfg.port,
                context.cfg.sock_buf_bytes,
                peer,
                p.connection,
                owner,
                context.senders,
                context.telemetry,
                initial,
                context.handoff_diag,
            ),
            srt_lifecycle::PromotionDecision::PromoteHere => {
                if let Some(driver) = promote_locally(
                    context.cfg.port,
                    context.cfg.sock_buf_bytes,
                    peer,
                    p.connection,
                ) {
                    let cfg = context.cfg.clone();
                    let start = context.start;
                    context.tasks.push(tokio::task::spawn_local(async move {
                        established_conn_task(driver, cfg, start, initial).await
                    }));
                    context.telemetry.record_local_promotion();
                }
            }
            srt_lifecycle::PromotionDecision::StayOnListener => {}
        }
    }
}

fn drain_acceptor_handoffs(
    context: &mut AcceptorContext<'_>,
    peers: &mut srt_transport::advanced::admission::PeerTable,
    handoffs: &mpsc::Receiver<WorkerMessage>,
    handoff_diagnostics: &crate::runtimes::HandoffDiagnostics,
) {
    while let Ok(message) = handoffs.try_recv() {
        let handoff = match message {
            WorkerMessage::Handoff(handoff) => handoff,
            WorkerMessage::Finished { .. } => continue,
            WorkerMessage::Handshake { peer, data } => {
                peers.admit_and_forward(
                    peer,
                    &data,
                    crate::now_ts(context.start),
                    context.admission,
                    context.worker_index,
                    context.senders,
                    context.telemetry,
                );
                continue;
            }
        };
        let peer = handoff.socket.peer_addr().ok();
        let initial = peer
            .and_then(|peer| crate::runtimes::take_handoff_diagnostics(handoff_diagnostics, peer));
        let socket = match tokio::net::UdpSocket::from_std(handoff.socket) {
            Ok(socket) => socket,
            Err(error) => {
                eprintln!(
                    "[bench-tokio] acceptor {}: handoff register {error}",
                    context.worker_index
                );
                continue;
            }
        };
        let driver = Conn::new(handoff.conn, socket);
        let cfg = context.cfg.clone();
        let start = context.start;
        context.tasks.push(tokio::task::spawn_local(async move {
            established_conn_task(driver, cfg, start, initial).await
        }));
    }
}

#[expect(
    clippy::too_many_arguments,
    reason = "acceptor configuration, router, channels, telemetry and diagnostic handoff map"
)]
async fn run_acceptor(
    cfg: BenchConfig,
    worker_index: usize,
    start: Instant,
    router: crate::SharedWorkerRouter,
    senders: Vec<mpsc::Sender<WorkerMessage>>,
    handoffs: mpsc::Receiver<WorkerMessage>,
    telemetry: Arc<srt_transport::advanced::telemetry::IngressTelemetry>,
    handoff_diagnostics: crate::runtimes::HandoffDiagnostics,
) -> Vec<ConnStats> {
    let std_listener =
        match srt_transport::advanced::platform::bind_reuseport(cfg.port, cfg.sock_buf_bytes) {
            Ok(s) => s,
            Err(e) => {
                eprintln!("[bench-tokio] acceptor {worker_index}: bind {e}");
                return Vec::new();
            }
        };
    let listener = tokio::net::UdpSocket::from_std(std_listener).expect("register listener");
    let listener_fd = {
        use std::os::fd::AsRawFd;
        listener.as_raw_fd()
    };

    let mut peers = srt_transport::advanced::admission::PeerTable::new();
    let admission = cfg.admission_options(std::process::id(), cfg.cookie_routing);
    let mut diagnostics = crate::qual_payload::ListenerDiagnostics::new(cfg.diag_expected_ticks);
    let mut tasks: Vec<tokio::task::JoinHandle<ConnStats>> = Vec::new();
    let connect_deadline = Instant::now() + crate::CONNECT_TIMEOUT;
    let stream_len = Duration::from_secs_f64(cfg.duration_secs);
    let run_deadline = Instant::now() + stream_len + IDLE_GRACE + Duration::from_secs(30);
    let mut tick = tokio::time::interval(TIMER_TICK);
    let mut recv_batch = RecvBatch::new();
    let mut generated = Vec::new();
    let mut outbound =
        crate::scheduling::RetryQueue::new(cfg.would_block, cfg.outbound_retry_capacity());
    let mut scheduling = crate::scheduling::RecvSchedulingStats::default();

    {
        let mut context = AcceptorContext {
            cfg: &cfg,
            handoff_diag: &handoff_diagnostics,
            worker_index,
            start,
            admission: &admission,
            router: &router,
            senders: &senders,
            telemetry: &telemetry,
            tasks: &mut tasks,
        };
        loop {
            let now = Instant::now();
            if now >= run_deadline {
                break;
            }
            // Vacuously true while nothing exists yet, so an acceptor that
            // never admits anything still exits once the connect window
            // closes instead of hanging on an empty guard.
            let all_terminal = peers.all_terminal(now, connect_deadline, IDLE_GRACE);
            if crate::shutdown::requested() || (now >= connect_deadline && all_terminal) {
                break;
            }

            wait_for_acceptor_input(
                &listener,
                &mut tick,
                &mut recv_batch,
                &mut scheduling,
                &mut peers,
                &context,
            )
            .await;

            let t = crate::now_ts(start);
            peers.poll_outbound(t, &mut generated);
            outbound.append(&mut generated);
            flush_outbound(listener_fd, &mut outbound);
            promote_connected_peers(&mut context, &mut peers, &mut diagnostics, stream_len);

            drain_acceptor_handoffs(&mut context, &mut peers, &handoffs, &handoff_diagnostics);
            crate::runtimes::prune_retired_diagnostics(&mut diagnostics, &mut peers);
        }
    }

    let mut stats: Vec<ConnStats> = peers
        .into_iter()
        .map(|(peer, p)| {
            // Free this tuple's (and, if it was the last member, its
            // group's) router bookkeeping now that the connection is
            // fully done -- a no-op if this peer never touched the
            // router (unbonded).
            if let Ok(mut router) = router.lock() {
                router.release(&peer);
            }
            let logical_peer = p.logical_peer_id();
            let mut s = ConnStats {
                connected: p.stream_deadline.is_some(),
                torn_down: p.torn_down,
                data_events: p.data_events,
                ..Default::default()
            };
            if let Some(st) = p.conn.receiver_stats() {
                s.has_stats = true;
                s.core_total = st.total_received;
                s.secondary_a = st.total_lost;
                s.secondary_b = st.total_duplicates;
                s.rtt_us = st.rtt as u64;
            }
            diagnostics.finish_into(&logical_peer, &mut s);
            s
        })
        .collect();
    for task in tasks {
        if let Ok(s) = task.await {
            stats.push(s);
        }
    }
    if let Some(first) = stats.first_mut() {
        first.recv_scheduling.merge(scheduling);
        first.outbound_retry.merge(outbound.stats());
    }
    stats
}

/// Relocate a connection that must move to a different worker: bind a
/// fresh dedicated socket (unavoidable here -- this is the one case that
/// genuinely needs to move to a different thread's event loop), connect
/// it to the peer, and ship it once over the owner's channel.
#[expect(
    clippy::too_many_arguments,
    reason = "relocation socket, connection, destination, telemetry and diagnostic handoff state"
)]
fn relocate_to_owner(
    port: u16,
    sock_buf_bytes: usize,
    peer: SocketAddr,
    pending_conn: SrtConnection,
    owner: usize,
    senders: &[mpsc::Sender<WorkerMessage>],
    telemetry: &srt_transport::advanced::telemetry::IngressTelemetry,
    initial: Option<crate::qual_payload::PeerDiagnostics>,
    handoff_diagnostics: &crate::runtimes::HandoffDiagnostics,
) {
    let std_socket = match srt_transport::advanced::platform::bind_reuseport(port, sock_buf_bytes) {
        Ok(s) => s,
        Err(e) => {
            eprintln!("[bench-tokio] relocate {peer}: bind {e}");
            return;
        }
    };
    if std_socket.connect(peer).is_err() {
        eprintln!("[bench-tokio] relocate {peer}: connect failed");
        return;
    }
    crate::runtimes::stash_handoff_diagnostics(handoff_diagnostics, peer, initial);
    let message = WorkerMessage::Handoff(Box::new(Handoff {
        socket: std_socket,
        conn: pending_conn,
    }));
    if senders[owner].send(message).is_err() {
        let _ = crate::runtimes::take_handoff_diagnostics(handoff_diagnostics, peer);
        eprintln!("[bench-tokio] relocate {peer}: owner {owner} channel closed");
    } else {
        telemetry.record_handoff();
    }
}

/// Steady-state loop for one promoted (already-connected) connection,
/// running as its own `spawn_local` task -- tokio's ordinary
/// task-per-connection idiom, same as the `PerPort` path above, just fed
/// a socket that admission already connected instead of discovering the
/// peer itself.
async fn established_conn_task(
    mut driver: Conn,
    cfg: BenchConfig,
    start: Instant,
    initial: Option<crate::qual_payload::PeerDiagnostics>,
) -> ConnStats {
    // `connected` is live state, used only for the loop-exit check below
    // (it flips false on Disconnected). The task is only ever spawned
    // post-promotion (Connected has already fired), so it was *always*
    // connected at some point -- reported unconditionally as `true` in
    // the final ConnStats, not this live flag: a session that streamed
    // everything and then legitimately tripped SRT's own peer-idle
    // timeout is still a success, and reporting the live flag alone
    // would misreport perfect delivery as a failed connection the moment
    // it flips.
    let mut diag = initial.map(|peer| peer.stats).or_else(|| {
        cfg.diag_expected_ticks
            .map(crate::qual_payload::DiagStats::new)
    });
    let mut data_events = 0u64;
    let mut connected = true;
    let mut torn_down = false;
    let stream_deadline = Instant::now() + Duration::from_secs_f64(cfg.duration_secs);
    let mut last_data_at = Instant::now();
    let mut buf = [0u8; 2048];
    // This task is only ever spawned post-Connected, so `connect_deadline`
    // (srt_lifecycle::is_terminal's other exit path, for "never
    // connected") never applies -- pass `now` for it so it's inert.

    loop {
        let now = Instant::now();
        // Also honour the harness's stop signal directly, not just via
        // `!connected` from a received Disconnected -- the sender's
        // ordered close should reach this task through the protocol, but
        // if it doesn't (or races), this task should not be the reason a
        // whole cell hangs well past its backstop.
        if crate::shutdown::requested()
            || srt_lifecycle::is_terminal(
                connected,
                Some(stream_deadline),
                last_data_at,
                now,
                now,
                IDLE_GRACE,
            )
        {
            break;
        }

        tokio::select! {
            res = driver.socket().recv(&mut buf) => {
                if let Ok(n) = res {
                    let t = crate::now_ts(start);
                    let _ = driver.protocol_mut().feed_recv_buf(&buf[..n], t);
                    data_events += 1;
                    last_data_at = Instant::now();
                }
            }
            _ = tokio::time::sleep(crate::MAX_WAIT) => {}
        }
        // Bounded for the same reason as every other receive drain: an
        // unbounded loop here starves this connection's protocol timers
        // whenever its peer can outpace it.
        let t = crate::now_ts(start);
        if let Ok(report) = driver.recv_nonblocking(
            t,
            RecvBudget::for_datagrams(cfg.recv_rounds, RecvBatch::DEFAULT_CAPACITY),
        ) && report.datagrams > 0
        {
            data_events += report.datagrams as u64;
            last_data_at = Instant::now();
        }

        let t = crate::now_ts(start);
        driver.fire_expired(t);
        drain_outputs(&mut driver, t).await;

        while let Some(ev) = driver.protocol_mut().poll_event() {
            match ev {
                ConnectionEvent::DataReceived { payload, .. } if diag.is_some() => {
                    let _ = crate::qual_payload::note_received_payload(&payload, &mut diag);
                }
                ConnectionEvent::Disconnected { reason } => {
                    eprintln!("[bench-tokio] disconnected: {reason}");
                    torn_down |= !crate::is_ordered_close(&reason);
                    connected = false;
                }
                ConnectionEvent::Error(msg) => eprintln!("[bench-tokio] error: {msg}"),
                _ => {}
            }
        }
    }

    let mut stats = ConnStats {
        connected: true,
        torn_down,
        data_events,
        ..Default::default()
    };
    crate::qual_payload::finish_diag_stats(&mut diag, &mut stats);
    if let Some(s) = driver.protocol().receiver_stats() {
        stats.has_stats = true;
        stats.core_total = s.total_received;
        stats.secondary_a = s.total_lost;
        stats.secondary_b = s.total_duplicates;
        stats.rtt_us = s.rtt as u64;
    }
    stats
}

// ---------------------------------------------------------------------------
// #2: SharedPool -- K plainly-bound ports, no SO_REUSEPORT, no promotion
// ---------------------------------------------------------------------------

/// K real ports, each socket serving many peers by peer-address dispatch
/// for their whole life. The control the reuseport strategies are
/// measured against: it isolates "fewer sockets and wakeups" from
/// "kernel-level demux", which is `ReuseportMulti`'s job. Single-threaded
/// by design, so any win here is not just extra cores.
fn run_shared_pool(cfg: BenchConfig, k: usize) {
    let start = Instant::now();
    println!("LISTENING");
    let agg_cfg = cfg.clone();
    // K pool sockets across `--workers` OS threads. `workers = 1` (the
    // default) keeps every socket on one thread, which is what makes this
    // strategy the single-threaded control it was designed to be: it
    // isolates "fewer wakeups" from "kernel-level demux", which is
    // ReuseportMulti's job.
    //
    // But one thread is also a hard ceiling, and a sender strong enough to
    // exceed it does not look like a ceiling in the results -- it looks
    // like a collapse. Measured at 400 conns x 8 Mbps with the listener on
    // its own cores: 2 sender workers deliver 94% with zero rcvbuf drops,
    // 3 deliver 13% with 1.7M drops. Nothing about that reads as "one core
    // was the limit" unless the knob to add a second one exists.
    let threads = cfg.workers.clamp(1, k);
    let stats = crate::run_shards(threads, k, move |mine| {
        let cfg = cfg.clone();
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .expect("tokio current_thread runtime");
        rt.block_on(tokio::task::LocalSet::new().run_until(async move {
            let mut tasks = Vec::new();
            for index in mine {
                let cfg = cfg.clone();
                tasks.push(tokio::task::spawn_local(async move {
                    serve_pool_socket(cfg, index, start).await
                }));
            }
            let mut all = Vec::new();
            for t in tasks {
                if let Ok(s) = t.await {
                    all.extend(s);
                }
            }
            all
        }))
    });

    let mut agg = Aggregate::new(agg_cfg);
    for s in stats {
        agg.add(s);
    }
    agg.print(start);
    if !agg.any_connected {
        eprintln!("[bench-tokio] shared pool admitted no connections");
        std::process::exit(1);
    }
}

/// One pool socket, from bind to the last peer going terminal.
async fn serve_pool_socket(cfg: BenchConfig, index: usize, start: Instant) -> Vec<ConnStats> {
    let addr = SocketAddr::new(
        std::net::IpAddr::from([0, 0, 0, 0]),
        cfg.port + index as u16,
    );
    let std_socket = std::net::UdpSocket::bind(addr).expect("bind shared-pool socket");
    std_socket
        .set_nonblocking(true)
        .expect("nonblocking shared-pool socket");
    {
        use std::os::fd::AsRawFd;
        let _ = srt_transport::advanced::platform::set_sock_bufs(
            std_socket.as_raw_fd(),
            cfg.sock_buf_bytes,
        );
    }
    let sock = tokio::net::UdpSocket::from_std(std_socket).expect("register pool socket");
    let sock_fd = {
        use std::os::fd::AsRawFd;
        sock.as_raw_fd()
    };

    let mut peers = srt_transport::advanced::admission::PeerTable::new();
    let mut diagnostics = crate::qual_payload::ListenerDiagnostics::new(cfg.diag_expected_ticks);
    // No SO_REUSEPORT group here, so nothing can rehash and there is
    // nowhere to forward to: one worker, cookie routing inert.
    let admission = cfg.admission_options(std::process::id(), false);
    let connect_deadline = Instant::now() + crate::CONNECT_TIMEOUT;
    let stream_len = Duration::from_secs_f64(cfg.duration_secs);
    let run_deadline = Instant::now() + stream_len + IDLE_GRACE + Duration::from_secs(30);
    let mut recv_batch = RecvBatch::new();
    let mut generated = Vec::new();
    let mut outbound =
        crate::scheduling::RetryQueue::new(cfg.would_block, cfg.outbound_retry_capacity());
    let mut scheduling = crate::scheduling::RecvSchedulingStats::default();
    let mut tick = tokio::time::interval(TIMER_TICK);
    let mut connected = Vec::new();
    let mut connected_streams = 0usize;
    let mut logical_run_deadline = None;

    loop {
        let now = Instant::now();
        if now >= run_deadline {
            break;
        }
        if logical_run_deadline.is_none()
            && peers.logical_started_count() >= cfg.logical_connection_count()
        {
            logical_run_deadline = Some(now + stream_len);
        }
        if logical_run_deadline.is_some_and(|deadline| now >= deadline) {
            break;
        }
        if crate::shutdown::requested()
            || ((!peers.is_empty() || now >= connect_deadline)
                && peers.all_terminal(now, connect_deadline, IDLE_GRACE))
        {
            break;
        }

        tokio::select! {
            _ = sock.readable() => {
                drain_recv(&sock, &mut recv_batch, cfg.recv_rounds, &mut scheduling, |peer, data| {
                    admit_one(&mut peers, &admission, peer, data, start);
                });
            }
            scheduled = tick.tick() => {
                scheduling.record_lateness(tokio::time::Instant::now().saturating_duration_since(scheduled));
            }
        }

        let t = crate::now_ts(start);
        peers.poll_outbound(t, &mut generated);
        outbound.append(&mut generated);
        flush_outbound(sock_fd, &mut outbound);
        // SharedPool never promotes, so a first Connected only starts the
        // stream clock -- which drain_events already did.
        peers.drain_events_observed(stream_len, &mut connected, |event| {
            diagnostics.note_event(event.logical_peer, &event.event);
        });
        crate::runtimes::prune_retired_diagnostics(&mut diagnostics, &mut peers);
        connected_streams = connected_streams.saturating_add(connected.len());
        if connected_streams >= cfg.logical_connection_count() {
            logical_run_deadline = Some(Instant::now() + stream_len);
        }
    }

    let mut stats = crate::collect_listener_stats_with_diagnostics(peers, &mut diagnostics);
    if let Some(first) = stats.first_mut() {
        first.recv_scheduling.merge(scheduling);
        first.outbound_retry.merge(outbound.stats());
    }
    stats
}

/// Admit one datagram. No reuseport group means no cookie forwarding, so
/// this is the table's admit with a single-worker view.
fn admit_one(
    peers: &mut srt_transport::advanced::admission::PeerTable,
    admission: &srt_transport::advanced::admission::AdmissionOptions,
    peer: SocketAddr,
    data: &[u8],
    start: Instant,
) {
    let telemetry = srt_transport::advanced::telemetry::IngressTelemetry::new();
    let _ = peers.admit(
        peer,
        data,
        crate::now_ts(start),
        admission,
        0,
        1,
        &telemetry,
    );
}

// ---------------------------------------------------------------------------
// #3: ReuseportSingle -- one acceptor, W dedicated worker threads
// ---------------------------------------------------------------------------

/// One acceptor owns the listening socket and every half-open handshake;
/// workers only ever receive connections that are already established.
///
/// Because a single thread holds all handshake state, no reuseport rehash
/// can separate a datagram from the state it belongs to -- the
/// mid-handshake stranding that `ReuseportMulti` needs cookie routing to
/// survive cannot arise here. The cost is that every connection has to
/// move, so every one is promoted, which is the tradeoff being measured.
fn run_reuseport_single(cfg: BenchConfig, workers: usize) {
    let worker_count = workers.min(cfg.connections).max(1);
    let start = Instant::now();
    println!("LISTENING");
    let router: crate::SharedWorkerRouter =
        Arc::new(Mutex::new(srt_lifecycle::WorkerRouter::new(worker_count)));

    let (senders, receivers): (Vec<_>, Vec<_>) = (0..worker_count)
        .map(|_| mpsc::channel::<WorkerMessage>())
        .unzip();
    let handoff_diagnostics = crate::runtimes::new_handoff_diagnostics();

    let mut handles = Vec::with_capacity(worker_count);
    for (worker_index, rx) in receivers.into_iter().enumerate() {
        let cfg = cfg.clone();
        let handoff_diagnostics = handoff_diagnostics.clone();
        handles.push(
            std::thread::Builder::new()
                .name(format!("srt-worker-{worker_index}"))
                .spawn(move || {
                    let rt = tokio::runtime::Builder::new_current_thread()
                        .enable_all()
                        .build()
                        .expect("tokio current_thread runtime");
                    rt.block_on(tokio::task::LocalSet::new().run_until(run_pool_worker(
                        cfg,
                        start,
                        rx,
                        handoff_diagnostics,
                    )))
                })
                .expect("spawn worker"),
        );
    }

    let agg_cfg = cfg.clone();
    let (acceptor_scheduling, acceptor_retry) = {
        let router = router.clone();
        let senders = senders.clone();
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .expect("tokio current_thread runtime");
        rt.block_on(tokio::task::LocalSet::new().run_until(run_single_acceptor(
            &cfg,
            start,
            &router,
            &senders,
            &handoff_diagnostics,
        )))
    };
    // Workers stop when their tally is met; dropping the last senders
    // also unblocks any that never received one.
    drop(senders);

    let mut agg = Aggregate::new(agg_cfg);
    agg.recv_scheduling.merge(acceptor_scheduling);
    agg.outbound_retry.merge(acceptor_retry);
    for handle in handles {
        for s in handle.join().expect("worker panicked") {
            agg.add(s);
        }
    }
    agg.print(start);
    if !agg.any_connected {
        eprintln!("[bench-tokio] reuseport-single admitted no connections");
        std::process::exit(1);
    }
}

/// The single acceptor: admit every flow, route each to a worker as soon
/// as it is established.
async fn admit_single_until_tick(
    listener: &tokio::net::UdpSocket,
    tick: &mut tokio::time::Interval,
    recv: (&mut RecvBatch, &mut crate::scheduling::RecvSchedulingStats),
    peers: &mut srt_transport::advanced::admission::PeerTable,
    admission: &srt_transport::advanced::admission::AdmissionOptions,
    recv_rounds: usize,
    start: Instant,
) {
    let (recv_batch, scheduling) = recv;
    tokio::select! {
        _ = listener.readable() => {
            drain_recv(listener, recv_batch, recv_rounds, scheduling, |peer, data| {
                admit_one(peers, admission, peer, data, start);
            });
        }
        scheduled = tick.tick() => {
            scheduling.record_lateness(tokio::time::Instant::now().saturating_duration_since(scheduled));
        }
    }
}

struct SingleAcceptorContext<'a> {
    cfg: &'a BenchConfig,
    handoff_diag: &'a crate::runtimes::HandoffDiagnostics,
    stream_len: Duration,
    router: &'a crate::SharedWorkerRouter,
    senders: &'a [mpsc::Sender<WorkerMessage>],
    telemetry: &'a srt_transport::advanced::telemetry::IngressTelemetry,
}

fn route_one_connected_peer(
    context: &SingleAcceptorContext<'_>,
    peers: &mut srt_transport::advanced::admission::PeerTable,
    connected: srt_transport::advanced::admission::NewlyConnectedPeer,
    routed: &mut usize,
    diagnostics: &mut crate::qual_payload::ListenerDiagnostics,
) {
    let peer = connected.representative_peer;
    let logical_peer = connected.logical_peer;
    let group = peers
        .logical_peer(&logical_peer)
        .and_then(|logical| logical.group_affinity());
    let Some(srt_transport::advanced::admission::RemovedLogicalPeer::Direct(entry)) =
        peers.remove(logical_peer)
    else {
        return;
    };
    let initial = diagnostics.remove(&logical_peer);
    let owner = match context.router.lock() {
        Ok(mut router) => router.assign(peer, group, srt_lifecycle::RoutingMode::LeastTuples),
        Err(_) => 0,
    };
    let Ok(socket) = srt_transport::advanced::platform::bind_reuseport(
        context.cfg.port,
        context.cfg.sock_buf_bytes,
    ) else {
        return;
    };
    if socket.connect(peer).is_err() {
        return;
    }
    crate::runtimes::stash_handoff_diagnostics(context.handoff_diag, peer, initial);
    let message = WorkerMessage::Handoff(Box::new(Handoff {
        socket,
        conn: entry.connection,
    }));
    if context.senders[owner].send(message).is_ok() {
        context.telemetry.record_handoff();
        *routed += 1;
    } else {
        let _ = crate::runtimes::take_handoff_diagnostics(context.handoff_diag, peer);
    }
}

fn route_connected_peers(
    context: &SingleAcceptorContext<'_>,
    peers: &mut srt_transport::advanced::admission::PeerTable,
    connected: &mut Vec<srt_transport::advanced::admission::NewlyConnectedPeer>,
    routed: &mut usize,
    diagnostics: &mut crate::qual_payload::ListenerDiagnostics,
) {
    peers.drain_events_observed(context.stream_len, connected, |event| {
        diagnostics.note_event(event.logical_peer, &event.event);
    });
    for connected in std::mem::take(connected) {
        route_one_connected_peer(context, peers, connected, routed, diagnostics);
    }
    crate::runtimes::prune_retired_diagnostics(diagnostics, peers);
}

async fn run_single_acceptor(
    cfg: &BenchConfig,
    start: Instant,
    router: &crate::SharedWorkerRouter,
    senders: &[mpsc::Sender<WorkerMessage>],
    handoff_diagnostics: &crate::runtimes::HandoffDiagnostics,
) -> (
    crate::scheduling::RecvSchedulingStats,
    crate::scheduling::RetryStats,
) {
    let Ok(std_socket) =
        srt_transport::advanced::platform::bind_reuseport(cfg.port, cfg.sock_buf_bytes)
    else {
        eprintln!("[bench-tokio] reuseport-single: bind failed");
        return Default::default();
    };
    let Some(listener) = tokio::net::UdpSocket::from_std(std_socket).ok() else {
        eprintln!("[bench-tokio] reuseport-single: register failed");
        return Default::default();
    };
    let listener_fd = {
        use std::os::fd::AsRawFd;
        listener.as_raw_fd()
    };

    let mut peers = srt_transport::advanced::admission::PeerTable::new();
    // One acceptor means one owner for every handshake, so there is
    // nobody a stray CONCLUSION could need forwarding to.
    let admission = cfg.admission_options(std::process::id(), false);
    let telemetry = srt_transport::advanced::telemetry::IngressTelemetry::new();
    let connect_deadline = Instant::now() + crate::CONNECT_TIMEOUT;
    let stream_len = Duration::from_secs_f64(cfg.duration_secs);
    let mut routed = 0usize;
    let mut recv_batch = RecvBatch::new();
    let mut generated = Vec::new();
    let mut outbound =
        crate::scheduling::RetryQueue::new(cfg.would_block, cfg.outbound_retry_capacity());
    let mut scheduling = crate::scheduling::RecvSchedulingStats::default();
    let mut tick = tokio::time::interval(TIMER_TICK);
    let mut connected = Vec::new();
    let mut diagnostics = crate::qual_payload::ListenerDiagnostics::new(cfg.diag_expected_ticks);
    let context = SingleAcceptorContext {
        cfg,
        handoff_diag: handoff_diagnostics,
        stream_len,
        router,
        senders,
        telemetry: &telemetry,
    };

    // Admission ends with the connect window: anything not established by
    // then never will be.
    while Instant::now() < connect_deadline && routed < cfg.connections {
        admit_single_until_tick(
            &listener,
            &mut tick,
            (&mut recv_batch, &mut scheduling),
            &mut peers,
            &admission,
            cfg.recv_rounds,
            start,
        )
        .await;

        let t = crate::now_ts(start);
        peers.poll_outbound(t, &mut generated);
        outbound.append(&mut generated);
        flush_outbound(listener_fd, &mut outbound);
        route_connected_peers(
            &context,
            &mut peers,
            &mut connected,
            &mut routed,
            &mut diagnostics,
        );
    }

    // Tell each worker its final tally so it can stop waiting rather than
    // guess from a clock.
    for sender in senders {
        let _ = sender.send(WorkerMessage::Finished { total: routed });
    }
    if cfg.bond_mode != BondMode::None
        && let Ok(router) = router.lock()
    {
        eprintln!(
            "[bench-tokio] reuseport-single: routed {} tuples into {} bond groups",
            router.active_tuple_count(),
            router.active_group_count()
        );
    }
    (scheduling, outbound.stats())
}

/// One worker: drive whatever the acceptor hands it, to completion.
async fn run_pool_worker(
    cfg: BenchConfig,
    start: Instant,
    handoffs: mpsc::Receiver<WorkerMessage>,
    handoff_diagnostics: crate::runtimes::HandoffDiagnostics,
) -> Vec<ConnStats> {
    let mut tasks = Vec::new();
    let mut stats: Vec<ConnStats> = Vec::new();
    let mut expected: Option<usize> = None;
    let mut received = 0usize;
    let deadline = Instant::now()
        + crate::CONNECT_TIMEOUT
        + Duration::from_secs_f64(cfg.duration_secs)
        + IDLE_GRACE
        + Duration::from_secs(30);

    // Stop once the acceptor's tally is in and all of them have arrived;
    // the deadline is only a backstop against a wedged acceptor.
    while Instant::now() < deadline && !crate::shutdown::requested() {
        while let Ok(message) = handoffs.try_recv() {
            match message {
                WorkerMessage::Finished { total } => expected = Some(total),
                // Only ReuseportMulti forwards handshakes, and never here.
                WorkerMessage::Handshake { .. } => {}
                WorkerMessage::Handoff(handoff) => {
                    let peer = handoff.socket.peer_addr().ok();
                    let initial = peer.and_then(|peer| {
                        crate::runtimes::take_handoff_diagnostics(&handoff_diagnostics, peer)
                    });
                    let std_socket = handoff.socket;
                    let Some(sock) = tokio::net::UdpSocket::from_std(std_socket).ok() else {
                        continue;
                    };
                    let driver = Conn::new(handoff.conn, sock);
                    let cfg2 = cfg.clone();
                    tasks.push(tokio::task::spawn_local(async move {
                        established_conn_task(driver, cfg2, start, initial).await
                    }));
                    received += 1;
                }
            }
        }
        if expected.is_some_and(|total| received >= total) {
            break;
        }
        tokio::time::sleep(TIMER_TICK).await;
    }

    for task in tasks {
        if let Ok(s) = task.await {
            stats.push(s);
        }
    }
    stats
}

#[cfg(test)]
mod diagnostic_handoff_tests {
    use super::*;

    #[test]
    fn relocation_carries_observed_diagnostics_to_handoff() {
        let peer_socket = std::net::UdpSocket::bind("127.0.0.1:0").expect("peer socket");
        let peer = peer_socket.local_addr().expect("peer addr");
        let (tx, rx) = mpsc::channel::<WorkerMessage>();
        let senders = [tx];
        let telemetry = srt_transport::advanced::telemetry::IngressTelemetry::new();
        let handoffs = crate::runtimes::new_handoff_diagnostics();
        let mut state = crate::qual_payload::PeerDiagnostics::new(4);
        state.note_event(&ConnectionEvent::DataReceived {
            payload: srt_proto::ReceivedPayload::from(crate::qual_payload::measured_payload(64, 0)),
            sequence_number: 0,
            message_number: 0,
            timestamp: 0,
            source_time: srt_proto::Timestamp::from_micros(0),
            packet_count: 1,
        });

        relocate_to_owner(
            0,
            0,
            peer,
            SrtConnection::new_listener(ConnectionOptions::default()),
            0,
            &senders,
            &telemetry,
            Some(state),
            &handoffs,
        );

        let WorkerMessage::Handoff(handoff) = rx.try_recv().expect("handoff sent") else {
            panic!("expected handoff");
        };
        assert_eq!(handoff.socket.peer_addr().expect("peer"), peer);
        let state = crate::runtimes::take_handoff_diagnostics(&handoffs, peer)
            .expect("diagnostics travel with relocation");
        assert!(crate::runtimes::take_handoff_diagnostics(&handoffs, peer).is_none());
        let mut stats = ConnStats {
            data_events: 11,
            ..Default::default()
        };
        let mut diag = Some(state.stats);
        crate::qual_payload::finish_diag_stats(&mut diag, &mut stats);
        assert_eq!(stats.data_events, 11);
        assert_eq!(stats.diag_expected_ticks, 4);
        assert_eq!(stats.diag_missing_final, 3);
    }

    fn data_event(payload: srt_proto::Bytes) -> ConnectionEvent {
        ConnectionEvent::DataReceived {
            payload: srt_proto::ReceivedPayload::from(payload),
            sequence_number: 0,
            message_number: 0,
            timestamp: 0,
            source_time: srt_proto::Timestamp::from_micros(0),
            packet_count: 1,
        }
    }

    #[test]
    fn receiver_fence_and_duplicate_keep_canonical_event_count() {
        let mut cfg = crate::tests::config();
        cfg.mode = crate::Mode::Receiver;
        cfg.diag_expected_ticks = Some(4);
        let mut diag = Some(crate::qual_payload::DiagStats::new(4));
        let mut stats = ConnStats::default();
        let mut stream_deadline = None;

        handle_receiver_event(
            &mut diag,
            &cfg,
            &mut stats,
            &mut stream_deadline,
            ConnectionEvent::Connected,
        );
        for payload in [
            crate::qual_payload::measured_payload(64, 0),
            crate::qual_payload::measured_payload(64, 0),
            crate::qual_payload::fence_payload(64, 3),
            srt_proto::Bytes::from(vec![0x42; 64]),
        ] {
            handle_receiver_event(
                &mut diag,
                &cfg,
                &mut stats,
                &mut stream_deadline,
                data_event(payload),
            );
        }
        crate::qual_payload::finish_diag_stats(&mut diag, &mut stats);
        assert!(stats.connected);
        assert_eq!(
            stats.data_events, 4,
            "fence, duplicate and foreign all occupy canonical slots"
        );
        assert!(stats.diag_active);
        assert_eq!(stats.diag_expected_ticks, 4);
        assert_eq!(stats.diag_fences_seen, 1);
        assert_eq!(
            stats.diag_data_at_fence, 1,
            "fence snapshots measured ticks, not raw events"
        );
        assert_eq!(stats.diag_missing_at_fence, 3);
        assert_eq!(stats.diag_duplicate_payloads, 1);
        assert_eq!(stats.diag_missing_final, 3);
    }

    fn pump_handshake_output(
        from: &mut SrtConnection,
        to: &mut SrtConnection,
        now: srt_proto::Timestamp,
    ) {
        while let Some(output) = from.poll_output().expect("exact-size output materializes") {
            if let srt_proto::ConnectionOutput::SendPacket(packet) = output {
                to.feed_recv_buf(&packet, now)
                    .expect("handshake packet decodes");
            }
        }
    }

    fn established_protocol_pair() -> (SrtConnection, SrtConnection) {
        let options = ConnectionOptions {
            tsbpd_delay: 0,
            ..Default::default()
        };
        let mut caller = SrtConnection::new_caller(options.clone());
        let mut listener = SrtConnection::new_listener(options);
        caller
            .connect(srt_proto::Timestamp::from_micros(0))
            .expect("caller connects");
        for round in 0..10u64 {
            let now = srt_proto::Timestamp::from_micros(round * 10_000);
            pump_handshake_output(&mut caller, &mut listener, now);
            pump_handshake_output(&mut listener, &mut caller, now);
            if caller.state() == srt_proto::ConnectionState::Connected
                && listener.state() == srt_proto::ConnectionState::Connected
            {
                break;
            }
        }
        assert_eq!(caller.state(), srt_proto::ConnectionState::Connected);
        assert_eq!(listener.state(), srt_proto::ConnectionState::Connected);
        while caller.poll_event().is_some() {}
        while listener.poll_event().is_some() {}
        (caller, listener)
    }

    #[test]
    fn established_datagram_path_counts_control_and_classifies_fence() {
        let (mut caller, listener) = established_protocol_pair();
        let now = srt_proto::Timestamp::from_micros(100_000);
        for payload in [
            crate::qual_payload::measured_payload(64, 0),
            crate::qual_payload::measured_payload(64, 0),
            crate::qual_payload::fence_payload(64, 3),
            srt_proto::Bytes::from(vec![0x42; 64]),
        ] {
            caller.send(&payload, now).expect("valid SRT data");
        }
        let mut packets = Vec::new();
        while let Some(output) = caller
            .poll_output()
            .expect("exact-size output materializes")
        {
            if let srt_proto::ConnectionOutput::SendPacket(packet) = output {
                packets.push(packet);
            }
        }
        assert_eq!(packets.len(), 4);

        let listener_socket = std::net::UdpSocket::bind("127.0.0.1:0").expect("bind listener");
        let peer_socket = std::net::UdpSocket::bind("127.0.0.1:0").expect("bind peer");
        listener_socket
            .set_nonblocking(true)
            .expect("nonblocking listener");
        listener_socket
            .connect(peer_socket.local_addr().expect("peer addr"))
            .expect("connect listener");
        peer_socket
            .connect(listener_socket.local_addr().expect("listener addr"))
            .expect("connect peer");
        // One non-payload datagram: canonical raw receive count includes it;
        // diagnostic classification sees no payload and leaves its tick set
        // untouched.
        peer_socket.send(&[0u8; 8]).expect("send control datagram");
        for packet in &packets {
            peer_socket.send(packet).expect("send SRT data");
        }
        let sent_datagrams = packets.len() as u64 + 1;

        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .expect("tokio runtime");
        let local = tokio::task::LocalSet::new();
        let stats = local.block_on(&runtime, async move {
            let socket = tokio::net::UdpSocket::from_std(listener_socket).expect("tokio socket");
            let start = Instant::now() - Duration::from_micros(150_000);
            let mut cfg = crate::tests::config();
            cfg.mode = crate::Mode::Receiver;
            cfg.diag_expected_ticks = Some(4);
            cfg.recv_rounds = 8;
            cfg.duration_secs = 0.05;
            let driver = Conn::new(listener, socket);
            established_conn_task(driver, cfg, start, None).await
        });
        assert_eq!(stats.data_events, sent_datagrams);
        assert!(stats.diag_active);
        assert_eq!(stats.diag_expected_ticks, 4);
        assert_eq!(stats.diag_fences_seen, 1);
        assert_eq!(
            stats.diag_data_at_fence, 1,
            "fence snapshots measured ticks, not raw control/data datagrams"
        );
        assert_eq!(stats.diag_missing_at_fence, 3);
        assert_eq!(stats.diag_duplicate_payloads, 1);
        assert_eq!(stats.diag_missing_final, 3);
    }

    #[test]
    fn handoff_worker_finalizes_observed_diagnostics() {
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .expect("tokio runtime");
        let local = tokio::task::LocalSet::new();
        let stats = local.block_on(&runtime, async {
            let peer_socket = std::net::UdpSocket::bind("127.0.0.1:0").expect("peer socket");
            let peer = peer_socket.local_addr().expect("peer addr");
            let handoffs = crate::runtimes::new_handoff_diagnostics();
            let mut state = crate::qual_payload::PeerDiagnostics::new(4);
            state.note_event(&data_event(crate::qual_payload::measured_payload(64, 0)));
            state.note_event(&data_event(crate::qual_payload::fence_payload(64, 3)));

            let (tx, rx) = mpsc::channel::<WorkerMessage>();
            let senders = [tx.clone()];
            let telemetry = srt_transport::advanced::telemetry::IngressTelemetry::new();
            relocate_to_owner(
                0,
                0,
                peer,
                SrtConnection::new_listener(ConnectionOptions::default()),
                0,
                &senders,
                &telemetry,
                Some(state),
                &handoffs,
            );
            tx.send(WorkerMessage::Finished { total: 1 })
                .expect("send finished");

            let mut cfg = crate::tests::config();
            cfg.mode = crate::Mode::Receiver;
            cfg.diag_expected_ticks = Some(4);
            cfg.duration_secs = 0.02;
            run_pool_worker(cfg, Instant::now(), rx, handoffs).await
        });
        assert_eq!(stats.len(), 1);
        let row = &stats[0];
        assert_eq!(
            row.data_events, 0,
            "no datagrams delivered on the handoff socket"
        );
        assert!(row.diag_active);
        assert_eq!(row.diag_expected_ticks, 4);
        assert_eq!(row.diag_fences_seen, 1);
        assert_eq!(row.diag_data_at_fence, 1);
        assert_eq!(row.diag_missing_at_fence, 3);
        assert_eq!(row.diag_missing_final, 3);
    }
}
