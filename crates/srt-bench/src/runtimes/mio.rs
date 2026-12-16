//! mio adapter: flat single-threaded epoll loop over all sockets — mio's
//! designed primitive (no task model, no native timer wheel; timers are
//! `ManualTimerStore` inside Conn). Connection i lives on port + i, each
//! registered with Token(i).

use crate::{Aggregate, BenchConfig, BondMode, ConnStats};
use mio::net::UdpSocket;
use mio::{Events, Interest, Poll, Token};
use srt_proto::handshake::GroupExtensionData;
use srt_proto::{ConnectionEvent, ConnectionOptions, SrtConnection};
use srt_transport::advanced::driver::RecvBudget;
use srt_transport::advanced::handoff::{Handoff, WorkerMessage};
use srt_transport::advanced::native_io::{HighResWaiter, MonotonicDeadline, RecvBatch};
use srt_transport::mio_transport::Conn;
use std::collections::HashMap;
use std::net::SocketAddr;
use std::os::fd::AsRawFd;
use std::sync::{Arc, Mutex, mpsc};
use std::time::{Duration, Instant};

/// Upper bound on the poll timeout so the loop still notices deadlines
/// promptly when idle.
const MAX_POLL_WAIT: Duration = Duration::from_millis(20);

/// Poll tick for receivers: matches the 10ms ACK timer cadence so timers
/// are serviced on schedule without busy-polling.
const TIMER_TICK: Duration = Duration::from_millis(10);

/// Drain one socket for admission, calling `on_datagram(peer, data)` for
/// each queued datagram -- either batched (`recvmmsg`, one syscall for up
/// to `RecvBatch::DEFAULT_CAPACITY` datagrams) or one `recv_from` syscall
/// per datagram, per `BenchConfig::batching`. `recv_rounds` is the finite
/// datagram quantum offered by this visit; batching only changes syscall
/// count. This is the
/// axis `Batching`
/// exists to let a run select: isolating whatever win (or lack of one)
/// batched admission gives at a given fan-in level from every other
/// variable. Shared by every ingress strategy that has a socket serving
/// more than one peer at once (`SharedPool`, `ReuseportMulti`,
/// `ReuseportSingle`) -- `PerPort` never shares a socket, so batching
/// doesn't apply there. Returns whether the caller must revisit the socket
/// immediately: Mio's readiness is edge-triggered, so reaching the budget
/// without seeing `WouldBlock` can leave queued datagrams without another
/// event.
fn drain_admission(
    listener: &UdpSocket,
    batching: crate::Batching,
    batch: &mut RecvBatch,
    recv_rounds: usize,
    buf: &mut [u8],
    mut on_datagram: impl FnMut(SocketAddr, &[u8]),
) -> bool {
    if recv_rounds == 0 {
        return false;
    }
    match batching {
        crate::Batching::On => {
            match srt_transport::advanced::native_io::drain_recv_fd(
                listener.as_raw_fd(),
                batch,
                RecvBudget::for_datagrams(recv_rounds, batch.capacity()),
                srt_proto::Timestamp::from_micros(0),
                |addr, data, _| {
                    if let Some(peer) = addr {
                        on_datagram(peer, data);
                    }
                },
            ) {
                Ok(report) => !report.would_block,
                Err(error) => {
                    eprintln!("[bench-mio] recvmmsg failed: {error}");
                    false
                }
            }
        }
        crate::Batching::Off => {
            for _ in 0..recv_rounds {
                match listener.recv_from(buf) {
                    Ok((n, peer)) => on_datagram(peer, &buf[..n]),
                    Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => return false,
                    Err(_) => return false,
                }
            }
            true
        }
    }
}

/// One per-port receive visit, including the one datagram that establishes a
/// receiver's connected peer. The first read counts against the same finite
/// budget as subsequent connected reads; returning `true` asks the edge-
/// triggered caller to revisit the socket after the budget is spent.
fn receive_ready_driver(
    cfg: &BenchConfig,
    driver: &mut Driver,
    index: usize,
    buf: &mut [u8],
    start: Instant,
) -> bool {
    if driver.peer.is_none() && cfg.mode == crate::Mode::Receiver {
        if cfg.recv_rounds == 0 || !receive_first_datagram(driver, buf, start) {
            return false;
        }
        if cfg.recv_rounds == 1 {
            return true;
        }
        receive_connected_datagrams(driver, index, buf, start, cfg.recv_rounds.saturating_sub(1))
    } else {
        receive_connected_datagrams(driver, index, buf, start, cfg.recv_rounds)
    }
}

/// One `PerPort` connection's live state -- module-scoped (not local to
/// `run`) so `spawn_driver` can name it.
struct Driver {
    conn: Conn,
    connected: bool,
    /// Ended mid-stream rather than by the ordered close. See
    /// `crate::is_ordered_close`.
    torn_down: bool,
    stream_deadline: Option<Instant>,
    data_events: u64,
    /// Per-connection diagnostic accounting, created only for a diagnostic
    /// receiver run.
    diag: Option<crate::qual_payload::DiagStats>,
    peer: Option<SocketAddr>,
    poisoned: bool,
    /// When this connection was started. Only meaningful while
    /// `!connected`: it bounds how long a handshake may stay "in flight"
    /// before the admission pipeline stops waiting on it. Without this, a
    /// single handshake that never completes pins `connect_concurrency`'s
    /// in-flight count forever and no further connection is ever started
    /// -- a deadlock, not just a slowdown.
    started_at: Instant,
    permit: Option<crate::HandshakePermit>,
    /// This connection's application payload producer, ticking on its own
    /// clock rather than on SRT's pacing.
    source: crate::source::SourceClock,
}

/// Create connection `i`'s socket and protocol state and register it with
/// `poll` under `Token(i)`. Split out from `run`'s setup loop so it can be
/// called both to prime the initial batch and, for senders, to backfill
/// one at a time as `connect_concurrency` allows -- see
/// `BenchConfig::connect_concurrency`'s doc for why senders don't just
/// create everything upfront.
/// `i` identifies the *connection* (its port, its bond group); `token`
/// is its slot in this worker's `drivers` vec. They differ once
/// `--workers` shards connections across threads, and conflating them
/// would dispatch a readiness event to the wrong driver.
fn spawn_driver(
    cfg: &BenchConfig,
    poll: &mut Poll,
    start: Instant,
    i: usize,
    token: usize,
    permit: Option<crate::HandshakePermit>,
) -> Driver {
    let addr = cfg.addr_for(i);
    let mut socket = match cfg.mode {
        crate::Mode::Sender => {
            let s = UdpSocket::bind("0.0.0.0:0".parse().unwrap()).expect("bind");
            s.connect(addr).expect("connect");
            s
        }
        crate::Mode::Receiver => UdpSocket::bind(addr).expect("bind"),
    };
    let _ =
        srt_transport::advanced::platform::set_sock_bufs(socket.as_raw_fd(), cfg.sock_buf_bytes);
    poll.registry()
        .register(&mut socket, Token(token), Interest::READABLE)
        .expect("register socket");

    let mut options = ConnectionOptions {
        socket_id: if cfg.mode == crate::Mode::Sender {
            cfg.caller_socket_id_for(i)
        } else {
            std::process::id()
        },
        tsbpd_delay: cfg.latency_ms,
        ..Default::default()
    };
    // One resolution point for every runtime: the pacing policy comes
    // from the config, not from a local `bitrate / 8` that would make the
    // workload rate and the pacing ceiling the same number again.
    cfg.apply_protocol_options(&mut options);
    let conn = match cfg.mode {
        crate::Mode::Sender => {
            let mut c = SrtConnection::new_caller(options);
            c.connect(crate::now_ts(start))
                .expect("connect() should queue INDUCTION");
            c
        }
        crate::Mode::Receiver => SrtConnection::new_listener(options),
    };
    let mut driver = Conn::new(conn, socket);
    let refused = driver.drain_outputs(crate::now_ts(start));
    Driver {
        torn_down: false,
        conn: driver,
        connected: false,
        stream_deadline: None,
        data_events: 0,
        diag: (cfg.mode == crate::Mode::Receiver)
            .then_some(cfg.diag_expected_ticks)
            .flatten()
            .map(crate::qual_payload::DiagStats::new),
        peer: None,
        poisoned: refused,
        started_at: Instant::now(),
        permit,
        source: cfg.source_clock(),
    }
}

fn run_shared_sender_mode(cfg: &BenchConfig, start: Instant) -> bool {
    if cfg.mode != crate::Mode::Sender || cfg.egress != crate::Egress::SharedSocket {
        return false;
    }
    let (stats, cc_peak, retry) = run_shared_sender(cfg, start);
    let mut aggregate = Aggregate::new(cfg.clone());
    for s in stats {
        aggregate.add(s);
    }
    aggregate.cc_peak = cc_peak;
    aggregate.outbound_retry.merge(retry);
    aggregate.print(start);
    if !aggregate.any_connected {
        std::process::exit(1);
    }
    true
}

fn run_receiver_ingress(cfg: BenchConfig) -> bool {
    // Single-port fan-in via SO_REUSEPORT + kernel sharding. This is the
    // production-like case (one SRT listener port, many callers) where a
    // single acceptor saturates at ~1200 concurrent handshakes.
    // ReuseportMulti(K) creates K acceptor sockets on the base port, each
    // in its own thread. See run_pool_receiver's doc for why only bonded
    // legs that need to relocate ever get a second socket.
    if cfg.mode != crate::Mode::Receiver || cfg.connections <= 1 {
        return false;
    }
    match cfg.ingress {
        crate::Ingress::ReuseportMulti(k) if k >= 1 => {
            run_pool_receiver(cfg, k);
        }
        crate::Ingress::SharedPool(1) => {
            run_bonded_shared_pool(cfg);
        }
        crate::Ingress::SharedPool(k) if k >= 1 => {
            run_shared_pool(cfg, k);
        }
        crate::Ingress::ReuseportSingle { workers } if workers >= 1 => {
            run_reuseport_single(cfg, workers);
        }
        _ => return false,
    }
    true
}

fn report_scale(cfg: &BenchConfig) {
    if cfg.connections <= 1 {
        return;
    }
    match cfg.ingress {
        crate::Ingress::ReuseportMulti(k) if cfg.mode == crate::Mode::Sender && k >= 1 => {
            eprintln!(
                "[bench-mio] scale: single port {} (reuseport-multi={k})",
                cfg.port
            );
        }
        crate::Ingress::ReuseportSingle { workers } if cfg.mode == crate::Mode::Sender => {
            eprintln!(
                "[bench-mio] scale: single port {} (reuseport-single, {workers} workers)",
                cfg.port
            );
        }
        crate::Ingress::SharedPool(k) if cfg.mode == crate::Mode::Sender && k >= 1 => {
            eprintln!(
                "[bench-mio] scale: shared-pool ports {}-{}",
                cfg.port,
                cfg.port + k as u16 - 1
            );
        }
        _ => {
            eprintln!(
                "[bench-mio] scale: ports {}-{}",
                cfg.port,
                cfg.port + cfg.connections as u16 - 1
            );
        }
    }
}

pub fn run(cfg: BenchConfig) {
    let start = Instant::now();
    if run_shared_sender_mode(&cfg, start) {
        return;
    }
    if cfg.mode == crate::Mode::Receiver {
        println!("LISTENING");
    }
    if run_receiver_ingress(cfg.clone()) {
        return;
    }
    report_scale(&cfg);

    let limiter = if cfg.mode == crate::Mode::Sender {
        Some(std::sync::Arc::new(std::sync::Mutex::new(
            crate::ConnectLimiter::new(cfg.connect_concurrency),
        )))
    } else {
        None
    };
    let limiter2 = limiter.clone();
    let stats = crate::run_workers(&cfg, move |cfg, mine| {
        drive(cfg, mine, start, limiter2.clone())
    });
    let mut agg = Aggregate::new(cfg);
    for s in stats {
        agg.add(s);
    }
    if let Some(lim) = limiter {
        agg.cc_peak = lim.lock().unwrap().peak();
    }
    agg.print(start);
    if !agg.any_connected {
        std::process::exit(1);
    }
}

/// Issue #82 A2 measurement path: production [`HighResWaiter`] drives the
/// sender. Receiver falls through to ordinary mio (shared-pool / per-port).
pub fn run_a2(mut cfg: BenchConfig) {
    if cfg.mode == crate::Mode::Receiver {
        // A2 is a sender scheduling primitive. Keep the ordinary mio
        // listener so cells pair as recv=mio / send=a2.
        cfg.runtime = crate::Runtime::Mio;
        run(cfg);
        return;
    }
    let start = Instant::now();
    if run_shared_sender_mode(&cfg, start) {
        eprintln!("[bench-a2] shared-socket egress is not the A2 path; refusing");
        std::process::exit(2);
    }
    report_scale(&cfg);
    let limiter = Some(std::sync::Arc::new(std::sync::Mutex::new(
        crate::ConnectLimiter::new(cfg.connect_concurrency),
    )));
    let limiter2 = limiter.clone();
    let stats = crate::run_workers(&cfg, move |cfg, mine| {
        drive_a2(cfg, mine, start, limiter2.clone())
    });
    let mut agg = Aggregate::new(cfg);
    for s in stats {
        agg.add(s);
    }
    if let Some(lim) = limiter {
        agg.cc_peak = lim.lock().unwrap().peak();
    }
    agg.print(start);
    if !agg.any_connected {
        std::process::exit(1);
    }
}

fn spawn_driver_a2(
    cfg: &BenchConfig,
    start: Instant,
    i: usize,
    permit: Option<crate::HandshakePermit>,
) -> Driver {
    let addr = cfg.addr_for(i);
    let socket = {
        let s = UdpSocket::bind("0.0.0.0:0".parse().unwrap()).expect("bind");
        s.connect(addr).expect("connect");
        s
    };
    let _ =
        srt_transport::advanced::platform::set_sock_bufs(socket.as_raw_fd(), cfg.sock_buf_bytes);
    let mut options = ConnectionOptions {
        socket_id: cfg.caller_socket_id_for(i),
        tsbpd_delay: cfg.latency_ms,
        ..Default::default()
    };
    cfg.apply_protocol_options(&mut options);
    let mut c = SrtConnection::new_caller(options);
    c.connect(crate::now_ts(start))
        .expect("connect() should queue INDUCTION");
    let mut driver = Conn::new(c, socket);
    let refused = driver.drain_outputs(crate::now_ts(start));
    Driver {
        torn_down: false,
        conn: driver,
        connected: false,
        stream_deadline: None,
        data_events: 0,
        diag: None,
        peer: None,
        poisoned: refused,
        started_at: Instant::now(),
        permit,
        source: cfg.source_clock(),
    }
}

fn backfill_drivers_a2(
    cfg: &BenchConfig,
    start: Instant,
    mine: &[usize],
    drivers: &mut Vec<Driver>,
    next_to_start: &mut usize,
    limiter: Option<&std::sync::Arc<std::sync::Mutex<crate::ConnectLimiter>>>,
    waiter: &mut HighResWaiter<usize>,
) {
    while *next_to_start < mine.len() {
        let permit = if let Some(lim) = limiter {
            match crate::HandshakePermit::try_acquire(lim, 1) {
                Some(p) => Some(p),
                None => break,
            }
        } else {
            None
        };
        let token = drivers.len();
        let driver = spawn_driver_a2(cfg, start, mine[*next_to_start], permit);
        waiter
            .register(token, driver.conn.socket().as_raw_fd())
            .expect("a2 register");
        arm_a2_deadline(waiter, &driver, token, start);
        drivers.push(driver);
        *next_to_start += 1;
    }
}

fn arm_a2_deadline(waiter: &mut HighResWaiter<usize>, driver: &Driver, key: usize, start: Instant) {
    // Same binding as `next_poll_wait`: source cadence when nothing is
    // pending, SRT pacing when the source is already waiting on the
    // protocol. Do **not** also min with `schedule_wait` — that collapses
    // to zero whenever a protocol timer is due and turns the park into a
    // busy Immediate loop (E0 wake-rate failure).
    let t = crate::now_ts(start);
    let elapsed = start.elapsed();
    let pacing = driver.conn.protocol().time_until_send(t);
    let wait = Duration::from_micros(driver.source.wait_micros(elapsed, pacing)).min(MAX_POLL_WAIT);
    waiter
        .set_deadline(key, MonotonicDeadline::after(wait))
        .expect("a2 waiter deadline capacity");
}

/// Per-port sender loop owned by one worker, parked on production
/// [`HighResWaiter`] (epoll_pwait2 / absolute timerfd). Services every due
/// key after a single wake — the A2 contract. Emits wake-rate diagnostics
/// on stderr for E0 validation.
fn drive_a2(
    cfg: BenchConfig,
    mine: Vec<usize>,
    start: Instant,
    limiter: Option<std::sync::Arc<std::sync::Mutex<crate::ConnectLimiter>>>,
) -> Vec<ConnStats> {
    let mut waiter = HighResWaiter::<usize>::new().expect("HighResWaiter");
    eprintln!(
        "[bench-a2] worker backend={:?} conns_shard={}",
        waiter.backend(),
        mine.len()
    );
    let mut drivers = Vec::with_capacity(mine.len());
    let mut next_to_start = 0;
    backfill_drivers_a2(
        &cfg,
        start,
        &mine,
        &mut drivers,
        &mut next_to_start,
        limiter.as_ref(),
        &mut waiter,
    );
    let payload = vec![0x42u8; crate::PAYLOAD_SIZE];
    let connect_deadline = Instant::now() + crate::CONNECT_TIMEOUT;
    let mut buf = [0u8; 2048];
    let mut due = Vec::new();
    let mut ready = Vec::new();
    let mut wakes: u64 = 0;
    let mut due_visits: u64 = 0;
    let mut ready_hits: u64 = 0;
    let mut touched = Vec::new();
    let mut stray_ready: u64 = 0;
    let loop_start = Instant::now();

    loop {
        if !drivers.iter().any(|d| d.connected) && Instant::now() >= connect_deadline {
            eprintln!("[bench-a2] connect timed out");
            break;
        }
        if all_drivers_done(&drivers, next_to_start, mine.len()) {
            break;
        }
        backfill_drivers_a2(
            &cfg,
            start,
            &mine,
            &mut drivers,
            &mut next_to_start,
            limiter.as_ref(),
            &mut waiter,
        );

        let outcome = waiter
            .wait_with_idle(Some(MAX_POLL_WAIT), &mut due, &mut ready)
            .expect("a2 wait");
        wakes += 1;
        due_visits += due.len() as u64;
        ready_hits += ready.len() as u64;
        let _ = outcome;

        // E3: optional injected stall (deschedule stand-in). Env
        // SRT_BENCH_A2_STALL_US sleeps that many microseconds once per
        // SRT_BENCH_A2_STALL_EVERY_MS (default 1000) of wall time.
        {
            static STALL_US: std::sync::OnceLock<u64> = std::sync::OnceLock::new();
            static STALL_EVERY_MS: std::sync::OnceLock<u64> = std::sync::OnceLock::new();
            let stall_us = *STALL_US.get_or_init(|| {
                std::env::var("SRT_BENCH_A2_STALL_US")
                    .ok()
                    .and_then(|s| s.parse().ok())
                    .unwrap_or(0)
            });
            if stall_us > 0 {
                let every_ms = *STALL_EVERY_MS.get_or_init(|| {
                    std::env::var("SRT_BENCH_A2_STALL_EVERY_MS")
                        .ok()
                        .and_then(|s| s.parse().ok())
                        .unwrap_or(1000)
                });
                thread_local! {
                    static LAST: std::cell::Cell<Option<Instant>> = const { std::cell::Cell::new(None) };
                }
                LAST.with(|last| {
                    let now = Instant::now();
                    let due_stall = match last.get() {
                        None => {
                            last.set(Some(now));
                            false
                        }
                        Some(prev) => now.duration_since(prev) >= Duration::from_millis(every_ms),
                    };
                    if due_stall {
                        std::thread::sleep(Duration::from_micros(stall_us));
                        last.set(Some(Instant::now()));
                    }
                });
            }
        }

        stray_ready += serve_ready_due(
            &cfg,
            &mut drivers,
            &ready,
            &due,
            &mut buf,
            start,
            &mut touched,
        );
        reconnect_poisoned(&cfg, &mine, &mut drivers);

        // A2: after one park, service every due key (and ready sockets).
        // `send_due_payload` still walks every driver so SourceClock
        // stays wall-time aligned (tick is elapsed-based). Every driver's
        // timers are swept unconditionally (B02) rather than gated on this
        // wake's own due/ready keys.
        service_drivers(&cfg, &mut drivers, &payload, start);

        for (idx, driver) in drivers.iter().enumerate() {
            if driver.stream_deadline.is_some_and(|d| Instant::now() >= d) {
                waiter.clear_deadline(&idx);
                continue;
            }
            arm_a2_deadline(&mut waiter, driver, idx, start);
        }
    }

    close_drivers(&cfg, &mut drivers, start);
    let elapsed = loop_start.elapsed().as_secs_f64().max(1e-9);
    let visits_per_wake = if wakes == 0 {
        0.0
    } else {
        due_visits as f64 / wakes as f64
    };
    eprintln!(
        "[bench-a2] wakes={wakes} wakes_per_s={:.1} due_visits={due_visits} visits_per_wake={visits_per_wake:.2} ready_hits={ready_hits} shard={}",
        wakes as f64 / elapsed,
        mine.len()
    );
    if stray_ready > 0 {
        eprintln!(
            "[bench-a2] stray_readiness={stray_ready} (index beyond driver table; never dispatched)"
        );
    }
    drivers
        .into_iter()
        .map(|driver| driver_stats(&cfg, driver))
        .collect()
}

fn run_shared_sender(
    cfg: &BenchConfig,
    start: Instant,
) -> (Vec<ConnStats>, usize, crate::scheduling::RetryStats) {
    let std_socket =
        crate::bind_shared_sender_socket(cfg.sock_buf_bytes).expect("bind shared sender socket");
    let mut socket = UdpSocket::from_std(std_socket);
    let mut poll = Poll::new().expect("mio Poll::new");
    poll.registry()
        .register(
            &mut socket,
            Token(0),
            Interest::READABLE | Interest::WRITABLE,
        )
        .expect("register shared socket");
    let mut events = Events::with_capacity(32);
    let indices = (0..cfg.connections).collect::<Vec<_>>();
    let limiter = std::sync::Arc::new(std::sync::Mutex::new(crate::ConnectLimiter::new(
        cfg.connect_concurrency,
    )));
    let mut sender = crate::SharedSender::new(cfg, &indices, start, limiter);
    let mut generated = Vec::new();
    // The retained-output queue, bounded and instrumented like every other
    // benchmark-owned packet queue. It used to be a bare `VecDeque` that
    // each tick extended and then drained only until the socket yielded,
    // which is not a bound at all across ticks: whenever the socket
    // accepts less than the sender produces, the difference accumulates
    // for the rest of the run, and nothing in the result row said so.
    let mut pending =
        crate::scheduling::RetryQueue::new(cfg.would_block, cfg.outbound_retry_capacity());
    let mut buffer = [0_u8; 65_536];
    loop {
        sender.tick(cfg, &mut generated);
        pending.append(&mut generated);
        let flush = pending.flush_with(|batch| {
            let mut sent = 0;
            for (peer, packet) in batch {
                match socket.send_to(packet, *peer) {
                    Ok(_) => sent += 1,
                    Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => break,
                    Err(error) => return Err(error),
                }
            }
            Ok(sent)
        });
        if let Err(error) = flush {
            panic!("shared send_to: {error}");
        }
        if sender.done() && pending.is_empty() {
            break;
        }
        poll.poll(&mut events, Some(sender.next_wait()))
            .expect("mio poll");
        loop {
            match socket.recv_from(&mut buffer) {
                Ok((size, peer)) => sender.feed(peer, &buffer[..size]),
                Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => break,
                Err(error) => panic!("shared recv_from: {error}"),
            }
        }
    }
    let cc_peak = sender.cc_peak();
    (sender.finish(), cc_peak, pending.stats())
}

fn prime_drivers(
    cfg: &BenchConfig,
    poll: &mut Poll,
    start: Instant,
    mine: &[usize],
) -> (Vec<Driver>, usize) {
    let mut drivers = Vec::with_capacity(mine.len());
    for (token, &conn) in mine.iter().enumerate() {
        drivers.push(spawn_driver(cfg, poll, start, conn, token, None));
    }
    (drivers, mine.len())
}

fn all_drivers_done(drivers: &[Driver], next_to_start: usize, total: usize) -> bool {
    crate::shutdown::requested()
        || next_to_start >= total
            && drivers.iter().all(|driver| {
                if driver.connected {
                    driver
                        .stream_deadline
                        .is_some_and(|deadline| Instant::now() >= deadline)
                } else {
                    driver.started_at.elapsed() >= crate::CONNECT_TIMEOUT
                }
            })
}

fn backfill_drivers(
    cfg: &BenchConfig,
    poll: &mut Poll,
    start: Instant,
    mine: &[usize],
    drivers: &mut Vec<Driver>,
    next_to_start: &mut usize,
    limiter: Option<&std::sync::Arc<std::sync::Mutex<crate::ConnectLimiter>>>,
) {
    while *next_to_start < mine.len() {
        let permit = if let Some(lim) = limiter {
            match crate::HandshakePermit::try_acquire(lim, 1) {
                Some(p) => Some(p),
                None => break,
            }
        } else {
            None
        };
        drivers.push(spawn_driver(
            cfg,
            poll,
            start,
            mine[*next_to_start],
            *next_to_start,
            permit,
        ));
        *next_to_start += 1;
    }
}

fn next_poll_wait(cfg: &BenchConfig, drivers: &[Driver], start: Instant) -> Duration {
    if cfg.mode != crate::Mode::Sender {
        return TIMER_TICK;
    }
    // Senders know exactly when their next paced packet is due; receivers
    // just ride the tick (ACK timer is 10ms).
    let t = crate::now_ts(start);
    let elapsed = start.elapsed();
    let min_wait = drivers
        .iter()
        .filter(|driver| driver.connected)
        .map(|driver| {
            // Whichever of the two clocks is binding: SRT's pacing when
            // source work is already pending, the source itself when not.
            let pacing = driver.conn.protocol().time_until_send(t);
            Duration::from_micros(driver.source.wait_micros(elapsed, pacing)).min(MAX_POLL_WAIT)
        })
        .min()
        .unwrap_or(MAX_POLL_WAIT);
    TIMER_TICK.min(min_wait)
}

/// Size (and clear) the per-poll served table to the current driver table.
/// Reused across polls: no per-wake allocation proportional to connections.
fn prepare_touched(touched: &mut Vec<bool>, drivers_len: usize) {
    touched.clear();
    touched.resize(drivers_len, false);
}

/// Record one readiness index as served against the current driver table.
/// A token at or beyond the table is stale (registration uses the
/// worker-local driver slot, so a valid token is always in range): report
/// false so the caller counts it as stray instead of dispatching it to
/// another session.
fn mark_served(touched: &mut [bool], drivers_len: usize, idx: usize) -> bool {
    if idx >= drivers_len || idx >= touched.len() {
        return false;
    }
    touched[idx] = true;
    true
}

/// Serve one A2 wake's ready + due driver indices against the reused served
/// table. Indices beyond the table are counted as stray, never dispatched.
/// `HighResWaiter` registers its fds plain level-triggered (B02), so a
/// session whose receive budget runs out here needs no special handling --
/// the kernel keeps reporting it `ready` on every following wait until it
/// is actually drained, unlike `mio::Poll` below.
fn serve_ready_due(
    cfg: &BenchConfig,
    drivers: &mut [Driver],
    ready: &[usize],
    due: &[usize],
    buf: &mut [u8],
    start: Instant,
    touched: &mut Vec<bool>,
) -> u64 {
    prepare_touched(touched, drivers.len());
    let mut stray = 0u64;
    for &idx in ready.iter().chain(due.iter()) {
        // A driver both readable and due appears in `ready` and `due`
        // independently -- skip an index this call already served rather
        // than double-budgeting it (a real bug this exact guard fixed:
        // see `receive_ready`'s identical check for the full writeup).
        if idx < touched.len() && touched[idx] {
            continue;
        }
        if !mark_served(touched, drivers.len(), idx) {
            stray += 1;
            continue;
        }
        if let Some(driver) = drivers.get_mut(idx) {
            let _ = receive_connected_datagrams(driver, idx, buf, start, cfg.recv_rounds);
        }
    }
    stray
}

/// Service this wake's `mio::Poll` events plus any `extra` indices carried
/// over from a prior call whose receive budget ran out before the socket
/// actually went to `WouldBlock` (B02). `mio::Poll` registers `EPOLLET`
/// (edge triggered): once a socket's readable transition has been
/// consumed, no further event ever arrives for it while it stays
/// readable, so a caller that stops early on purpose must remember to
/// revisit it. `pending` carries one continuation per driver; carried
/// entries are serviced first, then replaced in place with whatever this
/// pass still could not finish.
fn receive_ready(
    cfg: &BenchConfig,
    drivers: &mut [Driver],
    events: &Events,
    buf: &mut [u8],
    start: Instant,
    touched: &mut Vec<bool>,
    pending: &mut Vec<usize>,
) -> u64 {
    prepare_touched(touched, drivers.len());
    let mut stray = 0u64;
    // Keep the carried prefix in `pending` while servicing it, then remove
    // only that prefix. This reuses the vector's allocation on every wake;
    // moving the Vec out would replace it with an empty vector and force
    // capacity growth again as continuations accumulated.
    let carried_len = pending.len();
    for carried_idx in 0..carried_len {
        let idx = pending[carried_idx];
        // BUG-1 (Opus review): a carried-over `pending` index and a fresh
        // driver both land in this call when new datagrams arrived on an
        // already-behind socket since the last poll -- with no guard, that
        // index gets serviced (and pushed back into `pending`) again on every
        // subsequent call, so a driver's effective receive budget grows
        // without bound as duplicates accumulate (observed 7x at 200 real
        // connections). An index this call already served is skipped, not
        // double-budgeted.
        service_ready_index(cfg, drivers, idx, buf, start, touched, pending, &mut stray);
    }
    drop(pending.drain(..carried_len));

    for event in events.iter() {
        let idx = event.token().0;
        service_ready_index(cfg, drivers, idx, buf, start, touched, pending, &mut stray);
    }
    stray
}

/// Service one readiness index -- either a fresh `mio::Poll` event or a
/// carried-over continuation from a prior [`receive_ready`] call -- shared
/// by both of that function's loops, which differ only in where `idx`
/// comes from.
#[expect(
    clippy::too_many_arguments,
    reason = "shared body of receive_ready's two loops; takes all of their mutable state"
)]
fn service_ready_index(
    cfg: &BenchConfig,
    drivers: &mut [Driver],
    idx: usize,
    buf: &mut [u8],
    start: Instant,
    touched: &mut [bool],
    pending: &mut Vec<usize>,
    stray: &mut u64,
) {
    if idx < touched.len() && touched[idx] {
        return;
    }
    if !mark_served(touched, drivers.len(), idx) {
        *stray += 1;
        return;
    }
    let Some(driver) = drivers.get_mut(idx) else {
        *stray += 1;
        return;
    };
    if receive_ready_driver(cfg, driver, idx, buf, start) {
        pending.push(idx);
    }
}

fn receive_first_datagram(driver: &mut Driver, buf: &mut [u8], start: Instant) -> bool {
    // The first datagram reveals the caller. Connect before feeding it into
    // the protocol because output draining uses connected `send()`.
    match driver.conn.socket().recv_from(buf) {
        Ok((n, addr)) => {
            if driver.conn.socket().connect(addr).is_ok() {
                driver.peer = Some(addr);
                let t = crate::now_ts(start);
                let _ = driver.conn.protocol_mut().feed_recv_buf(&buf[..n], t);
                return true;
            }
        }
        Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => {}
        Err(error) => eprintln!("[bench-mio] recv error: {error}"),
    }
    false
}

/// Drain up to `budget` datagrams from one connected session's socket
/// (B02: previously unbounded, looping until `WouldBlock` no matter how
/// much a peer kept sending -- one continuously busy connection could
/// starve every sibling driver's turn in the same poll wake, including
/// their own overdue timers). Returns `true` when the budget ran out
/// while the socket was still readable, meaning more work is waiting that
/// this call did not get to; the caller is responsible for revisiting the
/// session (see `receive_ready`'s doc comment for why that matters on
/// `mio::Poll`, and `serve_ready_due`'s for why it does not on
/// `HighResWaiter`).
fn receive_connected_datagrams(
    driver: &mut Driver,
    index: usize,
    buf: &mut [u8],
    start: Instant,
    budget: usize,
) -> bool {
    for _ in 0..budget {
        match driver.conn.socket().recv(buf) {
            Ok(n) => {
                let t = crate::now_ts(start);
                let _ = driver.conn.protocol_mut().feed_recv_buf(&buf[..n], t);
            }
            Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => return false,
            Err(error) if error.kind() == std::io::ErrorKind::ConnectionRefused => {
                driver.poisoned = true;
                return false;
            }
            Err(error) => {
                eprintln!("[bench-mio] recv error conn {index}: {error}");
                return false;
            }
        }
    }
    budget > 0
}

fn reconnect_poisoned(cfg: &BenchConfig, mine: &[usize], drivers: &mut [Driver]) {
    // A connected UDP socket stays poisoned for both send and recv until
    // reconnect. Scan all drivers so handshake retransmits cannot stall.
    for (index, driver) in drivers.iter_mut().enumerate() {
        if !driver.poisoned {
            continue;
        }
        let destination = driver
            .peer
            .or_else(|| (cfg.mode == crate::Mode::Sender).then(|| cfg.addr_for(mine[index])));
        let Some(destination) = destination else {
            continue;
        };
        let _ = driver.conn.socket().connect(destination);
        driver.poisoned = false;
    }
}

fn service_drivers(cfg: &BenchConfig, drivers: &mut [Driver], payload: &[u8], start: Instant) {
    // B02: this used to skip `fire_expired` for any driver that neither saw
    // traffic this wake nor was in a wake mio reported as a bare timeout --
    // an "only sweep what needs it" optimization that let a continuously
    // active sibling connection (whose own readiness kept poll from ever
    // returning as a plain timeout) silently starve every other driver's
    // due ACK/NAK/keepalive/retransmit timers for as long as it stayed
    // busy. Every driver's timers are now swept unconditionally on every
    // wake; a driver with nothing due pays only a cheap deadline check.
    let t = crate::now_ts(start);
    for driver in drivers.iter_mut() {
        if !driver.connected
            && driver.started_at.elapsed() >= crate::CONNECT_TIMEOUT
            && let Some(p) = driver.permit.take()
        {
            p.fail();
        }
        driver.conn.fire_expired(t);
        if driver.conn.drain_outputs(t) {
            driver.poisoned = true;
        }
        process_events(cfg, driver);
        send_due_payload(cfg, driver, payload, start);
    }
}

fn handle_driver_event(cfg: &BenchConfig, driver: &mut Driver, event: ConnectionEvent) {
    match event {
        ConnectionEvent::Connected => {
            driver.connected = true;
            if let Some(p) = driver.permit.take() {
                p.complete();
            }
            if driver.stream_deadline.is_none() {
                driver.stream_deadline =
                    Some(Instant::now() + Duration::from_secs_f64(cfg.duration_secs));
            }
            if cfg.verbose() {
                println!("CONNECTED");
            }
        }
        ConnectionEvent::DataReceived { payload, .. } => {
            // Canonical path accounting counts every delivered payload event
            // independently of diagnostic payload classification.
            driver.data_events += 1;
            if driver.diag.is_some() {
                let _ = crate::qual_payload::note_received_payload(&payload, &mut driver.diag);
            }
        }
        ConnectionEvent::Disconnected { reason } => {
            let ordered = crate::is_ordered_close(&reason);
            if !ordered {
                eprintln!("[bench-mio] disconnected: {reason}");
            }
            if let Some(p) = driver.permit.take() {
                p.fail();
            }
            driver.torn_down |= !ordered;
            driver.stream_deadline = Some(Instant::now());
        }
        ConnectionEvent::Error(message) => eprintln!("[bench-mio] error: {message}"),
        _ => {}
    }
}

fn process_events(cfg: &BenchConfig, driver: &mut Driver) {
    while let Some(event) = driver.conn.protocol_mut().poll_event() {
        handle_driver_event(cfg, driver, event);
    }
}

fn send_due_payload(cfg: &BenchConfig, driver: &mut Driver, payload: &[u8], start: Instant) {
    // Gate on this connection's deadline. Sample the clock once so pacing
    // cannot turn the send loop into an unbounded busy loop.
    let past_deadline = driver
        .stream_deadline
        .is_some_and(|deadline| Instant::now() >= deadline);
    if !driver.connected || cfg.mode != crate::Mode::Sender || past_deadline {
        return;
    }
    let t = crate::now_ts(start);
    // The application source decides how much payload exists; SRT decides
    // how much of it is accepted. Looping "while SRT allows" made those
    // the same question.
    driver.source.tick(start.elapsed());
    let mut accepted = 0;
    while driver.source.pending() > accepted {
        if !driver.conn.protocol().can_send_with_pacing(t)
            || driver.conn.protocol_mut().send(payload, t).is_err()
        {
            driver.source.refused();
            break;
        }
        driver.data_events += 1;
        accepted += 1;
        if driver.conn.drain_outputs(t) {
            driver.poisoned = true;
        }
    }
    for _ in 0..accepted {
        driver.source.accepted();
    }
}

fn close_drivers(cfg: &BenchConfig, drivers: &mut [Driver], start: Instant) {
    if cfg.mode != crate::Mode::Sender {
        return;
    }
    // Ordered close tells the listener to flush its receive buffer instead of
    // inferring the end of the stream from silence.
    let t = crate::now_ts(start);
    for driver in drivers {
        if let Some(p) = driver.permit.take() {
            p.fail();
        }
        driver.conn.protocol_mut().disconnect(t);
        let _ = driver.conn.drain_outputs(t);
    }
}

fn driver_stats(cfg: &BenchConfig, mut driver: Driver) -> ConnStats {
    let mut stats = ConnStats {
        connected: driver.connected,
        torn_down: driver.torn_down,
        data_events: driver.data_events,
        source: driver.source.stats(),
        has_source: cfg.mode == crate::Mode::Sender,
        ..Default::default()
    };
    match cfg.mode {
        crate::Mode::Sender => {
            if let Some(protocol) = driver.conn.protocol().sender_stats() {
                stats.has_stats = true;
                stats.core_total = protocol.total_sent;
                stats.secondary_a = protocol.total_retransmits;
                stats.secondary_b = protocol.packets_in_loss_list as u64;
            }
        }
        crate::Mode::Receiver => {
            if let Some(protocol) = driver.conn.protocol().receiver_stats() {
                stats.has_stats = true;
                stats.core_total = protocol.total_received;
                stats.secondary_a = protocol.total_lost;
                stats.secondary_b = protocol.total_duplicates;
                stats.rtt_us = protocol.rtt as u64;
            }
        }
    }
    if cfg.mode == crate::Mode::Receiver {
        crate::qual_payload::finish_diag_stats(&mut driver.diag, &mut stats);
    }
    stats
}

/// Drive one worker's share of the connections on its own `Poll`.
fn drive(
    cfg: BenchConfig,
    mine: Vec<usize>,
    start: Instant,
    limiter: Option<std::sync::Arc<std::sync::Mutex<crate::ConnectLimiter>>>,
) -> Vec<ConnStats> {
    let mut poll = Poll::new().expect("mio Poll::new");
    let mut events = Events::with_capacity(4096);

    let (mut drivers, mut next_to_start) = if cfg.mode == crate::Mode::Receiver {
        prime_drivers(&cfg, &mut poll, start, &mine)
    } else {
        let mut drivers = Vec::with_capacity(mine.len());
        let mut next_to_start = 0;
        backfill_drivers(
            &cfg,
            &mut poll,
            start,
            &mine,
            &mut drivers,
            &mut next_to_start,
            limiter.as_ref(),
        );
        (drivers, next_to_start)
    };
    let payload = vec![0x42u8; crate::PAYLOAD_SIZE];
    let connect_deadline = Instant::now() + crate::CONNECT_TIMEOUT;
    // Process backstop: per-driver `started_at` bounds each handshake
    // individually; the spawn-relative global deadline only gates the
    // nothing-connected-yet bootstrap so connect_cc staggering cannot let
    // later drivers wait forever.
    let process_backstop = Instant::now() + 3 * crate::CONNECT_TIMEOUT;
    let mut buf = [0u8; 2048];
    let mut touched = Vec::new();
    let mut stray_tokens: u64 = 0;
    // B02 continuation: drivers `receive_ready` didn't finish draining last
    // call (budget ran out before `WouldBlock`). `mio::Poll` is edge
    // triggered, so no fresh event will ever arrive for one of these on
    // its own -- they're fed back in as `extra` next call, and until
    // they're gone the loop must not block waiting on new readiness that
    // isn't coming.
    let mut pending: Vec<usize> = Vec::new();

    loop {
        if !drivers.iter().any(|d| d.connected) && Instant::now() >= connect_deadline {
            eprintln!("[bench-mio] connect timed out");
            break;
        }
        if Instant::now() >= process_backstop {
            break;
        }
        // A connection is settled once it has either finished streaming or
        // given up on connecting. Treating a never-connecting handshake as
        // settled keeps one dead peer from hanging the whole run.
        if all_drivers_done(&drivers, next_to_start, mine.len()) {
            break;
        }

        // Backfill starts the next connection once earlier handshakes settle.
        if cfg.mode == crate::Mode::Sender {
            backfill_drivers(
                &cfg,
                &mut poll,
                start,
                &mine,
                &mut drivers,
                &mut next_to_start,
                limiter.as_ref(),
            );
        }
        let timeout = if pending.is_empty() {
            next_poll_wait(&cfg, &drivers, start)
        } else {
            Duration::ZERO
        };
        poll.poll(&mut events, Some(timeout)).ok();

        stray_tokens += receive_ready(
            &cfg,
            &mut drivers,
            &events,
            &mut buf,
            start,
            &mut touched,
            &mut pending,
        );
        reconnect_poisoned(&cfg, &mine, &mut drivers);

        service_drivers(&cfg, &mut drivers, &payload, start);
    }
    if stray_tokens > 0 {
        eprintln!(
            "[bench-mio] stray_tokens={stray_tokens} (event token beyond driver table; never dispatched)"
        );
    }

    close_drivers(&cfg, &mut drivers, start);
    drivers
        .into_iter()
        .map(|driver| driver_stats(&cfg, driver))
        .collect()
}

/// #2 -- shared pool, no promotion: K real, distinct, plainly-bound
/// listener ports (no SO_REUSEPORT). Every one stays unconnected for its
/// whole life; connections `i` and `i+K`, `i+2K`, ... share socket `i % K`
/// and are distinguished purely by peer address (`recv_from` + a
/// `SocketAddr -> connection` lookup, `send_to` for output). One thread
/// by default (`--workers`), no promotion step -- this isolates "fewer wakeups from fewer
/// sockets" from `ReuseportMulti`'s "kernel-level demux after a one-time
/// promotion cost." Receiver-only: a sender just dials the port
/// `addr_for` already computes for it and otherwise behaves exactly like
/// `PerPort` (own local socket per connection, connected to one peer).
fn run_shared_pool(cfg: BenchConfig, k: usize) {
    let start = Instant::now();
    let agg_cfg = cfg.clone();
    // K pool sockets across `--workers` OS threads, each with its own
    // `Poll`. `workers = 1` (the default) keeps every socket on one
    // thread, preserving this strategy's role as the single-threaded
    // control. Above 1 it scales, which a strong sender needs: measured
    // at 400 conns x 8 Mbps, one listener thread delivers 13% with 1.6M
    // kernel rcvbuf drops while two deliver 99.9% with none.
    let threads = cfg.workers.clamp(1, k);
    let stats = crate::run_shards(threads, k, move |mine| {
        let cfg = cfg.clone();
        run_shared_pool_shard(&cfg, &mine, k, start)
    });

    let mut agg = Aggregate::new(agg_cfg);
    for s in stats {
        agg.add(s);
    }
    agg.print(start);
    if !agg.any_connected {
        eprintln!("[bench-mio] shared pool admitted no connections");
        std::process::exit(1);
    }
}

/// The ordinary mio shared-pool loop predates group-aware admission and owns
/// one `SrtConnection` per address. Bonded input needs the shared
/// [`srt_transport::advanced::admission::PeerTable`] so both legs become one logical stream.
/// This one-socket path is the only viable bonded shared-pool topology, and
/// keeps mio aligned with every completion/runtime adapter without changing
/// its unbonded benchmark path.
fn run_bonded_shared_pool(cfg: BenchConfig) {
    let start = Instant::now();
    println!("LISTENING");
    let mut poll = Poll::new().expect("mio Poll::new");
    let mut events = Events::with_capacity(1024);
    let addr = SocketAddr::new(std::net::IpAddr::from([0, 0, 0, 0]), cfg.port);
    let mut socket = UdpSocket::bind(addr).expect("bind bonded shared-pool socket");
    let _ =
        srt_transport::advanced::platform::set_sock_bufs(socket.as_raw_fd(), cfg.sock_buf_bytes);
    poll.registry()
        .register(&mut socket, Token(0), Interest::READABLE)
        .expect("register bonded shared-pool socket");

    let mut peers = srt_transport::advanced::admission::PeerTable::new();
    let mut diagnostics = crate::qual_payload::ListenerDiagnostics::new(cfg.diag_expected_ticks);
    let admission = cfg.admission_options(std::process::id(), false);
    let telemetry = srt_transport::advanced::telemetry::IngressTelemetry::new();
    let connect_deadline = Instant::now() + crate::CONNECT_TIMEOUT;
    let stream_len = Duration::from_secs_f64(cfg.duration_secs);
    let run_deadline = Instant::now() + stream_len + IDLE_GRACE + Duration::from_secs(30);
    let mut buf = [0u8; 2048];
    let mut admit_batch = RecvBatch::new();
    let mut outbound = Vec::new();
    let mut connected = Vec::new();
    let mut admission_pending = false;

    loop {
        let now = Instant::now();
        if now >= run_deadline
            || (now >= connect_deadline && peers.all_terminal(now, connect_deadline, IDLE_GRACE))
        {
            break;
        }
        let timeout = if admission_pending {
            Duration::ZERO
        } else {
            TIMER_TICK
        };
        poll.poll(&mut events, Some(timeout)).ok();
        if admission_pending || events.iter().any(|event| event.token() == Token(0)) {
            let timestamp = crate::now_ts(start);
            admission_pending = drain_admission(
                &socket,
                cfg.batching,
                &mut admit_batch,
                cfg.recv_rounds,
                &mut buf,
                |peer, data| {
                    let _ = peers.admit(peer, data, timestamp, &admission, 0, 1, &telemetry);
                },
            );
        }

        let timestamp = crate::now_ts(start);
        peers.poll_outbound(timestamp, &mut outbound);
        for (peer, packet) in outbound.drain(..) {
            let _ = socket.send_to(&packet, peer);
        }
        peers.drain_events_observed(stream_len, &mut connected, |event| {
            diagnostics.note_event(event.logical_peer, &event.event);
        });
        crate::runtimes::prune_retired_diagnostics(&mut diagnostics, &mut peers);
    }

    let mut aggregate = Aggregate::new(cfg);
    for stats in crate::collect_listener_stats_with_diagnostics(peers, &mut diagnostics) {
        aggregate.add(stats);
    }
    aggregate.print(start);
    if !aggregate.any_connected {
        eprintln!("[bench-mio] bonded shared pool admitted no connections");
        std::process::exit(1);
    }
}

/// One worker's share of the pool sockets, on its own `Poll`.
///
/// `mine` names the *pool* sockets this worker owns; inside, sockets are
/// addressed by their position in `sockets`, which is what the poll token
/// carries. The two only coincide when there is a single worker.
struct SharedPoolConn {
    conn: SrtConnection,
    timers: srt_transport::advanced::driver::ManualTimerStore,
    connected: bool,
    torn_down: bool,
    data_events: u64,
    diag: Option<crate::qual_payload::DiagStats>,
    peer: SocketAddr,
    socket_idx: usize,
    /// `None` until the first `Connected` event; doubles as "has this
    /// ever connected" so a still-handshaking entry (which is not
    /// terminal) is distinguishable from a disconnected one (which
    /// is), without a separate pending/established split.
    stream_deadline: Option<Instant>,
    last_data_at: Instant,
}

fn new_shared_pool_conn(cfg: &BenchConfig, peer: SocketAddr, socket_idx: usize) -> SharedPoolConn {
    SharedPoolConn {
        torn_down: false,
        conn: SrtConnection::new_listener({
            let mut options = ConnectionOptions {
                socket_id: std::process::id(),
                tsbpd_delay: cfg.latency_ms,
                ..Default::default()
            };
            cfg.apply_protocol_options(&mut options);
            options
        }),
        timers: srt_transport::advanced::driver::ManualTimerStore::new(),
        connected: false,
        data_events: 0,
        diag: cfg
            .diag_expected_ticks
            .map(crate::qual_payload::DiagStats::new),
        peer,
        socket_idx,
        stream_deadline: None,
        last_data_at: Instant::now(),
    }
}

fn shared_pool_conn_is_terminal(
    conn: &SharedPoolConn,
    now: Instant,
    connect_deadline: Instant,
) -> bool {
    srt_lifecycle::is_terminal(
        conn.connected,
        conn.stream_deadline,
        conn.last_data_at,
        now,
        connect_deadline,
        IDLE_GRACE,
    )
}

#[expect(
    clippy::too_many_arguments,
    reason = "split borrows of sockets, recv batch, conn map and readiness vectors"
)]
fn admit_shared_pool_events(
    events: &Events,
    sockets: &[UdpSocket],
    cfg: &BenchConfig,
    batch: &mut RecvBatch,
    buf: &mut [u8],
    conns: &mut HashMap<SocketAddr, SharedPoolConn>,
    start: Instant,
    pending: &mut Vec<bool>,
    touched: &mut Vec<bool>,
) {
    pending.resize(sockets.len(), false);
    prepare_touched(touched, sockets.len());

    // Continue carried-over edge-triggered work before considering fresh
    // events. A fresh event for the same socket is deduplicated below.
    for socket_idx in 0..sockets.len() {
        if !pending[socket_idx] {
            continue;
        }
        touched[socket_idx] = true;
        let socket = &sockets[socket_idx];
        let timestamp = crate::now_ts(start);
        pending[socket_idx] = drain_admission(
            socket,
            cfg.batching,
            batch,
            cfg.recv_rounds,
            buf,
            |peer, data| {
                let entry = conns
                    .entry(peer)
                    .or_insert_with(|| new_shared_pool_conn(cfg, peer, socket_idx));
                let _ = entry.conn.feed_recv_buf(data, timestamp);
                entry.data_events += 1;
                entry.last_data_at = Instant::now();
            },
        );
    }

    for event in events.iter() {
        let socket_idx = event.token().0;
        let Some(socket) = sockets.get(socket_idx) else {
            continue;
        };
        if socket_idx < touched.len() && touched[socket_idx] {
            continue;
        }
        if !mark_served(touched, sockets.len(), socket_idx) {
            continue;
        }
        let timestamp = crate::now_ts(start);
        pending[socket_idx] = drain_admission(
            socket,
            cfg.batching,
            batch,
            cfg.recv_rounds,
            buf,
            |peer, data| {
                let entry = conns
                    .entry(peer)
                    .or_insert_with(|| new_shared_pool_conn(cfg, peer, socket_idx));
                let _ = entry.conn.feed_recv_buf(data, timestamp);
                entry.data_events += 1;
                entry.last_data_at = Instant::now();
            },
        );
    }
}

fn drive_shared_pool_connections(
    conns: &mut HashMap<SocketAddr, SharedPoolConn>,
    sockets: &[UdpSocket],
    start: Instant,
    stream_len: Duration,
) {
    let timestamp = crate::now_ts(start);
    for conn in conns.values_mut() {
        conn.timers.fire_expired(timestamp, &mut conn.conn);
        let socket = &sockets[conn.socket_idx];
        while let Some(output) = conn
            .conn
            .poll_output()
            .expect("exact-size output materializes")
        {
            match output {
                srt_proto::ConnectionOutput::SendPacket(bytes) => {
                    let _ = socket.send_to(&bytes, conn.peer);
                }
                other => conn.timers.apply_output(&other, timestamp),
            }
        }
        while let Some(event) = conn.conn.poll_event() {
            match event {
                ConnectionEvent::Connected => {
                    conn.connected = true;
                    conn.stream_deadline = Some(Instant::now() + stream_len);
                }
                ConnectionEvent::DataReceived { payload, .. } if conn.diag.is_some() => {
                    let _ = crate::qual_payload::note_received_payload(&payload, &mut conn.diag);
                }
                ConnectionEvent::Disconnected { reason } => {
                    conn.torn_down |= !crate::is_ordered_close(&reason);
                    conn.connected = false;
                }
                _ => {}
            }
        }
    }
}

fn shared_pool_stats(conns: HashMap<SocketAddr, SharedPoolConn>) -> Vec<ConnStats> {
    conns
        .into_values()
        .map(|mut conn| {
            let mut stats = ConnStats {
                // stream_deadline is Some as soon as Connected has fired
                // (see the struct doc) -- a session that streamed everything
                // and then tripped SRT's own peer-idle timeout is still a
                // success, not "never connected".
                connected: conn.stream_deadline.is_some(),
                torn_down: conn.torn_down,
                data_events: conn.data_events,
                ..Default::default()
            };
            if let Some(receiver_stats) = conn.conn.receiver_stats() {
                stats.has_stats = true;
                stats.core_total = receiver_stats.total_received;
                stats.secondary_a = receiver_stats.total_lost;
                stats.secondary_b = receiver_stats.total_duplicates;
                stats.rtt_us = receiver_stats.rtt as u64;
            }
            crate::qual_payload::finish_diag_stats(&mut conn.diag, &mut stats);
            stats
        })
        .collect()
}

fn run_shared_pool_shard(
    cfg: &BenchConfig,
    mine: &[usize],
    pool_sockets: usize,
    start: Instant,
) -> Vec<ConnStats> {
    let mut poll = Poll::new().expect("mio Poll::new");
    let mut events = Events::with_capacity(1024);

    let mut sockets: Vec<UdpSocket> = Vec::with_capacity(mine.len());
    for (token, &pool_index) in mine.iter().enumerate() {
        let addr = SocketAddr::new(
            std::net::IpAddr::from([0, 0, 0, 0]),
            cfg.port + pool_index as u16,
        );
        let mut socket = UdpSocket::bind(addr).expect("bind shared-pool socket");
        let _ = srt_transport::advanced::platform::set_sock_bufs(
            socket.as_raw_fd(),
            cfg.sock_buf_bytes,
        );
        poll.registry()
            .register(&mut socket, Token(token), Interest::READABLE)
            .expect("register shared-pool socket");
        sockets.push(socket);
    }

    let mut conns: HashMap<SocketAddr, SharedPoolConn> = HashMap::new();
    let expected_connections = (0..cfg.connections)
        .filter(|connection| mine.contains(&(connection % pool_sockets)))
        .count();
    let connect_deadline = Instant::now() + crate::CONNECT_TIMEOUT;
    let stream_len = Duration::from_secs_f64(cfg.duration_secs);
    let run_deadline = Instant::now() + stream_len + IDLE_GRACE + Duration::from_secs(30);
    let mut buf = [0u8; 2048];
    let mut admit_batch = RecvBatch::new();
    let mut admission_pending = vec![false; sockets.len()];
    let mut admission_touched = Vec::new();

    loop {
        let now = Instant::now();
        if now >= run_deadline {
            break;
        }
        let all_terminal = conns
            .values()
            .all(|conn| shared_pool_conn_is_terminal(conn, now, connect_deadline));
        if shared_pool_can_stop(
            conns.len(),
            expected_connections,
            all_terminal,
            now >= connect_deadline,
        ) {
            break;
        }
        let timeout = if admission_pending.iter().any(|&pending| pending) {
            Duration::ZERO
        } else {
            TIMER_TICK
        };
        poll.poll(&mut events, Some(timeout)).ok();

        admit_shared_pool_events(
            &events,
            &sockets,
            cfg,
            &mut admit_batch,
            &mut buf,
            &mut conns,
            start,
            &mut admission_pending,
            &mut admission_touched,
        );
        drive_shared_pool_connections(&mut conns, &sockets, start, stream_len);
    }

    shared_pool_stats(conns)
}

fn shared_pool_can_stop(
    observed_connections: usize,
    expected_connections: usize,
    all_terminal: bool,
    past_connect_deadline: bool,
) -> bool {
    all_terminal && (observed_connections == expected_connections || past_connect_deadline)
}

/// One accepted connection on an acceptor thread: dedicated socket
/// connected to the peer's exact tuple + protocol state.
struct PoolSlot {
    /// Ended mid-stream rather than by the ordered close.
    torn_down: bool,
    conn: Conn,
    /// Live connected state: flips false on `Disconnected`, feeding
    /// `slot_is_terminal` so a dropped connection is promptly recognized
    /// as done. Always starts true (a slot only exists post-promotion,
    /// i.e. after `Connected` already fired).
    connected: bool,
    /// Never reset once true: a session that finished streaming and then
    /// legitimately tripped SRT's own peer-idle timeout (normal once the
    /// sender stops -- it can happen well before this loop notices and
    /// exits) is still a *successful* connection for reporting purposes.
    /// `connected` alone would misreport perfect delivery as "admitted
    /// no connections" the moment the live flag flips.
    ever_connected: bool,
    data_events: u64,
    diag: Option<crate::qual_payload::DiagStats>,
    poisoned: bool,
    /// Wall-clock deadline for this connection's stream, set once at slot
    /// creation (promotion only happens after the handshake completes, so
    /// every slot starts connected).
    stream_deadline: Instant,
    /// Wall-clock time of the last datagram received from the peer, used
    /// to detect a genuinely stalled connection (see `slot_is_terminal`)
    /// instead of stopping on a fixed wall-clock window that can drift out
    /// of sync with the peer's own window under load.
    last_data_at: Instant,
}

/// A slot is done -- either it disconnected, ran its full duration, or went
/// idle past `IDLE_GRACE` -- and the acceptor no longer needs to service it
/// to make progress. A slot is only ever created post-`Connected` (there's
/// no "never connected" state to represent), so `connect_deadline` is
/// unused -- `srt_lifecycle::is_terminal` only consults it when
/// `stream_deadline` is `None`, which never happens here.
fn slot_is_terminal(slot: &PoolSlot, now: Instant) -> bool {
    srt_lifecycle::is_terminal(
        slot.connected,
        Some(slot.stream_deadline),
        slot.last_data_at,
        now,
        now,
        IDLE_GRACE,
    )
}

/// How long a connected slot may go without a datagram from its peer
/// before it's retired as stalled, even if the protocol layer hasn't
/// itself noticed a disconnect.
const IDLE_GRACE: Duration = Duration::from_secs(10);

fn bind_reuseport(port: u16, sock_buf_bytes: usize) -> std::io::Result<UdpSocket> {
    Ok(UdpSocket::from_std(
        srt_transport::advanced::platform::bind_reuseport(port, sock_buf_bytes)?,
    ))
}

/// Drain outputs for an unconnected (handshake-phase) connection: sends go
/// via send_to to the peer; timers apply to the manual store. Returns true
/// when a send failed (treat the pending handshake as dead).
fn drain_conn_outputs(
    conn: &mut SrtConnection,
    timers: &mut srt_transport::advanced::driver::ManualTimerStore,
    socket: &UdpSocket,
    destination: SocketAddr,
    now: srt_proto::Timestamp,
) -> bool {
    use srt_proto::ConnectionOutput;
    let mut refused = false;
    while let Some(out) = conn.poll_output().expect("exact-size output materializes") {
        match out {
            ConnectionOutput::SendPacket(bytes) => {
                if socket.send_to(&bytes, destination).is_err() {
                    refused = true;
                }
            }
            other => timers.apply_output(&other, now),
        }
    }
    refused
}

/// Multi-acceptor single-port receiver (`--ingress reuseport-multi=K`,
/// K>1): K SO_REUSEPORT acceptor threads share the base port; the kernel
/// hashes each flow's source tuple to one of them. Each acceptor
/// completes the handshake for every flow routed to it, then -- once, and
/// only once, that flow reaches `Connected` -- promotes it to a dedicated
/// connected socket and its own slot. Before `Connected`, every flow is
/// serviced off this thread's shared listener socket, dispatched by peer
/// address, exactly like `SharedPool`; a still-handshaking flow never gets
/// its own socket.
///
/// The kernel always prefers an exact-4-tuple connected-socket match over
/// the reuseport hash, so once a flow is `Connected`, giving it a private
/// socket is safe *for that flow* regardless of group size -- the whole
/// reuseport-hash hazard below is specifically about *other, still-
/// unconnected* flows losing their footing when a new member joins the
/// group. That's why promotion is gated on `Connected` and nothing else:
/// an unbonded connection promotes to a *local* slot on the same thread
/// that admitted it (no `WorkerRouter` consultation needed -- there's no
/// group affinity constraint to honor); a bonded leg consults
/// `srt_lifecycle::WorkerRouter` once, at that same moment, to learn its
/// group's owner, and only differs in *where* the private socket ends up:
/// a local slot if this thread already owns the group, or a one-shot
/// handoff to the owner's thread if not.
///
/// Promoting *every* connection (not just relocating bond legs) is the
/// point, not a compromise: task-per-connection steady-state service,
/// same idiom `PerPort` already uses successfully, replaces the earlier
/// design's shared per-worker maintenance loop iterating every live peer
/// sequentially every tick -- which measurably bottlenecks several other
/// runtimes' backends at real throughput (see their module docs' "KNOWN
/// LIMITATION" notes). mio's own per-operation cost is cheap enough that
/// this bottleneck was never visible here, but the fix is the same shape
/// for every runtime, and mio is the reference implementation for it.
///
/// The residual hazard -- every *new* socket bound into this port's
/// reuseport group perturbs Linux's default (non-eBPF) hash, which can
/// reroute some other still-pending flow's next datagram to a different
/// acceptor mid-handshake -- is real but transient: `connect()` removes
/// the socket from the group again, so the group returns to K and the
/// displaced flows return with it (measured net zero; see
/// crates/srt-transport/tests/reuseport_rehash.rs). The exposure is the
/// few microseconds between the two syscalls, and a CONCLUSION landing
/// inside that window is recovered by cookie routing rather than lost.
///
/// A fixed per-tick promotion budget used to live here to spread that
/// churn out. It was removed once storm loss was traced to arrival
/// concurrency instead: sweeping `--connect-concurrency` at N=150 moved
/// listener loss 11 -> 35 -> 105 -> 113 for 1/10/50/150, while the
/// promotion A/B at that point was indistinguishable (off 91/98/91, on
/// 58/159/106). It was pacing something that was not the cause, and it
/// left this backend as the only one whose promotion timing differed
/// from the other five.
fn run_pool_receiver(cfg: BenchConfig, k: usize) {
    use std::sync::mpsc;

    let worker_count = k.min(cfg.connections);
    let start = Instant::now();
    let router: crate::SharedWorkerRouter =
        Arc::new(Mutex::new(srt_lifecycle::WorkerRouter::new(worker_count)));
    // One set of counters for every acceptor thread; see
    // `srt_transport::advanced::telemetry::IngressTelemetry`.
    let telemetry = Arc::new(srt_transport::advanced::telemetry::IngressTelemetry::new());

    // All channels must exist before any thread is spawned: promote_slot
    // indexes `senders` by owner worker index, so every thread needs the
    // full, final-length vector -- not a partial one containing only the
    // channels created so far. Cloning `senders` mid-loop (as it grows one
    // element per iteration) would hand worker 0 a 1-element slice and
    // panic the first time a handoff resolves to any later worker.
    let (senders, receivers): (Vec<_>, Vec<_>) = (0..worker_count)
        .map(|_| mpsc::channel::<WorkerMessage>())
        .unzip();
    let handoff_diagnostics = crate::runtimes::new_handoff_diagnostics();

    let mut handles = Vec::with_capacity(worker_count);
    for (worker_index, rx) in receivers.into_iter().enumerate() {
        let router = router.clone();
        let telemetry = telemetry.clone();
        let all_senders = senders.clone();
        let handoff_diagnostics = handoff_diagnostics.clone();
        let cfg = cfg.clone();
        handles.push(
            std::thread::Builder::new()
                .name(format!("srt-acceptor-{worker_index}"))
                .spawn(move || {
                    run_pool_acceptor(
                        cfg,
                        worker_index,
                        start,
                        router,
                        all_senders,
                        rx,
                        telemetry,
                        handoff_diagnostics,
                    )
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
    // Always report, not gated on the receiver's own --bond (bonding is a
    // sender-side choice; the receiver learns it from the handshake); a
    // nonzero handoff count is the proof the bond-affinity path fired.
    eprintln!("{}", telemetry.report("mio"));
    agg.print(start);
    if !agg.any_connected {
        eprintln!("[bench-mio] pool receiver admitted no connections");
        std::process::exit(1);
    }
}

struct PoolAcceptorContext<'a> {
    cfg: &'a BenchConfig,
    handoff_diag: &'a crate::runtimes::HandoffDiagnostics,
    worker_index: usize,
    start: Instant,
    admission: &'a srt_transport::advanced::admission::AdmissionOptions,
    router: &'a crate::SharedWorkerRouter,
    senders: &'a [mpsc::Sender<WorkerMessage>],
    telemetry: &'a srt_transport::advanced::telemetry::IngressTelemetry,
    poll: &'a mut Poll,
    next_token: &'a mut usize,
    slots: &'a mut Vec<PoolSlot>,
    token_index: &'a mut HashMap<usize, usize>,
}

fn drain_pool_handoffs(
    context: &mut PoolAcceptorContext<'_>,
    peers: &mut srt_transport::advanced::admission::PeerTable,
    handoffs: &mpsc::Receiver<WorkerMessage>,
    stream_len: Duration,
) {
    while let Ok(message) = handoffs.try_recv() {
        let handoff = match message {
            WorkerMessage::Handoff(handoff) => handoff,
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
            WorkerMessage::Finished { .. } => continue,
        };
        let peer = handoff.socket.peer_addr().ok();
        let initial = peer
            .and_then(|peer| crate::runtimes::take_handoff_diagnostics(context.handoff_diag, peer));
        let mut socket = UdpSocket::from_std(handoff.socket);
        let token = Token(*context.next_token);
        *context.next_token += 1;
        if context
            .poll
            .registry()
            .register(&mut socket, token, Interest::READABLE)
            .is_err()
        {
            continue;
        }
        let mut conn = Conn::new(handoff.conn, socket);
        conn.fire_expired(crate::now_ts(context.start));
        conn.drain_outputs(crate::now_ts(context.start));
        let now = Instant::now();
        context.token_index.insert(token.0, context.slots.len());
        context.slots.push(PoolSlot {
            torn_down: false,
            conn,
            connected: true,
            ever_connected: true,
            data_events: 0,
            diag: initial.map(|peer| peer.stats).or_else(|| {
                context
                    .cfg
                    .diag_expected_ticks
                    .map(crate::qual_payload::DiagStats::new)
            }),
            poisoned: false,
            stream_deadline: now + stream_len,
            last_data_at: now,
        });
    }
}

fn service_pool_events(
    context: &mut PoolAcceptorContext<'_>,
    peers: &mut srt_transport::advanced::admission::PeerTable,
    events: &Events,
    listener: &UdpSocket,
    admit_batch: &mut RecvBatch,
    buf: &mut [u8; 2048],
    admission_pending: &mut bool,
) {
    let batching = context.cfg.batching;
    let admission = context.admission;
    let worker_index = context.worker_index;
    let senders = context.senders;
    let telemetry = context.telemetry;
    let mut admission_served = false;
    if *admission_pending {
        *admission_pending = drain_admission(
            listener,
            batching,
            admit_batch,
            context.cfg.recv_rounds,
            buf,
            |peer, data| {
                peers.admit_and_forward(
                    peer,
                    data,
                    crate::now_ts(context.start),
                    admission,
                    worker_index,
                    senders,
                    telemetry,
                );
            },
        );
        admission_served = true;
    }
    for event in events.iter() {
        match event.token().0 {
            0 => {
                if !admission_served {
                    *admission_pending = drain_admission(
                        listener,
                        batching,
                        admit_batch,
                        context.cfg.recv_rounds,
                        buf,
                        |peer, data| {
                            peers.admit_and_forward(
                                peer,
                                data,
                                crate::now_ts(context.start),
                                admission,
                                worker_index,
                                senders,
                                telemetry,
                            );
                        },
                    );
                    admission_served = true;
                }
            }
            index => service_slot_event(
                context.slots,
                context.token_index,
                Token(index),
                buf,
                context.start,
            ),
        }
    }
}

fn collect_pool_promotions(
    peers: &mut srt_transport::advanced::admission::PeerTable,
    diagnostics: &mut crate::qual_payload::ListenerDiagnostics,
    stream_len: Duration,
) -> Vec<SocketAddr> {
    let mut newly_connected = Vec::new();
    for (peer, p) in peers.iter_direct_for_bench() {
        let mut just_connected = false;
        let logical_peer = p.logical_peer_id();
        while let Some(event) = p.conn.poll_event() {
            just_connected |= p.apply_event(&event);
            diagnostics.note_event(logical_peer, &event);
        }
        if just_connected {
            p.stream_deadline = Some(Instant::now() + stream_len);
            newly_connected.push(*peer);
        }
    }
    newly_connected
}

fn promote_pool_peers(
    context: &mut PoolAcceptorContext<'_>,
    peers: &mut srt_transport::advanced::admission::PeerTable,
    diagnostics: &mut crate::qual_payload::ListenerDiagnostics,
    newly_connected: Vec<SocketAddr>,
) {
    for peer in newly_connected {
        let extension = peers
            .direct_for_bench(peer)
            .and_then(|p| p.conn.peer_group_extension());
        let decision = pool_promotion_decision_with_extension(context, peer, extension);
        match decision {
            srt_lifecycle::PromotionDecision::StayOnListener => {}
            srt_lifecycle::PromotionDecision::RelocateTo(owner) => {
                let Some(p) = peers.remove_direct_for_bench(peer) else {
                    continue;
                };
                let initial = diagnostics.remove(&p.logical_peer_id());
                relocate_to_owner(
                    context.cfg.port,
                    context.cfg.sock_buf_bytes,
                    peer,
                    p.conn,
                    owner,
                    context.senders,
                    context.telemetry,
                    initial,
                    context.handoff_diag,
                );
            }
            srt_lifecycle::PromotionDecision::PromoteHere => {
                let Some(p) = peers.remove_direct_for_bench(peer) else {
                    continue;
                };
                let initial = diagnostics.remove(&p.logical_peer_id()).or_else(|| {
                    context
                        .cfg
                        .diag_expected_ticks
                        .map(crate::qual_payload::PeerDiagnostics::new)
                });
                promote_locally(
                    context.poll,
                    context.next_token,
                    context.cfg.port,
                    context.cfg.sock_buf_bytes,
                    peer,
                    p.conn,
                    context.start,
                    Duration::from_secs_f64(context.cfg.duration_secs),
                    initial,
                    context.slots,
                    context.token_index,
                    context.telemetry,
                );
            }
        }
    }
}

fn pool_promotion_decision_with_extension(
    context: &PoolAcceptorContext<'_>,
    peer: SocketAddr,
    extension: Option<GroupExtensionData>,
) -> srt_lifecycle::PromotionDecision {
    crate::decide_promotion_for(
        context.cfg,
        context.router,
        context.worker_index,
        peer,
        crate::group_from_extension(extension),
    )
}

#[expect(
    clippy::too_many_arguments,
    reason = "acceptor configuration, router, channels, telemetry and diagnostic handoff map"
)]
fn run_pool_acceptor(
    cfg: BenchConfig,
    worker_index: usize,
    start: Instant,
    router: crate::SharedWorkerRouter,
    senders: Vec<mpsc::Sender<WorkerMessage>>,
    handoffs: mpsc::Receiver<WorkerMessage>,
    telemetry: Arc<srt_transport::advanced::telemetry::IngressTelemetry>,
    handoff_diagnostics: crate::runtimes::HandoffDiagnostics,
) -> Vec<ConnStats> {
    let mut poll = Poll::new().expect("mio Poll::new");
    let mut events = Events::with_capacity(1024);
    let mut listener = match bind_reuseport(cfg.port, cfg.sock_buf_bytes) {
        Ok(l) => l,
        Err(e) => {
            eprintln!("[bench-mio] acceptor {worker_index}: bind {e}");
            return Vec::new();
        }
    };
    poll.registry()
        .register(&mut listener, Token(0), Interest::READABLE)
        .expect("register listener");

    // Every flow lives here from admission through `Connected` -- dispatched
    // by peer address off the *same* listener socket used for admission,
    // exactly like `SharedPool`. A flow leaves `peers` only when it is
    // promoted or relocated -- so it is always either mid-handshake here,
    // or fully promoted into `slots`, never in between.
    let mut peers = srt_transport::advanced::admission::PeerTable::new();
    let mut diagnostics = crate::qual_payload::ListenerDiagnostics::new(cfg.diag_expected_ticks);
    let admission = cfg.admission_options(std::process::id(), cfg.cookie_routing);
    // Promoted connections -- local or handed off in from another
    // acceptor -- each with a dedicated connected socket and mio token,
    // driven by `service_slot_event`/`maintain_slots` like any other
    // established connection.
    let mut slots: Vec<PoolSlot> = Vec::new();
    // token.0 -> index in `slots`, maintained alongside every push below --
    // see `service_slot_event`'s doc for why this matters at #4's scale.
    let mut token_index: HashMap<usize, usize> = HashMap::new();
    let mut next_token: usize = 1;
    let connect_deadline = Instant::now() + crate::CONNECT_TIMEOUT;
    let stream_len = Duration::from_secs_f64(cfg.duration_secs);
    // Absolute safety net so a hung peer or a stuck protocol state can
    // never wedge this thread forever, no matter what `is_terminal`
    // and `connect_deadline` decide. Sized off the run's own duration
    // (plus idle grace and margin) rather than a fixed constant so it
    // never truncates a legitimate long soak run.
    let run_deadline = Instant::now() + stream_len + IDLE_GRACE + Duration::from_secs(30);

    // Hoisted admission batch buffers: one allocation for the acceptor's
    // whole life, reused every readability event instead of once per event
    // (hot-path rule).
    let mut admit_batch = RecvBatch::new();
    let mut buf = [0u8; 2048];
    let mut admission_pending = false;
    let mut outbound = Vec::new();

    {
        let mut context = PoolAcceptorContext {
            cfg: &cfg,
            handoff_diag: &handoff_diagnostics,
            worker_index,
            start,
            admission: &admission,
            router: &router,
            senders: &senders,
            telemetry: &telemetry,
            poll: &mut poll,
            next_token: &mut next_token,
            slots: &mut slots,
            token_index: &mut token_index,
        };
        loop {
            let now = Instant::now();
            if now >= run_deadline {
                break;
            }
            // Vacuously true while nothing exists yet, so an acceptor that
            // never admits anything still exits once the connect window
            // closes instead of hanging on an empty guard.
            let all_terminal = peers.all_terminal(now, connect_deadline, IDLE_GRACE)
                && context.slots.iter().all(|s| slot_is_terminal(s, now));
            if crate::shutdown::requested() || (now >= connect_deadline && all_terminal) {
                break;
            }
            let timeout = if admission_pending {
                Duration::ZERO
            } else {
                TIMER_TICK
            };
            context.poll.poll(&mut events, Some(timeout)).ok();

            drain_pool_handoffs(&mut context, &mut peers, &handoffs, stream_len);

            service_pool_events(
                &mut context,
                &mut peers,
                &events,
                &listener,
                &mut admit_batch,
                &mut buf,
                &mut admission_pending,
            );

            // Drain table-owned INDUCTION replies and all pending peer
            // packets before moving a connected peer off the listener.
            let now = crate::now_ts(start);
            while peers.has_pending_output(now) {
                peers.poll_outbound(now, &mut outbound);
                for (peer, packet) in outbound.drain(..) {
                    let _ = listener.send_to(&packet, peer);
                }
            }
            let newly_connected = collect_pool_promotions(&mut peers, &mut diagnostics, stream_len);
            promote_pool_peers(&mut context, &mut peers, &mut diagnostics, newly_connected);
            crate::runtimes::prune_retired_diagnostics(&mut diagnostics, &mut peers);
            maintain_slots(context.slots, start);
        }
    }

    let mut stats: Vec<ConnStats> = peers
        .into_iter()
        .map(|(peer, p)| {
            // Free this tuple's (and, if it was the last member, its
            // group's) router bookkeeping now that the connection is
            // fully done -- a no-op if this peer never touched the
            // router (unbonded). Without this a long-running listener
            // would leak router state forever; a short bench run doesn't
            // strictly need it, but this is meant to read like ordinary
            // application code, not a one-shot script.
            if let Ok(mut router) = router.lock() {
                router.release(&peer);
            }
            let logical_peer = p.logical_peer_id();
            let mut s = ConnStats {
                // stream_deadline is Some as soon as Connected has ever
                // fired -- see the struct doc. A session that streamed
                // everything and then legitimately tripped SRT's own
                // peer-idle timeout is still a success, not "never
                // connected".
                connected: p.stream_deadline.is_some(),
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
    diagnostics.clear();
    stats.extend(slots_to_stats(slots));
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
    let socket = match srt_transport::advanced::platform::bind_reuseport(port, sock_buf_bytes) {
        Ok(s) => s,
        Err(e) => {
            eprintln!("[bench-mio] relocate {peer}: bind {e}");
            return;
        }
    };
    if socket.connect(peer).is_err() {
        eprintln!("[bench-mio] relocate {peer}: connect failed");
        return;
    }
    crate::runtimes::stash_handoff_diagnostics(handoff_diagnostics, peer, initial);
    let message = WorkerMessage::Handoff(Box::new(Handoff {
        socket,
        conn: pending_conn,
    }));
    if senders[owner].send(message).is_err() {
        let _ = crate::runtimes::take_handoff_diagnostics(handoff_diagnostics, peer);
        eprintln!("[bench-mio] relocate {peer}: owner {owner} channel closed");
    } else {
        telemetry.record_handoff();
    }
}

/// Promote a connection to a dedicated connected socket on *this* thread:
/// bind a fresh reuseport socket, connect it to the peer, register it
/// with `poll` under a new token, and push it into `slots` -- the same
/// shape as a handoff arrival, just executed synchronously instead of
/// over a channel, since the destination thread is this one.
#[expect(
    clippy::too_many_arguments,
    reason = "poll, token, socket config, connection and slot tables needed to promote inline"
)]
fn promote_locally(
    poll: &mut Poll,
    next_token: &mut usize,
    port: u16,
    sock_buf_bytes: usize,
    peer: SocketAddr,
    pending_conn: SrtConnection,
    start: Instant,
    stream_len: Duration,
    initial: Option<crate::qual_payload::PeerDiagnostics>,
    slots: &mut Vec<PoolSlot>,
    token_index: &mut HashMap<usize, usize>,
    telemetry: &srt_transport::advanced::telemetry::IngressTelemetry,
) {
    let mut socket = match bind_reuseport(port, sock_buf_bytes) {
        Ok(s) => s,
        Err(e) => {
            eprintln!("[bench-mio] promote {peer}: bind {e}");
            return;
        }
    };
    if socket.connect(peer).is_err() {
        eprintln!("[bench-mio] promote {peer}: connect failed");
        return;
    }
    let token = Token(*next_token);
    *next_token += 1;
    if poll
        .registry()
        .register(&mut socket, token, Interest::READABLE)
        .is_err()
    {
        eprintln!("[bench-mio] promote {peer}: register failed");
        return;
    }
    let mut conn = Conn::new(pending_conn, socket);
    conn.fire_expired(crate::now_ts(start));
    conn.drain_outputs(crate::now_ts(start));
    let now = Instant::now();
    token_index.insert(token.0, slots.len());
    slots.push(PoolSlot {
        torn_down: false,
        conn,
        connected: true,
        ever_connected: true,
        data_events: 0,
        diag: initial.map(|peer| peer.stats),
        poisoned: false,
        stream_deadline: now + stream_len,
        last_data_at: now,
    });
    telemetry.record_local_promotion();
}

/// Service one readiness event against an established slot by token:
/// drain queued datagrams, feed them to the protocol, track data/idle
/// bookkeeping. Shared between `ReuseportMulti`'s merged acceptor/worker
/// loop and `ReuseportSingle`'s pure worker loop -- both drive an
/// identical `Vec<PoolSlot>` to completion once a connection is
/// promoted; they only differ in how slots *arrive* (promoted locally
/// plus occasional handoff-in, vs handoff-in only).
///
/// `token_index` maps a token to its position in `slots` -- an O(1)
/// lookup, not a linear scan. That distinction used to be free when
/// `slots` only ever held rare cross-thread bond handoffs (a handful of
/// entries at most), but #4 now promotes *every* connection through this
/// same path once it's `Connected` (see `run_pool_acceptor`'s module
/// doc), so `slots` can hold every connection a worker owns -- a scan
/// per incoming datagram at that size is real, avoidable overhead.
fn service_slot_event(
    slots: &mut [PoolSlot],
    token_index: &HashMap<usize, usize>,
    token: Token,
    buf: &mut [u8],
    start: Instant,
) {
    let Some(slot) = token_index.get(&token.0).and_then(|&i| slots.get_mut(i)) else {
        return;
    };
    let t = crate::now_ts(start);
    loop {
        match slot.conn.socket().recv(buf) {
            Ok(n) => {
                let _ = slot.conn.protocol_mut().feed_recv_buf(&buf[..n], t);
                slot.data_events += 1;
                slot.last_data_at = Instant::now();
            }
            Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => break,
            Err(e) if e.kind() == std::io::ErrorKind::ConnectionRefused => {
                slot.poisoned = true;
                break;
            }
            Err(_) => break,
        }
    }
}

/// Per-tick maintenance across every established slot: fire timers,
/// drain outputs, react to Disconnected, recover from poison.
fn maintain_slots(slots: &mut [PoolSlot], start: Instant) {
    let t = crate::now_ts(start);
    for slot in slots.iter_mut() {
        slot.conn.fire_expired(t);
        if slot.conn.drain_outputs(t) {
            slot.poisoned = true;
        }
        while let Some(ev) = slot.conn.protocol_mut().poll_event() {
            match ev {
                ConnectionEvent::DataReceived { payload, .. } if slot.diag.is_some() => {
                    let _ = crate::qual_payload::note_received_payload(&payload, &mut slot.diag);
                }
                ConnectionEvent::Disconnected { reason } => {
                    slot.torn_down |= !crate::is_ordered_close(&reason);
                    slot.connected = false;
                }
                _ => {}
            }
        }
        if slot.poisoned {
            // Reconnect clears ECONNREFUSED poison on connected UDP.
            if let Ok(peer) = slot.conn.socket().peer_addr() {
                let _ = slot.conn.socket().connect(peer);
                slot.poisoned = false;
            }
        }
    }
}

fn slots_to_stats(slots: Vec<PoolSlot>) -> Vec<ConnStats> {
    slots
        .into_iter()
        .map(|mut slot| {
            let mut s = ConnStats {
                connected: slot.ever_connected,
                data_events: slot.data_events,
                ..Default::default()
            };
            if let Some(st) = slot.conn.protocol().receiver_stats() {
                s.has_stats = true;
                s.core_total = st.total_received;
                s.secondary_a = st.total_lost;
                s.secondary_b = st.total_duplicates;
                s.rtt_us = st.rtt as u64;
            }
            crate::qual_payload::finish_diag_stats(&mut slot.diag, &mut s);
            s
        })
        .collect()
}

// ---------------------------------------------------------------------------
// #3: ReuseportSingle -- one acceptor, W dedicated worker threads, every
// promoted connection (bonded or not) routed via
// srt_lifecycle::WorkerRouter. Unlike #4 (ReuseportMulti), admission and
// steady-state service are always on different threads, even in the
// common non-bonded case.
// ---------------------------------------------------------------------------

fn run_reuseport_single(cfg: BenchConfig, workers: usize) {
    let worker_count = workers.min(cfg.connections).max(1);
    let start = Instant::now();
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
                .spawn(move || run_worker(cfg, worker_index, start, rx, handoff_diagnostics))
                .expect("spawn worker"),
        );
    }

    run_single_acceptor(&cfg, start, &router, &senders, &handoff_diagnostics);

    // Proves routing (and, when bonds are in play, group affinity)
    // actually engaged in this run rather than sitting dead -- every
    // connection goes through the router here (unlike #4's registry,
    // consulted only for bonded legs), so a nonzero tuple count on its
    // own only proves routing fired; the group count is what proves
    // bonds specifically were exercised.
    if cfg.bond_mode != BondMode::None
        && let Ok(router) = router.lock()
    {
        eprintln!(
            "[bench-mio] reuseport-single: routed {} tuples into {} bond groups",
            router.active_tuple_count(),
            router.active_group_count()
        );
    }

    let mut agg = Aggregate::new(cfg.clone());
    for handle in handles {
        for stats in handle.join().expect("worker panicked") {
            agg.add(stats);
        }
    }
    agg.print(start);
    if !agg.any_connected {
        eprintln!("[bench-mio] reuseport-single admitted no connections");
        std::process::exit(1);
    }
}

/// The one acceptor: admits every flow on the shared reuseport port,
/// drives handshakes to Connected, and routes each promotion -- bonded
/// or not -- to a worker via `SharedWorkerRouter`. Unlike
/// `run_pool_acceptor`, this never services steady-state traffic itself;
/// once a connection is routed, it is entirely a worker's problem. Tells
/// every worker exactly how many connections it will ever receive once
/// admission winds down, so a worker can distinguish "no more are coming"
/// from "none have arrived yet" instead of guessing off a wall clock.
struct SinglePending {
    conn: SrtConnection,
    timers: srt_transport::advanced::driver::ManualTimerStore,
    connected: bool,
    diag: Option<crate::qual_payload::PeerDiagnostics>,
    created_at: Instant,
}

fn new_single_pending(cfg: &BenchConfig) -> SinglePending {
    SinglePending {
        conn: SrtConnection::new_listener({
            let mut options = ConnectionOptions {
                socket_id: std::process::id(),
                tsbpd_delay: cfg.latency_ms,
                ..Default::default()
            };
            cfg.apply_protocol_options(&mut options);
            options
        }),
        timers: srt_transport::advanced::driver::ManualTimerStore::new(),
        connected: false,
        diag: cfg
            .diag_expected_ticks
            .map(crate::qual_payload::PeerDiagnostics::new),
        created_at: Instant::now(),
    }
}

#[expect(
    clippy::too_many_arguments,
    reason = "split borrows of listener, recv batch, pending map and admission flag"
)]
fn admit_single_events(
    events: &Events,
    listener: &UdpSocket,
    cfg: &BenchConfig,
    batch: &mut RecvBatch,
    buf: &mut [u8],
    pending: &mut HashMap<SocketAddr, SinglePending>,
    start: Instant,
    admission_pending: &mut bool,
) {
    let mut admission_served = false;
    if *admission_pending {
        let timestamp = crate::now_ts(start);
        *admission_pending = drain_admission(
            listener,
            cfg.batching,
            batch,
            cfg.recv_rounds,
            buf,
            |peer, data| {
                let entry = pending
                    .entry(peer)
                    .or_insert_with(|| new_single_pending(cfg));
                let _ = entry.conn.feed_recv_buf(data, timestamp);
            },
        );
        admission_served = true;
    }
    for event in events.iter() {
        if event.token() != Token(0) {
            continue;
        }
        if admission_served {
            continue;
        }
        let t = crate::now_ts(start);
        *admission_pending = drain_admission(
            listener,
            cfg.batching,
            batch,
            cfg.recv_rounds,
            buf,
            |peer, data| {
                let entry = pending
                    .entry(peer)
                    .or_insert_with(|| new_single_pending(cfg));
                let _ = entry.conn.feed_recv_buf(data, t);
            },
        );
        admission_served = true;
    }
}

fn drive_single_pending(
    listener: &UdpSocket,
    pending: &mut HashMap<SocketAddr, SinglePending>,
    start: Instant,
) -> (Vec<SocketAddr>, Vec<SocketAddr>) {
    let t = crate::now_ts(start);
    let mut promote = Vec::new();
    let mut stale = Vec::new();
    for (peer, entry) in pending.iter_mut() {
        if entry.created_at.elapsed() >= crate::CONNECT_TIMEOUT {
            stale.push(*peer);
            continue;
        }
        entry.timers.fire_expired(t, &mut entry.conn);
        if drain_conn_outputs(&mut entry.conn, &mut entry.timers, listener, *peer, t) {
            stale.push(*peer);
            continue;
        }
        while let Some(event) = entry.conn.poll_event() {
            if matches!(&event, ConnectionEvent::Connected) {
                entry.connected = true;
            }
            if let Some(diag) = entry.diag.as_mut() {
                diag.note_event(&event);
            }
        }
        if entry.connected {
            promote.push(*peer);
        }
    }
    (stale, promote)
}

#[expect(
    clippy::too_many_arguments,
    reason = "pending handshake table, routing target, channel senders and diagnostic handoff map"
)]
fn route_single_promotions(
    cfg: &BenchConfig,
    pending: &mut HashMap<SocketAddr, SinglePending>,
    stale: Vec<SocketAddr>,
    promote: Vec<SocketAddr>,
    router: &crate::SharedWorkerRouter,
    senders: &[mpsc::Sender<WorkerMessage>],
    per_worker_count: &mut [usize],
    handoff_diagnostics: &crate::runtimes::HandoffDiagnostics,
) {
    for peer in stale {
        pending.remove(&peer);
    }
    for peer in promote {
        let Some(entry) = pending.remove(&peer) else {
            continue;
        };
        route_to_worker(
            cfg.port,
            cfg.sock_buf_bytes,
            peer,
            entry.conn,
            entry.diag,
            router,
            senders,
            per_worker_count,
            handoff_diagnostics,
        );
    }
}

fn run_single_acceptor(
    cfg: &BenchConfig,
    start: Instant,
    router: &crate::SharedWorkerRouter,
    senders: &[mpsc::Sender<WorkerMessage>],
    handoff_diagnostics: &crate::runtimes::HandoffDiagnostics,
) {
    let mut poll = Poll::new().expect("mio Poll::new");
    let mut events = Events::with_capacity(1024);
    let mut listener = match bind_reuseport(cfg.port, cfg.sock_buf_bytes) {
        Ok(l) => l,
        Err(e) => {
            eprintln!("[bench-mio] acceptor: bind {e}");
            for sender in senders {
                let _ = sender.send(WorkerMessage::Finished { total: 0 });
            }
            return;
        }
    };
    poll.registry()
        .register(&mut listener, Token(0), Interest::READABLE)
        .expect("register listener");

    let mut pending: HashMap<SocketAddr, SinglePending> = HashMap::new();
    let connect_deadline = Instant::now() + crate::CONNECT_TIMEOUT;
    let mut admit_batch = RecvBatch::new();
    let mut buf = [0u8; 2048];
    let mut per_worker_count = vec![0usize; senders.len()];
    let mut admission_pending = false;

    loop {
        let now = Instant::now();
        if now >= connect_deadline && pending.is_empty() {
            break;
        }
        let timeout = if admission_pending {
            Duration::ZERO
        } else {
            TIMER_TICK
        };
        poll.poll(&mut events, Some(timeout)).ok();

        admit_single_events(
            &events,
            &listener,
            cfg,
            &mut admit_batch,
            &mut buf,
            &mut pending,
            start,
            &mut admission_pending,
        );

        // Drive pending handshakes toward Connected, then route -- same
        // retain/promote split as run_pool_acceptor, and the same reason:
        // a connected entry must stay in `pending` until the routing loop
        // below reclaims it via `remove`, not get dropped inside `retain`.
        let (stale, promote) = drive_single_pending(&listener, &mut pending, start);
        route_single_promotions(
            cfg,
            &mut pending,
            stale,
            promote,
            router,
            senders,
            &mut per_worker_count,
            handoff_diagnostics,
        );
    }

    for (worker_index, sender) in senders.iter().enumerate() {
        let _ = sender.send(WorkerMessage::Finished {
            total: per_worker_count[worker_index],
        });
    }
}

/// Bind+connect the dedicated socket for a just-promoted connection, then
/// route it -- bonded or not -- to a worker via `WorkerRouter::assign`
/// and ship it once over that worker's channel. Every connection goes
/// through the router here (unlike #4's registry, which only bonded
/// connections consult): routing every promotion to a worker is this
/// strategy's whole point.
#[expect(
    clippy::too_many_arguments,
    reason = "worker socket, connection, routing target, channel senders and diagnostic handoff state"
)]
fn route_to_worker(
    port: u16,
    sock_buf_bytes: usize,
    peer: SocketAddr,
    pending_conn: SrtConnection,
    initial: Option<crate::qual_payload::PeerDiagnostics>,
    router: &crate::SharedWorkerRouter,
    senders: &[mpsc::Sender<WorkerMessage>],
    per_worker_count: &mut [usize],
    handoff_diagnostics: &crate::runtimes::HandoffDiagnostics,
) {
    let socket = match srt_transport::advanced::platform::bind_reuseport(port, sock_buf_bytes) {
        Ok(s) => s,
        Err(e) => {
            eprintln!("[bench-mio] route {peer}: bind {e}");
            return;
        }
    };
    if socket.connect(peer).is_err() {
        eprintln!("[bench-mio] route {peer}: connect failed");
        return;
    }

    let group = crate::group_from_extension(pending_conn.peer_group_extension());
    let worker = {
        let mut router = match router.lock() {
            Ok(r) => r,
            Err(_) => return, // poisoned: drop the leg rather than corrupt routing state
        };
        router.assign(peer, group, srt_lifecycle::RoutingMode::LeastTuples)
    };
    per_worker_count[worker] += 1;

    crate::runtimes::stash_handoff_diagnostics(handoff_diagnostics, peer, initial);
    let message = WorkerMessage::Handoff(Box::new(Handoff {
        socket,
        conn: pending_conn,
    }));
    if senders[worker].send(message).is_err() {
        let _ = crate::runtimes::take_handoff_diagnostics(handoff_diagnostics, peer);
        eprintln!("[bench-mio] route {peer}: worker {worker} channel closed");
    }
}

/// One worker thread: pure steady-state service for whatever connections
/// the acceptor routes to it. No admission logic at all -- that's fully
/// the acceptor's job in this strategy, unlike `ReuseportMulti` where
/// acceptor and worker are the same thread.
fn run_worker(
    cfg: BenchConfig,
    worker_index: usize,
    start: Instant,
    handoffs: mpsc::Receiver<WorkerMessage>,
    handoff_diagnostics: crate::runtimes::HandoffDiagnostics,
) -> Vec<ConnStats> {
    let mut poll = match Poll::new() {
        Ok(p) => p,
        Err(e) => {
            eprintln!("[bench-mio] worker {worker_index}: Poll::new {e}");
            return Vec::new();
        }
    };
    let mut events = Events::with_capacity(1024);
    let mut slots: Vec<PoolSlot> = Vec::new();
    let mut token_index: HashMap<usize, usize> = HashMap::new();
    let mut next_token: usize = 0;
    let stream_len = Duration::from_secs_f64(cfg.duration_secs);
    // No admission here, so no connect_deadline of its own to wait on --
    // just a generous absolute safety net plus the acceptor's own
    // `Finished` signal telling it precisely when no more are coming.
    let run_deadline =
        Instant::now() + crate::CONNECT_TIMEOUT + stream_len + IDLE_GRACE + Duration::from_secs(30);
    let mut expected: Option<usize> = None;
    let mut buf = [0u8; 2048];

    loop {
        let now = Instant::now();
        if now >= run_deadline {
            break;
        }
        if expected == Some(slots.len()) && slots.iter().all(|s| slot_is_terminal(s, now)) {
            break;
        }
        poll.poll(&mut events, Some(TIMER_TICK)).ok();

        while let Ok(message) = handoffs.try_recv() {
            match message {
                WorkerMessage::Finished { total } => expected = Some(total),
                // #3 has a single acceptor, so nothing is ever forwarded.
                WorkerMessage::Handshake { .. } => continue,
                WorkerMessage::Handoff(handoff) => {
                    let peer = handoff.socket.peer_addr().ok();
                    let initial = peer.and_then(|peer| {
                        crate::runtimes::take_handoff_diagnostics(&handoff_diagnostics, peer)
                    });
                    let mut socket = UdpSocket::from_std(handoff.socket);
                    let token = Token(next_token);
                    next_token += 1;
                    if poll
                        .registry()
                        .register(&mut socket, token, Interest::READABLE)
                        .is_err()
                    {
                        continue;
                    }
                    let mut conn = Conn::new(handoff.conn, socket);
                    conn.fire_expired(crate::now_ts(start));
                    conn.drain_outputs(crate::now_ts(start));
                    let now = Instant::now();
                    token_index.insert(token.0, slots.len());
                    slots.push(PoolSlot {
                        torn_down: false,
                        conn,
                        connected: true,
                        ever_connected: true,
                        data_events: 0,
                        diag: initial.map(|peer| peer.stats).or_else(|| {
                            cfg.diag_expected_ticks
                                .map(crate::qual_payload::DiagStats::new)
                        }),
                        poisoned: false,
                        stream_deadline: now + stream_len,
                        last_data_at: now,
                    });
                }
            }
        }

        for event in events.iter() {
            service_slot_event(&mut slots, &token_index, event.token(), &mut buf, start);
        }
        maintain_slots(&mut slots, start);
    }

    slots_to_stats(slots)
}

#[cfg(test)]
mod bond_affinity_tests {
    use super::*;

    // Claim/lookup/independence/concurrent-claims semantics for the
    // group-affinity registry pattern used to live here as standalone
    // tests against the ad-hoc `GroupRegistry` HashMap. Both mio's
    // `run_pool_acceptor` and tokio's `run_acceptor` now consult
    // `srt_lifecycle::WorkerRouter` instead (see `run_pool_receiver`'s
    // module doc) -- that exact set of properties is covered by
    // `srt_lifecycle`'s own `worker_router_upholds_invariants` property
    // test, which exercises the real type these `Handoff`/`WorkerMessage`
    // tests below feed into, rather than a since-unused HashMap.

    /// A Handoff carries socket+conn intact through the mpsc channel -- the
    /// exact transport promote_slot uses for a misplaced bond leg. Uses a
    /// real bound+connected socket to prove the kernel accepts the
    /// bind_reuseport -> connect sequence used at promotion time.
    #[test]
    fn handoff_round_trips_through_channel() {
        // A Handoff carries the plain std socket, not a mio one: the
        // type only accepts `Send` parts, which is what makes the
        // cross-thread move sound.
        let socket = {
            let s = srt_transport::advanced::platform::bind_reuseport(
                0,
                srt_transport::advanced::platform::SOCK_BUF_BYTES,
            )
            .expect("bind ephemeral reuseport");
            s.connect("127.0.0.1:1".parse::<SocketAddr>().unwrap())
                .expect("connect");
            s
        };
        let expected_peer = socket.peer_addr().expect("peer_addr");
        let conn = SrtConnection::new_listener(ConnectionOptions::default());

        let (tx, rx) = mpsc::channel::<WorkerMessage>();
        tx.send(WorkerMessage::Handoff(Box::new(Handoff { socket, conn })))
            .expect("send");

        let WorkerMessage::Handoff(handoff) = rx.try_recv().expect("message") else {
            panic!("expected Handoff");
        };
        assert_eq!(handoff.socket.peer_addr().unwrap(), expected_peer);
        assert!(handoff.conn.peer_group_extension().is_none());
    }

    /// Regression: `WorkerMessage` grew a `Finished` variant for #3
    /// (`ReuseportSingle`); a stray one arriving on #4's handoff channel
    /// (which never sends it, but the type is shared) must not panic or
    /// be mistaken for a Handoff.
    #[test]
    fn finished_message_does_not_panic_drain() {
        let (tx, rx) = mpsc::channel::<WorkerMessage>();
        tx.send(WorkerMessage::Finished { total: 3 }).expect("send");
        drop(tx);
        let mut saw_finished = false;
        while let Ok(message) = rx.try_recv() {
            if matches!(message, WorkerMessage::Finished { total: 3 }) {
                saw_finished = true;
            }
        }
        assert!(saw_finished);
    }

    #[test]
    fn shared_pool_waits_for_every_expected_connection_before_exiting() {
        assert!(!shared_pool_can_stop(1, 2, true, false));
        assert!(shared_pool_can_stop(2, 2, true, false));
        assert!(shared_pool_can_stop(1, 2, true, true));
        assert!(!shared_pool_can_stop(2, 2, false, true));
    }
}

#[cfg(test)]
mod readiness_bookkeeping_tests {
    use super::{mark_served, prepare_touched};

    #[test]
    fn served_table_covers_configured_range_past_old_ceiling() {
        let mut touched = Vec::new();
        prepare_touched(&mut touched, 5000);
        assert_eq!(touched.len(), 5000);
        // Former 4096 ceiling: these must be served, never silently skipped.
        for idx in [0usize, 4095, 4096, 4999] {
            assert!(
                mark_served(&mut touched, 5000, idx),
                "index {idx} must be served"
            );
        }
        assert!(touched[4095] && touched[4096] && touched[4999]);
        // Stale tokens beyond the table are reported, never dispatched.
        assert!(!mark_served(&mut touched, 5000, 5000));
        assert!(!mark_served(&mut touched, 5000, usize::MAX));
        // Sender backfill growth extends the table.
        prepare_touched(&mut touched, 6000);
        assert_eq!(touched.len(), 6000);
        assert!(mark_served(&mut touched, 6000, 5999));
    }
}

#[cfg(test)]
mod b02_regression_tests {
    use super::*;
    use std::net::UdpSocket as StdUdpSocket;
    use std::num::NonZeroU64;

    /// Same shape as `BenchConfig`'s own private test fixture (lib.rs);
    /// duplicated here because that one lives in a private `mod tests` no
    /// sibling module can reach. Field values themselves are irrelevant to
    /// these tests beyond `mode`/`recv_rounds`.
    fn test_bench_config() -> BenchConfig {
        BenchConfig {
            diag_expected_ticks: None,
            runtime: crate::Runtime::Mio,
            mode: crate::Mode::Sender,
            encryption: crate::Encryption::Aes256,
            host: "127.0.0.1".to_owned(),
            port: 0,
            duration_secs: 1.0,
            latency_ms: 120,
            source_bitrate_bps: 1_000_000,
            bandwidth: crate::source::BandwidthPolicy::default(),
            source_backlog_ms: crate::source::DEFAULT_SOURCE_BACKLOG_MS,
            datapath_queue_horizon_ms: crate::queue::DEFAULT_DATAPATH_QUEUE_HORIZON_MS,
            outbound_retry_horizon_ms: crate::scheduling::DEFAULT_OUTBOUND_RETRY_HORIZON_MS,
            ack_interval_micros: srt_proto::receiver::ACK_INTERVAL_MICROS,
            light_ack_interval_packets: srt_proto::receiver::LIGHT_ACK_INTERVAL_PACKETS,
            connections: 1,
            egress: crate::Egress::PerConnection,
            ingress: crate::Ingress::SharedPool(4),
            bond_mode: BondMode::None,
            bond_pairs: 0,
            batching: crate::Batching::On,
            recv_rounds: 4,
            would_block: crate::scheduling::WouldBlockPolicy::Retain,
            connect_concurrency: 1,
            promotion: crate::Promotion::Never,
            cookie_routing: true,
            sock_buf_bytes: 0,
            out: None,
            rep: 1,
            attempt: String::new(),
            cpus: 0,
            workers: 1,
            stream_secs: 1.0,
            peer_topology: crate::PeerTopology::default(),
            link: crate::Link::default(),
            classifier_policy: crate::model::ClassifierPolicy::default(),
            host_contention: crate::host_contention::HostContentionPolicy::default(),
        }
    }

    fn minimal_driver(conn: Conn) -> Driver {
        Driver {
            conn,
            connected: false,
            torn_down: false,
            stream_deadline: None,
            data_events: 0,
            diag: None,
            peer: None,
            poisoned: false,
            started_at: Instant::now(),
            permit: None,
            source: crate::source::SourceClock::new(NonZeroU64::new(1_000_000).unwrap(), 1),
        }
    }

    /// A driver's own connected mio socket, plus a plain std socket
    /// standing in for its peer.
    fn connected_pair() -> (mio::net::UdpSocket, StdUdpSocket) {
        let a = mio::net::UdpSocket::bind("127.0.0.1:0".parse().unwrap()).expect("bind a");
        let a_addr = a.local_addr().expect("local addr a");
        let b = StdUdpSocket::bind("127.0.0.1:0").expect("bind b");
        let b_addr = b.local_addr().expect("local addr b");
        a.connect(b_addr).expect("connect a to b");
        b.connect(a_addr).expect("connect b to a");
        (a, b)
    }

    /// Drain every queued `SendPacket` output on `from` into `to`'s receive
    /// path -- one direction of a handshake round-trip, shared by both
    /// directions in [`established_protocol_pair`]'s loop.
    fn pump_handshake_output(
        from: &mut SrtConnection,
        to: &mut SrtConnection,
        now: srt_proto::Timestamp,
        decode_expect: &str,
    ) {
        while let Some(output) = from.poll_output().expect("exact-size output materializes") {
            if let srt_proto::ConnectionOutput::SendPacket(packet) = output {
                to.feed_recv_buf(&packet, now).expect(decode_expect);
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
            pump_handshake_output(&mut caller, &mut listener, now, "caller packet decodes");
            pump_handshake_output(&mut listener, &mut caller, now, "listener packet decodes");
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

    /// Opus-review BUG-1: `receive_ready` fed a chained
    /// `carried.iter().chain(events.iter()...)` straight into the service
    /// loop with nothing deduplicating an index that appears in *both* --
    /// exactly what happens when a driver's receive budget ran out last
    /// call (carrying it into `pending`) AND new datagrams arrived on that
    /// same still-behind socket before the next `poll()` (mio's
    /// edge-triggered registration wakes again on that new arrival, not
    /// only on the very first not-ready-to-ready transition). Each
    /// duplicate serviced the same driver an extra time in one call *and*
    /// pushed it back into `pending` an extra time, so the effective
    /// per-visit budget for a hot connection grew without bound across
    /// calls (7x observed at 200 real connections) -- defeating this
    /// card's entire purpose. Reproduces the review's own repro shape
    /// exactly: flood, poll, `receive_ready`, repeat, and confirm
    /// `pending` never accumulates more than one entry per driver.
    #[test]
    fn receive_ready_does_not_double_budget_a_driver_carried_over_and_freshly_ready() {
        let mut poll = Poll::new().expect("mio Poll::new");
        let mut events = Events::with_capacity(8);

        let mut socket = mio::net::UdpSocket::bind("127.0.0.1:0".parse().unwrap()).expect("bind");
        let peer = StdUdpSocket::bind("127.0.0.1:0").expect("bind peer");
        peer.connect(socket.local_addr().expect("local addr"))
            .expect("connect peer to socket");
        socket
            .connect(peer.local_addr().expect("peer addr"))
            .expect("connect socket to peer");
        poll.registry()
            .register(&mut socket, Token(0), Interest::READABLE)
            .expect("register");

        let cfg = test_bench_config(); // recv_rounds = 4
        let mut drivers = vec![minimal_driver(Conn::new(
            SrtConnection::new_listener(ConnectionOptions::default()),
            socket,
        ))];
        let start = Instant::now();
        let mut buf = [0u8; 2048];
        let mut touched = Vec::new();
        let mut pending: Vec<usize> = Vec::new();

        // First visit: a real backlog (well past the budget of 4) makes
        // the first receive_ready call carry driver 0 into `pending`.
        for i in 0..20u8 {
            peer.send(&[i]).expect("send");
        }
        poll.poll(&mut events, Some(Duration::from_millis(200)))
            .expect("poll");
        assert!(!events.is_empty(), "socket must be reported readable");
        receive_ready(
            &cfg,
            &mut drivers,
            &events,
            &mut buf,
            start,
            &mut touched,
            &mut pending,
        );
        assert_eq!(pending, vec![0], "budget-exhausted driver must be carried");
        let pending_capacity = pending.capacity();

        // Three more rounds, each sending fresh data before polling again
        // (still without ever fully draining) -- the exact condition that
        // produced a duplicate `pending` entry before the fix.
        for round in 0..3 {
            peer.send(&[0xAA]).expect("send");
            poll.poll(&mut events, Some(Duration::from_millis(200)))
                .expect("poll");
            receive_ready(
                &cfg,
                &mut drivers,
                &events,
                &mut buf,
                start,
                &mut touched,
                &mut pending,
            );
            assert_eq!(
                pending,
                vec![0],
                "round {round}: pending must never accumulate a duplicate index"
            );
            assert_eq!(
                pending.capacity(),
                pending_capacity,
                "round {round}: continuation storage must be reused"
            );
        }
    }

    /// A budget yield on Mio must be continued by the owner even when no new
    /// edge arrives. This uses real SRT DATA packets so the test proves the
    /// protocol receives the whole backlog, including the first-datagram
    /// receiver path, rather than merely counting malformed UDP reads.
    #[test]
    fn receive_ready_drains_backlog_without_a_new_readiness_edge() {
        let (mut caller, listener) = established_protocol_pair();
        let mut poll = Poll::new().expect("mio Poll::new");
        let mut events = Events::with_capacity(8);
        let mut socket = mio::net::UdpSocket::bind("127.0.0.1:0".parse().unwrap()).expect("bind");
        let peer = StdUdpSocket::bind("127.0.0.1:0").expect("bind peer");
        peer.connect(socket.local_addr().expect("local addr"))
            .expect("peer connects");
        socket
            .connect(peer.local_addr().expect("peer addr"))
            .expect("socket connects");
        poll.registry()
            .register(&mut socket, Token(0), Interest::READABLE)
            .expect("register");

        // Monotonically after `established_protocol_pair`'s own handshake
        // simulation (which already advanced this connection's clock up
        // to 90_000us) -- regressing to an earlier timestamp than the
        // connection's own established baseline silently confused its
        // internal timing bookkeeping and made every packet fed below
        // vanish before ever surfacing as `DataReceived`.
        let now = srt_proto::Timestamp::from_micros(100_000);
        for i in 0..12u8 {
            caller.send(&[i], now).expect("valid SRT data");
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
        assert_eq!(packets.len(), 12, "each one-byte message is one SRT packet");
        for packet in packets {
            peer.send(&packet).expect("queue SRT data");
        }

        let mut cfg = test_bench_config();
        cfg.mode = crate::Mode::Receiver;
        cfg.recv_rounds = 2;
        let mut drivers = vec![minimal_driver(Conn::new(listener, socket))];
        // Offset into the past so `crate::now_ts(start)` (real elapsed
        // time, what `receive_connected_datagrams`/`receive_first_datagram`
        // actually feed to the protocol) reports a value safely after
        // `listener`'s own already-advanced 90_000us handshake baseline --
        // feeding it a regressed timestamp silently confused its internal
        // timing bookkeeping and made every packet fed below vanish
        // before ever surfacing as `DataReceived`.
        let start = Instant::now() - Duration::from_micros(150_000);
        let mut buf = [0u8; 2048];
        let mut touched = Vec::new();
        let mut pending = Vec::new();

        poll.poll(&mut events, Some(Duration::from_millis(200)))
            .expect("initial poll");
        assert!(!events.is_empty(), "backlog must produce initial readiness");
        receive_ready(
            &cfg,
            &mut drivers,
            &events,
            &mut buf,
            start,
            &mut touched,
            &mut pending,
        );
        assert_eq!(
            pending,
            vec![0],
            "the capped first visit needs continuation"
        );

        // No datagram is sent after the first poll. The only way to make
        // progress now is the carried continuation, even if edge readiness
        // stays quiet while the socket remains readable.
        for _ in 0..16 {
            if pending.is_empty() {
                break;
            }
            poll.poll(&mut events, Some(Duration::ZERO))
                .expect("continuation poll");
            receive_ready(
                &cfg,
                &mut drivers,
                &events,
                &mut buf,
                start,
                &mut touched,
                &mut pending,
            );
        }
        assert!(
            pending.is_empty(),
            "backlog continuation must eventually finish"
        );
        let delivered = std::iter::from_fn(|| drivers[0].conn.protocol_mut().poll_event())
            .filter(|event| matches!(event, ConnectionEvent::DataReceived { .. }))
            .count();
        assert_eq!(
            delivered, 12,
            "all valid SRT DATA packets must be delivered"
        );
    }

    /// B02 checkpoint 1: `receive_connected_datagrams` used to loop until
    /// `WouldBlock` no matter how much a peer kept sending, which is what
    /// let one continuously busy connection monopolize a shared poll wake
    /// for as long as it stayed busy. It must now stop after exactly
    /// `budget` datagrams and report that more work remains, and later
    /// calls must pick up exactly where it left off -- nothing lost.
    #[test]
    fn receive_connected_datagrams_stops_at_the_budget_and_reports_continuation() {
        let (a, b) = connected_pair();
        let mut driver = minimal_driver(Conn::new(
            SrtConnection::new_listener(ConnectionOptions::default()),
            a,
        ));
        for i in 0..10u8 {
            b.send(&[i]).expect("send");
        }
        std::thread::sleep(Duration::from_millis(50));

        let start = Instant::now();
        let mut buf = [0u8; 2048];

        // Budget 4 against 10 queued datagrams: two calls must each stop
        // early and report continuation, the third must finish the
        // remaining 2 and see the real `WouldBlock`.
        assert!(receive_connected_datagrams(
            &mut driver,
            0,
            &mut buf,
            start,
            4
        ));
        assert!(receive_connected_datagrams(
            &mut driver,
            0,
            &mut buf,
            start,
            4
        ));
        assert!(!receive_connected_datagrams(
            &mut driver,
            0,
            &mut buf,
            start,
            4
        ));
    }

    /// Zero budget performs no receive work at all -- T02's precedent that
    /// `0` means "do none this call", not "at least one" -- and must not
    /// silently drop the datagram it declined to read.
    #[test]
    fn zero_budget_performs_no_receive_work_and_drops_nothing() {
        let (a, b) = connected_pair();
        let mut driver = minimal_driver(Conn::new(
            SrtConnection::new_listener(ConnectionOptions::default()),
            a,
        ));
        b.send(&[7]).expect("send");
        std::thread::sleep(Duration::from_millis(50));

        let start = Instant::now();
        let mut buf = [0u8; 2048];
        assert!(!receive_connected_datagrams(
            &mut driver,
            0,
            &mut buf,
            start,
            0
        ));

        // The datagram must still be sitting in the kernel receive buffer.
        let (n, _) = driver
            .conn
            .socket()
            .recv_from(&mut buf)
            .expect("datagram must still be queued, not silently consumed");
        assert_eq!(&buf[..n], &[7]);
    }

    /// B02 checkpoint 2: `service_drivers` used to fire a driver's expired
    /// timers only if that driver itself was marked "touched" this wake or
    /// the whole poll came back as a bare timeout. A driver with nothing
    /// of its own to report but a genuinely overdue timer -- exactly what
    /// happens whenever a *different*, continuously busy sibling
    /// connection keeps causing `poll` to return non-empty -- would then
    /// never have that timer fire for as long as the sibling stayed busy.
    /// It must now fire unconditionally on every call, for every driver.
    #[test]
    fn service_drivers_fires_an_overdue_handshake_retry_with_no_touched_or_timeout_signal() {
        let cfg = test_bench_config();
        let start = Instant::now();

        let socket = mio::net::UdpSocket::bind("127.0.0.1:0".parse().unwrap()).expect("bind");
        let peer = StdUdpSocket::bind("127.0.0.1:0").expect("bind peer");
        // A bounded read timeout so a real regression (no retry ever sent)
        // fails this assertion quickly instead of hanging the test suite.
        peer.set_read_timeout(Some(Duration::from_secs(2)))
            .expect("set_read_timeout");
        peer.connect(socket.local_addr().expect("local addr"))
            .expect("connect peer to socket");
        socket
            .connect(peer.local_addr().expect("peer addr"))
            .expect("connect socket to peer");

        let mut conn = SrtConnection::new_caller(ConnectionOptions::default());
        conn.connect(crate::now_ts(start))
            .expect("connect() should queue INDUCTION");
        let mut driver_conn = Conn::new(conn, socket);
        driver_conn.drain_outputs(crate::now_ts(start));

        // Drain the initial INDUCTION so only the handshake retry timer --
        // not the first send -- is what the assertion below detects.
        let mut discard = [0u8; 2048];
        assert!(
            peer.recv(&mut discard).is_ok(),
            "must actually drain the INDUCTION, or the final assertion below could \
             pass on it instead of on the retry this test means to prove"
        );

        let mut driver = minimal_driver(driver_conn);

        // Real wall-clock gap past the 250ms (+ up to 20% jitter)
        // handshake retry interval, so the retry timer is genuinely due
        // by the time `service_drivers` runs -- no `touched` entry and no
        // `woke_from_timeout` signal exist any more for it to depend on.
        std::thread::sleep(Duration::from_millis(400));

        let payload = vec![0x42u8; crate::PAYLOAD_SIZE];
        service_drivers(&cfg, std::slice::from_mut(&mut driver), &payload, start);

        let mut buf = [0u8; 2048];
        assert!(
            peer.recv(&mut buf).is_ok(),
            "an overdue handshake retry must have actually been retransmitted"
        );
    }

    #[test]
    fn receiver_driver_finalizes_diagnostics_separately_from_data_events() {
        let (socket, _peer) = connected_pair();
        let mut cfg = test_bench_config();
        cfg.mode = crate::Mode::Receiver;
        cfg.diag_expected_ticks = Some(4);
        let conn = Conn::new(
            SrtConnection::new_listener(ConnectionOptions::default()),
            socket,
        );
        let mut driver = minimal_driver(conn);
        driver.diag = Some(crate::qual_payload::DiagStats::new(4));
        handle_driver_event(
            &cfg,
            &mut driver,
            ConnectionEvent::DataReceived {
                payload: srt_proto::ReceivedPayload::from(crate::qual_payload::measured_payload(
                    64, 1,
                )),
                sequence_number: 0,
                message_number: 0,
                timestamp: 0,
                source_time: srt_proto::Timestamp::from_micros(0),
                packet_count: 1,
            },
        );
        let stats = driver_stats(&cfg, driver);
        assert!(stats.diag_active);
        assert_eq!(stats.diag_expected_ticks, 4);
        assert_eq!(stats.diag_missing_final, 3);
        assert_eq!(stats.data_events, 1);
    }

    #[test]
    fn fence_and_duplicate_payloads_keep_canonical_event_count() {
        let (socket, _peer) = connected_pair();
        let mut cfg = test_bench_config();
        cfg.mode = crate::Mode::Receiver;
        cfg.diag_expected_ticks = Some(4);
        let conn = Conn::new(
            SrtConnection::new_listener(ConnectionOptions::default()),
            socket,
        );
        let mut driver = minimal_driver(conn);
        driver.diag = Some(crate::qual_payload::DiagStats::new(4));
        handle_driver_event(&cfg, &mut driver, ConnectionEvent::Connected);
        for payload in [
            crate::qual_payload::measured_payload(64, 0),
            crate::qual_payload::measured_payload(64, 0),
            crate::qual_payload::fence_payload(64, 3),
            srt_proto::Bytes::from(vec![0x42; 64]),
        ] {
            handle_driver_event(
                &cfg,
                &mut driver,
                ConnectionEvent::DataReceived {
                    payload: srt_proto::ReceivedPayload::from(payload),
                    sequence_number: 0,
                    message_number: 0,
                    timestamp: 0,
                    source_time: srt_proto::Timestamp::from_micros(0),
                    packet_count: 1,
                },
            );
        }
        let stats = driver_stats(&cfg, driver);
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

    #[test]
    fn shared_pool_diagnostics_use_measured_count_not_raw_datagrams() {
        let conn = SrtConnection::new_listener(ConnectionOptions::default());
        let mut diag = Some(crate::qual_payload::DiagStats::new(4));
        for payload in [
            crate::qual_payload::measured_payload(64, 0),
            crate::qual_payload::measured_payload(64, 0),
            crate::qual_payload::fence_payload(64, 3),
        ] {
            let payload = srt_proto::ReceivedPayload::from(payload);
            let _ = crate::qual_payload::note_received_payload(&payload, &mut diag);
        }
        let now = Instant::now();
        let peer: SocketAddr = "127.0.0.1:41000".parse().expect("address");
        let entry = SharedPoolConn {
            conn,
            timers: srt_transport::advanced::driver::ManualTimerStore::new(),
            connected: true,
            torn_down: false,
            data_events: 5,
            diag,
            peer,
            socket_idx: 0,
            stream_deadline: Some(now + Duration::from_secs(1)),
            last_data_at: now,
        };
        let stats = shared_pool_stats(HashMap::from([(peer, entry)]))
            .into_iter()
            .next()
            .expect("row");
        assert_eq!(
            stats.data_events, 5,
            "raw datagram/control count is preserved"
        );
        assert!(stats.diag_active);
        assert_eq!(stats.diag_data_at_fence, 1, "measured ticks only");
        assert_eq!(stats.diag_missing_at_fence, 3);
        assert_eq!(stats.diag_duplicate_payloads, 1);
        assert_eq!(stats.diag_missing_final, 3);
    }

    #[test]
    fn non_diagnostic_receiver_driver_counts_one_without_classification() {
        let (socket, _peer) = connected_pair();
        let mut cfg = test_bench_config();
        cfg.mode = crate::Mode::Receiver;
        let conn = Conn::new(
            SrtConnection::new_listener(ConnectionOptions::default()),
            socket,
        );
        let mut driver = minimal_driver(conn);
        handle_driver_event(
            &cfg,
            &mut driver,
            ConnectionEvent::DataReceived {
                payload: srt_proto::ReceivedPayload::from(crate::qual_payload::fence_payload(
                    64, 3,
                )),
                sequence_number: 0,
                message_number: 0,
                timestamp: 0,
                source_time: srt_proto::Timestamp::from_micros(0),
                packet_count: 1,
            },
        );
        let stats = driver_stats(&cfg, driver);
        assert_eq!(stats.data_events, 1);
        assert!(!stats.diag_active);
    }

    #[test]
    fn pool_slot_diagnostics_do_not_overwrite_raw_datagram_count() {
        let (socket, _peer) = connected_pair();
        let conn = Conn::new(
            SrtConnection::new_listener(ConnectionOptions::default()),
            socket,
        );
        let now = Instant::now();
        let slot = PoolSlot {
            torn_down: false,
            conn,
            connected: true,
            ever_connected: true,
            data_events: 7,
            diag: Some(crate::qual_payload::DiagStats::new(4)),
            poisoned: false,
            stream_deadline: now + Duration::from_secs(1),
            last_data_at: now,
        };
        let stats = slots_to_stats(vec![slot]).into_iter().next().expect("row");
        assert_eq!(stats.data_events, 7);
        assert!(stats.diag_active);
        assert_eq!(stats.diag_expected_ticks, 4);
        assert_eq!(stats.diag_missing_final, 4);
    }

    #[test]
    fn pooled_datagram_path_counts_control_and_classifies_fence() {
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

        let (socket, peer) = connected_pair();
        peer.send(&[0u8; 8]).expect("send control datagram");
        for packet in &packets {
            peer.send(packet).expect("send SRT data");
        }
        let now_wall = Instant::now();
        let start = now_wall - Duration::from_micros(150_000);
        let slot = PoolSlot {
            torn_down: false,
            conn: Conn::new(listener, socket),
            connected: true,
            ever_connected: true,
            data_events: 0,
            diag: Some(crate::qual_payload::DiagStats::new(4)),
            poisoned: false,
            stream_deadline: now_wall + Duration::from_secs(1),
            last_data_at: now_wall,
        };
        let mut slots = vec![slot];
        let token_index = HashMap::from([(0usize, 0usize)]);
        let mut buf = [0u8; 2048];
        service_slot_event(&mut slots, &token_index, Token(0), &mut buf, start);
        maintain_slots(&mut slots, start);
        let stats = slots_to_stats(slots).into_iter().next().expect("row");
        assert_eq!(
            stats.data_events, 5,
            "control datagram plus four SRT data datagrams"
        );
        assert!(stats.diag_active);
        assert_eq!(stats.diag_expected_ticks, 4);
        assert_eq!(stats.diag_fences_seen, 1);
        assert_eq!(
            stats.diag_data_at_fence, 1,
            "fence snapshots measured ticks, not raw datagrams"
        );
        assert_eq!(stats.diag_missing_at_fence, 3);
        assert_eq!(stats.diag_duplicate_payloads, 1);
        assert_eq!(stats.diag_missing_final, 3);
    }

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
}
