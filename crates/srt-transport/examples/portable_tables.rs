//! Portable `PeerTable` + `CallerTable` example with application-owned
//! `std::net::UdpSocket`s.
//!
//! This crate does not open sockets or timers here. The application owns one
//! UDP socket per side, performs `send_to`/`recv_from`, and passes the same
//! `Timestamp` to each table. The peer table admits a listener-side session
//! from raw datagrams; the caller table routes replies by SRT socket ID from
//! its one shared caller socket.
//!
//! Run with:
//!
//! ```text
//! cargo run -p srt-transport --example portable_tables
//! ```

use std::net::UdpSocket;
use std::time::{Duration, Instant};

use srt_proto::{ConnectionEvent, ConnectionOptions, SrtConnection, Timestamp};
use srt_transport::advanced::admission::{AdmissionOptions, Admit, PeerTable};
use srt_transport::advanced::caller::{CallerLeg, CallerTable};
use srt_transport::advanced::telemetry::IngressTelemetry;

const MESSAGE: &[u8] = b"hello from a portable table";

fn drain_socket(
    socket: &UdpSocket,
    mut on_datagram: impl FnMut(std::net::SocketAddr, &[u8]) -> Result<(), Box<dyn std::error::Error>>,
) -> Result<(), Box<dyn std::error::Error>> {
    let mut buf = [0u8; 2048];
    loop {
        match socket.recv_from(&mut buf) {
            Ok((n, from)) => on_datagram(from, &buf[..n])?,
            Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => return Ok(()),
            Err(error) => return Err(error.into()),
        }
    }
}

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let caller_socket = UdpSocket::bind("127.0.0.1:0")?;
    let listener_socket = UdpSocket::bind("127.0.0.1:0")?;
    caller_socket.set_nonblocking(true)?;
    listener_socket.set_nonblocking(true)?;

    let listener_addr = listener_socket.local_addr()?;
    let mut caller_connection = SrtConnection::new_caller(ConnectionOptions {
        socket_id: 101,
        stream_id: Some("live/portable-demo".into()),
        ..ConnectionOptions::default()
    });
    caller_connection.connect(Timestamp::default())?;

    let mut callers = CallerTable::new();
    let caller_id = callers.add_direct(CallerLeg {
        peer: listener_addr,
        connection: caller_connection,
    })?;

    let mut peers = PeerTable::new();
    let admission = AdmissionOptions::basic(7, 120, true);
    let telemetry = IngressTelemetry::new();

    let started = Instant::now();
    let mut caller_connected = false;
    let mut sent = false;
    let mut received = false;

    while started.elapsed() < Duration::from_secs(5) {
        let now = Timestamp::from_micros(started.elapsed().as_micros() as u64 + 1_000);
        let mut outbound = Vec::new();

        callers.poll_outbound(now, &mut outbound);
        for (peer, datagram) in outbound.drain(..) {
            caller_socket.send_to(&datagram, peer)?;
        }

        peers.poll_outbound(now, &mut outbound);
        for (peer, datagram) in outbound.drain(..) {
            listener_socket.send_to(&datagram, peer)?;
        }

        drain_socket(&listener_socket, |from, bytes| {
            match peers.admit(from, bytes, now, &admission, 0, 1, &telemetry) {
                Admit::Fed => Ok(()),
                other => Err(format!("listener admit failed for {from}: {other:?}").into()),
            }
        })?;
        drain_socket(&caller_socket, |from, bytes| {
            if callers.feed(from, bytes, now)? {
                Ok(())
            } else {
                Err(format!("caller table ignored datagram from {from}").into())
            }
        })?;

        let mut peer_events = Vec::new();
        peers.poll_events(&mut peer_events);
        for admission_event in peer_events {
            match admission_event.event {
                ConnectionEvent::Connected => {
                    println!("listener connected");
                }
                ConnectionEvent::DataReceived { payload, .. } => {
                    let exact = payload.len() == MESSAGE.len()
                        && payload
                            .chunks()
                            .flat_map(|chunk| chunk.iter().copied())
                            .eq(MESSAGE.iter().copied());
                    if !exact {
                        return Err(format!(
                            "listener received an unexpected payload ({} bytes)",
                            payload.len()
                        )
                        .into());
                    }
                    println!("listener received the exact expected payload");
                    received = true;
                }
                other => println!("listener event: {other:?}"),
            }
        }

        let mut caller_events = Vec::new();
        callers.poll_events(&mut caller_events);
        for event in caller_events {
            match event.event {
                ConnectionEvent::Connected => {
                    println!("caller connected");
                    caller_connected = true;
                }
                other => println!("caller event: {other:?}"),
            }
        }

        if caller_connected && !sent {
            callers
                .logical_caller_mut(&caller_id)
                .expect("caller leg remains registered")
                .send(MESSAGE, now)?;
            sent = true;
        }

        if received {
            println!("portable PeerTable/CallerTable exchange completed");
            return Ok(());
        }

        std::thread::sleep(Duration::from_millis(1));
    }

    Err("timed out waiting for portable table exchange".into())
}
