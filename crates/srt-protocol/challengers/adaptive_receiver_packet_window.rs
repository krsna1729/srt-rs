//! Private adaptive sparse/dense receiver packet-window challenger.
//!
//! Re-exports the production adaptive packet window implementation for
//! comparative evidence harnesses, property tests, and fuzzing.

#![expect(
    clippy::module_inception,
    reason = "re-exports the production module via #[path] under its own name"
)]

// The crate's work counters exist only inside `srt-proto`; harnesses that
// compile this file standalone count nothing.
macro_rules! count_work {
    ($($counter:tt)*) => {};
}

#[path = "../src/adaptive_receiver_packet_window.rs"]
mod adaptive_receiver_packet_window;

pub use adaptive_receiver_packet_window::*;
