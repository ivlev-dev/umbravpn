//! I/O traits and per-batch plumbing for [`crate::device::Device`].
//!
//! The device never opens sockets or TUN devices itself. The integration
//! implements [`DatagramSink`] to send encrypted datagrams and [`PacketIo`] to
//! additionally receive decrypted packets, then passes a [`IoContext`] to the
//! device methods.

use std::net::SocketAddr;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Instant;

use rand_core::RngCore;

use crate::device::peer::Peer;

/// Sink for encrypted datagrams produced by the device.
pub trait DatagramSink {
    /// Sends one datagram to `endpoint`.
    ///
    /// `peer` is the peer that produced the datagram, when known, so the
    /// transport may apply per-peer socket policy. `gso_size` asks the socket
    /// to use UDP segmentation offload when supported.
    fn send_datagram(
        &mut self,
        endpoint: SocketAddr,
        peer: Option<&Peer>,
        payload: &[u8],
        gso_size: Option<usize>,
    );
}

/// Sink that also accepts decrypted packets for the TUN device.
pub trait PacketIo: DatagramSink {
    /// Delivers one decrypted inner packet belonging to `peer`.
    fn deliver(&mut self, peer: &Peer, packet: &[u8]);
}

/// Per-call context: RNG, clock, scratch buffer and the I/O sink.
///
/// `scratch` is owned by the caller and may be reused between calls. It must
/// hold one maximum-size packet plus the protocol overhead.
pub struct IoContext<'a, R: RngCore, S: DatagramSink> {
    /// Randomness for padding, junk and nonces.
    pub rng: &'a mut R,
    /// Current monotonic time used by timers and replay checks.
    pub now: Instant,
    /// Caller-owned scratch space for temporary buffers.
    pub scratch: &'a mut [u8],
    /// Datagram sink for outgoing traffic.
    pub io: &'a mut S,
}

impl<'a, R: RngCore, S: DatagramSink> IoContext<'a, R, S> {
    /// Creates a context.
    #[must_use]
    pub fn new(rng: &'a mut R, now: Instant, scratch: &'a mut [u8], io: &'a mut S) -> Self {
        Self {
            rng,
            now,
            scratch,
            io,
        }
    }
}

/// Metadata attached to one incoming datagram.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct IncomingMeta {
    /// Source address of the datagram.
    pub source: SocketAddr,
    /// Segment size reported by UDP GRO, when the socket used GRO.
    pub gro_size: Option<usize>,
}

impl IncomingMeta {
    /// Creates metadata with an optional GRO segment size.
    #[must_use]
    pub const fn new(source: SocketAddr, gro_size: Option<usize>) -> Self {
        Self { source, gro_size }
    }

    /// Creates metadata for a plain datagram without GRO.
    #[must_use]
    pub const fn datagram(source: SocketAddr) -> Self {
        Self {
            source,
            gro_size: None,
        }
    }
}

/// Result of processing one incoming datagram.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum IncomingOutcome {
    /// Inner packets were delivered to the TUN sink.
    Delivered(usize),
    /// A keepalive or authenticated control frame was consumed.
    Keepalive,
    /// A handshake message was consumed.
    Handshake,
    /// A cookie reply was consumed.
    Cookie,
    /// The datagram was rejected or dropped.
    Dropped,
}

impl IncomingOutcome {
    /// Returns `true` for [`Self::Dropped`].
    #[must_use]
    pub const fn is_dropped(self) -> bool {
        matches!(self, Self::Dropped)
    }
}

/// Counters for packets dropped on the receive path.
#[derive(Default, Debug)]
pub struct IncomingDropCounters {
    open_failed: AtomicU64,
    replay: AtomicU64,
    allowed_ips: AtomicU64,
}

impl IncomingDropCounters {
    /// Number of packets that failed AEAD authentication.
    #[must_use]
    pub fn open_failed(&self) -> u64 {
        self.open_failed.load(Ordering::Relaxed)
    }

    /// Number of packets rejected by the replay filter.
    #[must_use]
    pub fn replay(&self) -> u64 {
        self.replay.load(Ordering::Relaxed)
    }

    /// Number of packets with no matching allowed-IP route.
    #[must_use]
    pub fn allowed_ips(&self) -> u64 {
        self.allowed_ips.load(Ordering::Relaxed)
    }

    pub(crate) fn note_open_failed(&self) {
        self.open_failed.fetch_add(1, Ordering::Relaxed);
    }

    pub(crate) fn note_replay(&self) {
        self.replay.fetch_add(1, Ordering::Relaxed);
    }

    pub(crate) fn note_allowed_ips(&self) {
        self.allowed_ips.fetch_add(1, Ordering::Relaxed);
    }
}
