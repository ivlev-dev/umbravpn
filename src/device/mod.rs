//! UmbraVPN device and peer state machine.

#![forbid(unsafe_code)]

pub mod allowedips;
mod buffer;
mod cipher;
pub mod error;
mod ext;
mod gso;
mod index;
pub mod io;
mod keypair;
mod obf;
pub mod peer;
mod ratelimiter;
mod replay;
pub mod state;
pub mod timers;
mod underload;

pub use allowedips::{AllowedIp, AllowedIpEntry, AllowedIps, PeerId};
pub use cipher::{Cipher, CipherError};
pub use error::{DeviceError, Result};
pub use ext::{ExtConfig, FecMode, FecStats, DEFAULT_MAX_SHARD_LEN, MIN_MAX_SHARD_LEN};
pub use gso::{BatchLayout, GroSegments};
pub use io::{
    DatagramSink, IncomingDropCounters, IncomingMeta, IncomingOutcome, IoContext, PacketIo,
};
pub use keypair::Keypair;
pub use peer::{Peer, PeerConfig, PeerState};
pub use state::{
    Device, DeviceConfig, IncomingSnapshot, PreparedIncoming, PreparedTransport, SendOutcome,
    SentBatch, TimerEvent,
};
pub use timers::{Range16, TimerKind, Timers, Timings, TIMER_COUNT};
pub use underload::{DEFAULT_UNDER_LOAD_PPS, MIN_UNDER_LOAD_PPS};

pub const DEFAULT_MTU: u16 = 1420;

/// Число дополнительных внешних UDP-портов по умолчанию.
pub const DEFAULT_EXTRA_PORTS: u8 = 0;

/// Максимальное число дополнительных внешних UDP-портов.
pub const MAX_EXTRA_PORTS: u8 = 8;
