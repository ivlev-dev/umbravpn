//! UmbraVPN protocol library.
//!
//! The crate contains the complete userspace data path of the UmbraVPN
//! protocol, without a daemon, a control socket or platform packaging:
//!
//! * [`crypto`] — BLAKE2s, ChaCha20-Poly1305, AES-256-GCM, X25519 and TAI64N;
//! * [`proto`] — wire messages, framing and UmbraVPN 3.1 obfuscation;
//! * [`noise`] — the `Noise_IKpsk2_25519_ChaChaPoly_BLAKE2s` handshake;
//! * [`device`] — the device/peer state machine, routing and FEC policy;
//! * [`transport`] — batched UDP sockets with GSO/GRO;
//! * [`tun`] — Linux TUN with multi-queue and virtio-net offload;
//! * [`fec`] — systematic Reed-Solomon packet-level forward error correction;
//! * [`mtu`] — underlay/TUN MTU arithmetic.
//!
//! # Example
//!
//! ```
//! use umbravpn::{crypto::PublicKey, Device, DeviceConfig, PeerConfig};
//!
//! let device = Device::new(DeviceConfig::default()).expect("device");
//! device
//!     .add_peer(PeerConfig::new(PublicKey::from_bytes([7; 32])))
//!     .expect("peer");
//! assert_eq!(device.peer_count(), 1);
//! ```

#![deny(unsafe_op_in_unsafe_fn)]

pub mod crypto;
pub mod device;
pub mod fec;
pub mod mtu;
pub mod noise;
pub mod proto;
pub mod transport;
pub mod tun;

pub use crypto::{Key, PrivateKey, PublicKey};
pub use device::{
    Cipher, DatagramSink, Device, DeviceConfig, DeviceError, ExtConfig, FecMode, FecStats,
    IncomingMeta, IncomingOutcome, IoContext, PacketIo, Peer, PeerConfig, PeerState, SentBatch,
    TimerEvent, TimerKind, Timings,
};
pub use fec::{DecodedBlock, EncodedBlock, FecConfig, FecDecoder, FecEncoder, FecError, FecShard};
pub use noise::{CookieChecker, CookieGenerator, Handshake, NoiseError, StaticIdentity};
pub use proto::{LossReport, ObfParams, Obfuscator, ProtoError};
pub use transport::{
    AddressFamily, Endpoint, GsoLimits, GsoSize, Socket, SocketSet, TransportError,
};
pub use tun::{Tun, TunConfig, TunError, TunSet};
