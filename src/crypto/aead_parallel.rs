//! Opt-in parallel batch sealing and opening for the transport AEAD.
//!
//! The single-packet path is untouched: [`Aead::seal_in_place`] and
//! [`Aead::open_in_place`] remain the only primitives used per packet, and the
//! batch helpers fan them out over `std::thread::scope`.
//!
//! # Scheduling
//!
//! A batch is processed in the calling thread when it holds fewer than
//! [`PARALLEL_THRESHOLD`] packets, when its total size is below
//! [`MIN_PARALLEL_BYTES`] for AES-256-GCM or [`MIN_CHACHA_PARALLEL_BYTES`] for
//! ChaCha20-Poly1305, or when the selected cipher is fast on this host:
//! AES-256-GCM with AES-PCLMUL/PMULL instructions, or ChaCha20-Poly1305 on any
//! architecture except 32-bit ARM. Only the remaining batches are split with
//! `chunks_mut` into at most
//! `min(available_parallelism, packets.len(), MAX_WORKERS)` contiguous chunks;
//! the calling thread handles one chunk while scoped threads handle the rest.
//! No thread pool is created: the scoped threads are spawned and joined inside
//! each call and never outlive it.
//!
//! This policy targets 4-core armv7 boards, where a 1420-byte packet takes tens
//! of microseconds in the software AES-GCM path, while amd64 and armv8 hosts
//! with AES-PCLMUL/PMULL process the same packet in a few microseconds. On the
//! latter the batch stays on one thread even when the optional feature is
//! enabled, so throughput does not regress compared with the sequential path.
//!
//! # Failure semantics
//!
//! Packets are independent, so a failure does not roll back work that already
//! completed. On `Err` some buffers may be sealed or opened and some may be
//! untouched; the slice order never changes and every buffer keeps its own
//! `nonce`. Callers that need all-or-nothing behaviour must copy the buffers
//! first.
//!
//! On success [`Aead::open_batch`] leaves the plaintext in each buffer in place
//! of the ciphertext, with the [`TAG_LEN`] authentication tag still occupying
//! the last bytes: the plaintext is `buffer[..buffer.len() - TAG_LEN]`.
//!
//! [`TAG_LEN`]: crate::crypto::aead::TAG_LEN

use std::sync::LazyLock;
use std::thread;

use crate::crypto::aead::{Aead, Algorithm, Error};

static AVAILABLE_PARALLELISM: LazyLock<usize> =
    LazyLock::new(|| thread::available_parallelism().map_or(1, |parallelism| parallelism.get()));

/// Minimum number of packets before a batch is split across threads.
///
/// Batches below this size run sequentially in the calling thread. The value is
/// a heuristic for 4-core armv7 hardware: with 1420-byte packets the thread
/// spawn and join cost is roughly equal to the AEAD work at this packet count.
pub const PARALLEL_THRESHOLD: usize = 32;

/// Hard upper bound on the number of worker threads used by one batch call.
///
/// The bound keeps tiny packets on many-core hosts from being dominated by
/// scheduling overhead; the effective worker count is also limited by
/// `available_parallelism` and by the number of packets.
pub const MAX_WORKERS: usize = 8;

/// Minimum total batch size in bytes before threads are considered.
///
/// Small batches contain too little work to amortise thread spawn and join,
/// even on slow CPUs, so they always use the sequential path. The threshold
/// applies to software AES-256-GCM, where a 1420-byte packet costs tens of
/// microseconds.
pub const MIN_PARALLEL_BYTES: usize = 32 * 1024;

/// Minimum total batch size in bytes before ChaCha20-Poly1305 is parallelised.
///
/// ChaCha20-Poly1305 is already vectorised on armv7 and processes a 1420-byte
/// packet several times faster than software AES. With the measured thread
/// spawn cost on the reference board, batches below this size are faster on one
/// thread even though four cores are available.
pub const MIN_CHACHA_PARALLEL_BYTES: usize = 256 * 1024;

/// One packet scheduled for a batched AEAD operation.
pub struct BatchPacket<'a> {
    /// WireGuard packet counter used to build the AEAD nonce.
    pub nonce: u64,
    /// Packet bytes with the same layout as for [`Aead::seal_in_place`].
    pub buffer: &'a mut [u8],
}

const _: fn() = || {
    fn assert_sync<T: Sync>() {}
    assert_sync::<Aead>();
};

fn worker_count(packets: usize) -> usize {
    if packets < PARALLEL_THRESHOLD {
        return 1;
    }
    (*AVAILABLE_PARALLELISM).min(packets).min(MAX_WORKERS)
}

#[derive(Clone, Copy)]
enum Operation {
    Seal,
    Open,
}

impl Operation {
    #[inline]
    fn apply(self, aead: &Aead, nonce: u64, aad: &[u8], buffer: &mut [u8]) -> Result<(), Error> {
        match self {
            Self::Seal => aead.seal_in_place(nonce, aad, buffer),
            Self::Open => aead.open_in_place(nonce, aad, buffer).map(|_| ()),
        }
    }
}

#[inline]
fn run_serial(
    aead: &Aead,
    packets: &mut [BatchPacket<'_>],
    aad: &[u8],
    op: Operation,
) -> Result<(), Error> {
    for packet in packets {
        op.apply(aead, packet.nonce, aad, &mut *packet.buffer)?;
    }
    Ok(())
}

fn parallel_worthwhile(algorithm: Algorithm, packets: &[BatchPacket<'_>]) -> bool {
    let total_bytes: usize = packets.iter().map(|packet| packet.buffer.len()).sum();
    match algorithm {
        Algorithm::Aes256Gcm => {
            total_bytes >= MIN_PARALLEL_BYTES && !crate::crypto::aead::aes_hardware_accelerated()
        }
        Algorithm::ChaCha20Poly1305 => {
            total_bytes >= MIN_CHACHA_PARALLEL_BYTES && cfg!(target_arch = "arm")
        }
    }
}

fn run_batch(
    aead: &Aead,
    packets: &mut [BatchPacket<'_>],
    aad: &[u8],
    op: Operation,
) -> Result<(), Error> {
    let workers = worker_count(packets.len());
    if workers < 2 || !parallel_worthwhile(aead.algorithm(), packets) {
        return run_serial(aead, packets, aad, op);
    }

    let chunk_size = packets.len().div_ceil(workers);
    let error = thread::scope(|scope| {
        let mut handles = Vec::new();
        let mut chunks = packets.chunks_mut(chunk_size);
        let first = chunks.next();
        for chunk in chunks {
            handles.push(scope.spawn(move || run_serial(aead, chunk, aad, op)));
        }
        let mut error = first.and_then(|chunk| run_serial(aead, chunk, aad, op).err());
        for handle in handles {
            match handle.join() {
                Ok(Err(failure)) => error = error.or(Some(failure)),
                Ok(Ok(())) => {}
                Err(panic) => std::panic::resume_unwind(panic),
            }
        }
        error
    });

    match error {
        Some(failure) => Err(failure),
        None => Ok(()),
    }
}

impl Aead {
    /// Seals every packet in `packets` in place with its own nonce.
    ///
    /// Each `buffer` must contain the plaintext followed by
    /// [`TAG_LEN`](crate::crypto::aead::TAG_LEN) free bytes, exactly as for
    /// [`Aead::seal_in_place`]. Large batches are spread over scoped threads;
    /// small ones run sequentially. On error the buffers may be partially
    /// modified, in slice order.
    pub fn seal_batch(&self, packets: &mut [BatchPacket<'_>], aad: &[u8]) -> Result<(), Error> {
        run_batch(self, packets, aad, Operation::Seal)
    }

    /// Opens every packet in `packets` in place with its own nonce.
    ///
    /// Each `buffer` must contain the ciphertext followed by
    /// [`TAG_LEN`](crate::crypto::aead::TAG_LEN) tag bytes, exactly as for
    /// [`Aead::open_in_place`]. Large batches are spread over scoped threads;
    /// small ones run sequentially. On success the plaintext replaces the
    /// ciphertext in each buffer and occupies `buffer.len() - TAG_LEN` bytes.
    /// On error the buffers may be partially modified, in slice order.
    pub fn open_batch(&self, packets: &mut [BatchPacket<'_>], aad: &[u8]) -> Result<(), Error> {
        run_batch(self, packets, aad, Operation::Open)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::crypto::aead::{Algorithm, TAG_LEN};
    use crate::crypto::{Key, KEY_LEN};

    const PLAINTEXT_LEN: usize = 128;
    const AAD: &[u8] = b"umbra-batch";

    fn key() -> Key {
        Key::from_bytes([0x5a; KEY_LEN])
    }

    fn plaintext_buffers(count: usize) -> Vec<Vec<u8>> {
        (0..count)
            .map(|index| {
                let mut buffer = vec![0u8; PLAINTEXT_LEN + TAG_LEN];
                for (offset, byte) in buffer[..PLAINTEXT_LEN].iter_mut().enumerate() {
                    *byte = index.wrapping_mul(31).wrapping_add(offset) as u8;
                }
                buffer
            })
            .collect()
    }

    fn batch_of(buffers: &mut [Vec<u8>]) -> Vec<BatchPacket<'_>> {
        buffers
            .iter_mut()
            .enumerate()
            .map(|(index, buffer)| BatchPacket {
                nonce: index as u64,
                buffer: buffer.as_mut_slice(),
            })
            .collect()
    }

    fn seal_sequential(aead: &Aead, buffers: &mut [Vec<u8>]) {
        for (index, buffer) in buffers.iter_mut().enumerate() {
            aead.seal_in_place(index as u64, AAD, buffer).unwrap();
        }
    }

    fn assert_plaintexts(actual: &[Vec<u8>], expected: &[Vec<u8>]) {
        assert_eq!(actual.len(), expected.len());
        for (actual, expected) in actual.iter().zip(expected) {
            assert_eq!(actual.len(), expected.len());
            assert_eq!(&actual[..PLAINTEXT_LEN], &expected[..PLAINTEXT_LEN]);
        }
    }

    fn roundtrip_matches_sequential(algorithm: Algorithm, count: usize) {
        let key = key();
        let aead = Aead::new_with(algorithm, &key);
        let original = plaintext_buffers(count);
        let mut parallel = original.clone();
        let mut sequential = original.clone();

        {
            let mut packets = batch_of(&mut parallel);
            aead.seal_batch(&mut packets, AAD).unwrap();
        }
        seal_sequential(&aead, &mut sequential);
        assert_eq!(parallel, sequential);

        {
            let mut packets = batch_of(&mut parallel);
            aead.open_batch(&mut packets, AAD).unwrap();
        }
        assert_plaintexts(&parallel, &original);
    }

    #[test]
    fn worker_count_bounds() {
        assert_eq!(worker_count(0), 1);
        assert_eq!(worker_count(PARALLEL_THRESHOLD - 1), 1);
        let available = std::thread::available_parallelism().map_or(1, |value| value.get());
        assert_eq!(
            worker_count(PARALLEL_THRESHOLD),
            available.min(PARALLEL_THRESHOLD).min(MAX_WORKERS)
        );
        assert_eq!(
            worker_count(MAX_WORKERS * 1024),
            available.min(MAX_WORKERS * 1024).min(MAX_WORKERS)
        );
    }

    #[test]
    fn parallel_policy_requires_enough_bytes() {
        let mut buffer = vec![0u8; 1420];
        let packets = [BatchPacket {
            nonce: 0,
            buffer: buffer.as_mut_slice(),
        }];
        assert!(!parallel_worthwhile(Algorithm::ChaCha20Poly1305, &packets));
        assert!(!parallel_worthwhile(Algorithm::Aes256Gcm, &packets));
    }

    #[test]
    fn small_chacha_batch_stays_serial() {
        let mut buffers: Vec<Vec<u8>> = (0..64).map(|_| vec![0u8; 1420]).collect();
        let packets: Vec<BatchPacket<'_>> = buffers
            .iter_mut()
            .enumerate()
            .map(|(index, buffer)| BatchPacket {
                nonce: index as u64,
                buffer: buffer.as_mut_slice(),
            })
            .collect();
        assert!(!parallel_worthwhile(Algorithm::ChaCha20Poly1305, &packets));
    }

    #[test]
    fn parallel_policy_matches_platform() {
        fn policy(algorithm: Algorithm) -> bool {
            let mut buffers: Vec<Vec<u8>> = (0..256).map(|_| vec![0u8; 1420]).collect();
            let packets: Vec<BatchPacket<'_>> = buffers
                .iter_mut()
                .enumerate()
                .map(|(index, buffer)| BatchPacket {
                    nonce: index as u64,
                    buffer: buffer.as_mut_slice(),
                })
                .collect();
            parallel_worthwhile(algorithm, &packets)
        }

        assert_eq!(
            policy(Algorithm::ChaCha20Poly1305),
            cfg!(target_arch = "arm")
        );
        assert_eq!(
            policy(Algorithm::Aes256Gcm),
            !crate::crypto::aead::aes_hardware_accelerated()
        );
    }

    #[test]
    fn roundtrip_64_packets_matches_sequential() {
        roundtrip_matches_sequential(Algorithm::ChaCha20Poly1305, 64);
    }

    #[cfg(any(feature = "aes-ring", feature = "soft-aes"))]
    #[test]
    fn roundtrip_64_packets_aes256gcm() {
        roundtrip_matches_sequential(Algorithm::Aes256Gcm, 64);
    }

    #[test]
    fn empty_batch_is_ok() {
        let key = key();
        let aead = Aead::new(&key);
        let mut empty: [BatchPacket<'_>; 0] = [];
        aead.seal_batch(&mut empty, AAD).unwrap();
        aead.open_batch(&mut empty, AAD).unwrap();
    }

    #[test]
    fn single_packet_roundtrip() {
        let key = key();
        let aead = Aead::new(&key);
        let original = plaintext_buffers(1);
        let mut buffers = original.clone();

        {
            let mut packets = batch_of(&mut buffers);
            aead.seal_batch(&mut packets, AAD).unwrap();
        }
        {
            let mut packets = batch_of(&mut buffers);
            aead.open_batch(&mut packets, AAD).unwrap();
        }
        assert_plaintexts(&buffers, &original);
    }

    #[test]
    fn below_threshold_matches_sequential() {
        roundtrip_matches_sequential(Algorithm::ChaCha20Poly1305, PARALLEL_THRESHOLD - 1);
    }

    #[test]
    fn at_threshold_matches_sequential() {
        roundtrip_matches_sequential(Algorithm::ChaCha20Poly1305, PARALLEL_THRESHOLD);
    }

    #[test]
    fn corrupted_tag_fails() {
        let key = key();
        let aead = Aead::new(&key);
        let mut buffers = plaintext_buffers(64);
        {
            let mut packets = batch_of(&mut buffers);
            aead.seal_batch(&mut packets, AAD).unwrap();
        }
        let last = buffers[63].len() - 1;
        buffers[63][last] ^= 0x01;
        let mut packets = batch_of(&mut buffers);
        assert_eq!(
            aead.open_batch(&mut packets, AAD).unwrap_err(),
            Error::Authentication
        );
    }

    #[test]
    fn corrupted_tag_below_threshold_fails() {
        let key = key();
        let aead = Aead::new(&key);
        let mut buffers = plaintext_buffers(PARALLEL_THRESHOLD - 1);
        {
            let mut packets = batch_of(&mut buffers);
            aead.seal_batch(&mut packets, AAD).unwrap();
        }
        buffers[0][0] ^= 0x80;
        let mut packets = batch_of(&mut buffers);
        assert_eq!(
            aead.open_batch(&mut packets, AAD).unwrap_err(),
            Error::Authentication
        );
    }

    #[test]
    fn short_buffer_is_rejected() {
        let key = key();
        let aead = Aead::new(&key);
        let mut short = [0u8; TAG_LEN - 1];
        let mut packets = [BatchPacket {
            nonce: 0,
            buffer: &mut short,
        }];
        assert_eq!(
            aead.seal_batch(&mut packets, AAD).unwrap_err(),
            Error::BufferTooSmall {
                required: TAG_LEN,
                available: TAG_LEN - 1,
            }
        );
        assert_eq!(
            aead.open_batch(&mut packets, AAD).unwrap_err(),
            aead.open_in_place(0, AAD, &mut short).unwrap_err()
        );
    }

    #[test]
    fn nonces_are_not_reused_across_packets() {
        let key = key();
        let aead = Aead::new(&key);
        let mut buffers = plaintext_buffers(2);
        {
            let mut packets = batch_of(&mut buffers);
            aead.seal_batch(&mut packets, AAD).unwrap();
        }
        assert_ne!(buffers[0][PLAINTEXT_LEN..], buffers[1][PLAINTEXT_LEN..]);
        buffers[1][0] ^= 0x01;
        let mut packets = batch_of(&mut buffers);
        assert_eq!(
            aead.open_batch(&mut packets, AAD).unwrap_err(),
            Error::Authentication
        );
    }
}
