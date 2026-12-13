#![forbid(unsafe_code)]

//! VLESS encryption client pinned to Xray-core v26.7.28.
//!
//! Supports bounded 1-RTT and 0-RTT sessions, one-to-eight chained NFS public
//! keys, configurable padding, and native/xorpub/random modes.
//! See `docs/vless-encryption-design.md` for the wire and lifecycle contract.

mod config;
mod context_key;
mod crypto;
mod handshake;
mod padding;
mod server;
mod session;
mod stream;

pub use config::{ClientConfig, ConfigError, Encryption, Rtt, XorMode};
pub use crypto::CipherSuite;
pub use server::{Server, ServerConfig};
pub use session::Client;
pub use stream::EncryptedStream;

#[cfg(feature = "fuzzing")]
pub use stream::fuzzing;

use std::io;

fn invalid_data() -> io::Error {
    io::Error::new(
        io::ErrorKind::InvalidData,
        "invalid VLESS encrypted peer data",
    )
}

fn crypto_error() -> io::Error {
    io::Error::other("VLESS encryption operation failed")
}

/// Generate an ML-KEM-768 key pair matching Xray-core's `xray mlkem768` command.
/// Returns `(seed_64, encapsulation_key_1184, blake3_hash32)`.
pub fn generate_mlkem768_keypair(seed: Option<[u8; 64]>) -> ([u8; 64], [u8; 1184], [u8; 32]) {
    use fips203::ml_kem_768;
    use fips203::traits::{KeyGen, SerDes};
    use rand::RngCore;

    let seed = seed.unwrap_or_else(|| {
        let mut s = [0u8; 64];
        rand::rngs::OsRng.fill_bytes(&mut s);
        s
    });
    let d: [u8; 32] = seed[..32].try_into().expect("32-byte d seed");
    let z: [u8; 32] = seed[32..].try_into().expect("32-byte z seed");
    let (ek, _dk) = ml_kem_768::KG::keygen_from_seed(d, z);
    let client = ek.into_bytes();
    let hash32 = *blake3::hash(&client).as_bytes();
    (seed, client, hash32)
}
