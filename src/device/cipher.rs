//! Transport cipher selected for a peer.

use core::fmt;
use std::str::FromStr;

/// Transport cipher of one peer.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub enum Cipher {
    /// ChaCha20-Poly1305, the default WireGuard and UmbraVPN cipher.
    #[default]
    ChaCha20Poly1305,
    /// AES-256-GCM.
    Aes256Gcm,
}

/// Error returned when a cipher name is not recognised.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum CipherError {
    /// The name is neither `chacha20-poly1305` nor `aes-256-gcm`.
    #[error("invalid cipher `{0}`")]
    Invalid(String),
}

impl Cipher {
    /// Returns the canonical lowercase name.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::ChaCha20Poly1305 => "chacha20-poly1305",
            Self::Aes256Gcm => "aes-256-gcm",
        }
    }

    /// Returns the numeric value used by the older control planes.
    #[must_use]
    pub const fn as_u32(self) -> u32 {
        match self {
            Self::ChaCha20Poly1305 => 0,
            Self::Aes256Gcm => 1,
        }
    }

    /// Converts a numeric value back to a cipher.
    #[must_use]
    pub const fn from_u32(value: u32) -> Option<Self> {
        match value {
            0 => Some(Self::ChaCha20Poly1305),
            1 => Some(Self::Aes256Gcm),
            _ => None,
        }
    }
}

impl fmt::Display for Cipher {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(self.as_str())
    }
}

impl FromStr for Cipher {
    type Err = CipherError;

    fn from_str(value: &str) -> Result<Self, Self::Err> {
        if value.eq_ignore_ascii_case(Self::ChaCha20Poly1305.as_str()) {
            Ok(Self::ChaCha20Poly1305)
        } else if value.eq_ignore_ascii_case(Self::Aes256Gcm.as_str()) {
            Ok(Self::Aes256Gcm)
        } else {
            Err(CipherError::Invalid(value.to_owned()))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_and_formats_names() {
        assert_eq!(
            "chacha20-poly1305".parse::<Cipher>().unwrap(),
            Cipher::ChaCha20Poly1305
        );
        assert_eq!("AES-256-GCM".parse::<Cipher>().unwrap(), Cipher::Aes256Gcm);
        assert_eq!(Cipher::Aes256Gcm.to_string(), "aes-256-gcm");
        for value in ["", "aes", "gcm", "chacha20poly1305"] {
            assert!(value.parse::<Cipher>().is_err(), "{value}");
        }
    }

    #[test]
    fn maps_numeric_values() {
        assert_eq!(Cipher::default(), Cipher::ChaCha20Poly1305);
        assert_eq!(Cipher::ChaCha20Poly1305.as_u32(), 0);
        assert_eq!(Cipher::Aes256Gcm.as_u32(), 1);
        assert_eq!(Cipher::from_u32(0), Some(Cipher::ChaCha20Poly1305));
        assert_eq!(Cipher::from_u32(1), Some(Cipher::Aes256Gcm));
        assert_eq!(Cipher::from_u32(2), None);
    }
}
