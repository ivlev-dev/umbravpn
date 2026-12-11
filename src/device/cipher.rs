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

    /// Проверяет, будет ли этот шифр аппаратно ускорен на текущем CPU.
    ///
    /// `true` возвращается только для [`Cipher::Aes256Gcm`], если сборка
    /// включает фичу `aes-ring` (ring-бэкенд, а не `soft-aes`) и CPU реально
    /// поддерживает AES: `aes` и `pclmulqdq` на `x86`/`x86_64`, `aes` и `pmull`
    /// на `aarch64`. На остальных архитектурах, включая `armv7`, всегда `false`:
    /// там AES-256-GCM без AES-инструкций заметно медленнее ChaCha20-Poly1305.
    ///
    /// [`Cipher::ChaCha20Poly1305`] всегда возвращает `false`.
    #[must_use]
    pub fn is_hardware_accelerated(self) -> bool {
        match self {
            Self::ChaCha20Poly1305 => false,
            Self::Aes256Gcm => crate::crypto::aead::aes_hardware_accelerated(),
        }
    }

    /// Возвращает шифр, который стоит предпочесть на текущем CPU.
    ///
    /// [`Cipher::Aes256Gcm`] выбирается только когда он аппаратно ускорен
    /// (см. [`Cipher::is_hardware_accelerated`]); иначе возвращается
    /// [`Cipher::ChaCha20Poly1305`]. Если в сборке нет бэкенда AES
    /// (`aes-ring` или `soft-aes`), AES не выбирается никогда.
    ///
    /// Метод предназначен для control plane, который согласует шифр заранее.
    /// Дефолт `Cipher::default()` намеренно остаётся ChaCha20-Poly1305: это
    /// шифр протоколов WireGuard и UmbraVPN, и его выбор не зависит от CPU.
    /// На `armv7` без AES-инструкций AES-256-GCM многократно медленнее
    /// ChaCha20-Poly1305, поэтому там всегда выбирается ChaCha.
    #[must_use]
    pub fn preferred() -> Self {
        if Self::Aes256Gcm.is_hardware_accelerated() {
            Self::Aes256Gcm
        } else {
            Self::ChaCha20Poly1305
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

    #[test]
    fn chacha_is_never_hardware_accelerated() {
        assert!(!Cipher::ChaCha20Poly1305.is_hardware_accelerated());
    }

    #[test]
    fn preferred_matches_aes_hardware_acceleration() {
        let preferred = Cipher::preferred();
        let accelerated = Cipher::Aes256Gcm.is_hardware_accelerated();
        assert_eq!(preferred == Cipher::Aes256Gcm, accelerated);
        if accelerated {
            assert_eq!(preferred, Cipher::Aes256Gcm);
        } else {
            assert_eq!(preferred, Cipher::ChaCha20Poly1305);
        }
    }

    #[cfg(not(feature = "aes-ring"))]
    #[test]
    fn aes_without_ring_backend_is_not_accelerated() {
        assert!(!Cipher::Aes256Gcm.is_hardware_accelerated());
        assert_eq!(Cipher::preferred(), Cipher::ChaCha20Poly1305);
    }

    #[cfg(all(feature = "aes-ring", any(target_arch = "x86", target_arch = "x86_64")))]
    #[test]
    fn aes_detection_matches_x86_features() {
        let expected =
            std::is_x86_feature_detected!("aes") && std::is_x86_feature_detected!("pclmulqdq");
        assert_eq!(Cipher::Aes256Gcm.is_hardware_accelerated(), expected);
    }

    #[cfg(all(feature = "aes-ring", target_arch = "aarch64"))]
    #[test]
    fn aes_detection_matches_aarch64_features() {
        let expected = std::arch::is_aarch64_feature_detected!("aes")
            && std::arch::is_aarch64_feature_detected!("pmull");
        assert_eq!(Cipher::Aes256Gcm.is_hardware_accelerated(), expected);
    }
}
