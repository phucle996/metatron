use std::fmt;
use std::fs;
use std::path::Path;

use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use metatron_core::{MetatronError, Result};
use ring::aead::{Aad, CHACHA20_POLY1305, LessSafeKey, Nonce, UnboundKey};
use ring::rand::{SecureRandom, SystemRandom};

use crate::store::write_atomic_0600;

pub const VSEAL_PREFIX: &str = "vseal:v1:";
const NONCE_LEN: usize = 12;
const KEY_LEN: usize = 32;

pub struct SecretSealer {
    key: LessSafeKey,
}

impl fmt::Debug for SecretSealer {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SecretSealer").finish_non_exhaustive()
    }
}

impl SecretSealer {
    pub fn new(key_bytes: [u8; KEY_LEN]) -> Self {
        let unbound =
            UnboundKey::new(&CHACHA20_POLY1305, &key_bytes).expect("32-byte ChaCha20-Poly1305 key");
        Self {
            key: LessSafeKey::new(unbound),
        }
    }

    pub fn open_or_init(data_dir: &Path) -> Result<Self> {
        let key_path = data_dir.join("ns").join("0000").join("seal.key");
        if key_path.exists() {
            let raw = fs::read(&key_path)?;
            let key_bytes: [u8; KEY_LEN] = raw.try_into().map_err(|_| {
                MetatronError::CorruptData("seal.key must be exactly 32 bytes".into())
            })?;
            return Ok(Self::new(key_bytes));
        }

        let rng = SystemRandom::new();
        let mut key_bytes = [0u8; KEY_LEN];
        rng.fill(&mut key_bytes)
            .map_err(|_| MetatronError::Internal("system CSPRNG failed".into()))?;
        write_atomic_0600(&key_path, &key_bytes)?;
        Ok(Self::new(key_bytes))
    }

    pub fn seal(&self, plaintext: &str) -> Result<String> {
        let rng = SystemRandom::new();
        let mut nonce_bytes = [0u8; NONCE_LEN];
        rng.fill(&mut nonce_bytes)
            .map_err(|_| MetatronError::Internal("system CSPRNG failed".into()))?;

        let mut ct = Vec::with_capacity(plaintext.len() + CHACHA20_POLY1305.tag_len());
        ct.extend_from_slice(plaintext.as_bytes());
        self.key
            .seal_in_place_append_tag(
                Nonce::assume_unique_for_key(nonce_bytes),
                Aad::from(VSEAL_PREFIX.as_bytes()),
                &mut ct,
            )
            .map_err(|_| MetatronError::Internal("AEAD seal failed".into()))?;

        let mut payload = Vec::with_capacity(NONCE_LEN + ct.len());
        payload.extend_from_slice(&nonce_bytes);
        payload.extend_from_slice(&ct);

        let mut out = String::with_capacity(VSEAL_PREFIX.len() + (payload.len() * 4).div_ceil(3));
        out.push_str(VSEAL_PREFIX);
        STANDARD.encode_string(&payload, &mut out);
        Ok(out)
    }

    pub fn unseal(&self, sealed: &str) -> Result<String> {
        let b64 = sealed.strip_prefix(VSEAL_PREFIX).ok_or_else(|| {
            MetatronError::InvalidArgument("sealed secret missing vseal:v1: prefix".into())
        })?;
        let mut raw = STANDARD
            .decode(b64)
            .map_err(|_| MetatronError::CorruptData("invalid base64 in sealed secret".into()))?;

        if raw.len() < NONCE_LEN + CHACHA20_POLY1305.tag_len() {
            return Err(MetatronError::CorruptData(
                "sealed secret payload truncated".into(),
            ));
        }

        let mut nonce_bytes = [0u8; NONCE_LEN];
        nonce_bytes.copy_from_slice(&raw[..NONCE_LEN]);
        let plain = self
            .key
            .open_in_place(
                Nonce::assume_unique_for_key(nonce_bytes),
                Aad::from(VSEAL_PREFIX.as_bytes()),
                &mut raw[NONCE_LEN..],
            )
            .map_err(|_| {
                MetatronError::CorruptData("sealed secret authentication failed".into())
            })?;

        let text = std::str::from_utf8(plain)
            .map_err(|_| MetatronError::CorruptData("sealed secret is not valid UTF-8".into()))?;
        Ok(text.to_owned())
    }

    pub fn is_sealed(value: &str) -> bool {
        value.starts_with(VSEAL_PREFIX)
    }

    pub fn unseal_if_sealed(&self, value: &str) -> Result<String> {
        if Self::is_sealed(value) {
            return self.unseal(value);
        }
        Ok(value.to_owned())
    }
}
