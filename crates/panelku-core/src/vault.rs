use aes_gcm::aead::{Aead, KeyInit};
use aes_gcm::{Aes256Gcm, Nonce};
use anyhow::{anyhow, Context};
use base64::engine::general_purpose::STANDARD as B64;
use base64::Engine;
use rand::RngCore;
use sha2::{Digest, Sha256};

const ENC_PREFIX: &str = "vault:v1:";

/// AES-256-GCM Secret Vault (separated from APP_SECRET).
#[derive(Clone)]
pub struct SecretVault {
    key: [u8; 32],
}

impl SecretVault {
    pub fn from_secret(secret: &str) -> Self {
        let mut hasher = Sha256::new();
        hasher.update(secret.as_bytes());
        let hash = hasher.finalize();
        let mut key = [0u8; 32];
        key.copy_from_slice(&hash[..32]);
        Self { key }
    }

    pub fn encrypt(&self, plaintext: &str) -> anyhow::Result<String> {
        let cipher = Aes256Gcm::new_from_slice(&self.key)
            .map_err(|e| anyhow!("Invalid vault key: {e}"))?;
        let mut nonce_bytes = [0u8; 12];
        rand::thread_rng().fill_bytes(&mut nonce_bytes);
        let nonce = Nonce::from_slice(&nonce_bytes);
        let ciphertext = cipher
            .encrypt(nonce, plaintext.as_bytes())
            .map_err(|e| anyhow!("Vault encryption failed: {e}"))?;

        Ok(format!(
            "{ENC_PREFIX}{}:{}",
            B64.encode(nonce_bytes),
            B64.encode(ciphertext)
        ))
    }

    pub fn decrypt(&self, encoded: &str) -> anyhow::Result<String> {
        if !encoded.starts_with(ENC_PREFIX) {
            return Ok(encoded.to_string());
        }
        let rest = &encoded[ENC_PREFIX.len()..];
        let (nonce_b64, ct_b64) = rest
            .split_once(':')
            .ok_or_else(|| anyhow!("Malformed vault payload"))?;

        let nonce_bytes = B64.decode(nonce_b64).context("Invalid vault nonce")?;
        let ciphertext = B64.decode(ct_b64).context("Invalid vault ciphertext")?;
        if nonce_bytes.len() != 12 {
            return Err(anyhow!("Invalid vault nonce length"));
        }

        let cipher = Aes256Gcm::new_from_slice(&self.key)
            .map_err(|e| anyhow!("Invalid vault key: {e}"))?;
        let plaintext = cipher
            .decrypt(Nonce::from_slice(&nonce_bytes), ciphertext.as_slice())
            .map_err(|_| anyhow!("Vault decryption failed (wrong key or tampered data)"))?;

        String::from_utf8(plaintext).context("Vault plaintext is not valid UTF-8")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn vault_encrypt_decrypt_roundtrip() {
        let vault = SecretVault::from_secret("super-secret-vault-key");
        let enc = vault.encrypt("db-password-123").expect("encrypt");
        assert!(enc.starts_with(ENC_PREFIX));
        let dec = vault.decrypt(&enc).expect("decrypt");
        assert_eq!(dec, "db-password-123");

        let wrong = SecretVault::from_secret("wrong-key");
        assert!(wrong.decrypt(&enc).is_err());
    }
}
