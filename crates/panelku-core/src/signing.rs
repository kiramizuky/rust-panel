//! Ed25519 artifact signing and verification (Fase v8-3).
//!
//! Used to verify detached signatures for PanelKu releases, updates, and
//! plugin packages before extraction or execution.

use std::path::Path;

use base64::engine::general_purpose::STANDARD as B64;
use base64::Engine;
use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};
use rand::RngCore;
use sha2::{Digest, Sha256};

use crate::AppError;

/// Compute lowercase hex-encoded SHA-256 digest of `data`.
pub fn sha256_hex(data: &[u8]) -> String {
    let mut hasher = Sha256::new();
    hasher.update(data);
    let digest = hasher.finalize();
    let mut out = String::with_capacity(digest.len() * 2);
    for b in digest {
        out.push_str(&format!("{b:02x}"));
    }
    out
}

/// Generate a fresh Ed25519 keypair encoded as standard base64: `(public_key, secret_key)`.
pub fn generate_keypair() -> (String, String) {
    let mut seed = [0u8; 32];
    rand::thread_rng().fill_bytes(&mut seed);
    let signing_key = SigningKey::from_bytes(&seed);
    let verifying_key = signing_key.verifying_key();
    (B64.encode(verifying_key.to_bytes()), B64.encode(seed))
}

/// Sign `data` with a base64-encoded 32-byte Ed25519 secret key.
pub fn sign_bytes(secret_key_b64: &str, data: &[u8]) -> Result<String, AppError> {
    let raw = B64
        .decode(secret_key_b64.trim())
        .map_err(|_| AppError::BadRequest("Invalid base64 Ed25519 secret key".into()))?;
    let bytes: [u8; 32] = raw
        .try_into()
        .map_err(|_| AppError::BadRequest("Ed25519 secret key must be 32 bytes".into()))?;
    let signing_key = SigningKey::from_bytes(&bytes);
    let signature = signing_key.sign(data);
    Ok(B64.encode(signature.to_bytes()))
}

/// Verify an Ed25519 signature (`verify_strict`) over `data` using a base64 public key.
pub fn verify_bytes(
    public_key_b64: &str,
    data: &[u8],
    signature_b64: &str,
) -> Result<(), AppError> {
    let pk_raw = B64
        .decode(public_key_b64.trim())
        .map_err(|_| AppError::BadRequest("Invalid base64 Ed25519 public key".into()))?;
    let pk_bytes: [u8; 32] = pk_raw
        .try_into()
        .map_err(|_| AppError::BadRequest("Ed25519 public key must be 32 bytes".into()))?;
    let verifying_key = VerifyingKey::from_bytes(&pk_bytes)
        .map_err(|_| AppError::BadRequest("Malformed Ed25519 public key".into()))?;

    let sig_raw = B64
        .decode(signature_b64.trim())
        .map_err(|_| AppError::BadRequest("Invalid base64 Ed25519 signature".into()))?;
    let sig_bytes: [u8; 64] = sig_raw
        .try_into()
        .map_err(|_| AppError::BadRequest("Ed25519 signature must be 64 bytes".into()))?;
    let signature = Signature::from_bytes(&sig_bytes);

    verifying_key
        .verify_strict(data, &signature)
        .map_err(|_| AppError::Forbidden("Ed25519 signature verification failed".into()))
}

/// Verify `signature_b64` against any key in `trusted_keys`.
/// Returns the SHA-256 fingerprint of the matching public key.
pub fn verify_with_any_key(
    trusted_keys: &[String],
    data: &[u8],
    signature_b64: &str,
) -> Result<String, AppError> {
    if trusted_keys.is_empty() {
        return Err(AppError::Forbidden(
            "No trusted Ed25519 public keys configured".into(),
        ));
    }
    for key in trusted_keys {
        let trimmed = key.trim();
        if trimmed.is_empty() {
            continue;
        }
        if verify_bytes(trimmed, data, signature_b64).is_ok() {
            let fp = B64
                .decode(trimmed)
                .map(|b| sha256_hex(&b))
                .unwrap_or_else(|_| sha256_hex(trimmed.as_bytes()));
            return Ok(fp);
        }
    }
    Err(AppError::Forbidden(
        "Artifact signature did not match any trusted Ed25519 public key".into(),
    ))
}

/// Verify a detached base64 Ed25519 signature file for a local artifact file.
pub fn verify_file_detached(
    public_key_b64: &str,
    file_path: &Path,
    sig_path: &Path,
) -> Result<(), AppError> {
    let data = std::fs::read(file_path)
        .map_err(|e| AppError::Internal(format!("Failed to read artifact: {e}")))?;
    let sig_b64 = std::fs::read_to_string(sig_path)
        .map_err(|e| AppError::Forbidden(format!("Failed to read signature file: {e}")))?;
    verify_bytes(public_key_b64, &data, sig_b64.trim())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ed25519_sign_and_verify_roundtrip() {
        let (pk, sk) = generate_keypair();
        let payload = b"panelku-plugin:1.0.0:deadbeef";
        let sig = sign_bytes(&sk, payload).expect("sign");
        assert!(verify_bytes(&pk, payload, &sig).is_ok());
    }

    #[test]
    fn ed25519_rejects_tampered_data_and_wrong_key() {
        let (pk, sk) = generate_keypair();
        let (other_pk, _) = generate_keypair();
        let sig = sign_bytes(&sk, b"original-payload").expect("sign");
        assert!(verify_bytes(&pk, b"tampered-payload", &sig).is_err());
        assert!(verify_bytes(&other_pk, b"original-payload", &sig).is_err());
    }

    #[test]
    fn ed25519_rejects_malformed_inputs() {
        let (pk, sk) = generate_keypair();
        let sig = sign_bytes(&sk, b"data").expect("sign");
        assert!(verify_bytes("not-base64!!!", b"data", &sig).is_err());
        assert!(verify_bytes(&pk, b"data", "c2hvcnQ=").is_err());
    }

    #[test]
    fn verify_with_any_key_matches_trusted_list() {
        let (pk1, _) = generate_keypair();
        let (pk2, sk2) = generate_keypair();
        let sig = sign_bytes(&sk2, b"plugin-zip").expect("sign");
        let fp = verify_with_any_key(&[pk1, pk2.clone()], b"plugin-zip", &sig).expect("verify");
        assert_eq!(fp.len(), 64);
        assert!(verify_with_any_key(&[], b"plugin-zip", &sig).is_err());
    }
}
