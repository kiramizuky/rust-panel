//! Full cryptographic WebAuthn / FIDO2 verifier (Fase v8-3).
//!
//! Supports:
//! - ES256 (P-256 / secp256r1, COSE `kty=2, alg=-7, crv=1`)
//! - EdDSA (Ed25519, COSE `kty=1, alg=-8, crv=6`)
//! - `clientDataJSON` ceremony type & Origin / RP-ID verification
//! - `authenticatorData` RP-ID SHA-256 hash & User Present (`UP`) flag verification
//! - Attestation CBOR parsing (`attestationObject` -> `authData` -> COSE public key)
//! - Monotone `signCount` replay protection

use axum::http::{header, HeaderMap};
use base64::engine::general_purpose::{STANDARD as B64_STD, URL_SAFE_NO_PAD as B64_URL};
use base64::Engine;
use ciborium::value::Value as CborValue;
use ed25519_dalek::{Signature as EdSignature, VerifyingKey as EdVerifyingKey};
use p256::ecdsa::signature::Verifier as _;
use p256::ecdsa::{Signature as P256Signature, VerifyingKey as P256VerifyingKey};
use p256::EncodedPoint;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use panelku_core::AppError;

/// Normalized public key persisted inside `passkeys.public_key` as JSON.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(tag = "kty")]
pub enum StoredCoseKey {
    #[serde(rename = "EC2")]
    Ec2Es256 { alg: i32, x: String, y: String },
    #[serde(rename = "OKP")]
    OkpEd25519 { alg: i32, x: String },
}

pub fn decode_b64_flexible(input: &str) -> Result<Vec<u8>, AppError> {
    let trimmed = input.trim();
    B64_URL
        .decode(trimmed)
        .or_else(|_| B64_STD.decode(trimmed))
        .map_err(|_| AppError::BadRequest("Invalid base64url/base64 WebAuthn payload".into()))
}

fn sha256_bytes(data: &[u8]) -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.update(data);
    hasher.finalize().into()
}

/// Strip optional port from a Host header (handles IPv6 brackets cleanly).
fn strip_host_port(raw: &str) -> String {
    let trimmed = raw.trim();
    if let Some(rest) = trimmed.strip_prefix('[') {
        if let Some((host, _)) = rest.split_once(']') {
            return host.to_ascii_lowercase();
        }
    }
    if let Some((host, _)) = trimmed.split_once(':') {
        return host.to_ascii_lowercase();
    }
    trimmed.to_ascii_lowercase()
}

/// Determine the expected Relying Party ID from proxy/request Host headers.
pub fn extract_rp_id(headers: &HeaderMap) -> String {
    let raw = headers
        .get("x-forwarded-host")
        .or_else(|| headers.get(header::HOST))
        .and_then(|v| v.to_str().ok())
        .and_then(|s| s.split(',').next())
        .map(str::trim)
        .filter(|s| !s.is_empty());
    match raw {
        Some(h) => {
            let clean = strip_host_port(h);
            if clean.is_empty() {
                "localhost".to_string()
            } else {
                clean
            }
        }
        None => "localhost".to_string(),
    }
}

fn extract_origin_host_and_scheme(origin: &str) -> Option<(String, String)> {
    let (scheme, rest) = origin.trim().split_once("://")?;
    let authority = rest.split('/').next()?;
    let host = strip_host_port(authority);
    if host.is_empty() {
        return None;
    }
    Some((scheme.to_ascii_lowercase(), host))
}

fn host_matches_rp_id(origin_host: &str, rp_id: &str) -> bool {
    if origin_host == rp_id {
        return true;
    }
    let suffix = format!(".{rp_id}");
    origin_host.ends_with(&suffix)
}

/// Verify `clientDataJSON` ceremony type, origin against `expected_rp_id`, and return `challenge`.
pub fn verify_client_data(
    raw_client_data: &[u8],
    expected_type: &str,
    expected_rp_id: &str,
) -> Result<String, AppError> {
    let parsed: serde_json::Value = serde_json::from_slice(raw_client_data)
        .map_err(|_| AppError::BadRequest("Malformed clientDataJSON".into()))?;

    let got_type = parsed.get("type").and_then(serde_json::Value::as_str);
    if got_type != Some(expected_type) {
        return Err(AppError::BadRequest(format!(
            "Invalid WebAuthn ceremony type (expected {expected_type})"
        )));
    }

    let origin = parsed
        .get("origin")
        .and_then(serde_json::Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| AppError::BadRequest("Missing origin in clientDataJSON".into()))?;

    let (scheme, origin_host) = extract_origin_host_and_scheme(origin)
        .ok_or_else(|| AppError::BadRequest("Invalid origin URL in clientDataJSON".into()))?;

    let is_local = origin_host == "localhost" || origin_host == "127.0.0.1" || origin_host == "::1";
    if scheme != "https" && !(scheme == "http" && is_local) {
        return Err(AppError::Forbidden(
            "WebAuthn origin must use HTTPS (except localhost)".into(),
        ));
    }

    if !host_matches_rp_id(&origin_host, expected_rp_id) {
        return Err(AppError::Forbidden(format!(
            "WebAuthn origin host ({origin_host}) does not match RP ID ({expected_rp_id})"
        )));
    }

    parsed
        .get("challenge")
        .and_then(serde_json::Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string)
        .ok_or_else(|| AppError::BadRequest("Missing challenge in clientDataJSON".into()))
}

fn cbor_map_get_int<'a>(entries: &'a [(CborValue, CborValue)], key: i128) -> Option<&'a CborValue> {
    for (k, v) in entries {
        if let CborValue::Integer(int_val) = k {
            if i128::from(*int_val) == key {
                return Some(v);
            }
        }
    }
    None
}

fn cbor_map_get_text<'a>(entries: &'a [(CborValue, CborValue)], key: &str) -> Option<&'a CborValue> {
    for (k, v) in entries {
        if let CborValue::Text(s) = k {
            if s == key {
                return Some(v);
            }
        }
    }
    None
}

fn cbor_as_i128(val: &CborValue) -> Option<i128> {
    match val {
        CborValue::Integer(i) => Some(i128::from(*i)),
        _ => None,
    }
}

fn cbor_as_bytes(val: &CborValue) -> Option<&[u8]> {
    match val {
        CborValue::Bytes(b) => Some(b.as_slice()),
        _ => None,
    }
}

fn format_aaguid(bytes: &[u8]) -> Option<String> {
    if bytes.len() != 16 {
        return None;
    }
    let h = hex::encode(bytes);
    Some(format!(
        "{}-{}-{}-{}-{}",
        &h[0..8],
        &h[8..12],
        &h[12..16],
        &h[16..20],
        &h[20..32]
    ))
}

fn parse_cose_key(cose_bytes: &[u8]) -> Result<StoredCoseKey, AppError> {
    let val: CborValue = ciborium::from_reader(cose_bytes)
        .map_err(|_| AppError::BadRequest("Malformed COSE public key CBOR".into()))?;
    let CborValue::Map(entries) = val else {
        return Err(AppError::BadRequest("COSE public key must be a CBOR map".into()));
    };

    let kty = cbor_map_get_int(&entries, 1)
        .and_then(cbor_as_i128)
        .ok_or_else(|| AppError::BadRequest("Missing COSE kty parameter".into()))?;
    let alg = cbor_map_get_int(&entries, 3)
        .and_then(cbor_as_i128)
        .ok_or_else(|| AppError::BadRequest("Missing COSE alg parameter".into()))?;
    let crv = cbor_map_get_int(&entries, -1)
        .and_then(cbor_as_i128)
        .ok_or_else(|| AppError::BadRequest("Missing COSE crv parameter".into()))?;

    match (kty, alg, crv) {
        (2, -7, 1) => {
            let x = cbor_map_get_int(&entries, -2)
                .and_then(cbor_as_bytes)
                .ok_or_else(|| AppError::BadRequest("Missing EC2 x coordinate".into()))?;
            let y = cbor_map_get_int(&entries, -3)
                .and_then(cbor_as_bytes)
                .ok_or_else(|| AppError::BadRequest("Missing EC2 y coordinate".into()))?;
            if x.len() != 32 || y.len() != 32 {
                return Err(AppError::BadRequest(
                    "EC2 P-256 coordinates must be 32 bytes each".into(),
                ));
            }
            Ok(StoredCoseKey::Ec2Es256 {
                alg: -7,
                x: B64_URL.encode(x),
                y: B64_URL.encode(y),
            })
        }
        (1, -8, 6) => {
            let x = cbor_map_get_int(&entries, -2)
                .and_then(cbor_as_bytes)
                .ok_or_else(|| AppError::BadRequest("Missing OKP Ed25519 public key bytes".into()))?;
            if x.len() != 32 {
                return Err(AppError::BadRequest(
                    "Ed25519 public key must be 32 bytes".into(),
                ));
            }
            Ok(StoredCoseKey::OkpEd25519 {
                alg: -8,
                x: B64_URL.encode(x),
            })
        }
        _ => Err(AppError::BadRequest(format!(
            "Unsupported COSE key parameters (kty={kty}, alg={alg}, crv={crv}); supported: ES256 (-7) and EdDSA/Ed25519 (-8)"
        ))),
    }
}

/// Parse a WebAuthn `attestationObject`, verify RP-ID hash and UP/AT flags,
/// and return `(StoredCoseKey, initial_sign_count, optional_aaguid)`.
pub fn parse_attestation_and_extract_key(
    attestation_b64: &str,
    expected_rp_id: &str,
) -> Result<(StoredCoseKey, u32, Option<String>), AppError> {
    let raw = decode_b64_flexible(attestation_b64)?;
    let att_val: CborValue = ciborium::from_reader(raw.as_slice())
        .map_err(|_| AppError::BadRequest("Malformed WebAuthn attestationObject CBOR".into()))?;
    let CborValue::Map(att_entries) = att_val else {
        return Err(AppError::BadRequest("attestationObject must be a CBOR map".into()));
    };
    let auth_data = cbor_map_get_text(&att_entries, "authData")
        .and_then(cbor_as_bytes)
        .ok_or_else(|| AppError::BadRequest("Missing authData in attestationObject".into()))?;

    if auth_data.len() < 55 {
        return Err(AppError::BadRequest("authData too short for attested credential data".into()));
    }

    let expected_rp_hash = sha256_bytes(expected_rp_id.as_bytes());
    if auth_data[0..32] != expected_rp_hash {
        return Err(AppError::Forbidden(
            "WebAuthn authenticatorData RP-ID hash mismatch".into(),
        ));
    }

    let flags = auth_data[32];
    if (flags & 0x01) == 0 {
        return Err(AppError::Forbidden("WebAuthn User Present (UP) flag not set".into()));
    }
    if (flags & 0x40) == 0 {
        return Err(AppError::BadRequest("WebAuthn Attested Credential Data (AT) flag not set".into()));
    }

    let sign_count = u32::from_be_bytes([
        auth_data[33],
        auth_data[34],
        auth_data[35],
        auth_data[36],
    ]);
    let aaguid = format_aaguid(&auth_data[37..53]);
    let cred_id_len = u16::from_be_bytes([auth_data[53], auth_data[54]]) as usize;
    let cose_offset = 55 + cred_id_len;
    if auth_data.len() <= cose_offset {
        return Err(AppError::BadRequest("authData missing COSE credentialPublicKey".into()));
    }

    let key = parse_cose_key(&auth_data[cose_offset..])?;
    Ok((key, sign_count, aaguid))
}

/// Verify a WebAuthn assertion (`authenticatorData`, `clientDataJSON`, `signature`)
/// against a stored `StoredCoseKey` JSON string, enforcing RP-ID hash, UP flag,
/// and monotone `signCount` replay protection.
pub fn verify_assertion(
    stored_key_json: &str,
    expected_rp_id: &str,
    stored_counter: u32,
    raw_client_data: &[u8],
    raw_auth_data: &[u8],
    raw_sig: &[u8],
) -> Result<u32, AppError> {
    if raw_auth_data.len() < 37 {
        return Err(AppError::BadRequest("WebAuthn authenticatorData too short".into()));
    }

    let expected_rp_hash = sha256_bytes(expected_rp_id.as_bytes());
    if raw_auth_data[0..32] != expected_rp_hash {
        return Err(AppError::Forbidden(
            "WebAuthn authenticatorData RP-ID hash mismatch".into(),
        ));
    }

    let flags = raw_auth_data[32];
    if (flags & 0x01) == 0 {
        return Err(AppError::Forbidden("WebAuthn User Present (UP) flag not set".into()));
    }

    let new_counter = u32::from_be_bytes([
        raw_auth_data[33],
        raw_auth_data[34],
        raw_auth_data[35],
        raw_auth_data[36],
    ]);

    if (stored_counter > 0 || new_counter > 0) && new_counter <= stored_counter {
        return Err(AppError::Forbidden(
            "WebAuthn authenticator replay detected (signCount did not advance)".into(),
        ));
    }

    let client_hash = sha256_bytes(raw_client_data);
    let mut signed_data = Vec::with_capacity(raw_auth_data.len() + client_hash.len());
    signed_data.extend_from_slice(raw_auth_data);
    signed_data.extend_from_slice(&client_hash);

    let key: StoredCoseKey = serde_json::from_str(stored_key_json)
        .map_err(|_| AppError::Forbidden("Stored passkey format is invalid; please re-register passkey".into()))?;

    match key {
        StoredCoseKey::Ec2Es256 { x, y, .. } => {
            let x_bytes = decode_b64_flexible(&x)?;
            let y_bytes = decode_b64_flexible(&y)?;
            let mut uncompressed = Vec::with_capacity(65);
            uncompressed.push(0x04);
            uncompressed.extend_from_slice(&x_bytes);
            uncompressed.extend_from_slice(&y_bytes);
            let encoded = EncodedPoint::from_bytes(&uncompressed)
                .map_err(|_| AppError::Forbidden("Invalid stored P-256 public key".into()))?;
            let vk = P256VerifyingKey::from_encoded_point(&encoded)
                .map_err(|_| AppError::Forbidden("Invalid P-256 verifying key".into()))?;
            let sig = P256Signature::from_der(raw_sig)
                .or_else(|_| P256Signature::from_slice(raw_sig))
                .map_err(|_| AppError::Forbidden("Invalid ES256 signature encoding".into()))?;
            vk.verify(&signed_data, &sig)
                .map_err(|_| AppError::Forbidden("WebAuthn ES256 signature verification failed".into()))?;
        }
        StoredCoseKey::OkpEd25519 { x, .. } => {
            let x_bytes = decode_b64_flexible(&x)?;
            let pk_bytes: [u8; 32] = x_bytes
                .try_into()
                .map_err(|_| AppError::Forbidden("Invalid stored Ed25519 public key length".into()))?;
            let vk = EdVerifyingKey::from_bytes(&pk_bytes)
                .map_err(|_| AppError::Forbidden("Invalid stored Ed25519 public key".into()))?;
            let sig_bytes: [u8; 64] = raw_sig
                .try_into()
                .map_err(|_| AppError::Forbidden("Invalid Ed25519 signature length".into()))?;
            let sig = EdSignature::from_bytes(&sig_bytes);
            vk.verify_strict(&signed_data, &sig)
                .map_err(|_| AppError::Forbidden("WebAuthn Ed25519 signature verification failed".into()))?;
        }
    }

    Ok(new_counter)
}

#[cfg(test)]
mod tests {
    use super::*;
    use ed25519_dalek::{Signer as _, SigningKey as EdSigningKey};
    use p256::ecdsa::signature::Signer as _;
    use p256::ecdsa::SigningKey as P256SigningKey;
    use rand::RngCore;

    fn build_auth_data(rp_id: &str, flags: u8, counter: u32, extra: &[u8]) -> Vec<u8> {
        let mut out = Vec::new();
        out.extend_from_slice(&sha256_bytes(rp_id.as_bytes()));
        out.push(flags);
        out.extend_from_slice(&counter.to_be_bytes());
        out.extend_from_slice(extra);
        out
    }

    #[test]
    fn es256_attestation_parse_and_assertion_roundtrip() {
        let rp_id = "panel.example.com";
        let mut sk_bytes = [0u8; 32];
        rand::thread_rng().fill_bytes(&mut sk_bytes);
        let sk = P256SigningKey::from_slice(&sk_bytes).expect("p256 key");
        let ep = sk.verifying_key().to_encoded_point(false);
        let x = ep.x().expect("x").as_slice();
        let y = ep.y().expect("y").as_slice();

        let cose_map = CborValue::Map(vec![
            (CborValue::Integer(1.into()), CborValue::Integer(2.into())),
            (CborValue::Integer(3.into()), CborValue::Integer((-7).into())),
            (CborValue::Integer((-1).into()), CborValue::Integer(1.into())),
            (CborValue::Integer((-2).into()), CborValue::Bytes(x.to_vec())),
            (CborValue::Integer((-3).into()), CborValue::Bytes(y.to_vec())),
        ]);
        let mut cose_bytes = Vec::new();
        ciborium::into_writer(&cose_map, &mut cose_bytes).expect("encode cose");

        let mut extra = vec![0xAAu8; 16]; // aaguid
        let cred_id = b"cred-123";
        extra.extend_from_slice(&(cred_id.len() as u16).to_be_bytes());
        extra.extend_from_slice(cred_id);
        extra.extend_from_slice(&cose_bytes);

        let auth_data = build_auth_data(rp_id, 0x41, 1, &extra);
        let att_obj = CborValue::Map(vec![
            (CborValue::Text("fmt".into()), CborValue::Text("none".into())),
            (CborValue::Text("authData".into()), CborValue::Bytes(auth_data)),
        ]);
        let mut att_bytes = Vec::new();
        ciborium::into_writer(&att_obj, &mut att_bytes).expect("encode att");
        let att_b64 = B64_URL.encode(att_bytes);

        let (stored_key, init_counter, aaguid) =
            parse_attestation_and_extract_key(&att_b64, rp_id).expect("parse attestation");
        assert_eq!(init_counter, 1);
        assert!(aaguid.is_some());
        let stored_json = serde_json::to_string(&stored_key).expect("serialize key");

        // Build assertion with signCount = 2
        let client_data = serde_json::json!({
            "type": "webauthn.get",
            "challenge": "abc123",
            "origin": "https://panel.example.com"
        })
        .to_string();
        assert_eq!(
            verify_client_data(client_data.as_bytes(), "webauthn.get", rp_id).expect("cd"),
            "abc123"
        );
        let assert_auth_data = build_auth_data(rp_id, 0x01, 2, &[]);
        let mut signed = assert_auth_data.clone();
        signed.extend_from_slice(&sha256_bytes(client_data.as_bytes()));
        let sig: P256Signature = sk.sign(&signed);
        let der_sig = sig.to_der();

        let new_cnt = verify_assertion(
            &stored_json,
            rp_id,
            init_counter,
            client_data.as_bytes(),
            &assert_auth_data,
            der_sig.as_bytes(),
        )
        .expect("verify assertion");
        assert_eq!(new_cnt, 2);

        // Replay attack (signCount did not advance) must fail
        assert!(verify_assertion(
            &stored_json,
            rp_id,
            2,
            client_data.as_bytes(),
            &assert_auth_data,
            der_sig.as_bytes(),
        )
        .is_err());

        // Wrong RP-ID must fail
        assert!(verify_assertion(
            &stored_json,
            "evil.example.com",
            0,
            client_data.as_bytes(),
            &assert_auth_data,
            der_sig.as_bytes(),
        )
        .is_err());
    }

    #[test]
    fn ed25519_assertion_and_tamper_rejection() {
        let rp_id = "localhost";
        let mut seed = [0u8; 32];
        rand::thread_rng().fill_bytes(&mut seed);
        let sk = EdSigningKey::from_bytes(&seed);
        let pk_b64 = B64_URL.encode(sk.verifying_key().to_bytes());
        let stored_json = serde_json::to_string(&StoredCoseKey::OkpEd25519 {
            alg: -8,
            x: pk_b64,
        })
        .expect("json");

        let client_data = serde_json::json!({
            "type": "webauthn.get",
            "challenge": "xyz789",
            "origin": "http://localhost:54321"
        })
        .to_string();
        assert!(verify_client_data(client_data.as_bytes(), "webauthn.get", rp_id).is_ok());

        let auth_data = build_auth_data(rp_id, 0x01, 5, &[]);
        let mut signed = auth_data.clone();
        signed.extend_from_slice(&sha256_bytes(client_data.as_bytes()));
        let sig = sk.sign(&signed);

        assert_eq!(
            verify_assertion(
                &stored_json,
                rp_id,
                4,
                client_data.as_bytes(),
                &auth_data,
                &sig.to_bytes(),
            )
            .expect("ed25519 ok"),
            5
        );

        // Tampered clientDataJSON must fail
        let tampered = client_data.replace("xyz789", "evil00");
        assert!(verify_assertion(
            &stored_json,
            rp_id,
            4,
            tampered.as_bytes(),
            &auth_data,
            &sig.to_bytes(),
        )
        .is_err());
    }
}
