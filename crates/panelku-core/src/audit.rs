use std::fmt::Write;

use chrono::Utc;
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use sqlx::SqlitePool;
use tokio::sync::Mutex;
use uuid::Uuid;

static CHAIN_LOCK: Mutex<()> = Mutex::const_new(());

pub fn sha256_hex(data: &[u8]) -> String {
    let digest = Sha256::digest(data);
    let mut out = String::with_capacity(digest.len() * 2);
    for b in digest {
        let _ = write!(out, "{b:02x}");
    }
    out
}

pub fn hmac_sha256_hex(secret: &str, payload: &[u8]) -> String {
    let mut key_block = [0u8; 64];
    let key_bytes = secret.as_bytes();
    if key_bytes.len() > 64 {
        let hashed = Sha256::digest(key_bytes);
        key_block[..32].copy_from_slice(&hashed);
    } else {
        key_block[..key_bytes.len()].copy_from_slice(key_bytes);
    }

    let mut ipad = [0x36u8; 64];
    let mut opad = [0x5cu8; 64];
    for i in 0..64 {
        ipad[i] ^= key_block[i];
        opad[i] ^= key_block[i];
    }

    let mut inner = Sha256::new();
    inner.update(ipad);
    inner.update(payload);
    let inner_hash = inner.finalize();

    let mut outer = Sha256::new();
    outer.update(opad);
    outer.update(inner_hash);
    let outer_hash = outer.finalize();

    let mut out = String::with_capacity(64);
    for b in outer_hash {
        let _ = write!(out, "{b:02x}");
    }
    out
}

pub fn verify_hmac_sha256_hex(secret: &str, payload: &[u8], signature_header: &str) -> bool {
    let sig = signature_header
        .trim()
        .strip_prefix("sha256=")
        .unwrap_or(signature_header.trim())
        .to_ascii_lowercase();
    if sig.len() != 64 {
        return false;
    }

    let mut key_block = [0u8; 64];
    let key_bytes = secret.as_bytes();
    if key_bytes.len() > 64 {
        let hashed = Sha256::digest(key_bytes);
        key_block[..32].copy_from_slice(&hashed);
    } else {
        key_block[..key_bytes.len()].copy_from_slice(key_bytes);
    }

    let mut ipad = [0x36u8; 64];
    let mut opad = [0x5cu8; 64];
    for i in 0..64 {
        ipad[i] ^= key_block[i];
        opad[i] ^= key_block[i];
    }

    let mut inner = Sha256::new();
    inner.update(ipad);
    inner.update(payload);
    let inner_digest = inner.finalize();

    let mut outer = Sha256::new();
    outer.update(opad);
    outer.update(inner_digest);
    let outer_digest = outer.finalize();

    let mut expected = String::with_capacity(64);
    for b in outer_digest {
        let _ = write!(expected, "{b:02x}");
    }

    let mut diff = 0u8;
    for (a, b) in expected.as_bytes().iter().zip(sig.as_bytes().iter()) {
        diff |= a ^ b;
    }
    diff == 0
}

pub fn sha256_file_hex(path: &std::path::Path) -> std::io::Result<String> {
    use std::io::Read;
    let mut file = std::fs::File::open(path)?;
    let mut hasher = Sha256::new();
    let mut buf = [0u8; 65_536];
    loop {
        let n = file.read(&mut buf)?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
    }
    let digest = hasher.finalize();
    let mut out = String::with_capacity(digest.len() * 2);
    for b in digest {
        let _ = write!(out, "{b:02x}");
    }
    Ok(out)
}

async fn ensure_audit_chain_table(db: &SqlitePool) -> Result<(), sqlx::Error> {
    sqlx::query(
        "CREATE TABLE IF NOT EXISTS audit_chain (
           seq          INTEGER PRIMARY KEY AUTOINCREMENT,
           audit_id     TEXT NOT NULL,
           prev_hash    TEXT NOT NULL,
           entry_hash   TEXT NOT NULL,
           payload_hash TEXT NOT NULL,
           created_at   TEXT NOT NULL
         )",
    )
    .execute(db)
    .await?;
    Ok(())
}

/// Record an audit event into `audit_logs` and append a tamper-evident hash chain link.
pub fn record_audit(
    db: &SqlitePool,
    user_id: impl Into<String>,
    username: impl Into<String>,
    action: impl Into<String>,
    resource: impl Into<String>,
    resource_id: Option<String>,
    details: Option<String>,
) {
    record_audit_with_status(
        db,
        Some(user_id.into()),
        Some(username.into()),
        action,
        resource,
        resource_id,
        "success",
        details,
    );
}

#[allow(clippy::too_many_arguments)]
pub fn record_audit_with_status(
    db: &SqlitePool,
    user_id: Option<String>,
    username: Option<String>,
    action: impl Into<String>,
    resource: impl Into<String>,
    resource_id: Option<String>,
    status: impl Into<String>,
    details: Option<String>,
) {
    let db = db.clone();
    let id = Uuid::new_v4().to_string();
    let action = action.into();
    let resource = resource.into();
    let status = status.into();
    let now = Utc::now().to_rfc3339();

    tokio::spawn(async move {
        let _guard = CHAIN_LOCK.lock().await;
        let _ = sqlx::query(
            "INSERT INTO audit_logs (id, user_id, username, action, resource, resource_id, details, status, created_at)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9)",
        )
        .bind(&id)
        .bind(&user_id)
        .bind(&username)
        .bind(&action)
        .bind(&resource)
        .bind(&resource_id)
        .bind(&details)
        .bind(&status)
        .bind(&now)
        .execute(&db)
        .await;

        if ensure_audit_chain_table(&db).await.is_ok() {
            let prev: Option<(String,)> =
                sqlx::query_as("SELECT entry_hash FROM audit_chain ORDER BY seq DESC LIMIT 1")
                    .fetch_optional(&db)
                    .await
                    .ok()
                    .flatten();
            let prev_hash = prev.map(|(h,)| h).unwrap_or_else(|| "0".repeat(64));
            let payload_hash = sha256_hex(
                format!(
                    "{id}|{}|{}|{action}|{resource}|{}|{status}|{}|{now}",
                    user_id.as_deref().unwrap_or(""),
                    username.as_deref().unwrap_or(""),
                    resource_id.as_deref().unwrap_or(""),
                    details.as_deref().unwrap_or("")
                )
                .as_bytes(),
            );
            let entry_hash = sha256_hex(format!("{prev_hash}|{payload_hash}").as_bytes());
            let _ = sqlx::query(
                "INSERT INTO audit_chain (audit_id, prev_hash, entry_hash, payload_hash, created_at)
                 VALUES (?1, ?2, ?3, ?4, ?5)",
            )
            .bind(&id)
            .bind(&prev_hash)
            .bind(&entry_hash)
            .bind(&payload_hash)
            .bind(&now)
            .execute(&db)
            .await;
        }
    });
}

pub async fn verify_audit_chain(db: &SqlitePool) -> Result<Value, sqlx::Error> {
    ensure_audit_chain_table(db).await?;
    let rows: Vec<(i64, String, String, String, String, String)> = sqlx::query_as(
        "SELECT seq, audit_id, prev_hash, entry_hash, payload_hash, created_at
         FROM audit_chain ORDER BY seq ASC",
    )
    .fetch_all(db)
    .await?;

    let total = rows.len();
    let mut expected_prev = "0".repeat(64);
    let mut broken_at_seq: Option<i64> = None;
    let mut reason: Option<String> = None;
    let mut head_hash = expected_prev.clone();

    for (seq, audit_id, prev_hash, entry_hash, payload_hash, created_at) in rows {
        if prev_hash != expected_prev {
            broken_at_seq = Some(seq);
            reason = Some("prev_hash chain link mismatch".into());
            break;
        }
        let recomputed_entry = sha256_hex(format!("{prev_hash}|{payload_hash}").as_bytes());
        if recomputed_entry != entry_hash {
            broken_at_seq = Some(seq);
            reason = Some("entry_hash verification failed".into());
            break;
        }

        type AuditLogRow = (
            Option<String>,
            Option<String>,
            String,
            Option<String>,
            Option<String>,
            String,
            Option<String>,
        );
        let log_row: Option<AuditLogRow> = sqlx::query_as(
            "SELECT user_id, username, action, resource, resource_id, status, details FROM audit_logs WHERE id = ?1",
        )
        .bind(&audit_id)
        .fetch_optional(db)
        .await?;

        if let Some((user_id, username, action, resource, resource_id, status, details)) = log_row {
            let recomputed_new = sha256_hex(
                format!(
                    "{audit_id}|{}|{}|{action}|{}|{}|{status}|{}|{created_at}",
                    user_id.as_deref().unwrap_or(""),
                    username.as_deref().unwrap_or(""),
                    resource.as_deref().unwrap_or(""),
                    resource_id.as_deref().unwrap_or(""),
                    details.as_deref().unwrap_or("")
                )
                .as_bytes(),
            );
            let recomputed_legacy = sha256_hex(
                format!(
                    "{audit_id}|{action}|{}|{status}|{}|{created_at}",
                    resource.as_deref().unwrap_or(""),
                    details.as_deref().unwrap_or("")
                )
                .as_bytes(),
            );
            if recomputed_new != payload_hash && recomputed_legacy != payload_hash {
                broken_at_seq = Some(seq);
                reason = Some(format!("audit_logs record {audit_id} tampered"));
                break;
            }
        } else {
            broken_at_seq = Some(seq);
            reason = Some(format!("audit_logs record {audit_id} missing"));
            break;
        }

        expected_prev = entry_hash.clone();
        head_hash = entry_hash;
    }

    Ok(json!({
        "valid": broken_at_seq.is_none(),
        "totalEntries": total,
        "brokenAtSeq": broken_at_seq,
        "reason": reason,
        "headHash": head_hash,
    }))
}

#[cfg(test)]
mod tests {
    use super::*;
    use sqlx::sqlite::SqlitePoolOptions;

    #[test]
    fn sha256_hex_matches_standard_vectors() {
        assert_eq!(
            sha256_hex(b""),
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
        );
        assert_eq!(
            sha256_hex(b"abc"),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
    }

    #[test]
    fn hmac_sha256_verification_cases() {
        // RFC 4231 Test Case 2 (secret = "Jefe", payload = "what do ya want for nothing?")
        let sig = "5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843";
        assert!(verify_hmac_sha256_hex(
            "Jefe",
            b"what do ya want for nothing?",
            sig
        ));
        assert!(verify_hmac_sha256_hex(
            "Jefe",
            b"what do ya want for nothing?",
            &format!("sha256={sig}")
        ));
        assert!(!verify_hmac_sha256_hex(
            "Jefe",
            b"tampered payload",
            sig
        ));
        assert!(!verify_hmac_sha256_hex("Jefe", b"x", "short"));

        // Long secret (> 64 bytes) should still verify deterministically
        let long_secret = "s".repeat(100);
        assert!(!verify_hmac_sha256_hex(&long_secret, b"hello", sig));
    }

    #[tokio::test]
    async fn audit_chain_validates_empty_and_detects_tampering() {
        let pool = SqlitePoolOptions::new()
            .max_connections(1)
            .connect("sqlite::memory:")
            .await
            .expect("in-memory sqlite");
        crate::db::MIGRATOR.run(&pool).await.expect("migrations");

        let empty_res = verify_audit_chain(&pool).await.expect("verify empty");
        assert_eq!(empty_res["valid"], json!(true));
        assert_eq!(empty_res["totalEntries"], json!(0));

        let audit_id = "audit-test-1";
        let action = "firewall.add";
        let resource = "firewall";
        let status = "success";
        let details = "allow 443/tcp";
        let created_at = "2026-12-20T00:00:00Z";

        sqlx::query(
            "INSERT INTO audit_logs (id, user_id, username, action, resource, resource_id, details, status, created_at)
             VALUES (?1, NULL, 'admin', ?2, ?3, NULL, ?4, ?5, ?6)",
        )
        .bind(audit_id)
        .bind(action)
        .bind(resource)
        .bind(details)
        .bind(status)
        .bind(created_at)
        .execute(&pool)
        .await
        .expect("insert audit_logs");

        let prev_hash = "0".repeat(64);
        let payload_hash = sha256_hex(
            format!("{audit_id}|{action}|{resource}|{status}|{details}|{created_at}").as_bytes(),
        );
        let entry_hash = sha256_hex(format!("{prev_hash}|{payload_hash}").as_bytes());

        sqlx::query(
            "INSERT INTO audit_chain (audit_id, prev_hash, entry_hash, payload_hash, created_at)
             VALUES (?1, ?2, ?3, ?4, ?5)",
        )
        .bind(audit_id)
        .bind(&prev_hash)
        .bind(&entry_hash)
        .bind(&payload_hash)
        .bind(created_at)
        .execute(&pool)
        .await
        .expect("insert audit_chain");

        let valid_res = verify_audit_chain(&pool).await.expect("verify valid");
        assert_eq!(valid_res["valid"], json!(true));
        assert_eq!(valid_res["totalEntries"], json!(1));
        assert_eq!(valid_res["headHash"], json!(entry_hash));

        sqlx::query("UPDATE audit_logs SET details = 'tampered' WHERE id = ?1")
            .bind(audit_id)
            .execute(&pool)
            .await
            .expect("tamper audit_logs");

        let tampered_res = verify_audit_chain(&pool).await.expect("verify tampered");
        assert_eq!(tampered_res["valid"], json!(false));
        assert_eq!(tampered_res["brokenAtSeq"], json!(1));
    }
}
