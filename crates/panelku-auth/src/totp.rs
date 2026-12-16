use totp_rs::{Algorithm, Secret, TOTP};

pub fn generate_2fa_secret(username: &str) -> anyhow::Result<(String, String)> {
    let secret = Secret::generate_secret();
    let base32 = secret.to_encoded().to_string();
    let totp = TOTP::new(
        Algorithm::SHA1,
        6,
        1,
        30,
        secret.to_bytes().map_err(|e| anyhow::anyhow!("{e}"))?,
        Some("PanelKu".to_string()),
        username.to_string(),
    )?;
    let qr_base64 = totp.get_qr_base64().map_err(|e| anyhow::anyhow!("{e}"))?;
    Ok((base32, format!("data:image/png;base64,{qr_base64}")))
}

pub fn verify_totp_code(base32_secret: &str, code: &str) -> bool {
    let Ok(secret) = Secret::Encoded(base32_secret.to_string()).to_bytes() else {
        return false;
    };
    let Ok(totp) = TOTP::new(Algorithm::SHA1, 6, 1, 30, secret, None, String::new()) else {
        return false;
    };
    totp.check_current(code).unwrap_or(false)
}
