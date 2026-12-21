use chrono::{Duration, Utc};
use jsonwebtoken::{decode, encode, DecodingKey, EncodingKey, Header, Validation};
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Claims {
    pub sub: String,
    pub username: String,
    pub role_id: String,
    pub is_super_admin: bool,
    pub token_type: String, // "access" | "2fa_temp"
    pub iat: i64,
    pub exp: i64,
}

pub fn sign_access_token(
    secret: &str,
    user_id: &str,
    username: &str,
    role_id: &str,
    is_super_admin: bool,
) -> anyhow::Result<String> {
    let now = Utc::now();
    let claims = Claims {
        sub: user_id.to_string(),
        username: username.to_string(),
        role_id: role_id.to_string(),
        is_super_admin,
        token_type: "access".to_string(),
        iat: now.timestamp(),
        exp: (now + Duration::minutes(15)).timestamp(),
    };
    Ok(encode(
        &Header::default(),
        &claims,
        &EncodingKey::from_secret(secret.as_bytes()),
    )?)
}

pub fn sign_temp_2fa_token(secret: &str, user_id: &str, username: &str) -> anyhow::Result<String> {
    let now = Utc::now();
    let claims = Claims {
        sub: user_id.to_string(),
        username: username.to_string(),
        role_id: String::new(),
        is_super_admin: false,
        token_type: "2fa_temp".to_string(),
        iat: now.timestamp(),
        exp: (now + Duration::minutes(5)).timestamp(),
    };
    Ok(encode(
        &Header::default(),
        &claims,
        &EncodingKey::from_secret(secret.as_bytes()),
    )?)
}

pub fn verify_token(secret: &str, token: &str) -> anyhow::Result<Claims> {
    let data = decode::<Claims>(
        token,
        &DecodingKey::from_secret(secret.as_bytes()),
        &Validation::default(),
    )?;
    Ok(data.claims)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn jwt_sign_and_verify_roundtrip() {
        let token = sign_access_token("test-secret", "u1", "admin", "r1", true).expect("sign");
        let claims = verify_token("test-secret", &token).expect("verify");
        assert_eq!(claims.sub, "u1");
        assert_eq!(claims.username, "admin");
        assert!(claims.is_super_admin);
        assert_eq!(claims.token_type, "access");
    }

    #[test]
    fn jwt_temp_2fa_and_rejection_cases() {
        let temp = sign_temp_2fa_token("test-secret", "u2", "alice").expect("temp sign");
        let claims = verify_token("test-secret", &temp).expect("temp verify");
        assert_eq!(claims.sub, "u2");
        assert_eq!(claims.username, "alice");
        assert_eq!(claims.token_type, "2fa_temp");
        assert!(!claims.is_super_admin);

        assert!(verify_token("wrong-secret", &temp).is_err());

        let tampered = format!("{temp}x");
        assert!(verify_token("test-secret", &tampered).is_err());
    }
}
