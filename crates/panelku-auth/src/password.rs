use bcrypt::{hash, verify, DEFAULT_COST};

pub fn hash_password(plain: &str) -> anyhow::Result<String> {
    Ok(hash(plain, DEFAULT_COST)?)
}

pub fn verify_password(plain: &str, hashed: &str) -> bool {
    verify(plain, hashed).unwrap_or(false)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn bcrypt_hash_and_verify() {
        let h = hash_password("P@ssw0rd!").expect("hash");
        assert!(verify_password("P@ssw0rd!", &h));
        assert!(!verify_password("wrong", &h));
    }
}
