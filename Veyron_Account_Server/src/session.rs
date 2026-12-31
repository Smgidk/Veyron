use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine as _};
use hmac::{Hmac, Mac};
use serde::{Deserialize, Serialize};
use sha2::Sha256;
use std::time::{SystemTime, UNIX_EPOCH};

type HmacSha256 = Hmac<Sha256>;

pub const SESSION_LIFETIME_SECONDS: u64 = 24 * 60 * 60;
pub const DEV_SESSION_SECRET: &str =
    "veyron-local-development-session-secret-do-not-use-in-production";

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct SessionClaims {
    pub user_id: i64,
    pub username: String,
    pub iat: u64,
    pub exp: u64,
}

fn now_unix() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|duration| duration.as_secs())
        .unwrap_or(0)
}

pub fn issue_session_token(
    secret: &[u8],
    user_id: i64,
    username: &str,
) -> Result<String, String> {
    let issued_at = now_unix();
    let claims = SessionClaims {
        user_id,
        username: username.to_string(),
        iat: issued_at,
        exp: issued_at.saturating_add(SESSION_LIFETIME_SECONDS),
    };
    let payload = serde_json::to_vec(&claims).map_err(|error| error.to_string())?;
    let payload = URL_SAFE_NO_PAD.encode(payload);

    let mut mac = HmacSha256::new_from_slice(secret).map_err(|error| error.to_string())?;
    mac.update(payload.as_bytes());
    let signature = URL_SAFE_NO_PAD.encode(mac.finalize().into_bytes());

    Ok(format!("{payload}.{signature}"))
}

#[allow(dead_code)]
pub fn verify_session_token(secret: &[u8], token: &str) -> Result<SessionClaims, &'static str> {
    let (payload, signature) = token
        .split_once('.')
        .ok_or("Invalid session token.")?;

    if payload.is_empty() || signature.is_empty() || signature.contains('.') {
        return Err("Invalid session token.");
    }

    let signature = URL_SAFE_NO_PAD
        .decode(signature)
        .map_err(|_| "Invalid session token.")?;
    let mut mac = HmacSha256::new_from_slice(secret).map_err(|_| "Invalid session token.")?;
    mac.update(payload.as_bytes());
    mac.verify_slice(&signature)
        .map_err(|_| "Invalid session token.")?;

    let payload = URL_SAFE_NO_PAD
        .decode(payload)
        .map_err(|_| "Invalid session token.")?;
    let claims: SessionClaims =
        serde_json::from_slice(&payload).map_err(|_| "Invalid session token.")?;

    let now = now_unix();
    if claims.exp <= now {
        return Err("Session expired. Please log in again.");
    }

    if claims.iat > now.saturating_add(300) {
        return Err("Invalid session token.");
    }

    if claims.user_id <= 0 || claims.username.is_empty() {
        return Err("Invalid session token.");
    }

    Ok(claims)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn token_round_trip_and_tamper_detection() {
        let secret = b"01234567890123456789012345678901";
        let token = issue_session_token(secret, 7, "Player_One").expect("token");
        let claims = verify_session_token(secret, &token).expect("valid token");
        assert_eq!(claims.user_id, 7);
        assert_eq!(claims.username, "Player_One");
        assert!(verify_session_token(b"another-secret-that-is-long-enough", &token).is_err());
        assert!(verify_session_token(secret, &format!("{token}x")).is_err());
        assert!(verify_session_token(secret, "not-a-token").is_err());
    }
}
