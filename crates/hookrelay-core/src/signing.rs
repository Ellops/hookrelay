//! Stripe-compatible HMAC-SHA256 webhook signatures with dual-secret rotation and anti-replay.
//!
//! Signature header format (`X-HookRelay-Signature`):
//! ```text
//! t=<unix_secs>,v1=<hex_hmac_sha256>[,v1=<secondary_hex_hmac_sha256>]
//! ```
//! The signed message is `format!("{timestamp}.{payload}")`.

use std::fmt;

use hmac::{Hmac, Mac};
use sha2::Sha256;
use subtle::ConstantTimeEq;
use thiserror::Error;

type HmacSha256 = Hmac<Sha256>;

/// Default HTTP header carrying the webhook signature.
pub const SIGNATURE_HEADER: &str = "x-hookrelay-signature";
/// Default anti-replay tolerance window in seconds (5 minutes).
pub const DEFAULT_TOLERANCE_SECS: i64 = 300;

/// Errors returned while verifying a webhook signature header.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum SignatureError {
    /// Header is missing a valid `t=<unix>` timestamp field.
    #[error("missing or invalid timestamp `t=` in signature header")]
    MissingTimestamp,
    /// Header contains no `v1=` signature digest.
    #[error("missing `v1=` signature in header")]
    MissingDigest,
    /// Timestamp falls outside the accepted tolerance window.
    #[error("signature timestamp {timestamp} outside tolerance window (+/-{tolerance_secs}s from {now})")]
    TimestampOutOfRange {
        /// Parsed signature timestamp.
        timestamp: i64,
        /// Verifier clock timestamp.
        now: i64,
        /// Allowed skew in seconds.
        tolerance_secs: i64,
    },
    /// None of the `v1=` digests matched the expected HMAC-SHA256 tag.
    #[error("signature mismatch")]
    Mismatch,
}

/// Redacted wrapper around a webhook signing secret.
#[derive(Clone, PartialEq, Eq)]
pub struct SigningSecret(String);

impl fmt::Debug for SigningSecret {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("SigningSecret([REDACTED])")
    }
}

impl SigningSecret {
    /// Wraps a raw secret string.
    #[must_use]
    pub fn new(raw: impl Into<String>) -> Self {
        Self(raw.into())
    }

    /// Exposes the secret bytes strictly for HMAC computation.
    #[must_use]
    pub fn as_bytes(&self) -> &[u8] {
        self.0.as_bytes()
    }
}

/// Computes the raw 32-byte HMAC-SHA256 tag for `"{timestamp}." || payload`.
///
/// # Panics
/// Never panics because HMAC accepts keys of any length.
#[must_use]
pub fn compute_mac(secret: &[u8], timestamp: i64, payload: &[u8]) -> [u8; 32] {
    let mut mac = HmacSha256::new_from_slice(secret).expect("HMAC accepts keys of any length");
    mac.update(timestamp.to_string().as_bytes());
    mac.update(b".");
    mac.update(payload);
    let result = mac.finalize().into_bytes();
    let mut out = [0u8; 32];
    out.copy_from_slice(&result);
    out
}

/// Signs a payload with one active secret and an optional secondary secret (during rotation).
#[must_use]
pub fn sign_header(
    primary: &[u8],
    secondary: Option<&[u8]>,
    timestamp: i64,
    payload: &[u8],
) -> String {
    let primary_hex = hex::encode(compute_mac(primary, timestamp, payload));
    match secondary {
        Some(sec) => {
            let secondary_hex = hex::encode(compute_mac(sec, timestamp, payload));
            format!("t={timestamp},v1={primary_hex},v1={secondary_hex}")
        }
        None => format!("t={timestamp},v1={primary_hex}"),
    }
}

/// Verifies `header` against `secret` and `payload` using constant-time digest comparison.
///
/// Accepts the header if *any* `v1=` entry matches `secret`, enabling zero-downtime key rotation.
///
/// # Errors
/// Returns [`SignatureError`] when the header is malformed, stale, or invalid.
pub fn verify_header(
    secret: &[u8],
    header: &str,
    payload: &[u8],
    now_unix: i64,
    tolerance_secs: i64,
) -> Result<i64, SignatureError> {
    let mut timestamp: Option<i64> = None;
    let mut candidates: Vec<[u8; 32]> = Vec::new();

    for part in header.split(',') {
        let trimmed = part.trim();
        if let Some(val) = trimmed.strip_prefix("t=") {
            timestamp = val.trim().parse::<i64>().ok();
        } else if let Some(val) = trimmed.strip_prefix("v1=") {
            if let Ok(raw) = hex::decode(val.trim()) {
                if let Ok(arr) = <[u8; 32]>::try_from(raw) {
                    candidates.push(arr);
                }
            }
        }
    }

    let ts = timestamp.ok_or(SignatureError::MissingTimestamp)?;
    if candidates.is_empty() {
        return Err(SignatureError::MissingDigest);
    }
    if tolerance_secs >= 0 && now_unix.saturating_sub(ts).abs() > tolerance_secs {
        return Err(SignatureError::TimestampOutOfRange {
            timestamp: ts,
            now: now_unix,
            tolerance_secs,
        });
    }

    let expected = compute_mac(secret, ts, payload);
    let matched = candidates
        .iter()
        .fold(0u8, |acc, cand| acc | cand.ct_eq(&expected).unwrap_u8());

    if matched == 1 {
        Ok(ts)
    } else {
        Err(SignatureError::Mismatch)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn signs_and_verifies_single_and_rotated_secrets() {
        let old = b"whsec_old_secret";
        let new = b"whsec_new_secret";
        let payload = br#"{"event":"invoice.paid","amount":4200}"#;
        let ts = 1_766_230_000;

        let single = sign_header(new, None, ts, payload);
        assert_eq!(verify_header(new, &single, payload, ts + 5, 300), Ok(ts));
        assert_eq!(
            verify_header(old, &single, payload, ts + 5, 300),
            Err(SignatureError::Mismatch)
        );

        let dual = sign_header(new, Some(old), ts, payload);
        assert_eq!(verify_header(new, &dual, payload, ts + 5, 300), Ok(ts));
        assert_eq!(verify_header(old, &dual, payload, ts + 5, 300), Ok(ts));
    }

    #[test]
    fn rejects_stale_and_tampered_payload() {
        let secret = b"whsec_test";
        let payload = br#"{"ok":true}"#;
        let ts = 1_766_230_000;
        let header = sign_header(secret, None, ts, payload);

        assert!(matches!(
            verify_header(secret, &header, payload, ts + 301, 300),
            Err(SignatureError::TimestampOutOfRange { .. })
        ));
        assert_eq!(
            verify_header(secret, &header, br#"{"ok":false}"#, ts, 300),
            Err(SignatureError::Mismatch)
        );
    }

    #[test]
    fn debug_redacts_secret() {
        let sec = SigningSecret::new("super-secret-value");
        let rendered = format!("{sec:?}");
        assert!(!rendered.contains("super-secret-value"));
        assert!(rendered.contains("REDACTED"));
    }
}
