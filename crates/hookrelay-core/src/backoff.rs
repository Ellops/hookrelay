//! Exponential backoff with deterministic jitter and HTTP `Retry-After` parsing.

use chrono::{DateTime, Utc};

/// Retry schedule configuration for failed webhook deliveries.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BackoffPolicy {
    /// Base delay in seconds after attempt 1.
    pub base_delay_secs: u64,
    /// Upper bound for computed delays in seconds.
    pub max_delay_secs: u64,
    /// Maximum total attempts before routing a delivery to the dead-letter queue (DLQ).
    pub max_attempts: u32,
}

impl Default for BackoffPolicy {
    fn default() -> Self {
        Self {
            base_delay_secs: 2,
            max_delay_secs: 3600,
            max_attempts: 6,
        }
    }
}

impl BackoffPolicy {
    /// Computes the next retry delay in seconds for the given 1-based failed `attempt`,
    /// incorporating deterministic pseudo-random jitter derived from `jitter_seed` so retries
    /// spread out instead of creating thundering herds.
    #[must_use]
    pub fn delay_secs(&self, attempt: u32, jitter_seed: u64, retry_after_secs: Option<u64>) -> u64 {
        if let Some(ra) = retry_after_secs {
            return ra.clamp(1, self.max_delay_secs);
        }
        let shift = attempt.saturating_sub(1).min(20);
        let raw = self.base_delay_secs.saturating_mul(1u64 << shift);
        let capped = raw.min(self.max_delay_secs);
        if capped <= 1 {
            return capped;
        }
        // Mix seed and attempt with splitmix64 for uniform [0.75, 1.0] jitter.
        let mut x = jitter_seed ^ u64::from(attempt).wrapping_mul(0x9E37_79B9_7F4A_7C15);
        x = (x ^ (x >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        x = (x ^ (x >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        x ^= x >> 31;
        let quarter = capped / 4;
        let jitter = if quarter == 0 { 0 } else { x % (quarter + 1) };
        capped.saturating_sub(quarter).saturating_add(jitter).max(1)
    }

    /// Returns `true` when the delivery has exhausted its retry budget.
    #[must_use]
    pub const fn should_dead_letter(&self, attempts_done: u32) -> bool {
        attempts_done >= self.max_attempts
    }
}

/// Parses an HTTP `Retry-After` header value in either delta-seconds (`"120"`)
/// or IMF-fixdate / RFC 2822 format. Returns `None` if empty or invalid.
#[must_use]
pub fn parse_retry_after(header_value: &str, now: DateTime<Utc>) -> Option<u64> {
    let trimmed = header_value.trim();
    if trimmed.is_empty() {
        return None;
    }
    if let Ok(secs) = trimmed.parse::<u64>() {
        return Some(secs);
    }
    if let Ok(target) = DateTime::parse_from_rfc2822(trimmed) {
        let delta = target.with_timezone(&Utc).signed_duration_since(now);
        let secs = delta.num_seconds();
        return u64::try_from(secs.max(0)).ok();
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn backoff_grows_exponentially_and_respects_retry_after() {
        let policy = BackoffPolicy {
            base_delay_secs: 4,
            max_delay_secs: 120,
            max_attempts: 5,
        };
        let d1 = policy.delay_secs(1, 42, None);
        let d3 = policy.delay_secs(3, 42, None);
        let d9 = policy.delay_secs(9, 42, None);
        assert!((3..=4).contains(&d1));
        assert!((12..=16).contains(&d3));
        assert!(d9 <= 120);
        assert_eq!(policy.delay_secs(1, 42, Some(75)), 75);
        assert_eq!(policy.delay_secs(1, 42, Some(9999)), 120);
        assert!(!policy.should_dead_letter(4));
        assert!(policy.should_dead_letter(5));
    }

    #[test]
    fn parses_retry_after_seconds_and_http_date() {
        let now = DateTime::parse_from_rfc2822("Sun, 20 Dec 2026 12:00:00 GMT")
            .unwrap()
            .with_timezone(&Utc);
        assert_eq!(parse_retry_after("45", now), Some(45));
        assert_eq!(
            parse_retry_after("Sun, 20 Dec 2026 12:02:30 GMT", now),
            Some(150)
        );
        assert_eq!(
            parse_retry_after("Sun, 20 Dec 2026 11:59:00 GMT", now),
            Some(0)
        );
        assert_eq!(parse_retry_after("not-a-date", now), None);
    }
}
