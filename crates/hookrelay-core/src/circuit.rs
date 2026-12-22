//! Per-endpoint circuit breaker and token-bucket rate limiter.

use std::time::{Duration, Instant};

/// Current state of an endpoint's circuit breaker.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CircuitState {
    /// Normal traffic flows freely.
    Closed,
    /// Endpoint failed repeatedly; traffic is paused until cooldown expires.
    Open,
    /// Cooldown elapsed; a single probe delivery is allowed to test recovery.
    HalfOpen,
}

/// Configuration for [`CircuitBreaker`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CircuitConfig {
    /// Consecutive failures required to open the circuit.
    pub failure_threshold: u32,
    /// How long the circuit stays open before allowing a probe.
    pub cooldown: Duration,
}

impl Default for CircuitConfig {
    fn default() -> Self {
        Self {
            failure_threshold: 5,
            cooldown: Duration::from_secs(30),
        }
    }
}

/// Non-blocking state machine preventing cascading retries against failing endpoints.
#[derive(Debug, Clone)]
pub struct CircuitBreaker {
    cfg: CircuitConfig,
    state: CircuitState,
    consecutive_failures: u32,
    opened_at: Option<Instant>,
    probe_in_flight: bool,
}

impl CircuitBreaker {
    /// Creates a closed circuit breaker.
    #[must_use]
    pub const fn new(cfg: CircuitConfig) -> Self {
        Self {
            cfg,
            state: CircuitState::Closed,
            consecutive_failures: 0,
            opened_at: None,
            probe_in_flight: false,
        }
    }

    /// Current state snapshot (without consuming a half-open probe).
    #[must_use]
    pub fn state(&self, now: Instant) -> CircuitState {
        match self.state {
            CircuitState::Open => {
                if self
                    .opened_at
                    .is_some_and(|t| now.saturating_duration_since(t) >= self.cfg.cooldown)
                {
                    CircuitState::HalfOpen
                } else {
                    CircuitState::Open
                }
            }
            other => other,
        }
    }

    /// Checks whether a delivery attempt is permitted at `now`.
    pub fn allow(&mut self, now: Instant) -> bool {
        match self.state {
            CircuitState::Closed => true,
            CircuitState::Open => {
                if self
                    .opened_at
                    .is_some_and(|t| now.saturating_duration_since(t) >= self.cfg.cooldown)
                {
                    self.state = CircuitState::HalfOpen;
                    self.probe_in_flight = true;
                    true
                } else {
                    false
                }
            }
            CircuitState::HalfOpen => {
                if self.probe_in_flight {
                    false
                } else {
                    self.probe_in_flight = true;
                    true
                }
            }
        }
    }

    /// Records a successful delivery, closing the circuit and resetting failure counts.
    pub fn record_success(&mut self) {
        self.state = CircuitState::Closed;
        self.consecutive_failures = 0;
        self.opened_at = None;
        self.probe_in_flight = false;
    }

    /// Records a failed delivery. Returns `true` if the failure transitioned the circuit to `Open`.
    pub fn record_failure(&mut self, now: Instant) -> bool {
        self.consecutive_failures = self.consecutive_failures.saturating_add(1);
        match self.state {
            CircuitState::HalfOpen => {
                self.state = CircuitState::Open;
                self.opened_at = Some(now);
                self.probe_in_flight = false;
                true
            }
            CircuitState::Closed => {
                if self.consecutive_failures >= self.cfg.failure_threshold.max(1) {
                    self.state = CircuitState::Open;
                    self.opened_at = Some(now);
                    true
                } else {
                    false
                }
            }
            CircuitState::Open => {
                self.opened_at = Some(now);
                false
            }
        }
    }
}

/// Simple token-bucket rate limiter protecting downstream receivers from spikes.
#[derive(Debug, Clone)]
pub struct TokenBucket {
    capacity: f64,
    tokens: f64,
    refill_per_sec: f64,
    last_refill: Instant,
}

impl TokenBucket {
    /// Creates a full token bucket refilling at `refill_per_sec` up to `capacity`.
    #[must_use]
    pub fn new(refill_per_sec: f64, capacity: f64, now: Instant) -> Self {
        let cap = capacity.max(1.0);
        Self {
            capacity: cap,
            tokens: cap,
            refill_per_sec: refill_per_sec.max(0.1),
            last_refill: now,
        }
    }

    /// Applies a new rate and capacity, keeping the tokens already in the bucket
    /// (at most the new capacity).
    pub fn set_rate(&mut self, refill_per_sec: f64, capacity: f64) {
        self.capacity = capacity.max(1.0);
        self.refill_per_sec = refill_per_sec.max(0.1);
        self.tokens = self.tokens.min(self.capacity);
    }

    /// Attempts to consume one token at `now`. Returns `false` if throttled.
    pub fn try_acquire(&mut self, now: Instant) -> bool {
        let elapsed = now
            .saturating_duration_since(self.last_refill)
            .as_secs_f64();
        self.last_refill = now;
        self.tokens = (self.tokens + elapsed * self.refill_per_sec).min(self.capacity);
        if self.tokens >= 1.0 {
            self.tokens -= 1.0;
            true
        } else {
            false
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn circuit_breaker_opens_probes_and_closes() {
        let t0 = Instant::now();
        let mut cb = CircuitBreaker::new(CircuitConfig {
            failure_threshold: 2,
            cooldown: Duration::from_secs(10),
        });
        assert!(cb.allow(t0));
        assert!(!cb.record_failure(t0));
        assert!(cb.record_failure(t0));
        assert_eq!(cb.state(t0), CircuitState::Open);
        assert!(!cb.allow(t0 + Duration::from_secs(5)));

        let t1 = t0 + Duration::from_secs(11);
        assert_eq!(cb.state(t1), CircuitState::HalfOpen);
        assert!(cb.allow(t1)); // single probe allowed
        assert!(!cb.allow(t1)); // concurrent second probe blocked

        cb.record_success();
        assert_eq!(cb.state(t1), CircuitState::Closed);
        assert!(cb.allow(t1));
    }

    #[test]
    fn circuit_breaker_reopens_on_failed_probe() {
        let t0 = Instant::now();
        let mut cb = CircuitBreaker::new(CircuitConfig {
            failure_threshold: 1,
            cooldown: Duration::from_secs(5),
        });
        assert!(cb.record_failure(t0));
        let t1 = t0 + Duration::from_secs(6);
        assert!(cb.allow(t1));
        assert!(cb.record_failure(t1));
        assert_eq!(cb.state(t1), CircuitState::Open);
    }

    #[test]
    fn token_bucket_throttles_and_refills() {
        let t0 = Instant::now();
        let mut bucket = TokenBucket::new(2.0, 2.0, t0);
        assert!(bucket.try_acquire(t0));
        assert!(bucket.try_acquire(t0));
        assert!(!bucket.try_acquire(t0));
        assert!(!bucket.try_acquire(t0 + Duration::from_millis(200)));
        assert!(bucket.try_acquire(t0 + Duration::from_millis(600)));
    }

    #[test]
    fn token_bucket_takes_a_new_rate_and_keeps_its_tokens() {
        let t0 = Instant::now();
        let mut bucket = TokenBucket::new(1.0, 1.0, t0);
        assert!(bucket.try_acquire(t0));
        bucket.set_rate(100.0, 100.0);
        // Empty when the rate changed, so it refills at the new rate: 1 token per 10 ms.
        assert!(!bucket.try_acquire(t0));
        assert!(bucket.try_acquire(t0 + Duration::from_millis(20)));
        assert!(bucket.try_acquire(t0 + Duration::from_millis(20)));

        let mut full = TokenBucket::new(50.0, 50.0, t0);
        full.set_rate(2.0, 2.0);
        assert!(full.try_acquire(t0));
        assert!(full.try_acquire(t0));
        assert!(
            !full.try_acquire(t0),
            "lowering the capacity drops the extra tokens"
        );
    }
}
