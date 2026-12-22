#![forbid(unsafe_code)]
//! Core reliability and security primitives for `hookrelay`:
//! HMAC-SHA256 webhook signing with dual-secret rotation, exponential backoff with jitter
//! and `Retry-After` parsing, SSRF URL guards, circuit breakers, and token buckets.
//!
//! # Example
//!
//! ```
//! use hookrelay_core::signing::{sign_header, verify_header, DEFAULT_TOLERANCE_SECS};
//!
//! let payload = br#"{"event":"order.paid"}"#;
//! let now = 1_700_000_000;
//! let header = sign_header(b"new-secret", Some(b"old-secret"), now, payload);
//! assert_eq!(
//!     verify_header(b"new-secret", &header, payload, now + 5, DEFAULT_TOLERANCE_SECS).unwrap(),
//!     now
//! );
//! assert!(verify_header(b"old-secret", &header, payload, now + 5, DEFAULT_TOLERANCE_SECS).is_ok());
//! ```

pub mod backoff;
pub mod circuit;
pub mod models;
pub mod signing;
pub mod ssrf;
