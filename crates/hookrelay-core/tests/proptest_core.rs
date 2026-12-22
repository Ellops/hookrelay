use hookrelay_core::backoff::BackoffPolicy;
use hookrelay_core::signing::{sign_header, verify_header, SignatureError};
use proptest::prelude::*;

proptest! {
    #[test]
    fn signature_round_trips_and_rejects_any_payload_bit_flip(
        secret in proptest::collection::vec(any::<u8>(), 1..64),
        payload in proptest::collection::vec(any::<u8>(), 1..256),
        ts in 1_000_000i64..2_000_000_000i64,
        flip_idx in 0usize..256,
        bit in 0u8..8,
    ) {
        let header = sign_header(&secret, None, ts, &payload);
        prop_assert_eq!(verify_header(&secret, &header, &payload, ts + 10, 300), Ok(ts));

        let mut tampered = payload.clone();
        let idx = flip_idx % tampered.len();
        tampered[idx] ^= 1u8 << bit;
        prop_assert_eq!(
            verify_header(&secret, &header, &tampered, ts + 10, 300),
            Err(SignatureError::Mismatch)
        );
    }

    #[test]
    fn backoff_always_bounded(
        base in 1u64..30,
        max_delay in 30u64..7200,
        attempt in 1u32..32,
        seed in any::<u64>(),
    ) {
        let policy = BackoffPolicy {
            base_delay_secs: base,
            max_delay_secs: max_delay,
            max_attempts: 6,
        };
        let d = policy.delay_secs(attempt, seed, None);
        prop_assert!(d >= 1 && d <= max_delay);
    }
}
