//! The example receivers in `examples/receivers` and this crate must accept the same headers.

use hookrelay_core::signing::{verify_header, DEFAULT_TOLERANCE_SECS};

#[test]
fn verify_header_agrees_with_the_example_receivers() {
    let file: serde_json::Value =
        serde_json::from_str(include_str!("../../../examples/receivers/vectors.json")).unwrap();
    let secret = file["secret"].as_str().unwrap();
    let now = file["now"].as_i64().unwrap();
    let cases = file["cases"].as_array().unwrap();
    assert!(cases.len() > 10);
    for case in cases {
        let got = verify_header(
            secret.as_bytes(),
            case["header"].as_str().unwrap(),
            case["body"].as_str().unwrap().as_bytes(),
            now,
            DEFAULT_TOLERANCE_SECS,
        );
        assert_eq!(
            got.is_ok(),
            case["valid"].as_bool().unwrap(),
            "{}: {got:?}",
            case["name"]
        );
    }
}
