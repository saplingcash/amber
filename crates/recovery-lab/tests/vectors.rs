//! The committed vectors must match what the code computes.

#[test]
fn committed_vectors_match() {
    let path = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../vectors/recovery-vectors.json"
    );
    let committed: serde_json::Value = serde_json::from_str(
        &std::fs::read_to_string(path).expect("run the recovery-vectors binary first"),
    )
    .expect("valid json");
    assert_eq!(committed, recovery_lab::vectors::all());
}
