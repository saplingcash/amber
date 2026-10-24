//! Writes the test vectors to vectors/recovery-vectors.json.
//!
//! `cargo run -p recovery-lab --bin recovery-vectors`

fn main() {
    let v = recovery_lab::vectors::all();
    let path = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../vectors/recovery-vectors.json"
    );
    let text = serde_json::to_string_pretty(&v).expect("serializable") + "\n";
    std::fs::write(path, text).expect("write vectors");
    println!("wrote {path}");
}
