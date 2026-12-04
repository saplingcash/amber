# Contributing

Review is the most useful contribution. Open an issue for any part of the design you think is wrong, unclear or missing, and say which section.

For a pull request:

1. Keep it to one change, with a commit message that says what changed and why.
2. Run the same checks as CI before you push:

   ```
   cargo fmt --all -- --check
   cargo clippy --workspace --all-targets -- -D warnings
   cargo test --workspace --release
   ```

3. If you change anything the test vectors depend on, regenerate them with `cargo run --release -p recovery-lab --bin recovery-vectors` and commit the result. CI fails if the committed file differs from the generator.
4. A change to the rules goes in [docs/DESIGN.md](docs/DESIGN.md), the [ZIP draft](zips/draft-transparent-quantum-recovery.md) and the lab together, with a test that fails before it and passes after.
5. Leave the private tier's guest sources in `crates/recovery-private/methods/guest` alone unless the change is about them. Their image ids depend on the exact source, line numbers included, and the measurements in [docs/RESULTS.md](docs/RESULTS.md) are tied to those ids.

Every public item carries a doc comment, and `cargo doc` builds with no warnings.

Contributions are licensed under the same terms as the project, MIT or Apache 2.0 at the user's option, with no additional terms.
