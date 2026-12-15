# Fuzz targets

These targets exercise the input-processing paths that must never panic:
email validation, derived validation over arbitrary JSON, and route-parameter
metadata expansion.

They require a nightly toolchain and [`cargo-fuzz`](https://github.com/rust-fuzz/cargo-fuzz):

```bash
cargo install cargo-fuzz --locked
cargo +nightly fuzz run email
cargo +nightly fuzz run validation
cargo +nightly fuzz run route_paths
```

Useful options:

```bash
# Run each target for a fixed time in CI/nightly jobs
cargo +nightly fuzz run validation -- -max_total_time=300

# Reproduce a saved artifact
cargo +nightly fuzz run validation artifacts/validation/<artifact-file>
```

The targets are intentionally outside the root workspace and are not part of
`cargo test`. A clean short run is a starting point, not proof of safety;
nightly fuzzing and corpus management are tracked in the roadmap.
