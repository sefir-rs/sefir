## Summary

<!-- What does this change and why? Link related issues (Fixes #123). -->

## How it was tested

<!-- Commands you ran and the result. Include negative cases (rejected input, no information leaks) for security-relevant changes. -->

## Checklist

- [ ] `cargo fmt --all -- --check`
- [ ] `cargo clippy --workspace --all-targets --all-features --locked -- -D warnings`
- [ ] `cargo test --workspace --all-features --locked`
- [ ] Tests cover new behavior, including rejected input where relevant
- [ ] Rustdoc, README, and `CHANGELOG.md` (Unreleased) are updated
- [ ] No `unsafe`, and no new `unwrap`/`expect` outside tests without a justified `#[allow]`
- [ ] Commits are signed off (`git commit -s`)

## Security impact

<!-- Does this touch authentication, sessions, input handling, defaults, dependencies, or trust boundaries? If yes, describe the change and update docs/security/threat-model.md. If no, write "None". -->
