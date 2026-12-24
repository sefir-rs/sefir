#!/usr/bin/env bash
# Package dry-run checks for every publishable crate in dependency order.
# Full `cargo publish --dry-run` for crates with unpublished Sefir deps needs
# the lower crates to be published (or a temporary registry), which is an
# external release prerequisite recorded in docs/release-checklist.md.
set -euo pipefail
crates=(sefir-core sefir-data sefir-security sefir-auth sefir-macros sefir-observe sefir-openapi sefir sefir-cli sefir-commerce sefir-fieldservice)
for crate in "${crates[@]}"; do
  echo "==> cargo package --list -p $crate"
  cargo package --list -p "$crate" --allow-dirty --locked >/dev/null
done
echo "All crate packages enumerate successfully."
