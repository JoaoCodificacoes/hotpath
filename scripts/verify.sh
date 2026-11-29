#!/usr/bin/env bash
# Full verification suite for the hotpath workspace.
# No unverified work: run this before declaring any part done.
set -euo pipefail
cd "$(dirname "$0")/.."

fail() { echo "VERIFY FAIL: $*" >&2; exit 1; }
step() { printf '\n=== %s ===\n' "$1"; }

step "rustfmt (clean check)"
cargo fmt --all -- --check || fail "rustfmt would reformat files; run 'cargo fmt --all'"

step "clippy (all targets, warnings are errors)"
cargo clippy --workspace --all-targets --all-features -- -D warnings \
  || fail "clippy reported warnings; fix them"

step "build (all targets, all features)"
cargo build --workspace --all-targets --all-features \
  || fail "build failed"

step "tests (3 repeated runs to catch order/race flakes)"
for i in 1 2 3; do
  cargo test --workspace --all-features \
    || fail "test run $i failed (possible order/race flake)"
done

step "doc tests"
cargo test --workspace --doc || fail "doc tests failed"

step "workspace lockfile consistency"
cargo metadata --format-version 1 >/dev/null || fail "cargo metadata failed"

printf '\nALL CHECKS PASSED\n'
