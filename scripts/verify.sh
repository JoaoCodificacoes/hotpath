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

# Soak mode: SOAK_N=<repetitions> scripts/verify.sh
# Runs the full suite SOAK_N times back to back (default 1). Verification
# budget is not a constraint: use high counts before milestone completion.
SOAK_N="${SOAK_N:-1}"
if [ "$SOAK_N" -gt 1 ]; then
  step "soak: $SOAK_N full suite repetitions"
  i=1
  while [ "$i" -lt "$SOAK_N" ]; do
    i=$((i + 1))
    cargo test --workspace --all-features --quiet \
      || fail "soak repetition $i failed"
    cargo clippy --workspace --all-targets --all-features --quiet -- -D warnings \
      || fail "soak clippy repetition $i failed"
  done
fi
printf '\nALL CHECKS PASSED\n'

