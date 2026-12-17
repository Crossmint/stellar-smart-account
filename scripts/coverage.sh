#!/usr/bin/env bash
# Runs the tests with coverage and fails when a line of the safety switch files
# is not covered. Needs cargo-llvm-cov:
#   rustup component add llvm-tools-preview && cargo install cargo-llvm-cov
#
# Usage: scripts/coverage.sh            prints the table and checks the files below
#        scripts/coverage.sh --html     also writes target/llvm-cov/html/index.html
set -euo pipefail

# Files that this check holds at 100% line coverage.
FULLY_COVERED=(
  contracts/pausable-registry/src/lib.rs
  contracts/smart-account-interfaces/src/pausable_registry.rs
  contracts/smart-account/src/pause.rs
)
# Test code and the off-chain tools are not measured.
IGNORED='tests?/|test\.rs|test_utils|scripts/'
# A `#[contracttype]` line stands for conversions that the SDK generates for
# test builds only. They are `#[inline(always)]`, so no test can mark them.
GENERATED='^[[:space:]]*#\[contracttype\]$'

cd "$(dirname "$0")/.."
LCOV="target/llvm-cov/safety-switch.lcov"
mkdir -p "$(dirname "$LCOV")"
cargo llvm-cov --workspace --no-report
cargo llvm-cov report --ignore-filename-regex "$IGNORED"
cargo llvm-cov report --ignore-filename-regex "$IGNORED" --lcov --output-path "$LCOV"
if [ "${1:-}" = "--html" ]; then
  cargo llvm-cov report --ignore-filename-regex "$IGNORED" --html
fi

failed=0
for file in "${FULLY_COVERED[@]}"; do
  if ! grep -q "^SF:.*/$file\$" "$LCOV"; then
    echo "NOT MEASURED  $file"
    failed=1
    continue
  fi
  # The lines of this file's record that no test ran.
  uncovered="$(awk -v file="$file" '
    /^SF:/ { inside = ($0 ~ ("/" file "$")) }
    inside && /^DA:[0-9]+,0$/ { sub(/^DA:/, ""); sub(/,0$/, ""); print }
  ' "$LCOV")"
  missing=0
  for line in $uncovered; do
    text="$(sed -n "${line}p" "$file")"
    if ! [[ "$text" =~ $GENERATED ]]; then
      echo "NOT COVERED   $file:$line  $text"
      missing=1
    fi
  done
  if [ "$missing" = 0 ]; then
    echo "100%          $file"
  else
    failed=1
  fi
done
exit "$failed"
