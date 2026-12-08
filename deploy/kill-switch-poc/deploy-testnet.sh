#!/usr/bin/env bash
# Deploys the kill switch PoC to testnet: the pauser account (version 3 wallet with one
# ML-DSA-65 admin) and the PausableRegistry it owns. Run by hand; it sends transactions.
#
# Usage:
#   SOURCE=<funded stellar key name> deploy/kill-switch-poc/deploy-testnet.sh
# PAUSER_PUBLIC_KEY (hex) is read from pauser-key.env when it is not set.
set -euo pipefail

: "${SOURCE:?set SOURCE to a funded stellar key name that pays the fees}"
NETWORK="${NETWORK:-testnet}"

ROOT="$(cd "$(dirname "$0")/../.." && pwd)"
DEPLOY_DIR="$ROOT/deploy/kill-switch-poc"
WASM_DIR="$DEPLOY_DIR/wasm"
KEY_FILE="$DEPLOY_DIR/pauser-key.env"
OUTPUT_FILE="$DEPLOY_DIR/testnet.env"

if [ -e "$OUTPUT_FILE" ]; then
  echo "$OUTPUT_FILE already exists from an earlier run; move it away first" >&2
  exit 1
fi

if [ -z "${PAUSER_PUBLIC_KEY:-}" ]; then
  [ -f "$KEY_FILE" ] || { echo "no PAUSER_PUBLIC_KEY and no $KEY_FILE" >&2; exit 1; }
  # Read only the public key line; the seed stays in the file.
  PAUSER_PUBLIC_KEY="$(grep '^PAUSER_PUBLIC_KEY=' "$KEY_FILE" | cut -d= -f2)"
fi

if [ "${#PAUSER_PUBLIC_KEY}" -ne 3904 ]; then
  echo "PAUSER_PUBLIC_KEY must be 3904 hex characters (1952 bytes)" >&2
  exit 1
fi

upload() {
  stellar contract upload --wasm "$1" --source-account "$SOURCE" --network "$NETWORK"
}

# Appends each value as soon as it is known, so a failed later step keeps it.
record() {
  echo "$1=$2" | tee -a "$OUTPUT_FILE"
}

V3_HASH="$(upload "$ROOT/contracts/smart-account/testdata/smart_account_v3.wasm")"
record V3_WASM_HASH "$V3_HASH"
V4_HASH="$(upload "$WASM_DIR/smart_account_v4.wasm")"
record V4_WASM_HASH "$V4_HASH"
REGISTRY_HASH="$(upload "$WASM_DIR/pausable_registry.wasm")"
record REGISTRY_WASM_HASH "$REGISTRY_HASH"

PAUSER_ACCOUNT="$(stellar contract deploy --wasm-hash "$V3_HASH" \
  --source-account "$SOURCE" --network "$NETWORK" \
  -- --signers "[{\"MlDsa65\":[{\"public_key\":\"$PAUSER_PUBLIC_KEY\"},\"Admin\"]}]" --plugins '[]')"
record PAUSER_ACCOUNT "$PAUSER_ACCOUNT"

REGISTRY="$(stellar contract deploy --wasm-hash "$REGISTRY_HASH" \
  --source-account "$SOURCE" --network "$NETWORK" \
  -- --owner "$PAUSER_ACCOUNT")"
record REGISTRY "$REGISTRY"
echo "Wrote $OUTPUT_FILE"
