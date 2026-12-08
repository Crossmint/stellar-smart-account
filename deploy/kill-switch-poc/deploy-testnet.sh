#!/usr/bin/env bash
# Deploys the kill switch PoC to testnet: the pauser account (version 3 wallet with one
# ML-DSA-65 admin) and the PausableRegistry it owns. Run by hand; it sends transactions.
#
# Usage:
#   SOURCE=<funded stellar key name> PAUSER_PUBLIC_KEY=<hex of the 1952-byte ML-DSA-65 public key> \
#     deploy/kill-switch-poc/deploy-testnet.sh
set -euo pipefail

: "${SOURCE:?set SOURCE to a funded stellar key name that pays the fees}"
: "${PAUSER_PUBLIC_KEY:?set PAUSER_PUBLIC_KEY to the hex ML-DSA-65 public key}"
NETWORK="${NETWORK:-testnet}"

if [ "${#PAUSER_PUBLIC_KEY}" -ne 3904 ]; then
  echo "PAUSER_PUBLIC_KEY must be 3904 hex characters (1952 bytes)" >&2
  exit 1
fi

ROOT="$(cd "$(dirname "$0")/../.." && pwd)"
WASM_DIR="$ROOT/deploy/kill-switch-poc/wasm"

upload() {
  stellar contract upload --wasm "$1" --source-account "$SOURCE" --network "$NETWORK"
}

V3_HASH="$(upload "$ROOT/contracts/smart-account/testdata/smart_account_v3.wasm")"
V4_HASH="$(upload "$WASM_DIR/smart_account_v4.wasm")"
REGISTRY_HASH="$(upload "$WASM_DIR/pausable_registry.wasm")"

PAUSER_ACCOUNT="$(stellar contract deploy --wasm-hash "$V3_HASH" \
  --source-account "$SOURCE" --network "$NETWORK" \
  -- --signers "[{\"MlDsa65\":[{\"public_key\":\"$PAUSER_PUBLIC_KEY\"},\"Admin\"]}]" --plugins '[]')"

REGISTRY="$(stellar contract deploy --wasm-hash "$REGISTRY_HASH" \
  --source-account "$SOURCE" --network "$NETWORK" \
  -- --owner "$PAUSER_ACCOUNT")"

cat <<EOF
V3_WASM_HASH=$V3_HASH
V4_WASM_HASH=$V4_HASH
REGISTRY_WASM_HASH=$REGISTRY_HASH
PAUSER_ACCOUNT=$PAUSER_ACCOUNT
REGISTRY=$REGISTRY
EOF
