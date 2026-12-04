#!/usr/bin/env bash
# Builds the Secure Enclave backend on this Mac and checks that a key made in
# the enclave signs what the contracts accept.
#
# Needs macOS 26+, Xcode 26+ (or its command line tools), Rust and Foundry.
#
#   tools/enclave-check.sh              no prompts
#   tools/enclave-check.sh --biometry   also makes a Touch ID key and signs once
#
# Everything printed is also written to enclave-check.log in the repo root.
# Each run makes a new key. Nothing is added to the keychain: the handle files
# under cli/target/enclave-check/ are the only trace, and only this Mac's
# enclave can use them.
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
exec > >(tee "$ROOT/enclave-check.log") 2>&1

STEP="starting"
trap 'echo; echo "FAILED while: $STEP"' ERR
step() {
    STEP="$1"
    echo
    echo "== $STEP"
}
bytes() { echo $(((${#1} - 2) / 2)); }

step "describing this machine"
sw_vers || true
uname -m
echo "xcode:   $(xcode-select -p 2>&1 || true)"
echo "sdk:     $(xcrun --show-sdk-version 2>&1 || true) at $(xcrun --show-sdk-path 2>&1 || true)"
echo "swiftc:  $(xcrun swiftc --version 2>&1 | head -n 1 || true)"
echo "rustc:   $(rustc -vV 2>&1 | tr '\n' ' ' || true)"
echo "forge:   $(forge --version 2>&1 | head -n 1 || true)"
echo "cc:      $(command -v cc || true)"
echo "SDKROOT=${SDKROOT-} DEVELOPER_DIR=${DEVELOPER_DIR-}"
git -C "$ROOT" log --oneline -1

step "building pqsafe with the secure-enclave feature"
(cd "$ROOT/cli" && cargo build --release --features secure-enclave)
PQSAFE="$ROOT/cli/target/release/pqsafe"

DIR="$ROOT/cli/target/enclave-check"
mkdir -p "$DIR"
HANDLE="$DIR/mldsa65.handle"
DIGEST=0x$(printf 'signed inside the Secure Enclave' | shasum -a 256 | cut -d' ' -f1)
OTHER=0x$(printf 'another message' | shasum -a 256 | cut -d' ' -f1)

step "creating an ML-DSA-65 key in the Secure Enclave"
PUBKEY=$("$PQSAFE" enclave create --out "$HANDLE")
echo "public key: $(bytes "$PUBKEY") bytes (expected 1952)"
echo "handle:     $(wc -c <"$HANDLE" | tr -d ' ') bytes at ${HANDLE#"$ROOT"/}"
[ "$(bytes "$PUBKEY")" = 1952 ]

step "reading the public key back from the handle"
[ "$("$PQSAFE" enclave pubkey --key "$HANDLE")" = "$PUBKEY" ]
echo "same key"

step "signing in the enclave"
time SIG=$("$PQSAFE" enclave sign --key "$HANDLE" --digest "$DIGEST")
echo "signature: $(bytes "$SIG") bytes (expected 3309)"
[ "$(bytes "$SIG")" = 3309 ]

step "verifying off-chain, the way the contracts do"
"$PQSAFE" verify --scheme mldsa65 --pubkey "$PUBKEY" --digest "$DIGEST" --sig "$SIG"
if "$PQSAFE" verify --scheme mldsa65 --pubkey "$PUBKEY" --digest "$OTHER" --sig "$SIG"; then
    echo "a signature verified for a message it does not cover"
    false
fi
echo "and it is refused for another message"

step "verifying in the contracts"
(cd "$ROOT/contracts" && PQSAFE_ENCLAVE_KEY="$HANDLE" forge test --match-contract EnclaveTest -vv)

if [ "${1-}" = "--biometry" ]; then
    step "creating a key that needs Touch ID for every signature"
    BIO="$DIR/mldsa65-biometry.handle"
    BIO_PUBKEY=$("$PQSAFE" enclave create --out "$BIO" --biometry)

    step "signing with it (approve the Touch ID prompt)"
    BIO_SIG=$("$PQSAFE" enclave sign --key "$BIO" --digest "$DIGEST")
    "$PQSAFE" verify --scheme mldsa65 --pubkey "$BIO_PUBKEY" --digest "$DIGEST" --sig "$BIO_SIG"
fi

echo
echo "ALL CHECKS PASSED"
