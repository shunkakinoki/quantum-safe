#!/usr/bin/env bash
# Walks an ECDSA Safe through the whole migration to post-quantum owners, on a
# throwaway local chain. docs/migration.md explains each step.
#
#   tools/migrate-local.sh
#
# Needs Foundry (anvil, cast, forge) and the pqsafe CLI built in cli/.
# Everything here is disposable: anvil's well-known test keys, and software
# pqsafe keys written to a temporary directory.
set -euo pipefail
cd "$(dirname "$0")/.."

PQSAFE=$PWD/cli/target/release/pqsafe
[ -x "$PQSAFE" ] || (cd cli && cargo build --release --quiet)

PORT=${PORT:-8551}
export ETH_RPC_URL=http://127.0.0.1:$PORT
WORK=$(mktemp -d)
anvil --port "$PORT" --silent &
ANVIL=$!
trap 'kill $ANVIL 2>/dev/null || true' EXIT
until cast block-number >/dev/null 2>&1; do sleep 0.2; done

# anvil's first four accounts: three ECDSA owners and one account that only
# pays gas. The last one never owns the Safe.
K1=0xac0974bec39a17e36ba4a6b4d238ff944bacb478cbed5efcae784d7bf4f2ff80
K2=0x59c6995e998f97a5a0044966f0945389dc9e86dae88c7a8412f4603b6b78690d
K3=0x5de4111afa1a4b94908f83103eb1f1706367c2e68ca870fc3fb9a804cdab365a
RELAYER=0x7c852118294e51e653712a81e05800f419141751be58f605c371e15141b007a6
E1=$(cast wallet address "$K1")
E2=$(cast wallet address "$K2")
E3=$(cast wallet address "$K3")
ZERO=0x0000000000000000000000000000000000000000
SENTINEL=0x0000000000000000000000000000000000000001

step() { printf '\n== %s\n' "$*"; }

deploy() { # deploy <contract> [constructor args...]: prints the address
  local contract=$1
  shift
  (cd contracts && forge create "$contract" --broadcast --private-key "$RELAYER" \
    ${1:+--constructor-args "$@"}) | awk '/Deployed to:/ { print $3 }'
}

send() { cast send --private-key "$RELAYER" "$@" >/dev/null; }

# Like send, and prints the gas the whole transaction used.
send_gas() {
  cast send --json --private-key "$RELAYER" "$@" |
    sed -n 's/.*"gasUsed":"\(0x[0-9a-f]*\)".*/\1/p' | xargs cast to-dec
}

owners() { cast call "$SAFE" 'getOwners()(address[])' | tr -d '[],'; }

# The owner before <owner> in the Safe's list, which removeOwner asks for.
previous() {
  local prev=$SENTINEL
  for o in $(owners); do
    if [ "${o,,}" = "${1,,}" ]; then
      echo "$prev"
      return
    fi
    prev=$o
  done
  echo "owner $1 not found" >&2
  exit 1
}

# The hash every owner signs for the Safe's next transaction.
safe_hash() { # safe_hash <to> <value> <data>
  cast call "$SAFE" \
    'getTransactionHash(address,uint256,bytes,uint8,uint256,uint256,uint256,address,address,uint256)(bytes32)' \
    "$1" "$2" "$3" 0 0 0 0 $ZERO $ZERO "$(cast call "$SAFE" 'nonce()(uint256)')"
}

ecdsa() { cast wallet sign --no-hash --private-key "$1" "$2"; } # <key> <hash>

# exec_safe <to> <value> <data> <signature parts for pqsafe safe-signatures...>
EXEC='execTransaction(address,uint256,bytes,uint8,uint256,uint256,uint256,address,address,bytes)'
exec_safe() {
  local to=$1 value=$2 data=$3
  shift 3
  echo "gas used: $(send_gas "$SAFE" "$EXEC" "$to" "$value" "$data" 0 0 0 0 $ZERO $ZERO \
    "$("$PQSAFE" safe-signatures "$@")")"
}

step "A Safe as it exists today: three ECDSA owners, threshold 2"
SINGLETON=$(deploy lib/safe-smart-account/contracts/Safe.sol:Safe)
FACTORY=$(deploy lib/safe-smart-account/contracts/proxies/SafeProxyFactory.sol:SafeProxyFactory)
INIT=$(cast calldata 'setup(address[],uint256,address,bytes,address,address,uint256,address)' \
  "[$E1,$E2,$E3]" 2 $ZERO 0x $ZERO $ZERO 0 $ZERO)
SAFE=$(cast call "$FACTORY" 'createProxyWithNonce(address,bytes,uint256)(address)' "$SINGLETON" "$INIT" 0)
send "$FACTORY" 'createProxyWithNonce(address,bytes,uint256)' "$SINGLETON" "$INIT" 0
send "$SAFE" --value 3ether
echo "Safe $SAFE"

step "1. Verifiers and keys"
CODESTORE=$(deploy src/lib/CodeStore.sol:CodeStore)
MLDSA=$(deploy src/verifiers/MLDSA65Verifier.sol:MLDSA65Verifier)
SLHDSA=$(deploy src/verifiers/vendor/SlhDsaSha2_128sVerifier.sol:SlhDsaSha2_128sVerifier)
"$PQSAFE" keygen --scheme mldsa65 --out "$WORK/phone.json" >/dev/null 2>&1
"$PQSAFE" keygen --scheme slhdsa128s --out "$WORK/vault.json" >/dev/null 2>&1

# An ML-DSA-65 key goes on-chain expanded, as two pieces of contract code.
"$PQSAFE" expand --key "$WORK/phone.json" >"$WORK/expanded.json"
A=$(sed -n 's/.*"a": "\(0x[0-9a-f]*\)".*/\1/p' "$WORK/expanded.json")
T=$(sed -n 's/.*"t": "\(0x[0-9a-f]*\)".*/\1/p' "$WORK/expanded.json")
A_STORE=$(cast call "$CODESTORE" 'write(bytes)(address)' "$A")
send "$CODESTORE" 'write(bytes)' "$A"
T_STORE=$(cast call "$CODESTORE" 'write(bytes)(address)' "$T")
send "$CODESTORE" 'write(bytes)' "$T"
MLDSA_KEY=$(cast abi-encode 'f(address,address)' "$A_STORE" "$T_STORE")
# An SLH-DSA key is used as it is.
SLHDSA_KEY=$("$PQSAFE" pubkey --key "$WORK/vault.json")

step "2. One PQSafeSigner per key"
P1=$(deploy src/PQSafeSigner.sol:PQSafeSigner "$MLDSA" "$MLDSA_KEY")
P2=$(deploy src/PQSafeSigner.sol:PQSafeSigner "$SLHDSA" "$SLHDSA_KEY")
echo "ML-DSA-65 signer $P1"
echo "SLH-DSA signer   $P2"

# Before a signer becomes an owner, check it accepts its own key.
PROBE=$(cast keccak "probe")
"$PQSAFE" sign --key "$WORK/phone.json" --digest "$PROBE" >"$WORK/p1.sig"
"$PQSAFE" sign --key "$WORK/vault.json" --digest "$PROBE" >"$WORK/p2.sig"
VALID='isValidSignature(bytes32,bytes)(bytes4)'
[ "$(cast call "$P1" "$VALID" "$PROBE" "$(cat "$WORK/p1.sig")")" = 0x1626ba7e ]
[ "$(cast call "$P2" "$VALID" "$PROBE" "$(cat "$WORK/p2.sig")")" = 0x1626ba7e ]
[ "$(cast call "$P1" "$VALID" "$PROBE" "$(cat "$WORK/p2.sig")")" = 0xffffffff ]
echo "both signers accept their own key"

step "3. The ECDSA owners add the signers and drop to one ECDSA owner"
# Four ordinary owner changes, each signed by two ECDSA owners.
change() { # change <calldata>
  local hash
  hash=$(safe_hash "$SAFE" 0 "$1")
  exec_safe "$SAFE" 0 "$1" --ecdsa "$E1:$(ecdsa $K1 "$hash")" --ecdsa "$E2:$(ecdsa $K2 "$hash")" >/dev/null
}
change "$(cast calldata 'addOwnerWithThreshold(address,uint256)' "$P1" 2)"
change "$(cast calldata 'addOwnerWithThreshold(address,uint256)' "$P2" 2)"
change "$(cast calldata 'removeOwner(address,address,uint256)' "$(previous "$E3")" "$E3" 2)"
change "$(cast calldata 'removeOwner(address,address,uint256)' "$(previous "$E2")" "$E2" 2)"
echo "owners:    $(owners | tr '\n' ' ')"
echo "threshold: $(cast call "$SAFE" 'getThreshold()(uint256)')"

step "4. Hybrid: one ECDSA owner and one post-quantum owner move funds"
RECIPIENT=0x000000000000000000000000000000000000bEEF
HASH=$(safe_hash $RECIPIENT 1ether 0x)
"$PQSAFE" sign --key "$WORK/phone.json" --digest "$HASH" >"$WORK/p1.sig"
exec_safe $RECIPIENT 1ether 0x --ecdsa "$E1:$(ecdsa $K1 "$HASH")" --contract "$P1:@$WORK/p1.sig"
echo "recipient balance: $(cast balance $RECIPIENT --ether) ETH"

step "5. The post-quantum owners remove the last ECDSA owner"
DATA=$(cast calldata 'removeOwner(address,address,uint256)' "$(previous "$E1")" "$E1" 2)
HASH=$(safe_hash "$SAFE" 0 "$DATA")
"$PQSAFE" sign --key "$WORK/phone.json" --digest "$HASH" >"$WORK/p1.sig"
"$PQSAFE" sign --key "$WORK/vault.json" --digest "$HASH" >"$WORK/p2.sig"
exec_safe "$SAFE" 0 "$DATA" --contract "$P1:@$WORK/p1.sig" --contract "$P2:@$WORK/p2.sig"
echo "owners:    $(owners | tr '\n' ' ')"
echo "threshold: $(cast call "$SAFE" 'getThreshold()(uint256)')"

step "6. Post-quantum only: both keys move funds, the old ECDSA keys cannot"
HASH=$(safe_hash $RECIPIENT 1ether 0x)
"$PQSAFE" sign --key "$WORK/phone.json" --digest "$HASH" >"$WORK/p1.sig"
"$PQSAFE" sign --key "$WORK/vault.json" --digest "$HASH" >"$WORK/p2.sig"
exec_safe $RECIPIENT 1ether 0x --contract "$P1:@$WORK/p1.sig" --contract "$P2:@$WORK/p2.sig"
echo "recipient balance: $(cast balance $RECIPIENT --ether) ETH"

# GS026 is the Safe's error for a signature that is not from an owner.
HASH=$(safe_hash $RECIPIENT 1ether 0x)
OLD=$("$PQSAFE" safe-signatures --ecdsa "$E1:$(ecdsa $K1 "$HASH")" --ecdsa "$E2:$(ecdsa $K2 "$HASH")")
REASON=$(cast call "$SAFE" "$EXEC" $RECIPIENT 1ether 0x 0 0 0 0 $ZERO $ZERO "$OLD" 2>&1 || true)
case $REASON in
  *GS026*) echo "two former ECDSA owners: refused (GS026)" ;;
  *)
    echo "FAILED: expected GS026 for the removed owners, got: $REASON" >&2
    exit 1
    ;;
esac

[ "$(owners | wc -w)" = 2 ] && [ "$(cast balance $RECIPIENT)" = 2000000000000000000 ]
printf '\nMigration complete: %s is owned by two post-quantum keys.\n' "$SAFE"
