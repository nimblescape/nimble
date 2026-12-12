#!/usr/bin/env bash
# The key types of the Secure Enclave of Apple devices, compared with the ones nimble knows.
# nimble seals a key in the Secure Enclave with ML-KEM-1024 + P-256 only because the Secure
# Enclave has no stronger curve. Apple is expected to add one in a later release. This check
# reads Apple's documentation of CryptoKit, which follows the newest SDK, betas included,
# and fails when the list of key types changes: a new type such as P384, P521 or Curve25519
# means that nimble can move its seal to it. Then update the list below.
#
#   test/enclave.sh           the key types, and a failure when the list changed
#
# Needs curl and jq.
set -euo pipefail

known="MLDSA65 MLDSA87 MLKEM1024 MLKEM768 P256"
url=https://developer.apple.com/tutorials/data/documentation/cryptokit/secureenclave.json

json=$(curl -fsS --retry 3 --max-time 60 "$url")
types=$(jq -r '.references | to_entries[] | .value
  | select(.kind == "symbol" and (.title | startswith("SecureEnclave.")) and .title != "SecureEnclave.isAvailable")
  | .title | ltrimstr("SecureEnclave.")' <<<"$json" | sort | xargs)
if [ -z "$types" ]; then
  echo "Apple's documentation lists no key type of the Secure Enclave: has the page moved? $url" >&2
  exit 1
fi
echo "Secure Enclave key types in CryptoKit: $types"
added=$(comm -13 <(tr ' ' '\n' <<<"$known" | sort) <(tr ' ' '\n' <<<"$types" | sort) | xargs)
gone=$(comm -23 <(tr ' ' '\n' <<<"$known" | sort) <(tr ' ' '\n' <<<"$types" | sort) | xargs)
if [ -n "$added$gone" ]; then
  [ -z "$added" ] || echo "new in the Secure Enclave: $added — can nimble seal with it instead of ML-KEM-1024 + P-256?" >&2
  [ -z "$gone" ] || echo "no longer listed: $gone" >&2
  echo "Check $url, then update the list in test/enclave.sh." >&2
  exit 1
fi
echo "no change: nimble's seal of ML-KEM-1024 + P-256 stays"
