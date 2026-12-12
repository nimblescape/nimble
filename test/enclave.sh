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
# shellcheck source=test/watch.sh
. "$(dirname "$0")/watch.sh"

known="MLDSA65 MLDSA87 MLKEM1024 MLKEM768 P256"
url=https://developer.apple.com/tutorials/data/documentation/cryptokit/secureenclave.json

json=$(curl -fsS --retry 3 --max-time 60 "$url")
types=$(jq -r '.references | to_entries[] | .value
  | select(.kind == "symbol" and (.title | startswith("SecureEnclave.")) and .title != "SecureEnclave.isAvailable")
  | .title | ltrimstr("SecureEnclave.")' <<<"$json" | sort | xargs)
if [ -z "$types" ]; then
  report "Apple's documentation lists no key type of the Secure Enclave: has the page moved? $url"
  exit 1
fi
summary "Secure Enclave key types in CryptoKit: $types"
added=$(comm -13 <(tr ' ' '\n' <<<"$known" | sort) <(tr ' ' '\n' <<<"$types" | sort) | xargs)
gone=$(comm -23 <(tr ' ' '\n' <<<"$known" | sort) <(tr ' ' '\n' <<<"$types" | sort) | xargs)
if [ -n "$added$gone" ]; then
  [ -z "$added" ] || report "new in the Secure Enclave: $added. Recommended: if it is a curve of at least 384 bits (P384, P521) or another stronger key agreement, move the enclave seal of nimble from ML-KEM-1024 + P-256 to ML-KEM-1024 + that key (seal/helper/main.swift, a new seal version) and make the keys of each Mac again; if it is a signature key such as P384 signing, check whether the P-384 half of the post-quantum key can live in the Secure Enclave itself, with no seal. Rule: P-256 only as long as the Secure Enclave has nothing stronger."
  [ -z "$gone" ] || report "no longer listed: $gone. Recommended: check Apple's documentation whether the type was renamed or removed; if nimble uses it (MLKEM1024, P256, MLDSA87), check the enclave helper on the newest macOS at once."
  report "Check $url, then update the list in test/enclave.sh."
  exit 1
fi
summary "no change: nimble's seal of ML-KEM-1024 + P-256 stays"
