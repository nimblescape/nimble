#!/usr/bin/env bash
# The post-quantum state of the YubiKey, compared with what nimble knows. nimble's YubiKey
# path seals with what today's YubiKeys have (PIV P-384, the FIDO2 hmac-secret). Yubico has a
# next-generation YubiKey with ML-DSA and ML-KEM in a public beta since 2026-11-03, not for
# production use; YubiKey firmware can't be updated, so it needs new keys. This check reads:
#
#   - the PIV key types of yubikit, Yubico's own library (yubikey-manager, branch main);
#   - the COSE algorithms of python-fido2, Yubico's FIDO2 library (branch main);
#   - Yubico's page of the beta, which says while the key is in beta.
#
# It fails when one of them changes, with the recommended action. Then update the lists below.
#
#   test/yubikey.sh
#
# Needs curl.
set -euo pipefail

known_piv="RSA1024 RSA2048 RSA3072 RSA4096 ECCP256 ECCP384 ED25519 X25519 MLDSA44 MLDSA65 MLDSA87 MLKEM512 MLKEM768 MLKEM1024"
known_cose="-7 -8 -9 -19 -35 -36 -37 -47 -48 -49 -50 -51 -52 -53 -257 -65535 -65700"
beta_text="The next-gen YubiKey is in Beta"

piv_url=https://raw.githubusercontent.com/Yubico/yubikey-manager/main/packages/yubikit/yubikit/piv.py
cose_url=https://raw.githubusercontent.com/Yubico/python-fido2/main/fido2/cose.py
beta_url=https://www.yubico.com/pqc-beta-program/

get() { curl -fsSL --retry 3 --max-time 60 "$1"; }
fail=0
new() { comm -13 <(tr ' ' '\n' <<<"$1" | sort -u) <(tr ' ' '\n' <<<"$2" | sort -u) | xargs; }
gone() { comm -23 <(tr ' ' '\n' <<<"$1" | sort -u) <(tr ' ' '\n' <<<"$2" | sort -u) | xargs; }
summary() { echo "$1"; [ -z "${GITHUB_STEP_SUMMARY:-}" ] || echo "- $1" >>"$GITHUB_STEP_SUMMARY"; }

# PIV: the members of class KEY_TYPE
piv=$(get "$piv_url" | awk '/^class KEY_TYPE\(/ { on = 1; next } on && /^[^ \t]/ { on = 0 } on && /^    [A-Z0-9_]+ = / { print $1 }' | xargs)
[ -n "$piv" ] || { echo "yubikit lists no PIV key type: has $piv_url moved?" >&2; exit 1; }
summary "YubiKey PIV key types (yubikit main): $piv"
if [ -n "$(new "$known_piv" "$piv")$(gone "$known_piv" "$piv")" ]; then
  fail=1
  echo "yubikit's PIV key types changed: new $(new "$known_piv" "$piv" | sed 's/^$/none/'), gone $(gone "$known_piv" "$piv" | sed 's/^$/none/'). Recommended: a new post-quantum or hybrid type is a candidate for the YubiKey path of nimble (today PIV P-384 + ML-KEM-1024 from the FIDO2 hmac-secret); check which YubiKey firmware has it and whether it fits ML-DSA-87 + P-384 for logins and ML-KEM-1024 + P-384 for seals." >&2
fi

# FIDO2: the COSE algorithm numbers of python-fido2
cose=$(get "$cose_url" | grep -Eo 'ALGORITHM = -?[0-9]+' | awk '{ print $3 }' | sort -u | xargs)
[ -n "$cose" ] || { echo "python-fido2 lists no COSE algorithm: has $cose_url moved?" >&2; exit 1; }
summary "FIDO2 COSE algorithms (python-fido2 main): $cose"
if [ -n "$(new "$known_cose" "$cose")$(gone "$known_cose" "$cose")" ]; then
  fail=1
  echo "python-fido2's COSE algorithms changed: new $(new "$known_cose" "$cose" | sed 's/^$/none/'), gone $(gone "$known_cose" "$cose" | sed 's/^$/none/'). Recommended: look the numbers up in the IANA COSE algorithm registry; a post-quantum signature (ML-DSA is -48, -49, -50) in a shipping YubiKey lets FIDO2 logins and the backup keys move to it, once OpenSSH supports such security keys." >&2
fi

# the beta: the page says so while the key is in beta
if get "$beta_url" | grep -q "$beta_text"; then
  summary "Yubico's post-quantum YubiKey: still in beta ($beta_url)"
else
  fail=1
  echo "Yubico's beta page no longer says \"$beta_text\" ($beta_url). Recommended: check whether the post-quantum YubiKey ships; if it does, buy them as the new backups and for the Linux path, and propose to move the YubiKey path to ML-DSA-87 and ML-KEM-1024 in the key itself (new keys and a handover for every YubiKey)." >&2
fi
exit $fail
