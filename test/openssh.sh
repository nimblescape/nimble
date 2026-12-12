#!/usr/bin/env bash
# The post-quantum algorithms that OpenSSH of a supported release takes by default, compared
# with the ones nimble knows. nimble follows the OpenSSH that the distributions ship and adds
# nothing to it, so this check tells when a release changes what a login uses: a new
# post-quantum key type (ssh-mldsa87-p384 or another one), key exchange or host key. It
# reads the default lists of ssh -G, which are the defaults of sshd of the same build too.
#
#   test/openssh.sh <image>   the defaults of OpenSSH in that Docker image (Debian or Ubuntu)
#   test/openssh.sh           the defaults of the ssh on this machine
#
# A failure names each new algorithm and the recommended action. Then update the lists below.
set -euo pipefail

# the post-quantum algorithms that a supported release takes by default today
known_kex="mlkem768x25519-sha256 sntrup761x25519-sha512 sntrup761x25519-sha512@openssh.com"
known_key=""
# names of post-quantum algorithms, as OpenSSH and the drafts name them
pq='mlkem|ml-kem|sntrup|mldsa|ml-dsa|slh|xmss|falcon|frodo|mceliece|hqc|kyber|dilithium|sphincs'

read_defaults='ssh -V 2>&1; ssh -G -F /dev/null nimble.invalid </dev/null 2>/dev/null | grep -Ei "^(kexalgorithms|pubkeyacceptedalgorithms|hostkeyalgorithms) "'
if [ $# -ge 1 ]; then
  image=$1
  out=$(docker run --rm --pull always "$image" sh -c \
    "export DEBIAN_FRONTEND=noninteractive; apt-get update -qq >/dev/null && apt-get install -y -qq openssh-client >/dev/null 2>&1; $read_defaults")
else
  image=$(uname -s)
  # shellcheck source=/dev/null
  if [ -r /etc/os-release ]; then image=$(. /etc/os-release && echo "$ID:$VERSION_ID"); fi
  out=$(sh -c "$read_defaults")
fi
version=$(sed -n 1p <<<"$out")
list() { awk -v k="$1" 'tolower($1) == k { print $2 }' <<<"$out" | tr , '\n'; }
[ -n "$(list kexalgorithms)" ] || { echo "$image: ssh -G printed no defaults: $out" >&2; exit 1; }

found_kex=$(list kexalgorithms | { grep -Ei "$pq" || true; } | sort -u | xargs)
found_key=$( (list pubkeyacceptedalgorithms; list hostkeyalgorithms) | { grep -Ei "$pq" || true; } | sort -u | xargs)
info="\`$image\`: $version — post-quantum key exchange: ${found_kex:-none}; post-quantum key types: ${found_key:-none}"
echo "$info"
[ -z "${GITHUB_STEP_SUMMARY:-}" ] || echo "- $info" >>"$GITHUB_STEP_SUMMARY"

new() { comm -13 <(tr ' ' '\n' <<<"$1" | sed '/^$/d' | sort -u) <(tr ' ' '\n' <<<"$2" | sed '/^$/d' | sort -u) | xargs; }
new_kex=$(new "$known_kex" "$found_kex")
new_key=$(new "$known_key" "$found_key")
[ -z "$new_kex$new_key" ] && exit 0

for k in $new_key; do
  case $k in
    ssh-mldsa87-p384|ssh-mldsa87-p384-cert-v01@openssh.com)
      echo "$image now takes $k by default. Recommended: nimble already authorizes the post-quantum key of each Mac on every host and offers it first, so logins to hosts of this release use it now. Confirm one login with it (ssh -v shows the key), run nimble key pq-check on the Mac, and check whether pam_rssh can use it for sudo (open point PQ-04)." >&2 ;;
    *)
      echo "$image now takes the post-quantum key type $k by default, which nimble doesn't use. Recommended: check whether it fits the rule ML-DSA-87 + P-384 for logins (CU-23); if it is stronger or replaces ssh-mldsa87-p384, propose to move nimble's keys to it." >&2 ;;
  esac
done
for k in $new_kex; do
  echo "$image now offers the post-quantum key exchange $k by default. Recommended: nimble follows stock OpenSSH, so hosts of this release use it with no change. Check that the KexAlgorithms line of nimble harden (pkg/harden/harden.go) doesn't remove it, and that it is at least as strong as mlkem768x25519-sha256 (ML-KEM-1024 or P-384 hybrids are the wanted direction, CU-23)." >&2
done
echo "Then add the new names to the lists in test/openssh.sh." >&2
exit 1
