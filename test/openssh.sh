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
# shellcheck source=test/watch.sh
. "$(dirname "$0")/watch.sh"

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
[ -n "$(list kexalgorithms)" ] || { report "$image: ssh -G printed no defaults: $out"; exit 1; }

found_kex=$(list kexalgorithms | { grep -Ei "$pq" || true; } | sort -u | xargs)
found_key=$( (list pubkeyacceptedalgorithms; list hostkeyalgorithms) | { grep -Ei "$pq" || true; } | sort -u | xargs)
info="\`$image\`: $version — post-quantum key exchange: ${found_kex:-none}; post-quantum key types: ${found_key:-none}"
summary "$info"

new() { comm -13 <(tr ' ' '\n' <<<"$1" | sed '/^$/d' | sort -u) <(tr ' ' '\n' <<<"$2" | sed '/^$/d' | sort -u) | xargs; }
new_kex=$(new "$known_kex" "$found_kex")
new_key=$(new "$known_key" "$found_key")
[ -z "$new_kex$new_key" ] && exit 0

for k in $new_key; do
  case $k in
    ssh-mldsa87-p384|ssh-mldsa87-p384-cert-v01@openssh.com)
      report "$image now takes $k by default. Recommended: nimble already authorizes the ML-DSA-87 + P-384 key of each Mac on every host and offers it first, and nimble harden puts the type into the exact lists of sshd where OpenSSH has it, so logins to hosts of this release use it after their next nimble update. Confirm one login with it (ssh -v shows the key), run nimble key pq-check on the Mac, and check whether pam_rssh can use it for sudo (open point PQ-04)." ;;
    *)
      report "$image now takes the post-quantum key type $k by default, which nimble doesn't use. Recommended: hosts don't take it, because nimble harden lists the user key types exactly (SSHDUserKeys in pkg/harden/harden.go). Check whether it is a combination of a post-quantum signature and ECC that fits ML-DSA-87 + P-384 or is stronger (CU-23); then propose to add it to SSHDUserKeys and SSHDHostKeys, or to move nimble's keys to it." ;;
  esac
done
for k in $new_kex; do
  report "$image now offers the post-quantum key exchange $k by default. Recommended: hosts don't use it yet, because nimble harden lists the key exchanges exactly (SSHDKex in pkg/harden/harden.go). If it is a hybrid of a post-quantum KEM and ECC at least as strong as mlkem768x25519-sha256 (ML-KEM-768 + X25519), for example ML-KEM-1024 + P-384, propose to add it to SSHDKex, first in the list when it is stronger (CU-23)."
done
report "Then add the new names to the lists in test/openssh.sh."
exit 1
