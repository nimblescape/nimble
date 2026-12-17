#!/usr/bin/env bash
# pcscd test: checks nimble's own pcscd client (seal/internal/pcsc), which talks to the
# YubiKey's PIV application, against the real pcscd of a Debian or Ubuntu release, in a
# throwaway Docker container per system. vsmartcard's virtual reader (vpcd) takes the
# simulated YubiKey of the test as its card. It shows that nimble and pcscd of the release
# agree on a protocol (4.4, or 4.5 or 4.6 when pcscd names it), that APDUs, chains,
# transactions, the change of the PIV PIN and PUK and the reset at the end pass through
# it, and that the post-quantum ssh keys of a YubiKey are made and sign through it:
# ssh-mldsa87-p384 (P-384 in PIV slot 9a, ML-DSA-87 sealed with ML-KEM-1024 + P-384 of slot
# 9d) and ssh-mldsa44-ed25519 (ML-DSA-44 + Ed25519, sealed for the same ML-KEM-1024 + P-384).
#
#   test/pcscd.sh [image…]      default: debian:12 ubuntu:24.04 (test/images.sh lists them all)
#   PLATFORM=linux/amd64 test/pcscd.sh debian:13      another CPU (emulated)
#
# Needs Docker and Go.
set -euo pipefail
cd "$(dirname "$0")/.."
images=("$@")
[ ${#images[@]} -gt 0 ] || images=(debian:12 ubuntu:24.04)
name=""
work=$(mktemp -d)
trap '[ -z "$name" ] || docker stop "$name" >/dev/null 2>&1 || true; rm -rf "$work"' EXIT

platform=${PLATFORM:-linux/$(docker version --format '{{.Server.Arch}}')}
arch=${platform#linux/}
for pkg in seal/internal/pcsc seal; do
  CGO_ENABLED=0 GOOS=linux GOARCH="$arch" go test -c -tags pcscd -o "$work/$(basename "$pkg").test" "./$pkg"
done

for image in "${images[@]}"; do
  name=nimble-pcscd-test-$(printf '%s-%s' "$image" "$arch" | tr -c 'a-zA-Z0-9' '-')
  echo "=== $image ($platform)"
  test/pull.sh "$platform" "$image"
  docker run -d --rm --platform "$platform" --name "$name" "$image" sleep 600 >/dev/null
  docker exec "$name" sh -c 'export DEBIAN_FRONTEND=noninteractive; apt-get update -qq >/dev/null && apt-get install -y -qq --no-install-recommends pcscd vsmartcard-vpcd >/dev/null 2>&1' ||
    { echo "FAIL ($image): apt" >&2; exit 1; }
  docker exec "$name" sh -c 'echo "pcscd $(dpkg-query -W -f "\${Version}" pcscd)"; mkdir -p /run/pcscd; pcscd --disable-polkit >/dev/null 2>&1 || pcscd'
  docker cp "$work/pcsc.test" "$name":/pcsc.test
  docker cp "$work/seal.test" "$name":/seal.test
  docker exec "$name" /pcsc.test -test.run TestRealPCSCD -test.v || { echo "FAIL ($image): pcscd" >&2; exit 1; }
  docker exec "$name" /seal.test -test.run TestYubiKeyPQThroughPCSCD -test.v || { echo "FAIL ($image): YubiKey post-quantum key" >&2; exit 1; }
  docker stop "$name" >/dev/null
  name=""
done
