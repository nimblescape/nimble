#!/usr/bin/env bash
# Installs Debian packages in a test container and tries again when a mirror refuses a file.
#
# A Debian or Ubuntu mirror can answer 404 Not Found for a package file that its index already
# names, while the mirror still syncs. A new apt-get update and a later try then get the file.
# pkg/nimble.AptGetInstall does the same on a host.
#
#   test/apt.sh <container> <package>...   3 tries, with waits of 30 and 90 s
set -euo pipefail
[ $# -ge 2 ] || { echo "usage: test/apt.sh <container> <package>..." >&2; exit 2; }
name=$1
shift
waits=(30 90)
for try in 1 2 3; do
  out=$(docker exec "$name" env DEBIAN_FRONTEND=noninteractive \
    sh -c 'apt-get update -qq && apt-get install -y -qq --no-install-recommends "$@"' sh "$@" 2>&1) && exit 0
  if [ "$try" -lt 3 ] && grep -qE 'Failed to fetch|Unable to fetch' <<<"$out"; then
    echo "apt-get could not fetch a file from the mirror (try $try of 3), next try in ${waits[try-1]} s" >&2
    sleep "${waits[try-1]}"
    continue
  fi
  break
done
tail -n 20 <<<"$out" >&2
exit 1
