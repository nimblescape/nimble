#!/usr/bin/env bash
# Pulls the Docker image of a container test and tries again when the registry refuses it.
# Docker Hub limits the pulls of clients without a login by their address, and the runners
# of GitHub Actions share addresses: a run can get "429 Too Many Requests" for a while,
# and then the same pull works again.
#
#   test/pull.sh <platform> <image>      5 tries, with waits of 15, 30, 60 and 120 s
#
# The tests then start the image that is already there (docker run pulls only a missing one).
set -euo pipefail
[ $# -eq 2 ] || { echo "usage: test/pull.sh <platform> <image>" >&2; exit 2; }
platform=$1 image=$2
wait=15
for try in 1 2 3 4 5; do
  docker pull -q --platform "$platform" "$image" >/dev/null && exit 0
  [ "$try" -lt 5 ] || break
  echo "pull of $image failed (try $try of 5), next try in $wait s" >&2
  sleep "$wait"
  wait=$((wait * 2))
done
echo "FAIL ($image): docker pull" >&2
exit 1
