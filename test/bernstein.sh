#!/usr/bin/env bash
# New writing of D. J. Bernstein, one of the key sources for the choices of nimble's
# cryptography. This check reads:
#
#   - his blog (blog.cr.yp.to): every post after known_blog counts (the names start with the date);
#   - his microblog (microblog.cr.yp.to): a new entry counts when it names ssh, the Secure
#     Enclave, YubiKey or FIDO, or an algorithm that nimble uses or that OpenSSH offers.
#
# It fails on new writing, with the recommended action. Then set known_blog to the newest post, and
# known_micro to the time of the newest microblog entry, that you have read.
#
#   test/bernstein.sh
#
# Needs curl.
set -euo pipefail

known_blog="20260814-update"
known_micro="2026.12.08 19:13:01"

blog_url=https://blog.cr.yp.to/feed.application=xml
micro_url=https://microblog.cr.yp.to/
topics='ssh|enclave|yubikey|yubico|fido|sntrup|ml-?kem|kyber|ml-?dsa|dilithium|x25519|ed25519|curve25519|p-?256|p-?384|hybrid'

get() { curl -fsSL --retry 3 --max-time 60 "$1"; }
fail=0
summary() { echo "$1"; [ -z "${GITHUB_STEP_SUMMARY:-}" ] || echo "- $1" >>"$GITHUB_STEP_SUMMARY"; }
act="Recommended: read it. If it changes how a choice of nimble looks (the ssh key exchange and key types, which follow stock OpenSSH; ML-DSA-87 + P-384 for logins; ML-KEM-1024 + P-384 for seals; ML-KEM-1024 + P-256 in the Secure Enclave; the YubiKey path), write down what it means for nimble and ask for a decision; code changes go to nimble."

# the blog: every post after known_blog (a post's name starts with its date)
feed=$(get "$blog_url")
posts=$(grep -Eo '<link>https?://blog\.cr\.yp\.to/[^<]+\.html</link>' <<<"$feed" | sed -E 's|.*/([^/]+)\.html</link>|\1|' | sort -u)
[ -n "$posts" ] || { echo "the blog feed lists no post: has $blog_url moved?" >&2; exit 1; }
newposts=$(awk -v known="$known_blog" '$0 > known' <<<"$posts")
if [ -n "$newposts" ]; then
  fail=1
  for p in $newposts; do
    title=$(grep -B2 "/$p.html</link>" <<<"$feed" | sed -nE 's|.*<title>(.*)</title>.*|\1|p' | tail -n 1)
    summary "New post on Bernstein's blog: $title, https://blog.cr.yp.to/$p.html"
  done
  echo "Bernstein's blog has new posts (above). $act Then set known_blog in test/bernstein.sh to the newest post that you read." >&2
else
  summary "Bernstein's blog: no post after $known_blog"
fi

# the microblog: entries after known_micro that name one of the topics
page=$(get "$micro_url")
newest=$(grep -Eo '^<p><a href=[0-9]+/index.html#[0-9]+>[0-9.]+ [0-9:]+' <<<"$page" | sed -E 's/.*>//' | sort | tail -n 1)
[ -n "$newest" ] || { echo "the microblog lists no entry: has $micro_url moved?" >&2; exit 1; }
hits=$(grep -E '^<p><a href=[0-9]+/index.html#[0-9]+>[0-9.]+ [0-9:]+</a>:' <<<"$page" |
  awk -v known="$known_micro" '{ t = $0; sub(/^<p><a href=[^>]*>/, "", t); t = substr(t, 1, 19); if (t > known) print }' |
  { grep -Ei "$topics" || true; } |
  sed -E 's|^<p><a href=([0-9]+)/index.html#[0-9]+>([0-9.]+ [0-9:]+)</a>: *|\2 https://microblog.cr.yp.to/\1/index.html |; s/<[^>]*>//g' | cut -c1-240)
if [ -n "$hits" ]; then
  fail=1
  while IFS= read -r h; do summary "New microblog entry of Bernstein: $h"; done <<<"$hits"
  echo "Bernstein's microblog has new entries on nimble's topics (above). $act Then set known_micro in test/bernstein.sh to the time of the newest entry that you read." >&2
else
  summary "Bernstein's microblog: no new entry on nimble's topics since $known_micro (newest entry $newest)"
fi
exit $fail
