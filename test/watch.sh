# Shared by the weekly watch scripts (test/openssh.sh, test/enclave.sh, test/yubikey.sh,
# test/bernstein.sh). They source it; it is not run on its own.
# shellcheck shell=bash

# get prints a URL.
get() { curl -fsSL --retry 3 --max-time 60 "$1"; }

# summary writes a state line to the log and to the step summary of the run.
summary() {
  echo "$1"
  [ -z "${GITHUB_STEP_SUMMARY:-}" ] || echo "- $1" >>"$GITHUB_STEP_SUMMARY"
}

# report writes a change with its recommended action to the log, to the step summary, and to
# the file NIMBLE_REPORT, which the workflow puts into the issue, and so into the mail.
report() {
  echo "$1" >&2
  [ -z "${GITHUB_STEP_SUMMARY:-}" ] || echo "- **$1**" >>"$GITHUB_STEP_SUMMARY"
  [ -z "${NIMBLE_REPORT:-}" ] || echo "- $1" >>"$NIMBLE_REPORT"
}
