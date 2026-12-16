#!/usr/bin/env bash
# Host test: sets a Debian or Ubuntu host up the way a workstation does and checks the
# result, in a throwaway Docker container per system. It runs what the unit tests can't:
# apply and the full hardening as root, the pam_rssh module nimble ships (sudo confirmed
# through an SSH agent, the password as fallback), the audit, and the commands that run
# under sudo.
#
#   test/host.sh [image…]      default: debian:12 ubuntu:24.04 (test/images.sh lists them all)
#   PLATFORM=linux/amd64 test/host.sh ubuntu:26.04     another CPU (emulated)
#
# Needs Docker and Go. A software key stands in for the hardware key.
set -euo pipefail
cd "$(dirname "$0")/.."
images=("$@")
[ ${#images[@]} -gt 0 ] || images=(debian:12 ubuntu:24.04)
name=""
work=$(mktemp -d)
# KEEP=1 leaves the container of a failed run for a look inside (docker exec -it <name> bash)
trap '[ -n "${KEEP:-}" ] || [ -z "$name" ] || docker stop "$name" >/dev/null 2>&1 || true; rm -rf "$work"' EXIT

platform=${PLATFORM:-linux/$(docker version --format '{{.Server.Arch}}')}
arch=${platform#linux/}
CGO_ENABLED=0 GOOS=linux GOARCH="$arch" go build -trimpath -ldflags "-X main.version=host-test" -o "$work/nimble" .
ssh-keygen -q -t ed25519 -N "" -C host-test -f "$work/key"

# the snapshot a workstation would send for the host "devbox"
snap=$work/snap
mkdir -p "$snap"/{hosts,templates,toolchain,keys/yubikey,keys/pq,keys/mldsa44-ed25519}
cp -R pkg/skeleton/files/shell "$snap/shell"
cp pkg/skeleton/files/toolchain/pins.yaml "$snap/toolchain/"
cp "$work/key.pub" "$snap/keys/yubikey/test.pub"
cp seal/testdata/composite/openssh.pub "$snap/keys/pq/mac-ssh.pub" # post-quantum keys (their private halves are gone)
cp seal/testdata/mldsa44-ed25519/openssh.pub "$snap/keys/mldsa44-ed25519/mac-ssh.pub"
printf 'address: devbox.example.com\nuser: debian\ntools: []\nservices:\n  - service: claude\n    repo: owner/app\n    state: enabled\n' >"$snap/hosts/devbox.yaml"
printf 'description: no tools\ntools: []\n' >"$snap/templates/plain.yaml"
printf 'format: 2\ndefaultTemplate: plain\ndomains:\n  main:\n    label: ssh\nlinks: []\n' >"$snap/nimble.yaml"
printf 'host: devbox\ncommit: test\ndate: 2026-01-01T00:00:00Z\n' >"$snap/.snapshot"
mkdir -p "$snap/.sent/hosts" && cp "$snap/hosts/devbox.yaml" "$snap/.sent/hosts/"

root() { docker exec "$name" sh -c "$1"; }
user() { docker exec "$name" su - debian -c "$1"; }
fail() { echo "FAIL ($image): $1" >&2; exit 1; }
ok() { echo "  ok  $1"; }

for image in "${images[@]}"; do
  name=nimble-host-test-$(printf '%s-%s' "$image" "$arch" | tr -c 'a-zA-Z0-9' '-')
  echo "=== $image ($platform)"
  docker run -d --rm --platform "$platform" --name "$name" "$image" sleep 3600 >/dev/null
  root 'export DEBIAN_FRONTEND=noninteractive; apt-get update -qq >/dev/null && apt-get install -y -qq --no-install-recommends sudo openssh-server openssh-client git ca-certificates >/dev/null 2>&1' || fail "apt"
  root 'id debian >/dev/null 2>&1 || useradd -m -s /bin/bash debian; echo "debian:host-test-password" | chpasswd; usermod -aG sudo debian; useradd -m -s /bin/bash other; usermod -aG sudo other; mkdir -p -m 755 /run/sshd; chmod 755 /run/sshd; ssh-keygen -A >/dev/null'
  root 'mkdir -p /home/debian/.local/bin /home/debian/.nimble'
  docker cp "$work/nimble" "$name":/home/debian/.local/bin/nimble
  docker cp "$snap/." "$name":/home/debian/.nimble/
  docker cp "$work/key" "$name":/home/debian/key
  # where the OpenSSH of the release makes ssh-mldsa44-ed25519 keys, a software key of the type
  # stands in for the YubiKey's one, and logs in
  has44=no
  root 'ssh -Q key | grep -qx ssh-mldsa44-ed25519' && has44=yes
  if [ $has44 = yes ]; then
    root 'ssh-keygen -q -t mldsa44-ed25519 -N "" -C host-test-44 -f /home/debian/key44 && mkdir -p /home/debian/.nimble/keys/yubikey-mldsa44-ed25519 &&
      cp /home/debian/key44.pub /home/debian/.nimble/keys/yubikey-mldsa44-ed25519/test.pub' || fail "ssh-keygen -t mldsa44-ed25519"
  fi
  root 'chown -R debian:debian /home/debian && chmod 600 /home/debian/key'
  n='~/.local/bin/nimble'

  # 1. apply as the admin, then the full hardening as root — nothing is built on the host
  user "$n apply --as devbox" >"$work/apply.log" 2>&1 || { cat "$work/apply.log"; fail "apply"; }
  ok "apply"
  root '/home/debian/.local/bin/nimble harden --user debian --as devbox' >"$work/harden.log" 2>&1 || { cat "$work/harden.log"; fail "harden"; }
  grep -q "All good." "$work/harden.log" || { cat "$work/harden.log"; fail "the audit found problems"; }
  # nothing built; the only package harden may install is OpenSSL 3, on a release whose own is newer
  if grep "apt install\|build pam_rssh" "$work/harden.log" | grep -qv "apt install libssl3"; then cat "$work/harden.log"; fail "harden installed or built something"; fi
  root 'ldd /usr/lib/*/security/libpam_rssh.so | grep -q "not found"' && fail "pam_rssh doesn't load"
  ok "harden: the audit passes, nothing built, the module loads"
  root 'test -f /etc/ssh/sshd_config.d/10-nimble.conf && grep -q "^auth sufficient libpam_rssh.so" /etc/pam.d/sudo && ls /usr/lib/*/security/libpam_rssh.so >/dev/null && grep -q "nimble keys" /home/debian/.ssh/authorized_keys && test -f /etc/security/authorized_keys/debian.keys' || fail "a hardening file is missing"
  root 'test "$(cut -d" " -f1 /usr/local/share/pam_rssh.version)" = "'"$(cat pkg/harden/module/VERSION)"'"' || fail "pam_rssh marker"
  root 'id -nG other | grep -qvw sudo' || fail "other is still in group sudo"
  ok "sshd, PAM, keys, sudo group"
  # a host takes a post-quantum ssh key once its own OpenSSH knows the type: this line, in
  # the weekly Distros run too, shows when a supported release does
  accepts() { root 'sshd -T 2>/dev/null | grep -i "^pubkeyacceptedalgorithms " | cut -d" " -f2 | tr , "\n" | grep -qx '"$1"; }
  pq=no pq44=no
  accepts ssh-mldsa87-p384 && pq=yes
  accepts ssh-mldsa44-ed25519 && pq44=yes
  level=ssh-ed25519
  if [ $pq = yes ]; then level=ssh-mldsa87-p384; elif [ $pq44 = yes ]; then level=ssh-mldsa44-ed25519; fi
  info="$(root 'ssh -V 2>&1'), accepts ssh-mldsa87-p384: $pq, ssh-mldsa44-ed25519: $pq44"
  echo "  info $info"
  [ -z "${GITHUB_STEP_SUMMARY:-}" ] || echo "- \`$image\` $arch: $info" >>"$GITHUB_STEP_SUMMARY"
  # authorized_keys holds only the keys of the highest standard sshd takes: ML-DSA-87 + ECDSA
  # P-384 once its OpenSSH has ssh-mldsa87-p384, else ML-DSA-44 + Ed25519 once it has
  # ssh-mldsa44-ed25519, else Ed25519; pam_rssh (sudo) always the Ed25519 keys, because it
  # has no ML-DSA
  ak=/home/debian/.ssh/authorized_keys
  types=$(root "sed -n '/nimble keys/,\$p' $ak" | awk '/^[a-z]/ { print $1 }' | sort -u | xargs)
  [ "$types" = $level ] || fail "authorized_keys has the types $types, want only $level"
  root 'grep -q "^ssh-ed25519 " /etc/security/authorized_keys/debian.keys && ! grep -q mldsa /etc/security/authorized_keys/debian.keys' || fail "sudo keys: want the Ed25519 keys"
  root '/usr/sbin/sshd -p 2222 -o PidFile=/tmp/sshd-pq.pid -E /tmp/sshd-pq.log' || fail "sshd on port 2222"
  login() { user 'ssh -p 2222 -i '"$1"' -o IdentitiesOnly=yes -o BatchMode=yes -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -o LogLevel=ERROR debian@127.0.0.1 true 2>/dev/null'; }
  login=no login44=no
  login '~/key' && login=yes
  [ $has44 = no ] || ! login '~/key44' || login44=yes
  # the host keys: sshd offers only one type of them, although it has ECDSA and RSA keys too
  hostkeys=$(root 'ssh-keyscan -p 2222 127.0.0.1 2>/dev/null' | awk '!/^#/ { print $2 }' | sort -u | xargs)
  root 'kill "$(cat /tmp/sshd-pq.pid)"'
  case $level in
    ssh-mldsa87-p384)
      [ $login = no ] || fail "the Ed25519 key logs in where sshd takes ssh-mldsa87-p384"
      [ $login44 = no ] || fail "the ssh-mldsa44-ed25519 key logs in where sshd takes ssh-mldsa87-p384"
      case $hostkeys in ssh-mldsa87-p384 | ssh-mldsa44-ed25519 | ssh-ed25519) ;; *) fail "sshd offers the host keys $hostkeys, want one type" ;; esac
      ;;
    ssh-mldsa44-ed25519)
      [ $login = no ] || fail "the Ed25519 key logs in where sshd takes ssh-mldsa44-ed25519"
      [ $login44 = yes ] || { root 'cat /tmp/sshd-pq.log'; fail "login with the ssh-mldsa44-ed25519 key"; }
      [ "$hostkeys" = ssh-mldsa44-ed25519 ] || fail "sshd offers the host keys $hostkeys, want ssh-mldsa44-ed25519 only"
      ;;
    *)
      [ $login = yes ] || { root 'cat /tmp/sshd-pq.log'; fail "login with the Ed25519 key"; }
      [ "$hostkeys" = ssh-ed25519 ] || fail "sshd offers the host keys $hostkeys, want ssh-ed25519 only"
      ;;
  esac
  ok "only the highest standard sshd takes ($level): authorized_keys ($types), the login, the host key ($hostkeys)"

  # 2. the module: sudo through the agent (no password), the password without it, nothing else
  # (not sudo -n: it gives up before PAM is asked)
  user 'eval "$(ssh-agent -s)" >/dev/null && ssh-add -q ~/key && sudo -k && sudo true </dev/null; rc=$?; ssh-agent -k >/dev/null; exit $rc' || fail "sudo with the key in the agent"
  # sudo -i: Debian and Ubuntu authenticate it with /etc/pam.d/sudo-i, not /etc/pam.d/sudo
  user 'eval "$(ssh-agent -s)" >/dev/null && ssh-add -q ~/key && sudo -k && sudo -i true </dev/null; rc=$?; ssh-agent -k >/dev/null; exit $rc' || fail "sudo -i with the key in the agent"
  ok "sudo and sudo -i confirmed through the SSH agent (pam_rssh)"
  user 'sudo -k; sudo true </dev/null 2>/dev/null' && fail "sudo without agent and password succeeded"
  user 'sudo -k; echo host-test-password | sudo -S -p "" true 2>/dev/null' || fail "sudo with the password"
  ok "sudo falls back to the password, and to nothing else"

  # 3. a second run changes nothing
  root '/home/debian/.local/bin/nimble harden --user debian --as devbox' >"$work/harden2.log" 2>&1 || { cat "$work/harden2.log"; fail "harden, second run"; }
  if grep -q "^==>" "$work/harden2.log"; then cat "$work/harden2.log"; fail "the second harden run changed something"; fi
  ok "harden is idempotent"

  # 4. what runs under sudo finds the admin's config (sudo resets HOME to /root)
  user 'eval "$(ssh-agent -s)" >/dev/null && ssh-add -q ~/key && sudo ~/.local/bin/nimble service sync --as devbox; rc=$?; ssh-agent -k >/dev/null; exit $rc' >"$work/sync.log" 2>&1 || { cat "$work/sync.log"; fail "service sync"; }
  grep -q "owner/app is not installed here yet" "$work/sync.log" || { cat "$work/sync.log"; fail "service sync didn't read the host file"; }
  root 'test ! -e /root/.nimble' || fail "/root/.nimble was created"
  ok "service sync under sudo reads the admin's host file"

  # 5. doctor agrees (bash only: no zsh dotfiles expected)
  user "$n doctor" >"$work/doctor.log" 2>&1 || { cat "$work/doctor.log"; fail "doctor"; }
  ok "doctor"

  # 6. a host holds a snapshot: only its own host file changes there, and each change is
  # noted for the workstation (its next nimble update devbox reads it back)
  user "$n host create other" </dev/null >/dev/null 2>&1 && fail "host create on a snapshot host"
  user "$n host set other shell=zsh" </dev/null >/dev/null 2>&1 && fail "host set of another host"
  user "$n tool use go 1.0.0" </dev/null >/dev/null 2>&1 && fail "tool use (the shared pins) on a snapshot host"
  user 'test ! -e ~/.nimble/.changed && ! grep -q shell ~/.nimble/hosts/devbox.yaml' || fail "a refused change was written"
  user "$n host set devbox shell=bash" </dev/null >"$work/set.log" 2>&1 || { cat "$work/set.log"; fail "host set devbox on devbox"; }
  user 'grep -qx "shell: bash" ~/.nimble/hosts/devbox.yaml && grep -qx "hosts: devbox shell=bash" ~/.nimble/.changed && ! grep -q shell ~/.nimble/.sent/hosts/devbox.yaml' ||
    { cat "$work/set.log"; fail "the change wasn't made or noted"; }
  user "$n changes" >"$work/changes.log" 2>&1 || { cat "$work/changes.log"; fail "changes"; }
  grep -q "hosts: devbox shell=bash" "$work/changes.log" || { cat "$work/changes.log"; fail "changes doesn't show it"; }
  user "$n status" >"$work/status.log" 2>&1 || true # the service isn't installed: status exits 1
  grep -q "changed here" "$work/status.log" || { cat "$work/status.log"; fail "status doesn't mark it"; }
  ok "only the host's own file changes on the host, noted for the workstation"

  docker stop "$name" >/dev/null
  name=""
done
echo "host test: all passed"
