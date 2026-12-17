#!/usr/bin/env bash
# Host test: sets a Debian or Ubuntu host up the way a workstation does and checks the
# result, in a throwaway Docker container per system. It runs what the unit tests can't:
# apply and the full hardening as root, nimble-sudo-confirm through pam_exec (sudo confirmed
# through an SSH agent, the password as fallback, every form of sudo, another user's agent
# refused), the audit, and the commands that run under sudo.
#
#   test/host.sh [image…]      default: debian:12 ubuntu:24.04 (test/images.sh lists them all)
#   PLATFORM=linux/amd64 test/host.sh ubuntu:26.04     another CPU (emulated)
#
# Needs Docker and Go. Software keys stand in for the hardware keys: an Ed25519 key in
# OpenSSH's ssh-agent, and the post-quantum keys of a Mac in test/agent.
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
CGO_ENABLED=0 GOOS=linux GOARCH="$arch" go build -trimpath -ldflags "-s -w" -o "$work/nimble-sudo-confirm" ./cmd/nimble-sudo-confirm
CGO_ENABLED=0 GOOS=linux GOARCH="$arch" go build -trimpath -o "$work/agent" ./test/agent
ssh-keygen -q -t ed25519 -N "" -C host-test -f "$work/key"

# the snapshot a workstation would send for the host "devbox"
snap=$work/snap
mkdir -p "$snap"/{hosts,templates,toolchain,keys/yubikey,keys/pq,keys/mldsa44-ed25519}
cp -R pkg/skeleton/files/shell "$snap/shell"
cp pkg/skeleton/files/toolchain/pins.yaml "$snap/toolchain/"
cp "$work/key.pub" "$snap/keys/yubikey/test.pub"
printf 'address: devbox.example.com\nuser: debian\ntools: []\nservices:\n  - service: claude\n    repo: owner/app\n    state: enabled\n' >"$snap/hosts/devbox.yaml"
printf 'description: no tools\ntools: []\n' >"$snap/templates/plain.yaml"
printf 'format: 2\ndefaultTemplate: plain\ndomains:\n  main:\n    label: ssh\nlinks: []\n' >"$snap/nimble.yaml"
printf 'host: devbox\ncommit: test\ndate: 2026-01-01T00:00:00Z\n' >"$snap/.snapshot"
mkdir -p "$snap/.sent/hosts" && cp "$snap/hosts/devbox.yaml" "$snap/.sent/hosts/"

root() { docker exec "$name" sh -c "$1"; }
user() { docker exec "$name" su - debian -c "$1"; }
# pq: debian runs a command with test/agent, which holds the post-quantum keys of the Mac
pq() { user 'export SSH_AUTH_SOCK=~/.agent/sock; '"$1"; }
signs() { root 'grep -c "^sign ssh-mldsa87-p384$" /home/debian/.agent/log || true'; }
fail() { echo "FAIL ($image): $1" >&2; exit 1; }
ok() { echo "  ok  $1"; }

for image in "${images[@]}"; do
  name=nimble-host-test-$(printf '%s-%s' "$image" "$arch" | tr -c 'a-zA-Z0-9' '-')
  echo "=== $image ($platform)"
  # SYS_PTRACE: nimble-sudo-confirm reads the environment of sudo, a setuid process, which
  # needs this capability of root (a normal host's root has it, Docker leaves it out)
  test/pull.sh "$platform" "$image"
  docker run -d --rm --cap-add SYS_PTRACE --platform "$platform" --name "$name" "$image" sleep 3600 >/dev/null
  root 'export DEBIAN_FRONTEND=noninteractive; apt-get update -qq >/dev/null && apt-get install -y -qq --no-install-recommends sudo openssh-server openssh-client git ca-certificates >/dev/null 2>&1' || fail "apt"
  root 'id debian >/dev/null 2>&1 || useradd -m -s /bin/bash debian; echo "debian:host-test-password" | chpasswd; usermod -aG sudo debian; useradd -m -s /bin/bash other; usermod -aG sudo other; mkdir -p -m 755 /run/sshd; chmod 755 /run/sshd; ssh-keygen -A >/dev/null'
  root 'mkdir -p /home/debian/.local/bin /home/debian/.nimble'
  docker cp "$work/nimble" "$name":/home/debian/.local/bin/nimble
  docker cp "$work/nimble-sudo-confirm" "$name":/home/debian/.local/bin/nimble-sudo-confirm
  docker cp "$snap/." "$name":/home/debian/.nimble/
  docker cp "$work/key" "$name":/home/debian/key
  docker cp "$work/agent" "$name":/home/debian/agent
  # where the OpenSSH of the release makes ssh-mldsa44-ed25519 keys, a software key of the type
  # stands in for the YubiKey's one, and logs in
  has44=no
  root 'ssh -Q key | grep -qx ssh-mldsa44-ed25519' && has44=yes
  if [ $has44 = yes ]; then
    root 'ssh-keygen -q -t mldsa44-ed25519 -N "" -C host-test-44 -f /home/debian/key44 && mkdir -p /home/debian/.nimble/keys/yubikey-mldsa44-ed25519 &&
      cp /home/debian/key44.pub /home/debian/.nimble/keys/yubikey-mldsa44-ed25519/test.pub' || fail "ssh-keygen -t mldsa44-ed25519"
  fi
  root 'chown -R debian:debian /home/debian && chmod 600 /home/debian/key'
  # the post-quantum keys of the Mac: test/agent makes them and serves them as the forwarded
  # agent would
  docker exec -d -u debian "$name" /home/debian/agent -dir /home/debian/.agent
  for _ in $(seq 50); do root 'test -S /home/debian/.agent/sock' && break; sleep 0.1; done
  user 'cp ~/.agent/mldsa87-p384.pub ~/.nimble/keys/pq/mac-ssh.pub && cp ~/.agent/mldsa44-ed25519.pub ~/.nimble/keys/mldsa44-ed25519/mac-ssh.pub' || fail "test/agent"
  n='~/.local/bin/nimble'

  # 1. apply as the admin, then the full hardening as root — nothing is built on the host
  user "$n apply --as devbox" >"$work/apply.log" 2>&1 || { cat "$work/apply.log"; fail "apply"; }
  ok "apply"
  # without nimble-sudo-confirm next to nimble, harden stops before it changes sudo
  root 'mv /home/debian/.local/bin/nimble-sudo-confirm /root/; /home/debian/.local/bin/nimble harden --user debian --as devbox >/root/missing.log 2>&1; rc=$?
    mv /root/nimble-sudo-confirm /home/debian/.local/bin/
    [ $rc != 0 ] && grep -q "nimble-sudo-confirm is missing" /root/missing.log && ! grep -q nimble-sudo-confirm /etc/pam.d/sudo && [ ! -e /usr/local/lib/nimble ]' ||
    { root 'cat /root/missing.log'; fail "harden without nimble-sudo-confirm next to nimble"; }
  ok "harden stops without nimble-sudo-confirm"
  root '/home/debian/.local/bin/nimble harden --user debian --as devbox' >"$work/harden.log" 2>&1 || { cat "$work/harden.log"; fail "harden"; }
  grep -q "All good." "$work/harden.log" || { cat "$work/harden.log"; fail "the audit found problems"; }
  # nothing installed or built: pam_exec is part of Linux-PAM, nimble-sudo-confirm comes with nimble
  if grep -q "apt install\|build " "$work/harden.log"; then cat "$work/harden.log"; fail "harden installed or built something"; fi
  root 'test "$(stat -c %u:%a /usr/local/lib/nimble/nimble-sudo-confirm)" = 0:755 && cmp -s /usr/local/lib/nimble/nimble-sudo-confirm /home/debian/.local/bin/nimble-sudo-confirm' ||
    fail "nimble-sudo-confirm is not a root-owned copy of the program next to nimble"
  ok "harden: the audit passes, nothing installed or built"
  root 'test -f /etc/ssh/sshd_config.d/10-nimble.conf && grep -q "nimble keys" /home/debian/.ssh/authorized_keys && test -f /etc/security/authorized_keys/debian.keys' || fail "a hardening file is missing"
  # the line in every PAM file of sudo (sudo -i has its own on Debian and Ubuntu), before the password
  root 'for f in /etc/pam.d/sudo /etc/pam.d/sudo-i; do [ ! -e $f ] || grep -B100 "^@include common-auth" $f | grep -q "^auth sufficient pam_exec.so quiet quiet_log seteuid type=auth /usr/local/lib/nimble/nimble-sudo-confirm$" || exit 1; done' ||
    fail "a PAM file of sudo has no line for nimble-sudo-confirm before common-auth"
  root 'ls /usr/lib/*/security/libpam_rssh.so /lib/*/security/libpam_rssh.so 2>/dev/null' && fail "libpam_rssh.so is installed"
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
  # ssh-mldsa44-ed25519, else Ed25519; the sudo keys the highest standard of nimble-sudo-confirm,
  # which has every type: ML-DSA-87 + ECDSA P-384, whatever sshd takes
  ak=/home/debian/.ssh/authorized_keys
  types=$(root "sed -n '/nimble keys/,\$p' $ak" | awk '/^[a-z]/ { print $1 }' | sort -u | xargs)
  [ "$types" = $level ] || fail "authorized_keys has the types $types, want only $level"
  sudotypes=$(root "awk '/^[a-z]/ { print \$1 }' /etc/security/authorized_keys/debian.keys" | sort -u | xargs)
  [ "$sudotypes" = ssh-mldsa87-p384 ] || fail "the sudo keys have the types $sudotypes, want only ssh-mldsa87-p384"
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

  # 2. nimble-sudo-confirm: sudo through the agent (no password) in every form, the password
  # without it, nothing else (not sudo -n: it gives up before PAM is asked). sudo -i: Debian
  # and Ubuntu authenticate it with /etc/pam.d/sudo-i, not /etc/pam.d/sudo.
  for form in "sudo true" "sudo -u other true" "sudo -i true" "sudo -iu other true" "sudo -s true"; do
    before=$(signs)
    pq "sudo -k && $form </dev/null" || fail "$form with the ssh-mldsa87-p384 key in the agent"
    [ "$(signs)" = $((before + 1)) ] || fail "$form: the agent didn't sign once with ssh-mldsa87-p384"
  done
  ok "sudo, -u, -i, -iu and -s confirmed with ML-DSA-87 + ECDSA P-384 through the agent"
  # the same through sshd's agent forwarding, as from a workstation: the login with the key
  # file of the level sshd takes, the agent forwarded with -A
  loginkey=""
  [ $login = no ] || loginkey='~/key'
  [ $login44 = no ] || loginkey='~/key44'
  if [ -n "$loginkey" ]; then
    root '/usr/sbin/sshd -p 2222 -o PidFile=/tmp/sshd-fw.pid -E /tmp/sshd-fw.log' || fail "sshd on port 2222"
    before=$(signs)
    pq 'ssh -A -p 2222 -i '"$loginkey"' -o IdentitiesOnly=yes -o BatchMode=yes -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -o LogLevel=ERROR debian@127.0.0.1 "sudo -k && sudo true </dev/null && sudo -k && sudo -i true </dev/null"' ||
      { root 'cat /tmp/sshd-fw.log'; fail "sudo through a forwarded agent"; }
    root 'kill "$(cat /tmp/sshd-fw.pid)"'
    [ "$(signs)" = $((before + 2)) ] || fail "sudo through a forwarded agent: the agent didn't sign twice"
    ok "sudo and sudo -i confirmed through sshd's agent forwarding"
  else
    echo "  info no login key for $level: sudo through sshd's agent forwarding not tested"
  fi
  user 'eval "$(ssh-agent -s)" >/dev/null && ssh-add -q ~/key && sudo -k && sudo true </dev/null 2>/dev/null; rc=$?; ssh-agent -k >/dev/null; exit $rc' &&
    fail "sudo with an Ed25519 key, where the sudo keys are ssh-mldsa87-p384"
  ok "a key below the highest standard doesn't confirm sudo"
  user 'sudo -k; sudo true </dev/null 2>/dev/null' && fail "sudo without agent and password succeeded"
  user 'sudo -k; echo host-test-password | sudo -S -p "" true 2>/dev/null' || fail "sudo with the password"
  ok "sudo falls back to the password, and to nothing else"

  # 3. a second run changes nothing
  root '/home/debian/.local/bin/nimble harden --user debian --as devbox' >"$work/harden2.log" 2>&1 || { cat "$work/harden2.log"; fail "harden, second run"; }
  if grep -q "^==>" "$work/harden2.log"; then cat "$work/harden2.log"; fail "the second harden run changed something"; fi
  ok "harden is idempotent"

  # 4. what runs under sudo finds the admin's config (sudo resets HOME to /root)
  pq 'sudo ~/.local/bin/nimble service sync --as devbox' >"$work/sync.log" 2>&1 || { cat "$work/sync.log"; fail "service sync"; }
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

  # 7. login keys that nimble doesn't manage: a line outside its block and authorized_keys2.
  # Without a terminal, harden lists them, keeps them and the audit fails. loginKeysAllowed
  # keeps one on purpose; on a terminal, a yes removes the other one, with a backup.
  root 'ssh-keygen -q -t ed25519 -N "" -C extra-a -f /root/extra-a && ssh-keygen -q -t ed25519 -N "" -C extra-b -f /root/extra-b &&
    cat /root/extra-a.pub >>/home/debian/.ssh/authorized_keys && cp /root/extra-b.pub /home/debian/.ssh/authorized_keys2 &&
    chown debian:debian /home/debian/.ssh/authorized_keys2' || fail "the extra login keys"
  harden='/home/debian/.local/bin/nimble harden --user debian --as devbox'
  root "$harden" </dev/null >"$work/other.log" 2>&1 && { cat "$work/other.log"; fail "the audit passed with keys outside nimble's block"; }
  grep -q "2 login key(s) of debian that nimble doesn't manage" "$work/other.log" && grep -q "login keys.*2 key(s) of debian" "$work/other.log" ||
    { cat "$work/other.log"; fail "harden didn't list the keys outside its block"; }
  grep -q "AAAA" "$work/other.log" && { cat "$work/other.log"; fail "harden printed key data"; }
  root 'grep -q extra-a /home/debian/.ssh/authorized_keys && grep -q extra-b /home/debian/.ssh/authorized_keys2' || fail "harden removed keys without a terminal"
  fp=$(root 'ssh-keygen -lf /root/extra-a.pub' | awk '{ print $2 }')
  user "printf 'loginKeysAllowed:\n  - %s\n' '$fp' >>~/.nimble/hosts/devbox.yaml"
  { sleep 5; printf 'y\r'; sleep 10; } | docker exec -i "$name" script -qec "$harden" /dev/null >"$work/other.log" 2>&1 ||
    { cat "$work/other.log"; fail "harden on a terminal, with a yes"; }
  grep -q "All good." "$work/other.log" && grep -q "1 allowed by the host file" "$work/other.log" || { cat "$work/other.log"; fail "the audit after the removal"; }
  root 'grep -q extra-a /home/debian/.ssh/authorized_keys && grep -q "nimble keys" /home/debian/.ssh/authorized_keys && test ! -e /home/debian/.ssh/authorized_keys2 &&
    grep -q extra-b /var/backups/nimble/home_debian_.ssh_authorized_keys2.*' || fail "the allowed key, nimble's block, authorized_keys2 and its backup"
  pq 'sudo -k; sudo true </dev/null' || fail "sudo after the removal"
  ok "login keys outside nimble's block: listed, kept without a terminal, removed after a yes, loginKeysAllowed kept"

  # 8. what nimble-sudo-confirm refuses, last because it changes the hardening
  # a sudo key line with options (from="…" and the like): nimble-sudo-confirm can't keep them
  root 'cp -p /etc/security/authorized_keys/debian.keys /tmp/debian.keys && sed -i "s/^ssh-/from=\"127.0.0.1\" ssh-/" /etc/security/authorized_keys/debian.keys'
  pq 'sudo -k; sudo true </dev/null 2>/dev/null' && fail "sudo with a key line that has options"
  root 'cp -p /tmp/debian.keys /etc/security/authorized_keys/debian.keys'
  pq 'sudo -k; sudo true </dev/null' || fail "sudo after the key file is back"
  # another user, with the same sudo key and a sudo right, reaches debian's agent: refused
  # before the agent is asked, because the agent runs as debian
  root 'echo "other ALL=(ALL:ALL) ALL" >/etc/sudoers.d/90-host-test && chmod 440 /etc/sudoers.d/90-host-test &&
    cp -p /etc/security/authorized_keys/debian.keys /etc/security/authorized_keys/other.keys &&
    chmod 755 /home/debian /home/debian/.agent && chmod 666 /home/debian/.agent/sock'
  lists=$(root 'grep -c "^list$" /home/debian/.agent/log || true')
  docker exec "$name" su - other -c 'export SSH_AUTH_SOCK=/home/debian/.agent/sock; sudo -k; sudo true </dev/null 2>/dev/null' &&
    fail "other confirmed sudo with debian's agent"
  [ "$(root 'grep -c "^list$" /home/debian/.agent/log || true')" = "$lists" ] || fail "debian's agent was asked for other"
  ok "refused: a sudo key line with options, and another user's agent"

  docker stop "$name" >/dev/null
  name=""
done
echo "host test: all passed"
