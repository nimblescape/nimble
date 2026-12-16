package harden

import (
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/nimblescape/nimble/pkg/keys"
)

// The audit of the host certificate, with certificates that ssh-keygen signs: it passes only
// for a certificate of the Ed25519 host key, from a CA in keys/hostca, naming the fqdn, and
// valid for 30 more days.
func TestHostCertFinding(t *testing.T) {
	if _, err := exec.LookPath("ssh-keygen"); err != nil {
		t.Skip("no ssh-keygen")
	}
	dir := t.TempDir()
	keygen := func(args ...string) {
		t.Helper()
		if out, err := exec.Command("ssh-keygen", args...).CombinedOutput(); err != nil {
			t.Fatalf("ssh-keygen %v: %v\n%s", args, err, out)
		}
	}
	p := func(name string) string { return filepath.Join(dir, name) }
	for _, k := range []string{"ca", "other", "ssh_host_ed25519_key"} {
		keygen("-q", "-t", "ed25519", "-N", "", "-C", k, "-f", p(k))
	}
	keygen("-q", "-t", "ecdsa", "-N", "", "-f", p("ssh_host_ecdsa_key"))
	caLine := func(name string) keys.HostCA {
		b, _ := os.ReadFile(p(name + ".pub"))
		ca, err := keys.ParseHostCA("@cert-authority *.example.io " + strings.TrimSpace(string(b)))
		if err != nil {
			t.Fatal(err)
		}
		ca.Name = name
		return ca
	}
	cas := []keys.HostCA{caLine("ca")}
	// sign writes the certificate of the Ed25519 host key, as host-cert.pub in its own folder
	sign := func(name, ca, principals, validity string, extra ...string) string {
		folder := p("cert-" + name)
		os.Mkdir(folder, 0o700)
		pub, _ := os.ReadFile(p("ssh_host_ed25519_key.pub"))
		os.WriteFile(filepath.Join(folder, "key.pub"), pub, 0o644)
		keygen(append(append([]string{"-q", "-s", p(ca), "-I", "host", "-n", principals, "-V", validity}, extra...), filepath.Join(folder, "key.pub"))...)
		return filepath.Join(folder, "key-cert.pub")
	}
	now := time.Now()
	soon := now.Add(10 * 24 * time.Hour).Format("20060102150405")
	sshdT := func(certs ...string) string {
		out := "port 22\nhostkey " + p("ssh_host_ecdsa_key") + "\nhostkey " + p("ssh_host_ed25519_key") + "\n"
		for _, c := range certs {
			out += "hostcertificate " + c + "\n"
		}
		return out
	}
	good := sign("good", "ca", "grizzly.example.io", "-1d:+365d", "-h")
	for name, tc := range map[string]struct {
		sshdT, want string
		ok          bool
	}{
		"good":          {sshdT(good), "signed by keys/hostca/ca, valid until", true},
		"none":          {sshdT(), "sshd offers no host certificate", false},
		"other CA":      {sshdT(sign("other", "other", "grizzly.example.io", "-1d:+365d", "-h")), "no CA in keys/hostca", false},
		"principal":     {sshdT(sign("principal", "ca", "grizzly", "-1d:+365d", "-h")), "it names grizzly, not grizzly.example.io", false},
		"user cert":     {sshdT(sign("user", "ca", "grizzly.example.io", "-1d:+365d")), "a user certificate", false},
		"ends soon":     {sshdT(sign("soon", "ca", "grizzly.example.io", "-1d:"+soon, "-h")), "in less than 30 days", false},
		"expired":       {sshdT(sign("expired", "ca", "grizzly.example.io", "-10d:-1d", "-h")), "not valid now", false},
		"missing file":  {sshdT(p("nothing-cert.pub")), "no certificate of the Ed25519 host key", false},
		"second, valid": {sshdT(p("nothing-cert.pub"), good), "valid until", true},
	} {
		f := HostCertFinding(tc.sshdT, "grizzly.example.io", cas, now, os.ReadFile)
		if f.OK != tc.ok || f.Name != "host certificate" || !strings.Contains(f.Detail, tc.want) {
			t.Errorf("%s: %+v, want %v %q", name, f, tc.ok, tc.want)
		}
	}
}

func TestSSHDViolations(t *testing.T) {
	out := "port 22\npermitrootlogin without-password\npasswordauthentication yes\nkbdinteractiveauthentication no\npermitemptypasswords no\npubkeyauthentication yes\n"
	want := map[string]string{"permitrootlogin": "no", "passwordauthentication": "no", "kbdinteractiveauthentication": "no", "pubkeyauthentication": "yes"}
	got := strings.Join(SSHDViolations(out, want), "|")
	if got != "passwordauthentication yes, want no|permitrootlogin without-password, want no" {
		t.Fatal(got)
	}
	if v := SSHDViolations("permitrootlogin no\npasswordauthentication no\nkbdinteractiveauthentication no\npubkeyauthentication yes\n", want); len(v) != 0 {
		t.Fatal(v)
	}
}

func TestKexViolations(t *testing.T) {
	// sshd -T of Debian 12 (OpenSSH 9.2) without nimble's KexAlgorithms line
	debian12 := "port 22\nkexalgorithms sntrup761x25519-sha512@openssh.com,curve25519-sha256,curve25519-sha256@libssh.org,ecdh-sha2-nistp256,ecdh-sha2-nistp384,ecdh-sha2-nistp521,diffie-hellman-group-exchange-sha256,diffie-hellman-group16-sha512,diffie-hellman-group18-sha512,diffie-hellman-group14-sha256\n"
	got := strings.Join(KexViolations(debian12), "|")
	if got != "kexalgorithms curve25519-sha256,curve25519-sha256@libssh.org,ecdh-sha2-nistp256,ecdh-sha2-nistp384,ecdh-sha2-nistp521,diffie-hellman-group-exchange-sha256,diffie-hellman-group16-sha512,diffie-hellman-group18-sha512,diffie-hellman-group14-sha256, want only mlkem768x25519-sha256,sntrup761x25519-sha512,sntrup761x25519-sha512@openssh.com" {
		t.Fatal(got)
	}
	// a hybrid that is not in the list counts too: ML-KEM-768 + P-256
	if got := KexViolations("kexalgorithms mlkem768nistp256-sha256,mlkem768x25519-sha256\n"); len(got) != 1 || !strings.HasPrefix(got[0], "kexalgorithms mlkem768nistp256-sha256, want only ") {
		t.Fatal(got)
	}
	// what nimble's line leaves: on OpenSSH 9.x, and on 10.0 and newer
	for _, out := range []string{
		"kexalgorithms sntrup761x25519-sha512@openssh.com\n",
		"KexAlgorithms mlkem768x25519-sha256,sntrup761x25519-sha512,sntrup761x25519-sha512@openssh.com\n",
		"port 22\n", // no line: nothing to report here
	} {
		if v := KexViolations(out); len(v) != 0 {
			t.Fatal(out, v)
		}
	}
}

// knows is an OpenSSH that has the names of ssh -Q, by query.
func knows(lists map[string]string) func(query, name string) bool {
	return func(query, name string) bool { return slices.Contains(strings.Split(lists[query], ","), name) }
}

func TestSSHDConf(t *testing.T) {
	// ssh -Q of OpenSSH 9.6 (Ubuntu 24.04): every classical algorithm, sntrup761 under its old
	// name only, no ML-KEM, no ML-DSA; sshd has ECDSA, RSA and Ed25519 host keys
	openssh96 := knows(map[string]string{
		"kex":                      "diffie-hellman-group14-sha256,ecdh-sha2-nistp256,ecdh-sha2-nistp384,curve25519-sha256,sntrup761x25519-sha512@openssh.com",
		"HostKeyAlgorithms":        "ssh-ed25519,ssh-ed25519-cert-v01@openssh.com,sk-ssh-ed25519@openssh.com,ecdsa-sha2-nistp256,ecdsa-sha2-nistp384,rsa-sha2-512",
		"PubkeyAcceptedAlgorithms": "ssh-ed25519,ssh-ed25519-cert-v01@openssh.com,sk-ssh-ed25519@openssh.com,sk-ssh-ed25519-cert-v01@openssh.com,ecdsa-sha2-nistp256,sk-ecdsa-sha2-nistp256@openssh.com,rsa-sha2-512",
	})
	classicalHostKeys := func(typ string) bool { return typ != "ssh-mldsa87-p384" }
	got, err := SSHDConf(openssh96, classicalHostKeys)
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{
		"\nPermitRootLogin no\n", "\nPasswordAuthentication no\n", "\nKbdInteractiveAuthentication no\n",
		"\nKexAlgorithms sntrup761x25519-sha512@openssh.com\n",
		"\nHostKeyAlgorithms ssh-ed25519,ssh-ed25519-cert-v01@openssh.com\n",
		"\nPubkeyAcceptedAlgorithms ssh-ed25519,sk-ssh-ed25519@openssh.com,ssh-ed25519-cert-v01@openssh.com,sk-ssh-ed25519-cert-v01@openssh.com\n",
	} {
		if !strings.Contains(got, want) {
			t.Errorf("OpenSSH 9.6: no %q in\n%s", want, got)
		}
	}
	// ssh -Q of OpenSSH 10.6p2 (Debian testing, 2026-12-12): ML-KEM-768 + X25519 and
	// ML-KEM-768 + P-256, ML-DSA-44 + Ed25519 but no ML-DSA-87 + P-384; sshd has an
	// ML-DSA-44 + Ed25519 host key (ssh-keygen -A makes it)
	openssh106 := knows(map[string]string{
		"kex":                      "diffie-hellman-group14-sha256,ecdh-sha2-nistp256,ecdh-sha2-nistp384,curve25519-sha256,sntrup761x25519-sha512,sntrup761x25519-sha512@openssh.com,mlkem768x25519-sha256,mlkem768nistp256-sha256",
		"HostKeyAlgorithms":        "ssh-ed25519,ssh-ed25519-cert-v01@openssh.com,sk-ssh-ed25519@openssh.com,sk-ssh-ed25519-cert-v01@openssh.com,ssh-mldsa44-ed25519,ssh-mldsa44-ed25519-cert,ecdsa-sha2-nistp256,ecdsa-sha2-nistp384,rsa-sha2-512",
		"PubkeyAcceptedAlgorithms": "ssh-ed25519,ssh-ed25519-cert-v01@openssh.com,sk-ssh-ed25519@openssh.com,sk-ssh-ed25519-cert-v01@openssh.com,ssh-mldsa44-ed25519,ssh-mldsa44-ed25519-cert,ecdsa-sha2-nistp256,sk-ecdsa-sha2-nistp256@openssh.com,rsa-sha2-512",
	})
	got, err = SSHDConf(openssh106, classicalHostKeys)
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{
		"\nKexAlgorithms mlkem768x25519-sha256,sntrup761x25519-sha512,sntrup761x25519-sha512@openssh.com\n",
		"\nHostKeyAlgorithms ssh-mldsa44-ed25519,ssh-mldsa44-ed25519-cert\n",
		"\nPubkeyAcceptedAlgorithms ssh-mldsa44-ed25519,ssh-mldsa44-ed25519-cert\n",
	} {
		if !strings.Contains(got, want) {
			t.Errorf("OpenSSH 10.6p2: no %q in\n%s", want, got)
		}
	}
	// the same OpenSSH before ssh-keygen -A made the ML-DSA-44 + Ed25519 host key
	got, _ = SSHDConf(openssh106, func(typ string) bool { return typ == "ssh-ed25519" })
	if !strings.Contains(got, "\nHostKeyAlgorithms ssh-ed25519,ssh-ed25519-cert-v01@openssh.com\n") || !strings.Contains(got, "\nPubkeyAcceptedAlgorithms ssh-mldsa44-ed25519,ssh-mldsa44-ed25519-cert\n") {
		t.Errorf("OpenSSH 10.6p2, no ML-DSA-44 + Ed25519 host key:\n%s", got)
	}
	// an OpenSSH with ML-KEM and ML-DSA-87 + P-384: only the highest standard is left
	future := knows(map[string]string{
		"kex":                      "mlkem768x25519-sha256,sntrup761x25519-sha512,sntrup761x25519-sha512@openssh.com,curve25519-sha256",
		"HostKeyAlgorithms":        "ssh-mldsa87-p384,ssh-ed25519,ecdsa-sha2-nistp256",
		"PubkeyAcceptedAlgorithms": "ssh-mldsa87-p384,ssh-ed25519,sk-ssh-ed25519@openssh.com,ecdsa-sha2-nistp256",
	})
	got, err = SSHDConf(future, func(string) bool { return true })
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{
		"\nKexAlgorithms mlkem768x25519-sha256,sntrup761x25519-sha512,sntrup761x25519-sha512@openssh.com\n",
		"\nHostKeyAlgorithms ssh-mldsa87-p384\n",
		"\nPubkeyAcceptedAlgorithms ssh-mldsa87-p384\n",
	} {
		if !strings.Contains(got, want) {
			t.Errorf("future OpenSSH: no %q in\n%s", want, got)
		}
	}
	// the same OpenSSH without an ML-DSA host key yet: the host key stays Ed25519
	got, _ = SSHDConf(future, classicalHostKeys)
	if !strings.Contains(got, "\nHostKeyAlgorithms ssh-ed25519\n") || !strings.Contains(got, "\nPubkeyAcceptedAlgorithms ssh-mldsa87-p384\n") {
		t.Errorf("future OpenSSH, no ML-DSA host key:\n%s", got)
	}
	// no hybrid key exchange, or no host key of nimble's types: no file
	if _, err := SSHDConf(knows(map[string]string{"kex": "curve25519-sha256", "HostKeyAlgorithms": "ssh-ed25519", "PubkeyAcceptedAlgorithms": "ssh-ed25519"}), classicalHostKeys); err == nil {
		t.Error("no hybrid key exchange, and no error")
	}
	if _, err := SSHDConf(openssh96, func(string) bool { return false }); err == nil {
		t.Error("no host key, and no error")
	}
}

func TestLoginKeys(t *testing.T) {
	lines := []string{
		"ssh-ed25519 AAAA mac-ssh",
		"sk-ssh-ed25519@openssh.com AAAB yubikey-safe",
		"sk-ecdsa-sha2-nistp256@openssh.com AAAC mac-old",
		"ssh-mldsa87-p384 AAAD mac-ssh-pq",
		"ssh-mldsa44-ed25519 AAAE mac-ssh-mldsa44",
		"ssh-mldsa44-ed25519 AAAF yubikey-safe",
	}
	classical := knows(map[string]string{"PubkeyAcceptedAlgorithms": "ssh-ed25519,sk-ssh-ed25519@openssh.com,sk-ecdsa-sha2-nistp256@openssh.com"})
	got, err := LoginKeys(lines, classical)
	if err != nil || strings.Join(got, "|") != "ssh-ed25519 AAAA mac-ssh|sk-ssh-ed25519@openssh.com AAAB yubikey-safe" {
		t.Errorf("OpenSSH without ML-DSA: %q %v", got, err)
	}
	pq := knows(map[string]string{"PubkeyAcceptedAlgorithms": "ssh-mldsa87-p384,ssh-ed25519,sk-ssh-ed25519@openssh.com"})
	got, err = LoginKeys(lines, pq)
	if err != nil || strings.Join(got, "|") != "ssh-mldsa87-p384 AAAD mac-ssh-pq" {
		t.Errorf("OpenSSH with ML-DSA-87 + P-384: %q %v", got, err)
	}
	// OpenSSH 10.6: ML-DSA-44 + Ed25519, the level below
	openssh106 := knows(map[string]string{"PubkeyAcceptedAlgorithms": "ssh-ed25519,sk-ssh-ed25519@openssh.com,ssh-mldsa44-ed25519,ssh-mldsa44-ed25519-cert"})
	got, err = LoginKeys(lines, openssh106)
	if err != nil || strings.Join(got, "|") != "ssh-mldsa44-ed25519 AAAE mac-ssh-mldsa44|ssh-mldsa44-ed25519 AAAF yubikey-safe" {
		t.Errorf("OpenSSH with ML-DSA-44 + Ed25519: %q %v", got, err)
	}
	// a host that takes ML-DSA-87 + P-384 or ML-DSA-44 + Ed25519, and a domain without such a
	// key: no weaker key instead
	if _, err := LoginKeys(lines[:3], pq); err == nil {
		t.Error("no key of the highest standard, and no error")
	}
	if _, err := LoginKeys(lines[:4], openssh106); err == nil {
		t.Error("no ML-DSA-44 + Ed25519 key, and no error")
	}
	if got := OfTypes(lines, Ed25519); len(got) != 2 {
		t.Errorf("sudo keys %q", got)
	}
}

func TestSSHDKeys(t *testing.T) {
	// sshd -T of Debian 12 without nimble's lines, and with them
	debian12 := "port 22\nhostkeyalgorithms ssh-ed25519-cert-v01@openssh.com,ecdsa-sha2-nistp256-cert-v01@openssh.com,ssh-ed25519,ecdsa-sha2-nistp256,rsa-sha2-512\npubkeyacceptedalgorithms ssh-ed25519,sk-ssh-ed25519@openssh.com,sk-ecdsa-sha2-nistp256@openssh.com,rsa-sha2-256\n"
	got := KeyViolations(debian12)
	if len(got) != 2 || got[0] != "hostkeyalgorithms ecdsa-sha2-nistp256-cert-v01@openssh.com,ecdsa-sha2-nistp256,rsa-sha2-512, want only ssh-ed25519,ssh-ed25519-cert-v01@openssh.com" ||
		got[1] != "pubkeyacceptedalgorithms sk-ecdsa-sha2-nistp256@openssh.com,rsa-sha2-256, want only ssh-ed25519,sk-ssh-ed25519@openssh.com,ssh-ed25519-cert-v01@openssh.com,sk-ssh-ed25519-cert-v01@openssh.com" {
		t.Errorf("Debian 12: %q", got)
	}
	for _, out := range []string{
		"hostkeyalgorithms ssh-ed25519,ssh-ed25519-cert-v01@openssh.com\npubkeyacceptedalgorithms ssh-ed25519,sk-ssh-ed25519@openssh.com\n",
		"hostkeyalgorithms ssh-mldsa87-p384\npubkeyacceptedalgorithms ssh-mldsa87-p384\n",
	} {
		if got := KeyViolations(out); got != nil {
			t.Errorf("hardened %q: %q", out, got)
		}
	}
	// Ed25519 next to ML-DSA-87 + P-384: only the highest standard counts
	if got := KeyViolations("pubkeyacceptedalgorithms ssh-mldsa87-p384,ssh-ed25519\n"); len(got) != 1 || got[0] != "pubkeyacceptedalgorithms ssh-ed25519, want only ssh-mldsa87-p384" {
		t.Errorf("Ed25519 next to ML-DSA: %q", got)
	}
	// OpenSSH 10.6p2 hardened, and with Ed25519 left next to ML-DSA-44 + Ed25519
	if got := KeyViolations("hostkeyalgorithms ssh-mldsa44-ed25519,ssh-mldsa44-ed25519-cert\npubkeyacceptedalgorithms ssh-mldsa44-ed25519,ssh-mldsa44-ed25519-cert\n"); got != nil {
		t.Errorf("hardened OpenSSH 10.6p2: %q", got)
	}
	if got := KeyViolations("hostkeyalgorithms ssh-ed25519,ssh-mldsa44-ed25519\n"); len(got) != 1 || got[0] != "hostkeyalgorithms ssh-ed25519, want only ssh-mldsa44-ed25519,ssh-mldsa44-ed25519-cert" {
		t.Errorf("Ed25519 next to ML-DSA-44 + Ed25519: %q", got)
	}
	// a post-quantum type alone, with no ECC, is not in any level
	if got := KeyViolations("pubkeyacceptedalgorithms ssh-ed25519,ssh-mldsa87\n"); len(got) != 1 || !strings.HasPrefix(got[0], "pubkeyacceptedalgorithms ssh-mldsa87, want only ") {
		t.Errorf("ML-DSA alone: %q", got)
	}

	// the host keys sshd has, by type
	files := map[string]string{"/etc/ssh/ssh_host_ecdsa_key.pub": "ecdsa-sha2-nistp256 AAAA root@h", "/etc/ssh/ssh_host_ed25519_key.pub": "ssh-ed25519 AAAA root@h"}
	read := func(f string) string { return files[f] }
	if !HasHostKey("hostkey /etc/ssh/ssh_host_ecdsa_key\nhostkey /etc/ssh/ssh_host_ed25519_key\n", "ssh-ed25519", read) {
		t.Error("the Ed25519 host key not found")
	}
	if HasHostKey("hostkey /etc/ssh/ssh_host_ecdsa_key\n", "ssh-ed25519", read) || HasHostKey("port 22\n", "ssh-ed25519", read) || HasHostKey("hostkey /etc/ssh/ssh_host_ed25519_key\n", "ssh-mldsa87-p384", read) {
		t.Error("a host key found where there is none")
	}
}

func TestAccounts(t *testing.T) {
	if got := UIDZero("root:x:0:0::/root:/bin/bash\ntoor:x:0:0::/root:/bin/sh\ndebian:x:1000:1000::/home/debian:/bin/bash\n"); strings.Join(got, ",") != "toor" {
		t.Fatal(got)
	}
	if got := EmptyPasswords("root:!:19000::::::\ndebian:$y$j9T$abc:19000::::::\nguest::19000::::::\ndaemon:*:19000::::::\n"); strings.Join(got, ",") != "guest" {
		t.Fatal(got)
	}
}

func TestSudoAndPAM(t *testing.T) {
	if !SudoAllowed("User bob may run the following commands on h:\n    (ALL : ALL) ALL") || SudoAllowed("User bob is not allowed to run sudo on h.") {
		t.Fatal("sudo -l parsing")
	}
	if PermitAll("auth [success=1 default=ignore] pam_unix.so nullok\nauth requisite pam_deny.so\nauth required pam_permit.so") != "" {
		t.Fatal("Debian's common-auth flagged")
	}
	if PermitAll("auth sufficient pam_permit.so") == "" {
		t.Fatal("pam_permit sufficient not flagged")
	}
}

func TestNopasswdRule(t *testing.T) {
	for line, want := range map[string]bool{
		"debian ALL=(ALL) NOPASSWD:ALL":          true,
		"%sudo   ALL=(ALL:ALL) NOPASSWD: ALL":    true,
		"# debian ALL=(ALL) NOPASSWD:ALL":        false,
		"%sudo   ALL=(ALL:ALL) ALL":              false,
		"Defaults env_keep += \"SSH_AUTH_SOCK\"": false,
	} {
		if NopasswdRule(line) != want {
			t.Errorf("%q: want %v", line, want)
		}
	}
}

func TestDisableNopasswd(t *testing.T) {
	dir := t.TempDir()
	file := filepath.Join(dir, "90-cloud-init-users")
	orig := "# Created by cloud-init\ndebian ALL=(ALL) NOPASSWD:ALL\n"
	os.WriteFile(file, []byte(orig), 0o440)
	yes := func(string) bool { return true }
	ok := func() error { return nil }

	if err := disableNopasswd([]string{file}, filepath.Join(dir, "bak"), func(string) bool { return false }, ok, nil); err != nil {
		t.Fatal(err)
	}
	if b, _ := os.ReadFile(file); string(b) != orig {
		t.Fatal("changed although declined")
	}
	if err := disableNopasswd([]string{file}, filepath.Join(dir, "bak"), yes, func() error { return errors.New("bad") }, nil); err == nil {
		t.Fatal("invalid sudoers accepted")
	}
	if b, _ := os.ReadFile(file); string(b) != orig {
		t.Fatal("not restored after failed validation")
	}
	if err := disableNopasswd([]string{file}, filepath.Join(dir, "bak"), yes, ok, []string{"debian"}); err != nil {
		t.Fatal(err)
	}
	if b, _ := os.ReadFile(file); string(b) != orig {
		t.Fatal("changed a rule of an allowed account")
	}
	if err := disableNopasswd([]string{file}, filepath.Join(dir, "bak"), yes, ok, nil); err != nil {
		t.Fatal(err)
	}
	b, _ := os.ReadFile(file)
	if !strings.Contains(string(b), "# disabled by nimble harden (skipped authentication): debian ALL=(ALL) NOPASSWD:ALL") || NopasswdRule(strings.Split(string(b), "\n")[1]) {
		t.Fatalf("not disabled:\n%s", b)
	}
	if bak, _ := os.ReadFile(filepath.Join(dir, "bak", strings.ReplaceAll(strings.TrimPrefix(file, "/"), "/", "_"))); string(bak) != orig {
		t.Fatal("no backup")
	}
}

// Debian 13's /etc/pam.d/sudo-i (sudo 1.9.16p2), the PAM file of sudo -i.
const debianSudoI = "#%PAM-1.0\n\n# Set up user limits from /etc/security/limits.conf.\nsession    required   pam_limits.so\n\n@include common-auth\n@include common-account\n@include common-session"

func TestWithSudoConfirm(t *testing.T) {
	out, changed, err := WithSudoConfirm(debianSudoI)
	if err != nil || !changed {
		t.Fatalf("sudo-i: changed %v, err %v", changed, err)
	}
	if PamLine(out, SudoConfirmLine) != 5 || PamLine(out, "@include common-auth") != 6 {
		t.Fatalf("the confirmation must come right before common-auth:\n%s", out)
	}
	if p := SudoConfirmProblem(out); p != "" {
		t.Errorf("the result has a problem: %s", p)
	}
	if again, changed, _ := WithSudoConfirm(out); changed || again != out {
		t.Error("a file with the line must stay as it is")
	}
	if _, _, err := WithSudoConfirm("#%PAM-1.0\nauth required pam_unix.so"); err == nil {
		t.Error("a file without @include common-auth must fail")
	}
	if SudoConfirmProblem(debianSudoI) == "" {
		t.Error("sudo-i without the confirmation must be a problem")
	}
	if SudoConfirmProblem("@include common-auth\n"+SudoConfirmLine) == "" {
		t.Error("the confirmation after common-auth must be a problem")
	}
}

// A host that nimble set up with pam_rssh: its line goes, the confirmation comes in its place.
func TestWithSudoConfirmReplacesPamRssh(t *testing.T) {
	old := "#%PAM-1.0\n\nsession    required   pam_limits.so\n\n# auth sufficient libpam_rssh.so off\n" +
		"auth sufficient libpam_rssh.so auth_key_file=/etc/security/authorized_keys/${user}.keys\n@include common-auth\n@include common-account"
	if SudoConfirmProblem(old) == "" {
		t.Fatal("a file with pam_rssh only must be a problem")
	}
	out, changed, err := WithSudoConfirm(old)
	if err != nil || !changed {
		t.Fatalf("changed %v, err %v", changed, err)
	}
	if PamLine(out, "libpam_rssh.so") >= 0 || !strings.Contains(out, "# auth sufficient libpam_rssh.so off") {
		t.Fatalf("the active pam_rssh line must go, the comment stays:\n%s", out)
	}
	if p := SudoConfirmProblem(out); p != "" {
		t.Errorf("the result has a problem: %s\n%s", p, out)
	}
}

func TestSudoKeys(t *testing.T) {
	pq := "ssh-mldsa87-p384 AAAApq mac"
	mldsa44 := "ssh-mldsa44-ed25519 AAAAm44 mac"
	daily := "ssh-ed25519 AAAAdaily mac"
	yubikey := "sk-ssh-ed25519@openssh.com AAAAyk backup"
	if got := SudoKeys([]string{daily, yubikey, pq, mldsa44}); !slices.Equal(got, []string{pq}) {
		t.Errorf("with an ML-DSA-87 + P-384 key: %q", got)
	}
	if got := SudoKeys([]string{daily, mldsa44}); !slices.Equal(got, []string{mldsa44}) {
		t.Errorf("with an ML-DSA-44 + Ed25519 key: %q", got)
	}
	if got := SudoKeys([]string{daily, yubikey, "ecdsa-sha2-nistp256 AAAAp256"}); !slices.Equal(got, []string{daily, yubikey}) {
		t.Errorf("Ed25519 only: %q", got)
	}
}

func TestPamLine(t *testing.T) {
	pam := "#%PAM-1.0\n# auth sufficient libpam_rssh.so off\n@include common-auth\nauth sufficient libpam_rssh.so x\n"
	if PamLine(pam, "libpam_rssh.so") != 3 {
		t.Error("a commented-out line must not count")
	}
	if PamLine(pam, "common-auth") != 2 || PamLine(pam, "pam_tid") != -1 {
		t.Error("PamLine")
	}
}
