package harden

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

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
	if got != "kexalgorithms curve25519-sha256,curve25519-sha256@libssh.org,ecdh-sha2-nistp256,ecdh-sha2-nistp384,ecdh-sha2-nistp521,diffie-hellman-group-exchange-sha256,diffie-hellman-group16-sha512,diffie-hellman-group18-sha512,diffie-hellman-group14-sha256, want post-quantum hybrids only" {
		t.Fatal(got)
	}
	// what nimble's line leaves: on OpenSSH 9.x, and on 10.0 and newer
	for _, out := range []string{
		"kexalgorithms sntrup761x25519-sha512@openssh.com\n",
		"KexAlgorithms mlkem768x25519-sha256,sntrup761x25519-sha512,sntrup761x25519-sha512@openssh.com\n",
		"kexalgorithms mlkem768nistp256-sha256,mlkem768x25519-sha256\n",
		"port 22\n", // no line: nothing to report here
	} {
		if v := KexViolations(out); len(v) != 0 {
			t.Fatal(out, v)
		}
	}
}

func TestSSHDConf(t *testing.T) {
	// the line removes every classical key exchange OpenSSH has, by wildcard
	line := ""
	for _, l := range strings.Split(SSHDConf, "\n") {
		if strings.HasPrefix(l, "KexAlgorithms ") {
			line = strings.TrimPrefix(l, "KexAlgorithms ")
		}
	}
	if !strings.HasPrefix(line, "-") {
		t.Fatalf("KexAlgorithms must remove from sshd's defaults, got %q", line)
	}
	removes := func(name string) bool {
		for _, p := range strings.Split(line[1:], ",") {
			if ok, _ := filepath.Match(p, name); ok {
				return true
			}
		}
		return false
	}
	classical := []string{"curve25519-sha256", "curve25519-sha256@libssh.org", "diffie-hellman-group1-sha1", "diffie-hellman-group14-sha1",
		"diffie-hellman-group14-sha256", "diffie-hellman-group16-sha512", "diffie-hellman-group18-sha512", "diffie-hellman-group-exchange-sha1",
		"diffie-hellman-group-exchange-sha256", "ecdh-sha2-nistp256", "ecdh-sha2-nistp384", "ecdh-sha2-nistp521"}
	for _, a := range classical {
		if !removes(a) {
			t.Error("not removed:", a)
		}
		if PostQuantumKex(a) {
			t.Error("counted as post-quantum:", a)
		}
	}
	for _, a := range []string{"mlkem768x25519-sha256", "mlkem768nistp256-sha256", "sntrup761x25519-sha512", "sntrup761x25519-sha512@openssh.com"} {
		if removes(a) {
			t.Error("removed:", a)
		}
		if !PostQuantumKex(a) {
			t.Error("not counted as post-quantum:", a)
		}
	}
}

func TestSSHDKeys(t *testing.T) {
	// both key lines remove every classical type, by wildcard, and keep Ed25519 and the
	// post-quantum types
	want := "-" + strings.Join(ClassicalKeys, ",")
	for _, key := range []string{"HostKeyAlgorithms ", "PubkeyAcceptedAlgorithms "} {
		if !strings.Contains(SSHDConf, "\n"+key+want+"\n") {
			t.Errorf("SSHDConf has no line %q", key+want)
		}
	}
	// the defaults of OpenSSH 9.2 to 10.2
	for _, a := range []string{"ecdsa-sha2-nistp256", "ecdsa-sha2-nistp384", "ecdsa-sha2-nistp521", "ecdsa-sha2-nistp256-cert-v01@openssh.com",
		"sk-ecdsa-sha2-nistp256@openssh.com", "sk-ecdsa-sha2-nistp256-cert-v01@openssh.com", "rsa-sha2-512", "rsa-sha2-256",
		"rsa-sha2-512-cert-v01@openssh.com", "ssh-rsa", "ssh-rsa-cert-v01@openssh.com", "ssh-dss"} {
		if !ClassicalKey(a) {
			t.Error("not removed:", a)
		}
	}
	for _, a := range []string{"ssh-ed25519", "ssh-ed25519-cert-v01@openssh.com", "sk-ssh-ed25519@openssh.com", "sk-ssh-ed25519-cert-v01@openssh.com", "ssh-mldsa87-p384"} {
		if ClassicalKey(a) {
			t.Error("removed:", a)
		}
	}

	// sshd -T of Debian 12 without nimble's lines, and with them
	debian12 := "port 22\nhostkeyalgorithms ssh-ed25519-cert-v01@openssh.com,ecdsa-sha2-nistp256-cert-v01@openssh.com,ssh-ed25519,ecdsa-sha2-nistp256,rsa-sha2-512\npubkeyacceptedalgorithms ssh-ed25519,sk-ssh-ed25519@openssh.com,sk-ecdsa-sha2-nistp256@openssh.com,rsa-sha2-256\n"
	got := KeyViolations(debian12)
	if len(got) != 2 || got[0] != "hostkeyalgorithms ecdsa-sha2-nistp256-cert-v01@openssh.com,ecdsa-sha2-nistp256,rsa-sha2-512, want Ed25519 and post-quantum key types only" ||
		got[1] != "pubkeyacceptedalgorithms sk-ecdsa-sha2-nistp256@openssh.com,rsa-sha2-256, want Ed25519 and post-quantum key types only" {
		t.Errorf("Debian 12: %q", got)
	}
	if got := KeyViolations("hostkeyalgorithms ssh-ed25519,ssh-ed25519-cert-v01@openssh.com\npubkeyacceptedalgorithms ssh-ed25519,sk-ssh-ed25519@openssh.com,ssh-mldsa87-p384\n"); got != nil {
		t.Errorf("hardened: %q", got)
	}

	// an Ed25519 host key must be there before nimble limits the host keys to it
	files := map[string]string{"/etc/ssh/ssh_host_ecdsa_key.pub": "ecdsa-sha2-nistp256 AAAA root@h", "/etc/ssh/ssh_host_ed25519_key.pub": "ssh-ed25519 AAAA root@h"}
	read := func(f string) string { return files[f] }
	if !HasEd25519HostKey("hostkey /etc/ssh/ssh_host_ecdsa_key\nhostkey /etc/ssh/ssh_host_ed25519_key\n", read) {
		t.Error("the Ed25519 host key not found")
	}
	if HasEd25519HostKey("hostkey /etc/ssh/ssh_host_ecdsa_key\n", read) || HasEd25519HostKey("port 22\n", read) {
		t.Error("an Ed25519 host key found where there is none")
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

func TestPamLine(t *testing.T) {
	pam := "#%PAM-1.0\n# auth sufficient libpam_rssh.so off\n@include common-auth\nauth sufficient libpam_rssh.so x\n"
	if PamLine(pam, "libpam_rssh.so") != 3 {
		t.Error("a commented-out line must not count")
	}
	if PamLine(pam, "common-auth") != 2 || PamLine(pam, "pam_tid") != -1 {
		t.Error("PamLine")
	}
}
