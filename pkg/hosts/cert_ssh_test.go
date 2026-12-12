package hosts

import (
	"bytes"
	"fmt"
	"net"
	"os"
	"os/exec"
	"os/user"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/nimblescape/nimble/pkg/config"
	"github.com/nimblescape/nimble/pkg/keys"
)

// A real ssh logs in to a real sshd with a host certificate through the entry nimble writes:
// with the CA line it trusts the host, with another CA, a wrong principal or no CA line it
// refuses it. A plain known_hosts entry without the alias still works (the host key inside
// the certificate), as it does before the CA line reaches a machine.
func TestCertLogin(t *testing.T) {
	if os.Getenv("NIMBLE_TEST_SSHD") == "" {
		t.Skip("starts a local sshd: NIMBLE_TEST_SSHD=1")
	}
	sshd, err := exec.LookPath("sshd")
	if err != nil {
		t.Skip("no sshd")
	}
	dir, err := os.MkdirTemp("", "nc") // short: unix socket paths are limited
	if err != nil {
		t.Fatal(err)
	}
	defer os.RemoveAll(dir)
	p := func(name string) string { return filepath.Join(dir, name) }
	keygen := func(args ...string) {
		t.Helper()
		if out, err := exec.Command("ssh-keygen", args...).CombinedOutput(); err != nil {
			t.Fatalf("ssh-keygen %v: %v\n%s", args, err, out)
		}
	}
	for _, k := range []string{"ca", "other", "host", "user"} {
		keygen("-q", "-t", "ed25519", "-N", "", "-C", k, "-f", p(k))
	}
	keygen("-q", "-s", p("ca"), "-h", "-I", "grizzly", "-n", "grizzly.example.io", "-V", "-1d:+365d", p("host.pub"))
	ca := func(name string) keys.HostCA {
		b, _ := os.ReadFile(p(name + ".pub"))
		c, err := keys.ParseHostCA("@cert-authority *.example.io " + strings.TrimSpace(string(b)))
		if err != nil {
			t.Fatal(err)
		}
		return c
	}

	me, _ := user.Current()
	userPub, _ := os.ReadFile(p("user.pub"))
	os.WriteFile(p("authorized_keys"), userPub, 0o600)
	l, _ := net.Listen("tcp", "127.0.0.1:0")
	port := l.Addr().(*net.TCPAddr).Port
	l.Close()
	os.WriteFile(p("sshd_config"), []byte(fmt.Sprintf("Port %d\nListenAddress 127.0.0.1\nHostKey %s\nHostCertificate %s\n"+
		"AuthorizedKeysFile %s\nPidFile %s\nStrictModes no\nPasswordAuthentication no\nKbdInteractiveAuthentication no\n",
		port, p("host"), p("host-cert.pub"), p("authorized_keys"), p("sshd.pid"))), 0o600)
	var sshdLog bytes.Buffer
	d := exec.Command(sshd, "-D", "-e", "-f", p("sshd_config"))
	d.Stderr = &sshdLog
	if err := d.Start(); err != nil {
		t.Fatal(err)
	}
	defer d.Process.Kill()
	for i := 0; i < 50; i++ {
		if c, err := net.Dial("tcp", fmt.Sprintf("127.0.0.1:%d", port)); err == nil {
			c.Close()
			break
		}
		time.Sleep(100 * time.Millisecond)
	}

	login := func(name string, h config.Host, cas []keys.HostCA, extra string) error {
		known := p(name + ".known_hosts")
		if _, err := keys.WriteKnownHosts(known, cas); err != nil {
			t.Fatal(err)
		}
		cfg := p(name + ".ssh_config")
		body := strings.Replace(entry(h, "", []string{p("user")}, false, certLines(h, cas, known)), "\n\n",
			fmt.Sprintf("\n  Port %d\n  IdentitiesOnly yes\n  BatchMode yes\n  GlobalKnownHostsFile /dev/null\n%s\n", port, extra), 1)
		os.WriteFile(cfg, []byte(body), 0o600)
		out, err := exec.Command("ssh", "-F", cfg, h.Name, "true").CombinedOutput()
		if err != nil {
			return fmt.Errorf("%v: %s", err, out)
		}
		return nil
	}
	grizzly := config.Host{Name: "grizzly", Address: "127.0.0.1", User: me.Username, FQDN: "grizzly.example.io", Mode: "ssh"}
	if err := login("good", grizzly, []keys.HostCA{ca("ca")}, ""); err != nil {
		t.Fatalf("the CA's certificate: %v\n%s", err, sshdLog.String())
	}
	if err := login("other", grizzly, []keys.HostCA{ca("other")}, ""); err == nil || !strings.Contains(err.Error(), "Host key verification failed") {
		t.Errorf("another CA: %v", err)
	}
	wrong := grizzly
	wrong.FQDN = "swan.example.io" // the CA vouches for it, the certificate doesn't name it
	if err := login("principal", wrong, []keys.HostCA{ca("ca")}, ""); err == nil || !strings.Contains(err.Error(), "Host key verification failed") {
		t.Errorf("a certificate for another host: %v", err)
	}

	// before the CA line: no alias, the host key as known_hosts holds it
	hostPub, _ := os.ReadFile(p("host.pub"))
	plain := grizzly
	plain.FQDN = ""
	os.WriteFile(p("plain.known"), []byte(fmt.Sprintf("[127.0.0.1]:%d %s", port, hostPub)), 0o600)
	if err := login("plain", plain, nil, "  UserKnownHostsFile "+p("plain.known")+"\n  StrictHostKeyChecking yes\n"); err != nil {
		t.Errorf("the plain host key: %v", err)
	}
}
