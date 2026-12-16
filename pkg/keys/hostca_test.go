package keys

import (
	"encoding/base64"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/nimblescape/nimble/seal/sshkey"
)

func TestParseHostCA(t *testing.T) {
	const key = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIOMqqnkVzrm0SdG6UOoqKLsabgH5C9okWi0dh2l9GKJl"
	ca, err := ParseHostCA("@cert-authority *.Example.io,!test.example.io " + key + " nimbleSEC SSH CA")
	if err != nil {
		t.Fatal(err)
	}
	if ca.Line() != "@cert-authority *.example.io,!test.example.io "+key+" nimbleSEC SSH CA" {
		t.Errorf("line %q", ca.Line())
	}
	for host, want := range map[string]bool{
		"grizzly.example.io": true, "GRIZZLY.example.io": true, "a.b.example.io": true,
		"test.example.io": false, "example.io": false, "grizzly.example.com": false, "": false,
	} {
		if ca.Matches(host) != want {
			t.Errorf("Matches(%q) = %v", host, !want)
		}
	}
	for _, bad := range []string{
		key,                                    // no marker
		"@revoked *.example.io " + key,         // another marker
		"@cert-authority * " + key,             // any host
		"@cert-authority *.* " + key,           // any host
		"@cert-authority !a.example.io " + key, // only excludes
		"@cert-authority a/b " + key,           // not a host pattern
		"@cert-authority *.example.io ssh-rsa AAAAC3NzaC1lZDI1NTE5AAAAIOMqqnkVzrm0SdG6UOoqKLsabgH5C9okWi0dh2l9GKJl", // type differs from the blob
		"@cert-authority *.example.io ssh-ed25519 !!!",
	} {
		if _, err := ParseHostCA(bad); err == nil {
			t.Errorf("took %q", bad)
		}
	}
}

func TestWriteKnownHosts(t *testing.T) {
	path := filepath.Join(t.TempDir(), "cache", "known_hosts")
	ca, err := ParseHostCA("@cert-authority *.example.io ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIOMqqnkVzrm0SdG6UOoqKLsabgH5C9okWi0dh2l9GKJl CA")
	if err != nil {
		t.Fatal(err)
	}
	if changed, err := WriteKnownHosts(path, []HostCA{ca}); err != nil || !changed {
		t.Fatalf("write: %v %v", changed, err)
	}
	b, _ := os.ReadFile(path)
	if !strings.HasSuffix(string(b), "\n"+ca.Line()+"\n") {
		t.Errorf("file:\n%s", b)
	}
	if changed, _ := WriteKnownHosts(path, []HostCA{ca}); changed {
		t.Error("the same content counts as a change")
	}
	if changed, err := WriteKnownHosts(path, nil); err != nil || !changed {
		t.Fatalf("remove: %v %v", changed, err)
	}
	if _, err := os.Stat(path); !os.IsNotExist(err) {
		t.Error("the file stays without CAs")
	}
}

// keygen runs ssh-keygen in dir.
func keygen(t *testing.T, dir string, args ...string) {
	t.Helper()
	if out, err := exec.Command("ssh-keygen", args...).CombinedOutput(); err != nil {
		t.Fatalf("ssh-keygen %v: %v\n%s", args, err, out)
	}
}

// hostCA makes a CA and a host key in dir and returns the CA line for patterns.
func hostCA(t *testing.T, dir, name, patterns string) HostCA {
	t.Helper()
	keygen(t, dir, "-q", "-t", "ed25519", "-N", "", "-C", name, "-f", filepath.Join(dir, name))
	b, err := os.ReadFile(filepath.Join(dir, name+".pub"))
	if err != nil {
		t.Fatal(err)
	}
	ca, err := ParseHostCA("@cert-authority " + patterns + " " + strings.TrimSpace(string(b)))
	if err != nil {
		t.Fatal(err)
	}
	ca.Name = name
	return ca
}

// The certificates ssh-keygen signs: nimble reads them, checks the CA's signature, the
// principals and the time.
func TestHostCert(t *testing.T) {
	if _, err := exec.LookPath("ssh-keygen"); err != nil {
		t.Skip("no ssh-keygen")
	}
	dir := t.TempDir()
	ca := hostCA(t, dir, "ca", "*.example.io")
	other := hostCA(t, dir, "other", "*.example.io")
	keygen(t, dir, "-q", "-t", "ed25519", "-N", "", "-f", filepath.Join(dir, "host"))
	keygen(t, dir, "-q", "-s", filepath.Join(dir, "ca"), "-h", "-I", "grizzly", "-n", "grizzly.example.io,grizzly", "-V", "20260101:20280101", filepath.Join(dir, "host.pub"))

	b, _ := os.ReadFile(filepath.Join(dir, "host-cert.pub"))
	c, err := ParseHostCert(string(b))
	if err != nil {
		t.Fatal(err)
	}
	host, _ := os.ReadFile(filepath.Join(dir, "host.pub"))
	if Parse(string(host)).Key != base64.StdEncoding.EncodeToString(c.Key) {
		t.Error("the certified key is not the host key")
	}
	if c.CertType != 2 || c.KeyID != "grizzly" || strings.Join(c.Principals, ",") != "grizzly.example.io,grizzly" {
		t.Errorf("cert %+v", c)
	}
	if err := c.SignedBy(ca); err != nil {
		t.Errorf("signed by its CA: %v", err)
	}
	if err := c.SignedBy(other); err == nil {
		t.Error("signed by another CA")
	}
	tampered := c
	tampered.signed = append([]byte(nil), c.signed...)
	tampered.signed[len(tampered.signed)-1] ^= 1
	if err := tampered.SignedBy(ca); err == nil || !strings.Contains(err.Error(), "doesn't verify") {
		t.Errorf("a changed certificate: %v", err)
	}
	for at, want := range map[string]bool{"2025-12-31": false, "2027-06-01": true, "2028-01-02": false} {
		day, _ := time.ParseInLocation("2006-01-02", at, time.Local)
		if ok, end := c.Valid(day); ok != want || end.Format("2006-01-02") != "2028-01-01" {
			t.Errorf("Valid(%s) = %v, %v", at, ok, end)
		}
	}
	if _, err := ParseHostCert(string(host)); err == nil {
		t.Error("a plain key read as a certificate")
	}
}

// A principal list that ends in the middle of a length is refused, and the read stops.
func TestHostCertShortPrincipals(t *testing.T) {
	str := sshkey.AppendString
	b := str(nil, []byte(CertTypeEd25519))
	b = str(b, make([]byte, 32))          // nonce
	b = str(b, make([]byte, 32))          // key
	b = append(b, 0, 0, 0, 0, 0, 0, 0, 1) // serial
	b = append(b, 0, 0, 0, 2)             // host certificate
	b = str(b, []byte("grizzly"))         // key ID
	b = str(b, []byte{0, 0, 0})           // principals: 3 bytes, no whole length
	b = append(b, make([]byte, 16)...)    // valid after, valid before
	b = str(str(str(b, nil), nil), nil)   // critical options, extensions, reserved
	b = str(b, []byte("ca"))              // CA key
	b = str(b, []byte("sig"))             // signature
	done := make(chan error, 1)
	go func() {
		_, err := ParseHostCert(CertTypeEd25519 + " " + base64.StdEncoding.EncodeToString(b))
		done <- err
	}()
	select {
	case err := <-done:
		if err == nil || !strings.Contains(err.Error(), "principals") {
			t.Fatalf("short principals: %v", err)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("ParseHostCert does not stop on short principals")
	}
}
