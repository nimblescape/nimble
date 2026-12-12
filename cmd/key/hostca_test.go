package key

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/mldsa"
	"crypto/rand"
	"encoding/base64"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/nimblescape/nimble/pkg/keys"
	"github.com/nimblescape/nimble/seal"
	"gopkg.in/yaml.v3"
)

func compositeKey(t *testing.T) seal.CompositeKey {
	t.Helper()
	pq, err := mldsa.GenerateKey(mldsa.MLDSA87())
	if err != nil {
		t.Fatal(err)
	}
	ec, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	q, err := ec.PublicKey.Bytes()
	if err != nil {
		t.Fatal(err)
	}
	return seal.CompositeKey{MLDSA: pq.PublicKey().Bytes(), P384: q}
}

// The access list entry holds the two halves of each Mac's ssh-mldsa87-p384 key, in the form
// of access.yaml; the YubiKey backups only when asked.
func TestAccessBlock(t *testing.T) {
	mac, backup := compositeKey(t), compositeKey(t)
	pub := func(kind, name string, k seal.CompositeKey) keys.Public {
		return keys.Public{Kind: kind, Name: name, Type: seal.CompositeType, Key: base64.StdEncoding.EncodeToString(k.Blob())}
	}
	pq := []keys.Public{
		pub(keys.KindPQ, "mac-ssh", mac),
		pub(keys.KindYubiKeyPQ, "safe", backup),
		{Kind: keys.KindMLDSA44, Name: "mac-ssh", Type: seal.MLDSA44Ed25519Type, Key: "AAAA"},
	}
	type file struct {
		Users map[string]struct {
			LoginKeys []struct {
				MLDSA87 string `yaml:"mlDsa87"`
				P384    string `yaml:"p384"`
			} `yaml:"loginKeys"`
		} `yaml:"users"`
	}
	for _, yubikey := range []bool{false, true} {
		out, err := accessBlock("scalarion", pq, yubikey)
		if err != nil {
			t.Fatal(err)
		}
		var f file
		if err := yaml.Unmarshal([]byte("users:\n"+out), &f); err != nil {
			t.Fatalf("not YAML under users: %v\n%s", err, out)
		}
		got := f.Users["scalarion"].LoginKeys
		want := []seal.CompositeKey{mac}
		if yubikey {
			want = append(want, backup)
		}
		if len(got) != len(want) {
			t.Fatalf("yubikey %v: %d keys\n%s", yubikey, len(got), out)
		}
		for i, k := range want {
			ml, _ := base64.StdEncoding.DecodeString(got[i].MLDSA87)
			ec, _ := base64.StdEncoding.DecodeString(got[i].P384)
			if string(ml) != string(k.MLDSA) || string(ec) != string(k.P384) || len(ml) != 2592 || len(ec) != 97 {
				t.Errorf("key %d differs", i)
			}
		}
	}
	if _, err := accessBlock("scalarion", pq[1:], false); err == nil {
		t.Error("no Mac key, but no error")
	}
}

// nimble key hostca adds a CA line, refuses a line that is none, and removes it.
func TestHostCACommand(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("NIMBLE_HOME", filepath.Join(home, ".nimble"))
	run := func(args ...string) error {
		cmd := NewCmdKey()
		cmd.SetArgs(append([]string{"hostca"}, args...))
		cmd.SilenceUsage, cmd.SilenceErrors = true, true
		return cmd.Execute()
	}
	const line = "@cert-authority *.example.io ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIOMqqnkVzrm0SdG6UOoqKLsabgH5C9okWi0dh2l9GKJl CA"
	path := filepath.Join(home, ".nimble", "keys", "hostca", "lab.pub")
	if err := run("lab", line); err != nil {
		t.Fatal(err)
	}
	if b, _ := os.ReadFile(path); string(b) != line+"\n" {
		t.Errorf("file %q", b)
	}
	if err := run("lab", "ssh-ed25519 AAAA"); err == nil || !strings.Contains(err.Error(), "@cert-authority") {
		t.Errorf("a plain key: %v", err)
	}
	if err := run("lab"); err == nil {
		t.Error("no line, no error")
	}
	if err := run("lab", "--remove"); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(path); !os.IsNotExist(err) {
		t.Error("still there after --remove")
	}
}
