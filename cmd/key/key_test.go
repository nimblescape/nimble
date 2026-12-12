package key

import (
	"strings"
	"testing"

	"github.com/nimblescape/nimble/pkg/keys"
)

// renew and retire are subcommands of enclave and yubikey; a domain or a YubiKey name
// still goes to enclave or yubikey itself; the earlier flags still parse, hidden.
func TestKeySubcommands(t *testing.T) {
	root := NewCmdKey()
	for _, tc := range []struct {
		args []string
		want string // the command path below nimble key
		rest string // the arguments it gets
	}{
		{[]string{"enclave"}, "enclave", ""},
		{[]string{"enclave", "lab"}, "enclave", "lab"},
		{[]string{"enclave", "renew"}, "enclave renew", ""},
		{[]string{"enclave", "renew", "lab"}, "enclave renew", "lab"},
		{[]string{"enclave", "retire", "lab"}, "enclave retire", "lab"},
		{[]string{"yubikey", "safe-home"}, "yubikey", "safe-home"},
		{[]string{"yubikey", "renew", "safe-home"}, "yubikey renew", "safe-home"},
		{[]string{"yubikey", "retire", "safe-home"}, "yubikey retire", "safe-home"},
	} {
		c, rest, err := root.Find(tc.args)
		if err != nil {
			t.Errorf("%v: %v", tc.args, err)
			continue
		}
		path := strings.TrimPrefix(c.CommandPath(), root.CommandPath()+" ")
		if path != tc.want || strings.Join(rest, " ") != tc.rest {
			t.Errorf("%v → %q %v, want %q [%s]", tc.args, path, rest, tc.want, tc.rest)
		}
		if err := c.ValidateArgs(rest); err != nil {
			t.Errorf("%v: %v", tc.args, err)
		}
	}
	for _, sub := range []string{"enclave", "yubikey"} {
		c, _, _ := root.Find([]string{sub})
		for _, flag := range []string{"renew", "drop-old"} {
			f := c.Flags().Lookup(flag)
			if f == nil || !f.Hidden || f.Deprecated == "" {
				t.Errorf("%s --%s: still taken, hidden and deprecated: %+v", sub, flag, f)
			}
		}
		if err := c.ParseFlags([]string{"--drop-old"}); err != nil {
			t.Errorf("%s --drop-old: %v", sub, err)
		}
		r, _, _ := root.Find([]string{sub, "renew"})
		if r.Flags().Lookup("handover") == nil {
			t.Errorf("%s renew has no --handover", sub)
		}
	}
}

// A Mac's name removes its daily key and its post-quantum keys; pq/<name> and
// mldsa44-ed25519/<name> only their own key. The same for a YubiKey. The last key a domain
// trusts stays; a post-quantum key never counts as one.
func TestRemoveTargets(t *testing.T) {
	repo := []keys.Public{
		{Kind: "enclave", Name: "mac-ssh", Label: "ssh"},
		{Kind: keys.KindPQ, Name: "mac-ssh", Label: "ssh"},
		{Kind: keys.KindMLDSA44, Name: "mac-ssh", Label: "ssh"},
		{Kind: "yubikey", Name: "safe"},
		{Kind: keys.KindYubiKeyPQ, Name: "safe"},
		{Kind: keys.KindYubiKeyMLDSA44, Name: "safe"},
	}
	names := func(ks []keys.Public) string {
		var out []string
		for _, k := range ks {
			out = append(out, k.Kind+"/"+k.Name)
		}
		return strings.Join(out, " ")
	}
	for _, c := range []struct{ name, want string }{
		{"mac-ssh", "enclave/mac-ssh pq/mac-ssh mldsa44-ed25519/mac-ssh"},
		{"pq/mac-ssh", "pq/mac-ssh"},
		{"mldsa44-ed25519/mac-ssh", "mldsa44-ed25519/mac-ssh"},
		{"safe", "yubikey/safe yubikey-pq/safe yubikey-mldsa44-ed25519/safe"},
		{"yubikey-pq/safe", "yubikey-pq/safe"},
		{"yubikey-mldsa44-ed25519/safe", "yubikey-mldsa44-ed25519/safe"},
		{"other", ""},
	} {
		if got := names(removeTargets(repo, c.name)); got != c.want {
			t.Errorf("%s: %q, want %q", c.name, got, c.want)
		}
	}
	for _, k := range repo {
		if q := qualified(k.Kind); q != (k.Kind != "enclave" && k.Kind != "yubikey") {
			t.Errorf("qualified(%s) = %v", k.Kind, q)
		}
	}
	if r := yubikeyRecord(repo[4]); !strings.HasSuffix(r, "/keys/yubikey-pq/safe.yubikey") {
		t.Errorf("record of yubikey-pq/safe: %s", r)
	}
	if r := yubikeyRecord(repo[5]); !strings.HasSuffix(r, "/keys/yubikey-mldsa44-ed25519/safe.yubikey") {
		t.Errorf("record of yubikey-mldsa44-ed25519/safe: %s", r)
	}
	if r := yubikeyRecord(repo[3]) + yubikeyRecord(repo[2]); r != "" {
		t.Errorf("records of yubikey/safe and mldsa44-ed25519/mac-ssh: %q", r)
	}
	trusted := []keys.Public{repo[0], repo[3]}
	if lastKey(trusted, removeTargets(repo, "mac-ssh")) || lastKey(trusted, removeTargets(repo, "pq/mac-ssh")) {
		t.Error("the backup is still trusted")
	}
	if !lastKey([]keys.Public{repo[0]}, removeTargets(repo, "mac-ssh")) {
		t.Error("the last daily key went")
	}
	for _, n := range []string{"pq/mac-ssh", "mldsa44-ed25519/mac-ssh"} {
		if lastKey([]keys.Public{repo[0]}, removeTargets(repo, n)) {
			t.Errorf("removing %s leaves the daily key", n)
		}
	}
}
