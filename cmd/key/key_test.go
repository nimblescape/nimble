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

// A Mac's name removes its daily key and its post-quantum key; pq/<name> only the latter.
// The last key a domain trusts stays; a post-quantum key never counts as one.
func TestRemoveTargets(t *testing.T) {
	repo := []keys.Public{
		{Kind: "enclave", Name: "mac-ssh", Label: "ssh"},
		{Kind: keys.KindPQ, Name: "mac-ssh", Label: "ssh"},
		{Kind: "yubikey", Name: "safe"},
		{Kind: keys.KindYubiKeyPQ, Name: "safe"},
	}
	names := func(ks []keys.Public) (out []string) {
		for _, k := range ks {
			out = append(out, k.Kind+"/"+k.Name)
		}
		return out
	}
	if got := names(removeTargets(repo, "mac-ssh")); len(got) != 2 || got[0] != "enclave/mac-ssh" || got[1] != "pq/mac-ssh" {
		t.Errorf("mac-ssh: %v", got)
	}
	if got := names(removeTargets(repo, "pq/mac-ssh")); len(got) != 1 || got[0] != "pq/mac-ssh" {
		t.Errorf("pq/mac-ssh: %v", got)
	}
	if got := names(removeTargets(repo, "safe")); len(got) != 2 || got[0] != "yubikey/safe" || got[1] != "yubikey-pq/safe" {
		t.Errorf("safe: %v, want the YubiKey's Ed25519 and post-quantum keys", got)
	}
	if got := names(removeTargets(repo, "yubikey-pq/safe")); len(got) != 1 || got[0] != "yubikey-pq/safe" {
		t.Errorf("yubikey-pq/safe: %v", got)
	}
	if len(removeTargets(repo, "other")) != 0 {
		t.Error("other")
	}
	trusted := []keys.Public{repo[0], repo[2]}
	if lastKey(trusted, removeTargets(repo, "mac-ssh")) || lastKey(trusted, removeTargets(repo, "pq/mac-ssh")) {
		t.Error("the backup is still trusted")
	}
	if !lastKey([]keys.Public{repo[0]}, removeTargets(repo, "mac-ssh")) {
		t.Error("the last daily key went")
	}
	if lastKey([]keys.Public{repo[0]}, removeTargets(repo, "pq/mac-ssh")) {
		t.Error("removing the post-quantum key leaves the daily key")
	}
}
