package key

import (
	"strings"
	"testing"
)

// renew and end-handover are subcommands of enclave and yubikey; a domain or a YubiKey name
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
		{[]string{"enclave", "end-handover", "lab"}, "enclave end-handover", "lab"},
		{[]string{"yubikey", "safe-home"}, "yubikey", "safe-home"},
		{[]string{"yubikey", "renew", "safe-home"}, "yubikey renew", "safe-home"},
		{[]string{"yubikey", "end-handover", "safe-home"}, "yubikey end-handover", "safe-home"},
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
