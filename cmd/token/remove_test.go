package token

import (
	"crypto/ecdh"
	"crypto/rand"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/nimblescape/nimble/pkg/setup"
	"github.com/nimblescape/nimble/seal"
)

// Removing a token takes its program in ~/.local/bin and git's credential helper with it, so
// the command and git work with their own login again; another token's stay.
func TestRemoveCleansUp(t *testing.T) {
	if _, err := exec.LookPath("git"); err != nil {
		t.Skip("no git")
	}
	home := t.TempDir()
	bin, local := filepath.Join(home, "bin"), filepath.Join(home, ".local", "bin")
	t.Setenv("HOME", home)
	t.Setenv("XDG_CONFIG_HOME", "")
	t.Setenv("NIMBLE_HOME", filepath.Join(home, ".nimble"))
	t.Setenv("PATH", local+":"+bin+":"+os.Getenv("PATH"))
	os.MkdirAll(bin, 0o755)
	for _, cmd := range []string{"gh", "glab"} {
		os.WriteFile(filepath.Join(bin, cmd), []byte("#!/bin/sh\necho real\n"), 0o755)
		k, err := ecdh.P256().GenerateKey(rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		labels := seal.Labels{"command": cmd, "env": "TOKEN", "git": cmd + ".example.com"}
		tok, err := seal.Seal(cmd, labels, []byte("secret"), []seal.Recipient{{Name: "enclave/mac", Kind: seal.KindEnclave, Public: k.PublicKey().Bytes(), Handle: []byte("h")}})
		if err != nil {
			t.Fatal(err)
		}
		if err := tok.Save(filepath.Join(seal.LocalDir(), cmd+".yaml")); err != nil {
			t.Fatal(err)
		}
	}
	if err := setup.TokenShims(); err != nil {
		t.Fatal(err)
	}
	if err := setup.GitHelpers(); err != nil {
		t.Fatal(err)
	}
	state := func(cmd string) (program, helper bool) {
		_, err := os.Stat(filepath.Join(local, cmd))
		cfg, _ := os.ReadFile(filepath.Join(home, ".gitconfig"))
		return err == nil, strings.Contains(string(cfg), "token git-credential "+cmd)
	}
	if p, h := state("gh"); !p || !h {
		t.Fatalf("before: program %v, git helper %v", p, h)
	}

	cmd := newRemove()
	cmd.SetArgs([]string{"gh"})
	if err := cmd.Execute(); err != nil {
		t.Fatal(err)
	}
	if p, h := state("gh"); p || h {
		t.Errorf("after removing gh: program %v, git helper %v", p, h)
	}
	if p, h := state("glab"); !p || !h {
		t.Errorf("glab's are gone too: program %v, git helper %v", p, h)
	}
	if out, _ := exec.Command("sh", "-c", "gh").Output(); strings.TrimSpace(string(out)) != "real" {
		t.Errorf("gh runs %q", out)
	}
	cmd = newRemove()
	cmd.SetArgs([]string{"gh"})
	cmd.SilenceUsage, cmd.SilenceErrors = true, true
	if err := cmd.Execute(); err == nil || !strings.Contains(err.Error(), "no token gh") {
		t.Errorf("removing it again: %v", err)
	}
}
