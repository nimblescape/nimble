package token

import (
	"crypto/hpke"
	"encoding/hex"
	"encoding/json"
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
		k, err := hpke.MLKEM1024P384().GenerateKey()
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

// A registered sealing key whose file on this Mac an older nimble made: nimble names it and
// the steps that make it again (not "another Mac's key"), and removing it takes the file too.
func TestOldSealingKey(t *testing.T) {
	scratchHome(t)
	k, err := hpke.MLKEM1024P384().GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	public := k.PublicKey().Bytes()
	old := seal.EnclaveSealKey{ // the P-384 key sealed for P-256 alone, as before v0.4.0
		ID: []byte("0123456789abcdef"), KEMKey: []byte("h"), KEMPublic: public[:len(public)-97],
		SealerKey: []byte("h"), SealedP384: make([]byte, 65+12+48+16), P384Public: public[len(public)-97:],
	}
	data, err := json.Marshal(old)
	if err != nil {
		t.Fatal(err)
	}
	file := filepath.Join(seal.LocalKeysDir(), hex.EncodeToString(old.ID)+".enclave")
	os.MkdirAll(filepath.Dir(file), 0o700)
	if err := os.WriteFile(file, data, 0o600); err != nil {
		t.Fatal(err)
	}
	reg := filepath.Join(seal.KeysDir(), "enclave", "mac.yaml")
	os.MkdirAll(filepath.Dir(reg), 0o755)
	if err := os.WriteFile(reg, old.Recipient("enclave/mac").Marshal(), 0o644); err != nil {
		t.Fatal(err)
	}

	const want = "made by an older nimble that the enclave helper can't use any more — nimble token key remove enclave/mac, then nimble token key enclave"
	rs, err := seal.Recipients()
	if err != nil || len(rs) != 1 {
		t.Fatalf("%v %v", rs, err)
	}
	if msg, found := oldKeyHere(rs); !found || !strings.Contains(msg, want) {
		t.Errorf("oldKeyHere: %q %v", msg, found)
	}
	if err := enclaveKey(); err == nil || !strings.Contains(err.Error(), want) {
		t.Errorf("nimble token key enclave: %v", err)
	}

	cmd := newKeyRemove()
	cmd.SetArgs([]string{"enclave/mac"})
	if err := cmd.Execute(); err != nil {
		t.Fatal(err)
	}
	for _, f := range []string{reg, file} {
		if _, err := os.Stat(f); !os.IsNotExist(err) {
			t.Errorf("%s is still there", f)
		}
	}
}
