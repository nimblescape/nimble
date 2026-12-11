package token

import (
	"encoding/base64"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/nimblescape/nimble/pkg/setup"
	"github.com/nimblescape/nimble/seal"
)

// scratchHome is a home folder of the test's own, with ~/.local/bin first in PATH.
func scratchHome(t *testing.T) string {
	t.Helper()
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("XDG_CONFIG_HOME", "")
	t.Setenv("NIMBLE_HOME", filepath.Join(home, ".nimble"))
	local := filepath.Join(home, ".local", "bin")
	if err := os.MkdirAll(local, 0o755); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", local+":"+os.Getenv("PATH"))
	return home
}

func program(t *testing.T, path, body string) {
	t.Helper()
	if err := os.WriteFile(path, []byte("#!/bin/sh\n"+body+"\n"), 0o755); err != nil {
		t.Fatal(err)
	}
}

// A nimble that apply or update installed does the token steps itself, as their child: the
// running process would write its own, older formats.
func TestNewNimbleSetsTokensUp(t *testing.T) {
	home := scratchHome(t)
	bin, log := filepath.Join(home, ".local", "bin", "nimble"), filepath.Join(home, "log")
	program(t, bin, "exit 1")
	before := setup.InstalledStamp()
	if before == "" || setup.InstalledStamp() != before {
		t.Fatalf("the stamp of an unchanged nimble: %q, %q", before, setup.InstalledStamp())
	}
	program(t, bin+".new", `echo "$* child=$NIMBLE_CHILD" > "`+log+`"`)
	if err := os.Rename(bin+".new", bin); err != nil { // as SelfBuild and an upgrade replace it
		t.Fatal(err)
	}
	if setup.InstalledStamp() == before {
		t.Fatal("a new nimble has the old one's stamp")
	}
	if err := setupWith(setup.InstalledBin()); err != nil {
		t.Fatal(err)
	}
	if got, _ := os.ReadFile(log); strings.TrimSpace(string(got)) != "token setup child=1" {
		t.Errorf("the new nimble ran with %q", got)
	}
	program(t, bin, "exit 1")
	if err := setupWith(bin); err == nil {
		t.Error("its failure is not reported")
	}
}

// A no is kept for the next apply; nimble token setup asks again, and a yes takes it back.
func TestAskKeepsANo(t *testing.T) {
	scratchHome(t)
	answer, real := false, confirm
	confirm = func(string, bool) bool { return answer }
	t.Cleanup(func() { confirm = real })

	if declined(askSealGh) {
		t.Fatal("declined before any answer")
	}
	if ask(askSealGh, "?", true) || !declined(askSealGh) {
		t.Error("a no isn't kept")
	}
	if declined(askSealingKey) {
		t.Error("the no counts for another question")
	}
	answer = true
	if !ask(askSealGh, "?", true) || declined(askSealGh) {
		t.Error("a yes doesn't take the no back")
	}
}

// After a no, apply doesn't even ask gh for its login.
func TestImportGhLeavesOutAfterNo(t *testing.T) {
	home := scratchHome(t)
	log := filepath.Join(home, "log")
	program(t, filepath.Join(home, ".local", "bin", "gh"), `echo "$*" >> "`+log+`"; echo secret`)
	decline(askSealGh)
	if err := importGh(true); err != nil {
		t.Fatal(err)
	}
	if got, err := os.ReadFile(log); err == nil {
		t.Errorf("apply ran gh after a no: %s", got)
	}
	if err := importGh(false); err != nil { // nimble token setup; no terminal here: it only says so
		t.Fatal(err)
	}
	if got, _ := os.ReadFile(log); !strings.Contains(string(got), "auth token") {
		t.Error("nimble token setup doesn't look at gh's login after a no")
	}
}

// A token that nimble can't read, such as one in an older format, can be removed.
func TestRemoveUnreadable(t *testing.T) {
	scratchHome(t)
	path := filepath.Join(seal.LocalDir(), "gh.yaml")
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		t.Fatal(err)
	}
	// sealed for a P-256 key, as nimble did before v0.4.0
	old := "nimbleToken: 1\nname: gh\nlabels:\n  command: gh\n  env: GH_TOKEN\nrecipients:\n  enclave/mac: enclave " +
		base64.StdEncoding.EncodeToString(append([]byte{4}, make([]byte, 64)...)) + " aA== aA== aA==\ndata: aA==\n"
	if err := os.WriteFile(path, []byte(old), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := resolve("gh"); err == nil {
		t.Fatal("the token is readable: this tests nothing")
	}
	cmd := newRemove()
	cmd.SetArgs([]string{"gh"})
	if err := cmd.Execute(); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(path); err == nil {
		t.Error("the file is still there")
	}
	if setup.Darwin() && !declined(askSealGh) {
		t.Error("the next apply would offer to seal gh's login again")
	}
	cmd = newRemove() // a folder is no token
	cmd.SetArgs([]string{filepath.Dir(path)})
	cmd.SilenceUsage, cmd.SilenceErrors = true, true
	if err := cmd.Execute(); err == nil {
		t.Error("removed a folder")
	}
}
