package setup

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// TestNimblesec clones nimbleSEC and builds nimblesec into a scratch home, updates it (no new
// commit: no new build) and removes it. It needs the network and read access to the private
// repository, so it runs only with NIMBLE_TEST_NIMBLESEC=1. It reuses this machine's Go
// caches, its pinned Go and gh's login.
func TestNimblesec(t *testing.T) {
	if os.Getenv("NIMBLE_TEST_NIMBLESEC") == "" {
		t.Skip("needs network and access to nimblescape/nimbleSEC: NIMBLE_TEST_NIMBLESEC=1")
	}
	realHome, _ := os.UserHomeDir()
	goEnv := func(k string) string {
		out, _ := exec.Command("go", "env", k).Output()
		return strings.TrimSpace(string(out))
	}
	modCache, buildCache := goEnv("GOMODCACHE"), goEnv("GOCACHE")
	// gh's token before HOME moves: macOS finds the login keychain through HOME
	token, err := exec.Command("gh", "auth", "token").Output()
	if err != nil {
		t.Skip("gh has no login here")
	}
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("NIMBLE_HOME", filepath.Join(home, ".nimble"))
	t.Setenv("GOMODCACHE", modCache)
	t.Setenv("GOCACHE", buildCache)
	t.Setenv("GH_TOKEN", strings.TrimSpace(string(token)))
	if err := os.MkdirAll(filepath.Join(home, ".local"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(filepath.Join(realHome, ".local", "go"), filepath.Join(home, ".local", "go")); err != nil { // the pinned Go
		t.Fatal(err)
	}

	if nimblesecInstalled() {
		t.Fatal("installed before the install")
	}
	if err := nimblesecInstall(nil); err != nil {
		t.Fatal(err)
	}
	if !nimblesecInstalled() || nimblesecHead() == "" {
		t.Fatal("not installed")
	}
	out, _ := exec.Command(nimblesecBin(), "help").CombinedOutput()
	if !strings.Contains(string(out), "machine") {
		t.Errorf("nimblesec help:\n%s", out)
	}

	// no new commit on main: fetched, but not built again
	before, _ := os.Stat(nimblesecBin())
	time.Sleep(10 * time.Millisecond)
	if err := nimblesecUpdate(nil); err != nil {
		t.Fatal(err)
	}
	if after, _ := os.Stat(nimblesecBin()); !after.ModTime().Equal(before.ModTime()) {
		t.Error("built again without a new commit")
	}

	if err := nimblesecRemove(); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(nimblesecSrc()); nimblesecInstalled() || err == nil {
		t.Error("left behind after remove")
	}
}
