package setup

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/nimblescape/nimble/pkg/nimble"
)

// TestFarmSync keeps the farm's clone with repositories in folders: cloned, updated only on
// an update, kept with a change of its own, cloned anew for another repository, removed when
// nimble.yaml names none; and the dotfile line points NIMBLESEC_FARM at it.
func TestFarmSync(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("NIMBLE_HOME", filepath.Join(home, ".nimble"))
	for _, k := range []string{"GIT_AUTHOR_NAME", "GIT_COMMITTER_NAME"} {
		t.Setenv(k, "test")
	}
	for _, k := range []string{"GIT_AUTHOR_EMAIL", "GIT_COMMITTER_EMAIL"} {
		t.Setenv(k, "test@example.com")
	}
	t.Setenv("GH_TOKEN", "") // no gh login: plain git
	base := t.TempDir()
	git := func(dir string, args ...string) string {
		t.Helper()
		out, err := exec.Command("git", append([]string{"-C", dir}, args...)...).CombinedOutput()
		if err != nil {
			t.Fatalf("git %v: %v\n%s", args, err, out)
		}
		return strings.TrimSpace(string(out))
	}
	// work trees that push to the bare repositories owner/farm and owner/other
	commit := func(repo, file string) {
		work := filepath.Join(base, "work", repo)
		if _, err := os.Stat(work); err != nil {
			bare := filepath.Join(base, repo+".git")
			git(base, "init", "--quiet", "--bare", "-b", "main", bare)
			git(base, "init", "--quiet", "-b", "main", work)
			git(work, "remote", "add", "origin", bare)
		}
		if err := os.WriteFile(filepath.Join(work, file), []byte(file+"\n"), 0o644); err != nil {
			t.Fatal(err)
		}
		git(work, "add", file)
		git(work, "commit", "--quiet", "-m", file)
		git(work, "push", "--quiet", "origin", "main")
	}
	old := githubURL
	githubURL = func(repo string) string { return "file://" + filepath.Join(base, repo+".git") }
	t.Cleanup(func() { githubURL = old })
	src := nimblesecFarmSrc()
	has := func(file string) bool { _, err := os.Stat(filepath.Join(src, file)); return err == nil }

	commit("owner/farm", "network.yaml")
	farmSync("owner/farm", false)
	if !has("network.yaml") {
		t.Fatal("not cloned")
	}
	commit("owner/farm", "access.yaml")
	if farmSync("owner/farm", false); has("access.yaml") {
		t.Error("an apply without update fetched")
	}
	if farmSync("owner/farm", true); !has("access.yaml") {
		t.Error("the update did not fetch")
	}

	// a change of its own: kept, not updated, not replaced
	os.WriteFile(filepath.Join(src, "network.yaml"), []byte("mine\n"), 0o644)
	commit("owner/farm", "hosts.yaml")
	if farmSync("owner/farm", true); has("hosts.yaml") {
		t.Error("updated over a change of its own")
	}
	commit("owner/other", "other.yaml")
	if farmSync("owner/other", true); !has("network.yaml") || has("other.yaml") {
		t.Error("replaced a clone with a change of its own")
	}
	git(src, "checkout", "--quiet", "--", "network.yaml")

	// another repository: cloned anew
	if farmSync("owner/other", false); !has("other.yaml") || has("network.yaml") {
		t.Error("not cloned anew for another repository")
	}

	// the dotfile line: set from the clone, a value of its own kept
	sh := func(pre string) string {
		out, _ := exec.Command("sh", "-c", pre+"NIMBLE_HOME="+nimble.Repo()+"\n"+farmEnv()+"\necho \"[$NIMBLESEC_FARM]\"").Output()
		return strings.TrimSpace(string(out))
	}
	if got := sh("unset NIMBLESEC_FARM; "); got != "["+src+"]" {
		t.Errorf("dotfile line: %s", got)
	}
	if got := sh("NIMBLESEC_FARM=/mine; "); got != "[/mine]" {
		t.Errorf("dotfile line over a value of its own: %s", got)
	}
	for _, name := range []string{".zshenv", ".bashrc", ".profile"} {
		if !strings.Contains(strings.Join(stubBody(name, true), "\n"), "NIMBLESEC_FARM") ||
			strings.Contains(strings.Join(stubBody(name, false), "\n"), "NIMBLESEC_FARM") {
			t.Errorf("%s: NIMBLESEC_FARM line only with a farm", name)
		}
	}

	// nimble.yaml names no farm: removed
	if farmSync("", true); nimble.Exists(src) {
		t.Error("not removed")
	}
}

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
