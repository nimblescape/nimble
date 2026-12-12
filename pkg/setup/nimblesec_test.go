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
	src := farmSrc("owner/farm")
	if filepath.Base(src) != "farm" {
		t.Fatalf("the clone of owner/farm is %s, not in a folder farm", src)
	}
	in := func(dir, file string) bool { _, err := os.Stat(filepath.Join(dir, file)); return err == nil }
	has := func(file string) bool { return in(src, file) }
	// the clone nimblesec is built from (also with the old name nimbleSEC) is no farm clone
	for _, name := range []string{"nimblesec", "nimbleSEC"} {
		os.MkdirAll(nimble.CacheDir("src", name, ".git"), 0o755)
	}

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
	// another farm: cloned in the folder of its name, the earlier clone kept with its change
	other := farmSrc("owner/other")
	commit("owner/other", "other.yaml")
	if farmSync("owner/other", true); !has("network.yaml") || !in(other, "other.yaml") {
		t.Error("removed a clone with a change of its own, or did not clone the other farm")
	}
	git(src, "checkout", "--quiet", "--", "network.yaml")

	// the earlier clone, now with no change of its own: removed
	if farmSync("owner/other", false); nimble.Exists(src) || !in(other, "other.yaml") {
		t.Error("the clone of the earlier farm is not removed")
	}

	// another repository with the same name: cloned anew in the same folder
	commit("owner2/other", "owner2.yaml")
	if farmSync("owner2/other", false); !in(other, "owner2.yaml") || in(other, "other.yaml") {
		t.Error("not cloned anew for another repository with the same name")
	}

	// the dotfile line: set from the clone, a value of its own kept
	sh := func(pre string) string {
		out, _ := exec.Command("sh", "-c", pre+"NIMBLE_HOME="+nimble.Repo()+"\n"+farmEnv("owner2/other")+"\necho \"[$NIMBLESEC_FARM]\"").Output()
		return strings.TrimSpace(string(out))
	}
	if got := sh("unset NIMBLESEC_FARM; "); got != "["+other+"]" {
		t.Errorf("dotfile line: %s", got)
	}
	if got := sh("NIMBLESEC_FARM=/mine; "); got != "[/mine]" {
		t.Errorf("dotfile line over a value of its own: %s", got)
	}
	for _, name := range []string{".zshenv", ".bashrc", ".profile"} {
		if !strings.Contains(strings.Join(stubBody(name, "owner2/other"), "\n"), "NIMBLESEC_FARM") ||
			strings.Contains(strings.Join(stubBody(name, ""), "\n"), "NIMBLESEC_FARM") {
			t.Errorf("%s: NIMBLESEC_FARM line only with a farm", name)
		}
	}

	// nimble.yaml names no farm: removed; the clone nimblesec is built from stays
	if farmSync("", true); nimble.Exists(other) {
		t.Error("not removed")
	}
	for _, name := range []string{"nimblesec", "nimbleSEC"} {
		if !nimble.Exists(nimble.CacheDir("src", name, ".git")) {
			t.Errorf("removed the clone %s that nimblesec is built from", name)
		}
	}
}

// TestNimblesec clones nimbleSEC and builds nimblesec into a scratch home, updates it (no new
// commit: no new build) and removes it. It needs the network and read access to the private
// repository, so it runs only with NIMBLE_TEST_NIMBLESEC=1. It reuses this machine's Go
// caches, its pinned Go and gh's login.
func TestNimblesec(t *testing.T) {
	if os.Getenv("NIMBLE_TEST_NIMBLESEC") == "" {
		t.Skip("needs network and access to nimblescape/nimblesec: NIMBLE_TEST_NIMBLESEC=1")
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
	if nimblesecCompletionMissing() {
		t.Error("no completion scripts after the build")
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
	for _, c := range nimblesecCompletions() {
		if nimble.Exists(c.path) {
			t.Errorf("%s left behind after remove", c.path)
		}
	}
}

// TestNimblesecCompletion writes the completion scripts of a stand-in nimblesec: zsh's file
// in the cache on fpath and bash's file in the user folder of bash-completion, rewritten
// when the output changes, written again when one is missing, and removed when nimblesec
// has no command completion.
func TestNimblesecCompletion(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("NIMBLE_HOME", filepath.Join(home, ".nimble"))
	t.Setenv("XDG_DATA_HOME", "")
	fake := func(script string) {
		t.Helper()
		if err := os.MkdirAll(filepath.Dir(nimblesecBin()), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(nimblesecBin(), []byte("#!/bin/sh\n"+script), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	read := func(path string) string {
		b, _ := os.ReadFile(path)
		return string(b)
	}
	zsh := filepath.Join(home, ".nimble", "cache", "zsh", "_nimblesec")
	bash := filepath.Join(home, ".local", "share", "bash-completion", "completions", "nimblesec")

	fake(`case "$1 $2" in
"completion zsh") echo "#compdef nimblesec"; echo "v1" ;;
"completion bash") echo "# bash completion V2 for nimblesec"; echo "v1" ;;
*) exit 2 ;;
esac
`)
	if !nimblesecCompletionMissing() {
		t.Fatal("no scripts yet, but none missing")
	}
	nimblesecCompletion()
	if got := read(zsh); got != "#compdef nimblesec\nv1\n" {
		t.Errorf("zsh script: %q", got)
	}
	if got := read(bash); got != "# bash completion V2 for nimblesec\nv1\n" {
		t.Errorf("bash script: %q", got)
	}
	if nimblesecCompletionMissing() {
		t.Error("written, but missing")
	}

	// a new nimblesec: new output, new files; a missing file comes back
	fake(`case "$2" in
zsh) echo "#compdef nimblesec"; echo "v2" ;;
bash) echo "# bash completion V2 for nimblesec"; echo "v2" ;;
esac
`)
	if err := os.Remove(bash); err != nil {
		t.Fatal(err)
	}
	nimblesecCompletion()
	if !strings.HasSuffix(read(zsh), "v2\n") || !strings.HasSuffix(read(bash), "v2\n") {
		t.Errorf("not rewritten: %q %q", read(zsh), read(bash))
	}

	// XDG_DATA_HOME moves bash's file
	data := filepath.Join(home, "data")
	t.Setenv("XDG_DATA_HOME", data)
	nimblesecCompletion()
	if !nimble.Exists(filepath.Join(data, "bash-completion", "completions", "nimblesec")) {
		t.Error("XDG_DATA_HOME not used")
	}
	t.Setenv("XDG_DATA_HOME", "")

	// a nimblesec without the command completion, or with other output: no scripts
	fake("echo 'unknown command' >&2\nexit 2\n")
	nimblesecCompletion()
	if nimble.Exists(zsh) || nimble.Exists(bash) {
		t.Error("old scripts kept for a nimblesec without completion")
	}
	fake("echo usage\n")
	nimblesecCompletion()
	if nimble.Exists(zsh) || nimble.Exists(bash) {
		t.Error("wrote output that is no completion script")
	}
}
