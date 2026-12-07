package setup

import (
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strings"

	"github.com/nimblescape/nimble/pkg/config"
	"github.com/nimblescape/nimble/pkg/nimble"
)

// --- nimblesec ---------------------------------------------------------------------------
// nimblesec manages nimbleSEC's development farm. It comes from the private repository
// nimblescape/nimbleSEC, which has no releases, and its module (devops) takes modules of the
// repository from local folders, which go install refuses. So nimble builds it the way the
// repository's task build:nimblesec does — go -C devops build — from a shallow clone in
// ~/.nimble/cache/src/nimbleSEC, with the pinned Go, into ~/.local/bin/nimblesec. Cloning
// needs access to the repository: gh's login (gh auth login), else git's own credentials.

const nimblesecRepo = "nimblescape/nimbleSEC"

func nimblesecSrc() string { return nimble.CacheDir("src", "nimbleSEC") }

func nimblesecBin() string { return filepath.Join(localBin(), "nimblesec") }

func nimblesecInstalled() bool { return nimble.Exists(nimblesecBin()) }

func nimblesecInstall(*config.Pins) error {
	if nimblesecInstalled() {
		return nil
	}
	if err := nimblesecFetch(); err != nil {
		return err
	}
	return nimblesecBuild()
}

// nimblesecUpdate takes the newest commit of main and builds again when it changed.
func nimblesecUpdate(*config.Pins) error {
	before := nimblesecHead()
	if err := nimblesecFetch(); err != nil {
		return err
	}
	if before != "" && before == nimblesecHead() && nimblesecInstalled() {
		return nil
	}
	return nimblesecBuild()
}

func nimblesecRemove() error {
	if err := os.Remove(nimblesecBin()); err != nil && !os.IsNotExist(err) {
		return err
	}
	return os.RemoveAll(nimblesecSrc())
}

func nimblesecHead() string {
	if !nimble.Exists(filepath.Join(nimblesecSrc(), ".git")) {
		return ""
	}
	return nimble.Output("git", "-C", nimblesecSrc(), "rev-parse", "HEAD")
}

// gitAuth lets git use gh's login for github.com when gh has one (gh repo clone does the same,
// but only for the clone itself; a later fetch would have no credentials).
func gitAuth() []string {
	if exec.Command("gh", "auth", "token").Run() != nil {
		return nil
	}
	return []string{"-c", "credential.https://github.com.helper=", "-c", "credential.https://github.com.helper=!gh auth git-credential"}
}

// nimblesecFetch makes the clone in the cache the newest commit of main: a new shallow clone
// (next to it first, so a failed one leaves nothing), or a fetch of one commit.
func nimblesecFetch() error {
	src := nimblesecSrc()
	if nimble.Exists(filepath.Join(src, ".git")) {
		fetch := append(gitAuth(), "-C", src, "fetch", "--quiet", "--depth", "1", "origin", "main")
		if err := nimble.Wait("fetch "+nimblesecRepo, nimble.Cmd{Name: "git", Args: fetch}.Do); err != nil {
			return cloneErr(err)
		}
		return nimble.Cmd{Name: "git", Args: []string{"-C", src, "reset", "--quiet", "--hard", "FETCH_HEAD"}}.Do()
	}
	if err := os.MkdirAll(filepath.Dir(src), 0o755); err != nil {
		return err
	}
	tmp := src + ".new"
	_ = os.RemoveAll(tmp)
	clone := append(gitAuth(), "clone", "--quiet", "--depth", "1", "--branch", "main", "https://github.com/"+nimblesecRepo+".git", tmp)
	if err := nimble.Wait("clone "+nimblesecRepo, nimble.Cmd{Name: "git", Args: clone}.Do); err != nil {
		_ = os.RemoveAll(tmp)
		return cloneErr(err)
	}
	_ = os.RemoveAll(src)
	return os.Rename(tmp, src)
}

func cloneErr(err error) error {
	return errors.New("nimblesec: no access to the private repository " + nimblesecRepo + " (" + err.Error() +
		") — gh auth login with an account that may read it")
}

// nimblesecBuild builds the command into a new file next to ~/.local/bin/nimblesec, then
// moves it in place (a running nimblesec keeps its old file).
func nimblesecBuild() error {
	if GoVersion() == "" {
		return errors.New("nimblesec: needs Go (tool: go)")
	}
	bin := nimblesecBin()
	if err := os.MkdirAll(filepath.Dir(bin), 0o755); err != nil {
		return err
	}
	tmp := bin + ".new"
	build := nimble.Cmd{Name: "go", Args: []string{"-C", filepath.Join(nimblesecSrc(), "devops"), "build", "-trimpath", "-o", tmp, "./cmd/nimblesec"},
		Env: []string{"GOWORK=off", "CGO_ENABLED=0"}} // as nimbleSEC's taskfile builds it
	head := nimblesecHead()
	if len(head) > 7 {
		head = head[:7]
	}
	if err := nimble.Wait("build nimblesec ("+strings.TrimSpace(head)+")", build.Do); err != nil {
		_ = os.Remove(tmp)
		return err
	}
	return os.Rename(tmp, bin)
}
