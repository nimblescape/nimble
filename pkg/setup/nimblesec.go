package setup

import (
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strings"

	"github.com/nimblescape/nimble/cli"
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
//
// Every command of nimblesec but farm create reads a farm configuration, a repository of its
// own, from -farm or NIMBLESEC_FARM. With nimblesecFarm in nimble.yaml (owner/name), nimble
// keeps a shallow clone of it in ~/.nimble/cache/src/nimblesec-farm, and the dotfiles point
// NIMBLESEC_FARM there unless it is set already (see farmEnv). The clone is a copy to read:
// the farm changes in a checkout of its own, which NIMBLESEC_FARM in local.sh can name.

const nimblesecRepo = "nimblescape/nimbleSEC"

func nimblesecSrc() string { return nimble.CacheDir("src", "nimbleSEC") }

func nimblesecBin() string { return filepath.Join(localBin(), "nimblesec") }

// FarmFolder is the folder of the farm's clone in ~/.nimble/cache/src.
const FarmFolder = "nimblesec-farm"

func nimblesecFarmSrc() string { return nimble.CacheDir("src", FarmFolder) }

func nimblesecInstalled() bool { return nimble.Exists(nimblesecBin()) }

func nimblesecInstall(*config.Pins) error {
	if !nimblesecInstalled() {
		if err := fetchMain(nimblesecRepo, nimblesecSrc()); err != nil {
			return err
		}
		if err := nimblesecBuild(); err != nil {
			return err
		}
	}
	farmSync(nimblesecFarm(), false)
	return nil
}

// nimblesecUpdate takes the newest commit of main and builds again when it changed, and
// brings the farm's clone to its newest commit.
func nimblesecUpdate(*config.Pins) error {
	farmSync(nimblesecFarm(), true)
	before := nimblesecHead()
	if err := fetchMain(nimblesecRepo, nimblesecSrc()); err != nil {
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
	if err := os.RemoveAll(nimblesecFarmSrc()); err != nil {
		return err
	}
	return os.RemoveAll(nimblesecSrc())
}

// nimblesecFarm is nimblesecFarm of nimble.yaml ("" when it names none).
func nimblesecFarm() string {
	c, err := config.Load()
	if err != nil {
		return ""
	}
	return c.NimblesecFarm
}

// farmSync makes the farm's clone match nimblesecFarm: cloned when missing, cloned anew when
// it is of another repository, removed when nimble.yaml names none. With update, it also
// takes the newest commit of main, unless the clone has changes of its own: nimble never
// throws away a change. A failure is a warning: nimblesec still runs with -farm.
func farmSync(repo string, update bool) {
	src := nimblesecFarmSrc()
	cloned := nimble.Exists(filepath.Join(src, ".git"))
	if cloned && (repo == "" || farmOrigin(src) != githubURL(repo)) {
		if farmChanged(src) {
			cli.Warn(nimble.Tilde(src) + " has changes of its own — kept; it is no longer the farm of nimble.yaml")
			return
		}
		if err := os.RemoveAll(src); err != nil {
			cli.Warn("nimblesec farm: " + err.Error())
			return
		}
		cli.Say("removed the farm clone " + nimble.Tilde(src))
		cloned = false
	}
	switch {
	case repo == "", cloned && !update:
		return
	case cloned && farmChanged(src):
		cli.Warn(nimble.Tilde(src) + " has changes of its own — not updated (change the farm in a checkout of your own and name it in NIMBLESEC_FARM)")
		return
	}
	if err := fetchMain(repo, src); err != nil {
		cli.Warn("nimblesec farm: " + err.Error())
	}
}

// githubURL is the URL nimble clones a repository from (a variable: the tests clone from a
// folder).
var githubURL = func(repo string) string { return "https://github.com/" + repo + ".git" }

func farmOrigin(src string) string {
	return nimble.Output("git", "-C", src, "remote", "get-url", "origin")
}

// farmChanged tells whether the clone has commits or changes that its origin does not have.
func farmChanged(src string) bool {
	return nimble.Output("git", "-C", src, "status", "--porcelain") != "" ||
		nimble.Output("git", "-C", src, "log", "--oneline", "origin/main..HEAD") != ""
}

// farmEnv is the line of the dotfiles that points NIMBLESEC_FARM at the farm's clone, unless
// NIMBLESEC_FARM is set already (local.sh, a task of nimbleSEC) or there is no clone.
func farmEnv() string {
	d := `"$NIMBLE_HOME/cache/src/` + FarmFolder + `"`
	return `[ -z "$NIMBLESEC_FARM" ] && [ -d ` + d + ` ] && export NIMBLESEC_FARM=` + d + `   # nimblesec: nimblesecFarm of nimble.yaml`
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

// fetchMain makes the clone of repo in src the newest commit of main: a new shallow clone
// (next to it first, so a failed one leaves nothing), or a fetch of one commit.
func fetchMain(repo, src string) error {
	if nimble.Exists(filepath.Join(src, ".git")) {
		fetch := append(gitAuth(), "-C", src, "fetch", "--quiet", "--depth", "1", "origin", "main")
		if err := cli.Wait("fetch "+repo, nimble.Cmd{Name: "git", Args: fetch}.Do); err != nil {
			return cloneErr(repo, err)
		}
		return nimble.Cmd{Name: "git", Args: []string{"-C", src, "reset", "--quiet", "--hard", "FETCH_HEAD"}}.Do()
	}
	if err := os.MkdirAll(filepath.Dir(src), 0o755); err != nil {
		return err
	}
	tmp := src + ".new"
	_ = os.RemoveAll(tmp)
	clone := append(gitAuth(), "clone", "--quiet", "--depth", "1", "--branch", "main", githubURL(repo), tmp)
	if err := cli.Wait("clone "+repo, nimble.Cmd{Name: "git", Args: clone}.Do); err != nil {
		_ = os.RemoveAll(tmp)
		return cloneErr(repo, err)
	}
	_ = os.RemoveAll(src)
	return os.Rename(tmp, src)
}

func cloneErr(repo string, err error) error {
	return errors.New("nimblesec: no access to the private repository " + repo + " (" + err.Error() +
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
	if err := cli.Wait("build nimblesec ("+strings.TrimSpace(head)+")", build.Do); err != nil {
		_ = os.Remove(tmp)
		return err
	}
	return os.Rename(tmp, bin)
}
