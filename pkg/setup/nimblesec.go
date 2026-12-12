package setup

import (
	"bytes"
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
// nimblescape/nimblesec, which has no releases, and its module (devops) takes modules of the
// repository from local folders, which go install refuses. So nimble builds it the way the
// repository's task build:nimblesec does — go -C devops build — from a shallow clone in
// ~/.nimble/cache/src/nimblesec, with the pinned Go, into ~/.local/bin/nimblesec. Cloning
// needs access to the repository: gh's login (gh auth login), else git's own credentials.
//
// Every command of nimblesec but farm create reads a farm configuration, a repository of its
// own, from --farm or NIMBLESEC_FARM. With nimblesecFarm in nimble.yaml (owner/name), nimble
// keeps a shallow clone of it in ~/.nimble/cache/src/<name>, and the dotfiles point
// NIMBLESEC_FARM there unless it is set already (see farmEnv). The clone is a copy to read:
// the farm changes in a checkout of its own, which NIMBLESEC_FARM in local.sh can name.
//
// After each build, nimble writes the shell completion of nimblesec where zsh and bash find
// it with no line in the config repo (see nimblesecCompletion).

const nimblesecRepo = "nimblescape/nimblesec"

func nimblesecSrc() string { return nimble.CacheDir("src", "nimblesec") }

func nimblesecBin() string { return filepath.Join(localBin(), "nimblesec") }

// farmSrc is the clone of the farm repository owner/name: ~/.nimble/cache/src/<name>, a
// folder with the repository's name ("" for no farm). NIMBLESEC_FARM names it (see farmEnv).
func farmSrc(repo string) string {
	if repo == "" {
		return ""
	}
	return nimble.CacheDir("src", config.FarmName(repo))
}

// otherClones are the clones in ~/.nimble/cache/src that are neither the clone nimblesec is
// built from nor the folder keep: the clones of earlier farms. Names ignore case, as on macOS.
func otherClones(keep string) []string {
	entries, _ := os.ReadDir(nimble.CacheDir("src"))
	var other []string
	for _, e := range entries {
		dir := nimble.CacheDir("src", e.Name())
		if !e.IsDir() || strings.EqualFold(e.Name(), "nimblesec") || strings.EqualFold(dir, keep) ||
			!nimble.Exists(filepath.Join(dir, ".git")) {
			continue
		}
		other = append(other, dir)
	}
	return other
}

func nimblesecInstalled() bool { return nimble.Exists(nimblesecBin()) }

func nimblesecInstall(*config.Pins) error {
	if !nimblesecInstalled() {
		if err := fetchMain(nimblesecRepo, nimblesecSrc()); err != nil {
			return err
		}
		if err := nimblesecBuild(); err != nil {
			return err
		}
	} else if nimblesecCompletionMissing() {
		nimblesecCompletion()
	}
	farmSync(nimblesecFarm(), false)
	writeAliases()
	return nil
}

// nimblesecUpdate takes the newest commit of main and builds again when it changed, and
// brings the farm's clone to its newest commit. Then the aliases follow the terminal hosts.
func nimblesecUpdate(*config.Pins) error {
	farmSync(nimblesecFarm(), true)
	before := nimblesecHead()
	if err := fetchMain(nimblesecRepo, nimblesecSrc()); err != nil {
		return err
	}
	if before != "" && before == nimblesecHead() && nimblesecInstalled() {
		if nimblesecCompletionMissing() {
			nimblesecCompletion()
		}
		writeAliases()
		return nil
	}
	if err := nimblesecBuild(); err != nil {
		return err
	}
	writeAliases()
	return nil
}

func nimblesecRemove() error {
	if err := os.Remove(nimblesecBin()); err != nil && !os.IsNotExist(err) {
		return err
	}
	for _, c := range nimblesecCompletions() {
		if err := os.Remove(c.path); err != nil && !os.IsNotExist(err) {
			return err
		}
	}
	farmSync("", false) // the farm's clones go, unless they have changes of their own
	if err := os.RemoveAll(nimblesecSrc()); err != nil {
		return err
	}
	writeAliases() // the aliases of the terminal hosts go
	return nil
}

// TerminalHosts returns the hosts of the farm's nimbleSEC terminal, as nimblesec lists them
// (nimblesec terminal hosts reads terminal.yaml of the farm). The farm is NIMBLESEC_FARM,
// or else the farm's clone. Without nimblesec or a farm there are none. A failure of
// nimblesec is a warning, and there are none either.
func TerminalHosts() []string {
	if !nimblesecInstalled() {
		return nil
	}
	farm := os.Getenv("NIMBLESEC_FARM")
	if farm == "" {
		if farm = farmSrc(nimblesecFarm()); farm == "" || !nimble.Exists(farm) {
			return nil
		}
	}
	var stderr bytes.Buffer
	cmd := exec.Command(nimblesecBin(), "terminal", "hosts", "--farm", farm)
	cmd.Stderr = &stderr
	out, err := cmd.Output()
	if err != nil {
		why := strings.TrimSpace(stderr.String())
		if why == "" {
			why = err.Error()
		}
		cli.Warn("nimblesec: no aliases for the terminal hosts (" + strings.SplitN(why, "\n", 2)[0] + ")")
		return nil
	}
	return strings.Fields(string(out))
}

// writeAliases writes the alias file again after a change of nimblesec or of the farm, so
// that the aliases of the terminal hosts follow. A failure is a warning.
func writeAliases() {
	if err := WriteAliases(); err != nil {
		cli.Warn("aliases: " + err.Error())
	}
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
// it is of another repository, and the clones of earlier farms removed, all of them when
// nimble.yaml names none. With update, it also takes the newest commit of main. A clone with
// changes of its own is never updated or removed: nimble never throws away a change. A
// failure is a warning: nimblesec still runs with --farm.
func farmSync(repo string, update bool) {
	src := farmSrc(repo)
	for _, old := range otherClones(src) {
		removeClone(old)
	}
	if repo == "" {
		return
	}
	cloned := nimble.Exists(filepath.Join(src, ".git"))
	if cloned && farmOrigin(src) != githubURL(repo) {
		if !removeClone(src) {
			return
		}
		cloned = false
	}
	switch {
	case cloned && !update:
		return
	case cloned && farmChanged(src):
		cli.Warn(nimble.Tilde(src) + " has changes of its own — not updated (change the farm in a checkout of your own and name it in NIMBLESEC_FARM)")
		return
	}
	if err := fetchMain(repo, src); err != nil {
		cli.Warn("nimblesec farm: " + err.Error())
	}
}

// removeClone removes a clone that is no longer the farm of nimble.yaml, unless it has
// changes of its own. It reports whether the clone is gone.
func removeClone(src string) bool {
	if farmChanged(src) {
		cli.Warn(nimble.Tilde(src) + " has changes of its own — kept; it is no longer the farm of nimble.yaml")
		return false
	}
	if err := os.RemoveAll(src); err != nil {
		cli.Warn("nimblesec farm: " + err.Error())
		return false
	}
	cli.Say("removed the clone " + nimble.Tilde(src) + " (no longer the farm of nimble.yaml)")
	return true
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

// farmEnv is the line of the dotfiles that points NIMBLESEC_FARM at the clone of the farm
// repository owner/name, unless NIMBLESEC_FARM is set already (local.sh, a task of
// nimbleSEC) or there is no clone. NIMBLESEC_FARM is the one name every tool uses for the
// farm; the folder keeps the repository's name.
func farmEnv(repo string) string {
	d := `"$NIMBLE_HOME/cache/src/` + config.FarmName(repo) + `"`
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
	if err := os.Rename(tmp, bin); err != nil {
		return err
	}
	nimblesecCompletion()
	return nil
}

// completionFile is one completion script of nimblesec: the shell, the first bytes of a
// valid script and the file the shell reads.
type completionFile struct{ shell, head, path string }

// nimblesecCompletions are the files the shells read without a line in the config repo:
//   - zsh: _nimblesec in ~/.nimble/cache/zsh, which shell/zsh/50-completion.zsh puts on
//     fpath. compinit makes its dump again when the count of files on fpath changes.
//   - bash: nimblesec in the user folder of bash-completion,
//     ${XDG_DATA_HOME:-~/.local/share}/bash-completion/completions, which bash-completion
//     loads the first time nimblesec is completed.
func nimblesecCompletions() []completionFile {
	data := os.Getenv("XDG_DATA_HOME")
	if data == "" {
		data = filepath.Join(nimble.Home(), ".local", "share")
	}
	return []completionFile{
		{"zsh", "#compdef nimblesec", nimble.CacheDir("zsh", "_nimblesec")},
		{"bash", "# bash completion", filepath.Join(data, "bash-completion", "completions", "nimblesec")},
	}
}

func nimblesecCompletionMissing() bool {
	for _, c := range nimblesecCompletions() {
		if !nimble.Exists(c.path) {
			return true
		}
	}
	return false
}

// nimblesecCompletion writes the completion scripts that nimblesec prints
// (nimblesec completion zsh|bash). The scripts only call nimblesec __complete, so the
// machines and hosts that a Tab offers always come from the current farm. A nimblesec
// without the command completion is a warning, and its old scripts go.
func nimblesecCompletion() {
	for _, c := range nimblesecCompletions() {
		out, err := exec.Command(nimblesecBin(), "completion", c.shell).Output()
		if err == nil && !bytes.HasPrefix(out, []byte(c.head)) {
			err = errors.New("its output is not a " + c.shell + " completion script")
		}
		if err != nil {
			cli.Warn("nimblesec: no " + c.shell + " completion (" + err.Error() + ")")
			_ = os.Remove(c.path)
			continue
		}
		if cur, err := os.ReadFile(c.path); err == nil && bytes.Equal(cur, out) {
			continue
		}
		err = os.MkdirAll(filepath.Dir(c.path), 0o755)
		if err == nil {
			err = os.WriteFile(c.path, out, 0o644)
		}
		if err != nil {
			cli.Warn("nimblesec: " + c.shell + " completion: " + err.Error())
		}
	}
}
