package setup

import (
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"strings"

	"github.com/nimblescape/nimble/cli"
	"github.com/nimblescape/nimble/pkg/config"
	"github.com/nimblescape/nimble/pkg/nimble"
)

// The toolchain tools (node, go, python, rust, starship) install the versions pinned in
// toolchain/pins.yaml, the same way on macOS and Debian; only what differs changes.

func orNone(s string) string {
	if s == "" {
		return "not installed"
	}
	return s
}

func localBin() string { return filepath.Join(nimble.Home(), ".local", "bin") }

// installFromTarball puts the named files of a release tarball into ~/.local/bin.
func installFromTarball(url string, strip int, files ...string) error {
	tmp, err := os.MkdirTemp("", "nimble-dl")
	if err != nil {
		return err
	}
	defer os.RemoveAll(tmp)
	tgz := filepath.Join(tmp, "dl.tar.gz")
	if err := nimble.Download(url, tgz); err != nil {
		return err
	}
	if err := (nimble.Cmd{Name: "tar", Args: []string{"-xzf", tgz, "-C", tmp, fmt.Sprintf("--strip-components=%d", strip)}}).Do(); err != nil {
		return err
	}
	if err := os.MkdirAll(localBin(), 0o755); err != nil {
		return err
	}
	for _, f := range files {
		data, err := os.ReadFile(filepath.Join(tmp, f))
		if err != nil {
			return err
		}
		dst := filepath.Join(localBin(), filepath.Base(f))
		if err := os.WriteFile(dst+".new", data, 0o755); err != nil {
			return err
		}
		if err := os.Rename(dst+".new", dst); err != nil {
			return err
		}
	}
	return nil
}

// --- node -----------------------------------------------------------------------------

func nodeBin(p *config.Pins) string {
	return filepath.Join(os.Getenv("NVM_DIR"), "versions", "node", "v"+p.Node, "bin")
}

func node(p *config.Pins) error {
	if nimble.IsDebian() { // curl for nvm's downloads; the official Node binaries need libatomic
		if _, err := nimble.AptInstall("curl", "xz-utils", "libatomic1"); err != nil {
			return err
		}
	}
	nvm := os.Getenv("NVM_DIR")
	if err := nvmInstall(nvm); err != nil {
		return err
	}
	if !nimble.Exists(filepath.Join(nodeBin(p), "node")) {
		if err := cli.Wait("node "+p.Node, nimble.Cmd{Name: "bash", Quiet: true, Args: []string{"-c",
			`. "$NVM_DIR/nvm.sh" && nvm install --no-progress "$1"`, "nvm", p.Node}}.Do); err != nil {
			return err
		}
	}
	// the exact version, not e.g. "node" (= newest installed), so the default can't drift
	if nimble.ReadTrim(filepath.Join(nvm, "alias", "default")) != p.Node {
		if err := (nimble.Cmd{Name: "bash", Quiet: true, Args: []string{"-c", `. "$NVM_DIR/nvm.sh" && nvm alias default "$1"`, "nvm", p.Node}}).Do(); err != nil {
			return err
		}
	}
	return nodePackages(p, false)
}

// nodeUpdate is node's part of nimble update: nvm, npm and @nimblescape/typescript move to
// their newest release, and TypeScript to the one ts goes with. Node only moves with its pin.
func nodeUpdate(p *config.Pins) error {
	if err := nvmUpdate(os.Getenv("NVM_DIR")); err != nil {
		return err
	}
	return nodePackages(p, true)
}

// nodePackages come with node, in the pinned Node: npm and @nimblescape/typescript (the ts
// command) at their newest release, and the TypeScript ts goes with, installed globally by
// ts itself (ts install --global without a terminal: the TypeScript of VS Code). latest
// (nimble update) moves them on; otherwise only what's missing is installed. Each one runs
// only when it moves.
func nodePackages(p *config.Pins, latest bool) error {
	bin := nodeBin(p)
	tsMoved := false
	for _, pkg := range []string{"npm", "@nimblescape/typescript"} {
		have := nimble.JSONField(filepath.Join(filepath.Dir(bin), "lib", "node_modules", pkg, "package.json"), "version")
		if have != "" && !latest {
			continue
		}
		cmd := exec.Command(filepath.Join(bin, "npm"), "view", pkg, "version")
		cmd.Env = append(os.Environ(), npmEnv(p)...)
		out, _ := cmd.Output()
		newest := strings.TrimSpace(string(out))
		if have != "" && (newest == "" || newest == have) {
			continue
		}
		target := pkg + "@latest"
		if newest != "" {
			target = pkg + "@" + newest
		}
		if err := cli.Wait(fmt.Sprintf("npm install -g %s (was: %s)", target, orNone(have)), nimble.Cmd{Name: filepath.Join(bin, "npm"), Env: npmEnv(p),
			Args: []string{"install", "-g", "--no-fund", "--no-audit", "--loglevel=error", target}}.Do); err != nil {
			return err
		}
		tsMoved = tsMoved || pkg == "@nimblescape/typescript"
	}
	if tsInstalledFor[bin] || (!tsMoved && !latest && nimble.Exists(filepath.Join(bin, "tsc"))) {
		return nil // done in this run already (install, then update), or installed and ts didn't move
	}
	err := tsInstall(bin, npmEnv(p))
	if err == nil {
		tsInstalledFor[bin] = true
	}
	return err
}

// tsInstall moves the global TypeScript to the one ts goes with, as the other tools move: ts
// says first what it would do (ts install --global --dry-run), and nothing runs or shows while
// TypeScript stays. A ts that can't say (older than 0.3.6) installs as before. No terminal for
// ts (stdin and stdout aren't one): it takes VS Code's TypeScript, it doesn't ask.
func tsInstall(bin string, env []string) error {
	ts := filepath.Join(bin, "ts")
	msg := "TypeScript for ts (ts install --global)"
	if plan, ok := tsDryRun(ts, env); ok {
		if !plan.install {
			return nil
		}
		msg = "TypeScript → " + plan.version + " (was: " + orNone(plan.installed) + ")"
	}
	return cli.Wait(msg, nimble.Cmd{Name: ts, Env: env,
		Args: []string{"install", "--global"}, Quiet: true, Stdin: strings.NewReader("")}.Do)
}

// tsPlan is what ts install --global would do: install (or keep) version; installed is the
// global TypeScript now ("" for none).
type tsPlan struct {
	install            bool
	version, installed string
}

// tsDryRun asks ts install --global --dry-run. ok is false when ts gives no plan: an older ts
// (exit 2, unknown option), an error, or an answer nimble doesn't know.
func tsDryRun(ts string, env []string) (plan tsPlan, ok bool) {
	cmd := exec.Command(ts, "install", "--global", "--dry-run")
	cmd.Env = append(os.Environ(), env...)
	cmd.Stdin = strings.NewReader("")
	out, err := cmd.Output() // stderr stays out: an older ts names the unknown option there
	code := 0
	if ee, isExit := err.(*exec.ExitError); isExit {
		code = ee.ExitCode()
	} else if err != nil {
		return tsPlan{}, false
	}
	return parseTSDryRun(string(out), code)
}

var tsVersion = regexp.MustCompile(`^\d+\.\d+\.\d+(-[0-9A-Za-z.]+)?$`)

// parseTSDryRun reads the line of ts install --global --dry-run: "<state> <version> <installed>
// (<reason>)", state current with exit 0 or install with exit 100, installed a version or none.
// The reason is for people and stays unread.
func parseTSDryRun(out string, code int) (tsPlan, bool) {
	line, _, _ := strings.Cut(strings.TrimSpace(out), "\n")
	f := strings.Fields(line)
	if len(f) < 3 || !tsVersion.MatchString(f[1]) || (f[2] != "none" && !tsVersion.MatchString(f[2])) {
		return tsPlan{}, false
	}
	plan := tsPlan{version: f[1], installed: f[2]}
	if plan.installed == "none" {
		plan.installed = ""
	}
	switch {
	case f[0] == "current" && code == 0:
		return plan, true
	case f[0] == "install" && code == 100:
		plan.install = true
		return plan, true
	}
	return tsPlan{}, false
}

// tsInstalledFor remembers, per Node, that ts install --global ran in this run: apply installs
// what's missing, then updates — once is enough.
var tsInstalledFor = map[string]bool{}

func npmEnv(p *config.Pins) []string { return []string{"PATH=" + nodeBin(p) + ":" + os.Getenv("PATH")} }

// --- go -------------------------------------------------------------------------------

var majorSuffix = regexp.MustCompile(`^v[0-9]+$`)

// GoToolBin is the command name `go install` gives a package: its last path element, or
// the one before a major-version suffix (…/yq/v4 → yq).
func GoToolBin(pkg string) string {
	pkg, _, _ = strings.Cut(pkg, "@")
	parts := strings.Split(strings.Trim(pkg, "/"), "/")
	last := parts[len(parts)-1]
	if len(parts) > 1 && majorSuffix.MatchString(last) {
		last = parts[len(parts)-2]
	}
	return last
}

// GoBinDir is where `go install` puts commands: $GOBIN, else the first $GOPATH's bin ("" without Go).
func GoBinDir() string {
	if d := nimble.Output("go", "env", "GOBIN"); d != "" {
		return d
	}
	gopath := nimble.Output("go", "env", "GOPATH")
	if gopath == "" {
		return ""
	}
	return filepath.Join(filepath.SplitList(gopath)[0], "bin")
}

func goTools(p *config.Pins) error {
	dir := GoBinDir()
	if dir == "" {
		return nil
	}
	for _, pkg := range p.GoTools {
		if nimble.Exists(filepath.Join(dir, GoToolBin(pkg))) {
			continue
		}
		if !strings.Contains(pkg, "@") {
			pkg += "@latest"
		}
		if err := cli.Wait("go install "+pkg, nimble.Cmd{Name: "go", Args: []string{"install", pkg}}.Do); err != nil {
			return err
		}
	}
	return nil
}

// --- python (uv) ------------------------------------------------------------------------
// uv plays nvm + npm -g for Python: prebuilt Python versions, per-project selection via
// .python-version, virtual environments — the same on macOS and Debian.

func python(p *config.Pins) error {
	if err := uvInstall(p); err != nil {
		return err
	}
	if _, err := exec.LookPath("uv"); err != nil {
		return nil
	}
	if exec.Command("uv", "python", "find", "--no-project", "--no-config", p.Python).Run() != nil {
		if err := cli.Wait("python "+p.Python+" (uv)", nimble.Cmd{Name: "uv", Args: []string{"-q", "python", "install", p.Python}}.Do); err != nil {
			return fmt.Errorf("%w — uv may not know Python %s yet: nimble update brings uv up to date", err, p.Python)
		}
	}
	py := filepath.Join(localBin(), "python3")
	if nimble.Output(py, "-c", "import platform; print(platform.python_version())") != p.Python {
		if err := cli.Wait("default python → "+p.Python, nimble.Cmd{Name: "uv", Args: []string{"-q", "python", "install", "--default", "--force", p.Python}}.Do); err != nil {
			return err
		}
	}
	// global pin: used by `uv venv` / `uv run` outside projects with their own .python-version
	if nimble.ReadTrim(filepath.Join(nimble.XDGConfig(), "uv", ".python-version")) != p.Python {
		if err := (nimble.Cmd{Name: "uv", Args: []string{"-q", "python", "pin", "--global", p.Python}}).Do(); err != nil {
			return err
		}
	}
	installed := map[string]bool{}
	for _, l := range nimble.Lines(nimble.Output("uv", "tool", "list")) {
		if !strings.HasPrefix(l, "-") {
			installed[nimble.Field(l, 0)] = true
		}
	}
	for _, spec := range p.UVTools {
		fields := strings.FieldsFunc(spec, func(c rune) bool { return strings.ContainsRune("<>=!~@ [", c) })
		if len(fields) == 0 || installed[fields[0]] {
			continue
		}
		if err := cli.Wait("uv tool install "+spec, nimble.Cmd{Name: "uv", Args: []string{"-q", "tool", "install", spec}}.Do); err != nil {
			return err
		}
	}
	return nil
}

// --- rust (rustup) ---------------------------------------------------------------------

func rust(p *config.Pins) error {
	if nimble.IsDebian() { // cargo links with cc; most crates also need a C toolchain
		if _, err := nimble.AptInstall("build-essential"); err != nil {
			return err
		}
	}
	rustup := filepath.Join(nimble.Home(), ".cargo", "bin", "rustup")
	if !nimble.Exists(rustup) {
		target := map[string]string{
			"darwin/arm64": "aarch64-apple-darwin", "darwin/amd64": "x86_64-apple-darwin",
			"linux/arm64": "aarch64-unknown-linux-gnu", "linux/amd64": "x86_64-unknown-linux-gnu",
		}[runtime.GOOS+"/"+runtime.GOARCH]
		tmp, err := os.MkdirTemp("", "nimble-rustup")
		if err != nil {
			return err
		}
		defer os.RemoveAll(tmp)
		init := filepath.Join(tmp, "rustup-init")
		return cli.Wait("rustup + rust "+p.Rust, func() error {
			if err := nimble.Download("https://static.rust-lang.org/rustup/dist/"+target+"/rustup-init", init); err != nil {
				return err
			}
			if err := os.Chmod(init, 0o755); err != nil {
				return err
			}
			return nimble.Cmd{Name: init, Quiet: true, Args: []string{"-y", "--no-modify-path", "--profile", "default", "--default-toolchain", p.Rust}}.Do()
		})
	}
	if strings.HasPrefix(nimble.Output(rustup, "default"), p.Rust+"-") {
		return nil
	}
	return cli.Wait("rust "+p.Rust+" (rustup default)", func() error {
		if err := (nimble.Cmd{Name: rustup, Quiet: true, Args: []string{"toolchain", "install", "--profile", "default", p.Rust}}).Do(); err != nil {
			return err
		}
		return nimble.Cmd{Name: rustup, Quiet: true, Args: []string{"default", p.Rust}}.Do()
	})
}
