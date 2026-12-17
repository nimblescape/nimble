package nimble

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io"
	"net/http"
	"os"
	"os/exec"
	"strings"
	"time"

	"github.com/nimblescape/nimble/cli"
)

// ForPrograms annotates a command that programs run, not people: git's credential helper,
// the agent and its children. No reminder of unpublished changes follows it (git would show
// it twice at every pull from GitHub).
func ForPrograms() map[string]string { return map[string]string{forPrograms: "yes"} }

const forPrograms = "nimble.forPrograms"

// IsForPrograms reports whether a command's annotations are ForPrograms'.
func IsForPrograms(annotations map[string]string) bool { return annotations[forPrograms] == "yes" }

// Cmd describes a command to run.
type Cmd struct {
	Name  string
	Args  []string
	Env   []string  // added to the environment
	Dir   string    // working directory
	Quiet bool      // discard stdout (stderr stays visible)
	Stdin io.Reader // default: the terminal
	// ErrCopy, if set, also gets everything that the command writes to stderr.
	ErrCopy io.Writer
}

// Do runs the command. Under a Wait its output first stops the spinner.
func (c Cmd) Do() error {
	cmd := exec.Command(c.Name, c.Args...)
	cmd.Dir = c.Dir
	cmd.Env = append(os.Environ(), c.Env...)
	cmd.Stdin, cmd.Stdout, cmd.Stderr = os.Stdin, cli.Stdout(), cli.Stderr()
	if c.Stdin != nil {
		cmd.Stdin = c.Stdin
	}
	if c.Quiet {
		cmd.Stdout = io.Discard
	}
	if c.ErrCopy != nil {
		cmd.Stderr = io.MultiWriter(cmd.Stderr, c.ErrCopy)
	}
	if err := cli.Exec(cmd); err != nil {
		return fmt.Errorf("%s %s: %w", c.Name, strings.Join(c.Args, " "), err)
	}
	return nil
}

// AsRoot runs a command as root: directly when nimble is root, else through sudo.
func AsRoot(c Cmd) error {
	if os.Geteuid() != 0 {
		cli.StopSpinner() // sudo may ask for a password (on the terminal, not through stderr)
		args := []string{}
		if len(c.Env) > 0 {
			args = append(args, "env")
			args = append(args, c.Env...)
			c.Env = nil
		}
		c.Args = append(append(args, c.Name), c.Args...)
		c.Name = "sudo"
	}
	return c.Do()
}

// Download fetches a URL into a file.
func Download(url, path string) error {
	c := &http.Client{Timeout: 10 * time.Minute}
	resp, err := c.Get(url)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("%s: %s", url, resp.Status)
	}
	f, err := os.Create(path)
	if err != nil {
		return err
	}
	if _, err := io.Copy(f, resp.Body); err != nil {
		f.Close()
		return err
	}
	return f.Close()
}

// VerifySHA256 checks a downloaded file against a checksums.txt (lines "<sha256>  <name>",
// as GoReleaser and sha256sum write them).
func VerifySHA256(file, sumsFile, name string) error {
	f, err := os.Open(file)
	if err != nil {
		return err
	}
	defer f.Close()
	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		return err
	}
	got := hex.EncodeToString(h.Sum(nil))
	for _, l := range Lines(ReadTrim(sumsFile)) {
		if fields := strings.Fields(l); len(fields) == 2 && fields[0] == got && strings.TrimPrefix(fields[1], "*") == name {
			return nil
		}
	}
	return fmt.Errorf("checksum mismatch for %s — not using it", name)
}

// URLExists reports whether a URL answers 200 OK to a HEAD request.
func URLExists(url string) bool {
	c := &http.Client{Timeout: 20 * time.Second}
	resp, err := c.Head(url)
	if err != nil {
		return false
	}
	resp.Body.Close()
	return resp.StatusCode == http.StatusOK
}

// DebInstalled reports whether a Debian package is installed.
func DebInstalled(pkg string) bool {
	return strings.Contains(Output("dpkg-query", "-W", "-f=${Status}", pkg), "install ok installed")
}

// AptInstall installs the missing ones of the given Debian packages; it returns those it installed.
func AptInstall(pkgs ...string) ([]string, error) {
	var missing []string
	for _, p := range pkgs {
		if !DebInstalled(p) {
			missing = append(missing, p)
		}
	}
	if len(missing) == 0 {
		return nil, nil
	}
	return missing, cli.Wait("apt install "+strings.Join(missing, " "), func() error {
		return AptGetInstall(append([]string{"--no-install-recommends"}, missing...)...)
	})
}

// AptGetInstall runs apt-get update and then apt-get install -y -qq with the given arguments,
// as root. When apt-get could not fetch a file, it runs both again after each of aptWaits.
func AptGetInstall(args ...string) error {
	return aptRetry(aptWaits, time.Sleep, func(stderr io.Writer) error {
		if err := AsRoot(Cmd{Name: "apt-get", Args: []string{"update", "-qq"}, Quiet: true, ErrCopy: stderr}); err != nil {
			return err
		}
		return AsRoot(Cmd{Name: "apt-get", Args: append([]string{"install", "-y", "-qq"}, args...),
			Env: []string{"DEBIAN_FRONTEND=noninteractive"}, Quiet: true, ErrCopy: stderr})
	})
}

// aptWaits are the waits before AptGetInstall tries again. A Debian or Ubuntu mirror can
// answer 404 Not Found for a package file that its index already names, while the mirror
// still syncs. A new apt-get update and a later try then get the file.
var aptWaits = []time.Duration{30 * time.Second, 90 * time.Second}

// aptRetry runs run, and runs it again after each wait while it fails and its stderr shows
// that apt-get could not fetch a file. It returns the error of the last run.
func aptRetry(waits []time.Duration, sleep func(time.Duration), run func(stderr io.Writer) error) error {
	for try := 0; ; try++ {
		var stderr strings.Builder
		err := run(&stderr)
		if err == nil || try == len(waits) || !aptFetchFailed(stderr.String()) {
			return err
		}
		cli.Warn(fmt.Sprintf("apt-get could not fetch a file from the mirror; apt-get update and try %d of %d in %s",
			try+2, len(waits)+1, waits[try]))
		sleep(waits[try])
	}
}

// aptFetchFailed reports whether the stderr of apt-get shows that a file could not be
// fetched, such as a 404 Not Found from a mirror that still syncs.
func aptFetchFailed(stderr string) bool {
	return strings.Contains(stderr, "Failed to fetch") || strings.Contains(stderr, "Unable to fetch")
}

// GoArch maps `uname -m` to Go's architecture names.
func GoArch(machine string) string {
	switch machine {
	case "x86_64", "amd64":
		return "amd64"
	case "aarch64", "arm64":
		return "arm64"
	}
	return machine
}
