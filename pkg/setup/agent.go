package setup

import (
	"fmt"
	"html"
	"os"
	"os/exec"
	"path/filepath"
	"strings"

	"github.com/nimblescape/nimble/cli"
	"github.com/nimblescape/nimble/pkg/nimble"
)

// On a Mac workstation nimble agent runs all the time: a launchd agent of the user starts it
// at login and again when it ends. Every shell points SSH_AUTH_SOCK at it (the managed
// dotfiles), so ssh forwards it to the managed hosts and a sealed token opens there with
// Touch ID on the Mac, and here too, within its grant (seal.Grants). It passes every ssh
// request on to macOS's own agent, the SSH_AUTH_SOCK launchd gives it.

// AgentLabel names nimble agent's launchd job.
const AgentLabel = "com.nimblescape.nimble.agent"

// AgentSocket is where nimble agent listens (cmd/token's default).
func AgentSocket() string { return nimble.CacheDir("agent", "agent.sock") }

func agentPlistPath() string {
	return filepath.Join(nimble.Home(), "Library", "LaunchAgents", AgentLabel+".plist")
}

// agentPlist is the launchd job for the nimble binary bin.
func agentPlist(bin string) string {
	e := html.EscapeString
	log := nimble.CacheDir("agent", "agent.log")
	return `<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<!-- Written by nimble apply: nimble agent, the ssh agent that opens sealed tokens. Don't edit. -->
<plist version="1.0">
<dict>
	<key>Label</key>
	<string>` + AgentLabel + `</string>
	<key>ProgramArguments</key>
	<array>
		<string>` + e(bin) + `</string>
		<string>agent</string>
	</array>
	<key>EnvironmentVariables</key>
	<dict>
		<key>NIMBLE_HOME</key>
		<string>` + e(nimble.Repo()) + `</string>
	</dict>
	<key>RunAtLoad</key>
	<true/>
	<key>KeepAlive</key>
	<true/>
	<key>ProcessType</key>
	<string>Interactive</string>
	<key>StandardOutPath</key>
	<string>` + e(log) + `</string>
	<key>StandardErrorPath</key>
	<string>` + e(log) + `</string>
</dict>
</plist>
`
}

// InstalledBin is the installed nimble, which the launchd job and git run: ~/.local/bin/nimble
// (a release or a build from NIMBLE_SRC), else Homebrew's; "" for one that isn't installed
// (go run, tests).
func InstalledBin() string {
	if bin := filepath.Join(nimble.Home(), ".local", "bin", "nimble"); nimble.Exists(bin) {
		return bin
	}
	if bin := filepath.Join(nimble.BrewPrefix(), "bin", "nimble"); nimble.Exists(bin) {
		return bin
	}
	return ""
}

// InstalledStamp tells two versions of the installed nimble apart (a rebuild or an upgrade
// replaces the file): another stamp than before means that this process runs the old code.
func InstalledStamp() string {
	fi, err := os.Stat(InstalledBin())
	if err != nil {
		return ""
	}
	return fmt.Sprintf("%d %d", fi.Size(), fi.ModTime().UnixNano())
}

// AgentService keeps nimble agent's launchd job in place and running on this Mac: written
// and loaded when missing or changed, restarted with restart (a new nimble binary).
func AgentService(restart bool) error {
	bin := InstalledBin()
	if !Darwin() || bin == "" {
		return nil
	}
	if err := os.MkdirAll(filepath.Dir(AgentSocket()), 0o700); err != nil {
		return err
	}
	path, want := agentPlistPath(), agentPlist(bin)
	changed := nimble.ReadTrim(path) != strings.TrimSpace(want)
	if changed {
		if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
			return err
		}
		if err := os.WriteFile(path, []byte(want), 0o644); err != nil {
			return err
		}
	}
	job := fmt.Sprintf("gui/%d", os.Getuid())
	loaded := exec.Command("launchctl", "print", job+"/"+AgentLabel).Run() == nil
	launchctl := func(args ...string) error {
		return nimble.Cmd{Name: "launchctl", Args: args, Quiet: true}.Do()
	}
	switch {
	case !loaded:
		if err := launchctl("bootstrap", job, path); err != nil {
			return fmt.Errorf("start nimble agent (launchctl bootstrap %s %s): %w", job, nimble.Tilde(path), err)
		}
		cli.Say("nimble agent runs as a launchd agent (" + AgentLabel + ")")
	case changed:
		_ = launchctl("bootout", job+"/"+AgentLabel)
		if err := launchctl("bootstrap", job, path); err != nil {
			return err
		}
		cli.Say("nimble agent: launchd job updated")
	case restart:
		if err := launchctl("kickstart", "-k", job+"/"+AgentLabel); err != nil {
			return err
		}
		cli.Say("nimble agent restarted with the new nimble")
	}
	return nil
}

// agentEnv is the line of the managed dotfiles that points SSH_AUTH_SOCK at nimble agent on
// a Mac, while its socket is there.
func agentEnv() string {
	s := `"$NIMBLE_HOME/cache/agent/agent.sock"`
	return `[ -S ` + s + ` ] && export SSH_AUTH_SOCK=` + s + `   # nimble agent: ssh, and sealed tokens with Touch ID grants`
}
