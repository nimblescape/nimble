package setup

import (
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"sort"
	"strings"

	"github.com/nimblescape/nimble/pkg/nimble"
	"github.com/nimblescape/nimble/seal"
)

// A sealed token's labels say which programs use it, so nimble sets them up on every
// machine — the Mac and, from their snapshot, the hosts:
//
//	command=gh env=GH_TOKEN      gh runs with GH_TOKEN from the token (a shell function in
//	                             the alias file: nimble token run gh=GH_TOKEN -- gh …)
//	git=github.com+gist.github.com  git takes its https password for these hosts (joined by
//	                             +: a label has no commas) from the token (a credential
//	                             helper in ~/.gitconfig)
//
// The token opens through nimble agent: Touch ID once, then within the grant.

var (
	labelEnv     = regexp.MustCompile(`^[A-Z_][A-Z0-9_]*$`)
	labelCommand = regexp.MustCompile(`^[A-Za-z0-9_][A-Za-z0-9_.+-]*$`)
	labelHost    = regexp.MustCompile(`^[a-z0-9][a-z0-9.-]*$`)
)

// tokenUse is a program that runs with tokens in environment variables.
type tokenUse struct {
	command string
	vars    []string // name=VARIABLE, as nimble token run takes them
}

// tokens are the sealed tokens nimble finds: this machine's own and the config repo's (on a
// host: its snapshot). A token in clear text sets nothing up.
func tokens() []*seal.Token {
	ts, _ := seal.List()
	var out []*seal.Token
	for _, t := range ts {
		if t.Sealed() {
			out = append(out, t)
		}
	}
	return out
}

// tokenUses are the programs of the tokens' command and env labels, sorted by command.
func tokenUses(ts []*seal.Token) []tokenUse {
	by := map[string]*tokenUse{}
	for _, t := range ts {
		cmd, env := t.Labels["command"], t.Labels["env"]
		if !labelCommand.MatchString(cmd) || !labelEnv.MatchString(env) || seal.CheckName(t.Name) != nil {
			continue
		}
		if by[cmd] == nil {
			by[cmd] = &tokenUse{command: cmd}
		}
		by[cmd].vars = append(by[cmd].vars, t.Name+"="+env)
	}
	var out []tokenUse
	for _, u := range by {
		sort.Strings(u.vars)
		out = append(out, *u)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].command < out[j].command })
	return out
}

// tokenFunctions are the shell functions of the alias file for uses.
func tokenFunctions(uses []tokenUse) string {
	if len(uses) == 0 {
		return ""
	}
	var b strings.Builder
	b.WriteString("\n# programs that take a sealed token (its labels command and env): Touch ID once, then within the grant\n")
	for _, u := range uses {
		fmt.Fprintf(&b, "%s() { command nimble token run %s -- %s \"$@\"; }\n", u.command, strings.Join(u.vars, " "), u.command)
	}
	return b.String()
}

// GitLabelHosts splits a token's git label: hosts joined by +.
func GitLabelHosts(label string) []string {
	var out []string
	for _, h := range strings.Split(label, "+") {
		if h = strings.TrimSpace(h); h != "" {
			out = append(out, h)
		}
	}
	return out
}

// gitHosts maps each host of the tokens' git labels to the token that answers for it (the
// first by name, if two do).
func gitHosts(ts []*seal.Token) map[string]string {
	out := map[string]string{}
	for _, t := range ts {
		if seal.CheckName(t.Name) != nil {
			continue
		}
		for _, h := range GitLabelHosts(t.Labels["git"]) {
			if h = strings.TrimSpace(h); labelHost.MatchString(h) {
				if cur, ok := out[h]; !ok || t.Name < cur {
					out[h] = t.Name
				}
			}
		}
	}
	return out
}

// clearPlainGhLogin: on a Linux host gh keeps its login as a token in clear text in
// ~/.config/gh/hosts.yml. Once a sealed token stands in for it (labels command=gh), apply
// logs gh out there. On the Mac nimble token setup does it, after the sealed token opened.
func clearPlainGhLogin(ts []*seal.Token) {
	if !nimble.IsSnapshot() {
		return
	}
	sealed := ""
	for _, t := range ts {
		if t.Labels["command"] == "gh" {
			sealed = t.Name
		}
	}
	file := filepath.Join(nimble.Home(), ".config", "gh", "hosts.yml")
	if _, err := exec.LookPath("gh"); err != nil || sealed == "" {
		return
	}
	for i := 0; i < 5 && strings.Contains(nimble.ReadTrim(file), "oauth_token"); i++ { // one account at a time
		cmd := exec.Command("gh", "auth", "logout", "--hostname", "github.com")
		cmd.Env = append(withoutEnv("GH_TOKEN", "GITHUB_TOKEN"), "GH_PROMPT_DISABLED=1")
		if err := cmd.Run(); err != nil {
			nimble.Warn("gh: its login is a token in clear text in ~/.config/gh/hosts.yml, and gh auth logout failed: " + err.Error())
			return
		}
		nimble.Say("gh: logged out of github.com here — its token was in clear text; gh takes the sealed token " + sealed + " now")
	}
}

// withoutEnv is this process's environment without the named variables.
func withoutEnv(names ...string) []string {
	var out []string
outer:
	for _, kv := range os.Environ() {
		for _, n := range names {
			if strings.HasPrefix(kv, n+"=") {
				continue outer
			}
		}
		out = append(out, kv)
	}
	return out
}

// nimbleBin is how git calls nimble: the installed binary by its full path, as an editor
// runs git without the shell's PATH.
func nimbleBin() string {
	if bin := agentBin(); bin != "" {
		return bin
	}
	if bin := filepath.Join(nimble.Home(), ".local", "bin", "nimble"); nimble.Exists(bin) {
		return bin
	}
	return "nimble"
}

// gitHelper is the credential helper value for token name.
func gitHelper(name string) string { return "!" + nimbleBin() + " token git-credential " + name }

// GitHelpers keeps ~/.gitconfig's credential helpers in step with the tokens' git labels:
// for each host, git asks nimble (the token) and nothing else; a host whose token is gone
// loses nimble's helper again.
func GitHelpers() error {
	if _, err := exec.LookPath("git"); err != nil {
		return nil
	}
	file := filepath.Join(nimble.Home(), ".gitconfig")
	want := gitHosts(tokens())
	git := func(args ...string) (string, error) {
		out, err := exec.Command("git", append([]string{"config", "--file", file}, args...)...).Output()
		return strings.TrimSpace(string(out)), err
	}
	// hosts that have a helper of nimble's now
	have := map[string]bool{}
	if out, _ := git("--get-regexp", `^credential\..*\.helper$`); out != "" {
		for _, l := range strings.Split(out, "\n") {
			key, val, _ := strings.Cut(l, " ")
			if strings.Contains(val, " token git-credential ") {
				host := strings.TrimSuffix(strings.TrimPrefix(key, "credential.https://"), ".helper")
				have[host] = true
			}
		}
	}
	for host, name := range want {
		key := "credential.https://" + host + ".helper"
		cur, _ := git("--get-all", key)
		if cur == "\n"+gitHelper(name) || cur == gitHelper(name) { // "" then nimble's: the only helper
			continue
		}
		_, _ = git("--unset-all", key)
		if _, err := git("--add", key, ""); err != nil { // an empty helper drops the ones before
			return err
		}
		if _, err := git("--add", key, gitHelper(name)); err != nil {
			return err
		}
		nimble.Say("git takes https://" + host + " passwords from the sealed token " + name + " (~/.gitconfig)")
	}
	for host := range have {
		if _, ok := want[host]; !ok {
			_, _ = git("--unset-all", "credential.https://"+host+".helper")
			nimble.Say("git: no sealed token for https://" + host + " any more — nimble's credential helper removed")
		}
	}
	return nil
}
