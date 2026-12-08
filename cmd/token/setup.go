package token

import (
	"bufio"
	"bytes"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"

	"github.com/MakeNowJust/heredoc"
	"github.com/nimblescape/nimble/pkg/config"
	"github.com/nimblescape/nimble/pkg/nimble"
	"github.com/nimblescape/nimble/pkg/setup"
	"github.com/nimblescape/nimble/seal"
	"github.com/spf13/cobra"
)

// The labels with which nimble sets a token's programs up (see setup/tokens.go).
var ghLabels = seal.Labels{"host": "github.com", "command": "gh", "env": "GH_TOKEN", "git": "github.com+gist.github.com"}

func newSetup() *cobra.Command {
	return &cobra.Command{
		Use:   "setup",
		Short: "Set tokens up on this Mac: the agent, its sealing key, gh's login sealed",
		Long: heredoc.Doc(`
			What nimble apply does for tokens on a Mac workstation, on its own:

			  - nimble agent runs as a launchd agent, and every shell's SSH_AUTH_SOCK points at
			    it: ssh forwards it to the managed hosts, where sealed tokens open with Touch ID
			    on this Mac — once, then within the grant (tokenGrant in nimble.yaml, 15m).
			  - this Mac's sealing key in the Secure Enclave (Touch ID), if it has none.
			  - gh's login: sealed as the token gh (labels command=gh env=GH_TOKEN
			    git=github.com+gist.github.com), opened once to check it, then gh is logged out.
			    gh and git get the token from then on — here and on every host.

			The steps that need Touch ID ask first, and only on a terminal.
		`),
		Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, args []string) error { return Setup() },
	}
}

// Setup sets tokens up on a Mac workstation (nimble token setup, and nimble apply on a
// terminal). Elsewhere it does nothing.
func Setup() error {
	if !setup.Darwin() {
		return nil
	}
	if err := setup.AgentService(false); err != nil {
		nimble.Warn("nimble agent: " + err.Error())
	}
	if !thisMacSeals() {
		if !nimble.Interactive() {
			nimble.Step("this Mac has no sealing key yet: nimble token setup (on a terminal, Touch ID)")
			return nil
		}
		if !nimble.Confirm("Create this Mac's sealing key in its Secure Enclave (Touch ID), for sealed tokens?", true) {
			return nil
		}
		if err := enclaveKey(defaultKeyType); err != nil {
			return err
		}
	}
	if err := importGh(); err != nil {
		return err
	}
	// the programs and git helpers of every sealed token, also ones sealed earlier
	if err := setup.TokenShims(); err != nil {
		return err
	}
	return setup.GitHelpers()
}

// thisMacSeals reports whether a registered sealing key is in this Mac's Secure Enclave.
func thisMacSeals() bool {
	rs, _ := seal.Recipients()
	keys, _ := seal.EnclaveKeys()
	for _, r := range rs {
		for _, k := range keys {
			if r.Kind == seal.KindEnclave && k.KeyExchange && bytes.Equal(k.Public, r.Public) {
				return true
			}
		}
	}
	return false
}

var ghAccount = regexp.MustCompile(`account (\S+)`)

// importGh seals gh's login when no sealed token stands in for gh yet, checks that it opens,
// commits it and logs gh out: gh and git take the sealed token from then on.
func importGh() error {
	if _, err := exec.LookPath("gh"); err != nil {
		return nil
	}
	all, _ := seal.List()
	for _, t := range all {
		if t.Sealed() && t.Labels["command"] == "gh" {
			return nil
		}
	}
	ghCmd := func(args ...string) *exec.Cmd {
		c := exec.Command("gh", args...)
		c.Env = append(os.Environ(), "GH_TOKEN=", "GITHUB_TOKEN=") // gh's own login, not a token in the environment
		return c
	}
	out, err := ghCmd("auth", "token", "--hostname", "github.com").Output()
	secret := bytes.TrimSpace(out)
	if err != nil || len(secret) == 0 {
		return nil // gh isn't logged in
	}
	defer clearBytes(secret)
	if !nimble.Interactive() {
		nimble.Step("gh's login isn't sealed yet: nimble token setup (on a terminal, Touch ID)")
		return nil
	}
	if !nimble.Confirm("Seal gh's login as a token (Touch ID once to check it) and log gh out? gh and git then take the sealed token, here and on the hosts.", true) {
		return nil
	}
	if err := nimble.Editable(); err != nil {
		return err
	}
	name := "gh"
	if _, err := seal.Get(name); err == nil {
		name = "github"
	}
	labels := seal.Labels{}
	for k, v := range ghLabels {
		labels[k] = v
	}
	status, _ := ghCmd("auth", "status", "--hostname", "github.com").CombinedOutput()
	user := ""
	if m := ghAccount.FindSubmatch(status); m != nil {
		user = string(m[1])
		labels["user"] = user
	}
	rs, err := seal.Recipients()
	if err != nil {
		return err
	}
	tok, err := seal.Seal(name, labels, secret, rs)
	if err != nil {
		return err
	}
	path := filepath.Join(seal.Dir(), name+".yaml")
	if err := tok.Save(path); err != nil {
		return err
	}
	nimble.Step("check the sealed token: one Touch ID")
	back, err := seal.Load(path)
	var opened []byte
	if err == nil {
		opened, err = back.Open()
	}
	if err != nil || !bytes.Equal(opened, secret) {
		_ = os.Remove(path)
		if err == nil {
			err = errors.New("it opened to another secret")
		}
		return fmt.Errorf("gh's login stays as it is — the sealed token didn't open: %w", err)
	}
	clearBytes(opened)
	nimble.Say("gh's login sealed as the token " + name + " → " + nimble.Tilde(path))
	if err := record("tokens: "+name+", sealed from gh's login", path); err != nil {
		return err
	}
	logout := []string{"auth", "logout", "--hostname", "github.com"}
	if user != "" {
		logout = append(logout, "--user", user)
	}
	if out, err := ghCmd(logout...).CombinedOutput(); err != nil {
		nimble.Warn("gh auth logout: " + strings.TrimSpace(string(out)))
	} else {
		nimble.Say("gh logged out of github.com: its token is only sealed now")
	}
	if err := setup.TokenShims(); err != nil { // gh with the token, for every caller
		return err
	}
	if err := setup.GitHelpers(); err != nil { // git's credential helper
		return err
	}
	c, _ := config.Load()
	grant := config.DefaultTokenGrant
	if c != nil {
		grant = c.Grant()
	}
	nimble.Step(fmt.Sprintf("gh and git open the token with Touch ID, then for %s per use (tokenGrant in nimble.yaml); locking the screen ends it", grant))
	nimble.Step("in this shell from its next start (exec $SHELL); the hosts get it with nimble update <host> after nimble push")
	return nil
}

func newGitCredential() *cobra.Command {
	return &cobra.Command{
		Use:         "git-credential <name> [get|store|erase]",
		Short:       "git's credential helper: the password for a host of the token's git label",
		Hidden:      true, // nimble apply puts it into ~/.gitconfig
		Annotations: nimble.ForPrograms(),
		Args:        cobra.RangeArgs(1, 2),
		RunE: func(cmd *cobra.Command, args []string) error {
			action := "get"
			if len(args) > 1 {
				action = args[1]
			}
			attrs := map[string]string{} // git's request: key=value lines up to a blank one
			sc := bufio.NewScanner(os.Stdin)
			for sc.Scan() && sc.Text() != "" {
				k, v, _ := strings.Cut(sc.Text(), "=")
				attrs[k] = v
			}
			if action != "get" || attrs["protocol"] != "https" {
				return nil // nimble stores nothing: the token is the password
			}
			t, err := resolve(args[0])
			if err != nil {
				return err
			}
			ok := false
			for _, h := range setup.GitLabelHosts(t.Labels["git"]) {
				ok = ok || h == attrs["host"]
			}
			if !ok {
				return nil // not this token's host: git asks its other helpers
			}
			secret, err := t.Open()
			if err != nil {
				return err
			}
			defer clearBytes(secret)
			user := t.Labels["user"]
			if user == "" {
				user = "x-access-token"
			}
			_, err = fmt.Fprintf(os.Stdout, "username=%s\npassword=%s\n", user, secret)
			return err
		},
	}
}
