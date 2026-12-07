package setup

import (
	"crypto/ecdh"
	"crypto/rand"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/nimblescape/nimble/seal"
)

// sealTo writes a sealed token into dir, for a throwaway key.
func sealTo(t *testing.T, dir, name string, labels seal.Labels) {
	t.Helper()
	k, err := ecdh.P256().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tok, err := seal.Seal(name, labels, []byte("secret-"+name), []seal.Recipient{{Name: "enclave/mac", Kind: seal.KindEnclave, Public: k.PublicKey().Bytes(), Handle: []byte("h")}})
	if err != nil {
		t.Fatal(err)
	}
	if err := tok.Save(filepath.Join(dir, name+".yaml")); err != nil {
		t.Fatal(err)
	}
}

// The labels command and env make a shell function; git makes a credential helper. Bad
// values make nothing.
func TestTokenUses(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("XDG_CONFIG_HOME", "")
	repo := filepath.Join(home, ".nimble")
	t.Setenv("NIMBLE_HOME", repo)
	dir := filepath.Join(repo, "tokens")
	sealTo(t, dir, "gh", seal.Labels{"command": "gh", "env": "GH_TOKEN", "git": "github.com+gist.github.com"})
	sealTo(t, dir, "cherry", seal.Labels{"command": "terraform", "env": "CHERRY_AUTH_TOKEN"})
	sealTo(t, dir, "bad", seal.Labels{"command": "a/b", "env": "lower", "git": "Bad.Host"})
	os.WriteFile(filepath.Join(dir, "plain"), []byte("clear\n"), 0o600) // a token in clear text sets nothing up

	ts := tokens()
	if len(ts) != 3 {
		t.Fatalf("sealed tokens: %d", len(ts))
	}
	fns := tokenFunctions(tokenUses(ts))
	for _, w := range []string{`gh() { command nimble token run gh=GH_TOKEN -- gh "$@"; }`,
		`terraform() { command nimble token run cherry=CHERRY_AUTH_TOKEN -- terraform "$@"; }`} {
		if !strings.Contains(fns, w) {
			t.Errorf("missing %q in\n%s", w, fns)
		}
	}
	if strings.Contains(fns, "a/b") || strings.Contains(fns, "lower") {
		t.Errorf("bad labels made a function:\n%s", fns)
	}
	hosts := gitHosts(ts)
	if hosts["github.com"] != "gh" || hosts["gist.github.com"] != "gh" || len(hosts) != 2 {
		t.Errorf("git hosts: %v", hosts)
	}

	// git's credential helpers in ~/.gitconfig: nimble's alone, kept as they are, gone with the token
	if _, err := exec.LookPath("git"); err != nil {
		t.Skip("no git")
	}
	cfg := filepath.Join(home, ".gitconfig")
	os.WriteFile(cfg, []byte("[credential \"https://github.com\"]\n\thelper =\n\thelper = !/opt/homebrew/bin/gh auth git-credential\n"), 0o644)
	if err := GitHelpers(); err != nil {
		t.Fatal(err)
	}
	get := func(key string) string {
		out, _ := exec.Command("git", "config", "--file", cfg, "--get-all", key).Output()
		return string(out)
	}
	want := "\n" + gitHelper("gh") + "\n"
	if got := get("credential.https://github.com.helper"); got != want || get("credential.https://gist.github.com.helper") != want {
		t.Fatalf("helpers: %q", got)
	}
	before, _ := os.ReadFile(cfg)
	if err := GitHelpers(); err != nil {
		t.Fatal(err)
	}
	if after, _ := os.ReadFile(cfg); string(after) != string(before) {
		t.Error("a second run changed ~/.gitconfig")
	}
	os.Remove(filepath.Join(dir, "gh.yaml"))
	if err := GitHelpers(); err != nil {
		t.Fatal(err)
	}
	if got := get("credential.https://github.com.helper"); strings.Contains(got, "token git-credential") {
		t.Errorf("helper left after the token went: %q", got)
	}
}

func TestAgentSetup(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("NIMBLE_HOME", filepath.Join(home, ".nimble"))
	p := agentPlist("/Users/me/.local/bin/nimble")
	for _, w := range []string{"<string>" + AgentLabel + "</string>", "<string>/Users/me/.local/bin/nimble</string>", "<string>agent</string>",
		"<key>KeepAlive</key>", "<key>NIMBLE_HOME</key>"} {
		if !strings.Contains(p, w) {
			t.Errorf("missing %q in the launchd job", w)
		}
	}
	if runtime.GOOS == "darwin" {
		f := filepath.Join(home, "agent.plist")
		os.WriteFile(f, []byte(p), 0o644)
		if out, err := exec.Command("plutil", "-lint", f).CombinedOutput(); err != nil {
			t.Errorf("plutil: %s", out)
		}
	}
	// a Mac's dotfiles point SSH_AUTH_SOCK at the agent; a host's don't
	for _, name := range []string{".zshenv", ".bashrc", ".profile"} {
		has := strings.Contains(strings.Join(stubBody(name), "\n"), "SSH_AUTH_SOCK")
		if has != Darwin() {
			t.Errorf("%s: SSH_AUTH_SOCK line %v on darwin=%v", name, has, Darwin())
		}
	}
	// the line works in sh: set only while the socket is there
	short, err := os.MkdirTemp("", "nh") // short: a unix socket path has ~100 bytes
	if err != nil {
		t.Fatal(err)
	}
	defer os.RemoveAll(short)
	sh := func() string { // the line ends in a comment: the echo goes on the next line
		out, _ := exec.Command("sh", "-c", "unset SSH_AUTH_SOCK; NIMBLE_HOME="+short+"\n"+agentEnv()+"\necho \"[$SSH_AUTH_SOCK]\"").Output()
		return strings.TrimSpace(string(out))
	}
	if got := sh(); got != "[]" {
		t.Errorf("without the socket: %s", got)
	}
	sock := filepath.Join(short, "cache", "agent", "agent.sock")
	os.MkdirAll(filepath.Dir(sock), 0o700)
	l, err := net.Listen("unix", sock)
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	if got := sh(); got != "["+sock+"]" {
		t.Errorf("with the socket: %s", got)
	}
}
