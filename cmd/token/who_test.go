package token

import (
	"bytes"
	"crypto/hpke"
	"encoding/binary"
	"strings"
	"testing"

	"github.com/nimblescape/nimble/pkg/sudoconfirm"
	"github.com/nimblescape/nimble/seal"
)

func TestDescribeArgs(t *testing.T) {
	t.Setenv("NIMBLE_HOME", t.TempDir()) // no hosts: a shared connection's host stays unknown
	for args, want := range map[string]string{
		"ssh: /Users/hs/.ssh/cm-dedd067e428b5b55a1f22a0327eed98abc0fa624 [mux]": "ssh",
		"ssh swan": "ssh to swan",
		"/opt/homebrew/bin/ssh -t -o ControlPath=none debian@grizzly nimble update": "ssh to grizzly",
		"ssh -J swan -p 2222 -l debian grizzly":                                     "ssh to grizzly",
		"ssh -A -- htldvm":                                                          "ssh to htldvm",
		"/Users/hs/.local/bin/nimble token run gh=GH_TOKEN -- gh mmc pull":          "gh",
		"nimble token git-credential gh get":                                        "git",
		"nimble token print gh":                                                     "nimble token print",
		"/usr/bin/ssh-add -l":                                                       "ssh-add",
	} {
		if got := describeArgs(strings.Fields(args)); got != want {
			t.Errorf("%q → %q, want %q", args, got, want)
		}
	}
}

// Where a requester was started: past shells and helpers to the first app, a nimble command
// or another program.
func TestOriginOf(t *testing.T) {
	chain := func(procs ...proc) func(int) (proc, bool) { // pid 10, 11, … each the parent of the one before
		return func(pid int) (proc, bool) {
			if i := pid - 10; i >= 0 && i < len(procs) {
				return procs[i], true
			}
			return proc{}, false
		}
	}
	iterm := proc{ppid: 1, comm: "/Applications/iTerm.app/Contents/MacOS/iTerm2"}
	for name, tc := range map[string]struct {
		lookup func(int) (proc, bool)
		want   string
	}{
		"a shell in iTerm": {chain(proc{ppid: 11, comm: "/bin/zsh"}, proc{ppid: 12, comm: "/usr/bin/login"}, iterm), "in iTerm"},
		"git's helper, then git": {chain(proc{ppid: 11, comm: "/usr/libexec/git-core/git-remote-https"},
			proc{ppid: 12, comm: "/usr/bin/git"}, proc{ppid: 13, comm: "-zsh"}, iterm), "in iTerm"},
		"Xcode's git (what /usr/bin/git runs) isn't Xcode": {chain(
			proc{ppid: 11, comm: "/Applications/Xcode.app/Contents/Developer/usr/libexec/git-core/git-remote-https"},
			proc{ppid: 12, comm: "/Applications/Xcode.app/Contents/Developer/usr/bin/git"}, proc{ppid: 13, comm: "-zsh"}, iterm), "in iTerm"},
		"a tool an app ships": {chain(proc{ppid: 11, comm: "/Applications/Docker.app/Contents/Resources/bin/docker"}, iterm), "in docker"},
		"nimble update":       {chain(proc{ppid: 11, comm: "/Users/x/.local/bin/nimble", args: []string{"nimble", "update", "swan"}}, iterm), "for nimble update"},
		"nimble's own wrapper": {chain(proc{ppid: 11, comm: "/Users/x/.local/bin/nimble", args: []string{"nimble", "token", "run", "gh=GH_TOKEN", "--", "gh"}},
			proc{ppid: 12, comm: "/bin/zsh"}, iterm), "in iTerm"},
		"an editor": {chain(proc{ppid: 11, comm: "/bin/zsh"},
			proc{ppid: 1, comm: "/Applications/Visual Studio Code.app/Contents/Frameworks/Code Helper (Plugin).app/Contents/MacOS/Code Helper (Plugin)"}), "in Visual Studio Code"},
		"iTerm's shell server": {chain(proc{ppid: 11, comm: "/bin/zsh"}, proc{ppid: 12, comm: "/usr/bin/login"},
			proc{ppid: 1, comm: "/Users/hs/Library/Application Support/iTerm2/iTermServer-3.7.9"}), "in iTerm2"},
		"tmux":    {chain(proc{ppid: 11, comm: "/bin/zsh"}, proc{ppid: 1, comm: "/opt/homebrew/bin/tmux"}), "in tmux"},
		"nothing": {chain(proc{ppid: 1, comm: "/bin/zsh"}), ""},
	} {
		if got := originOf(10, tc.lookup); got != tc.want {
			t.Errorf("%s: %q, want %q", name, got, tc.want)
		}
	}
}

// sshString encodes an ssh string.
func sshString(b []byte) []byte {
	var n [4]byte
	binary.BigEndian.PutUint32(n[:], uint32(len(b)))
	return append(n[:], b...)
}

func TestSignRequest(t *testing.T) {
	blob := []byte("a key blob")
	login := append(append(sshString([]byte("session-id")), 50), append(sshString([]byte("debian")), sshString([]byte("ssh-connection"))...)...)
	login = append(login, sshString([]byte("publickey"))...)
	req := func(data []byte) []byte {
		return append(append([]byte{13}, sshString(blob)...), append(sshString(data), 0, 0, 0, 0)...)
	}
	if got := signRequest(req(login), "ssh to swan in iTerm"); !strings.HasPrefix(got, "log in as debian for ssh to swan in iTerm — the key SHA256:") {
		t.Errorf("login: %q", got)
	}
	sudo := sudoconfirm.SignedData(make([]byte, 32), "grizzly", "debian")
	if got := signRequest(req(sudo), "ssh to grizzly for nimble update"); !strings.HasPrefix(got, "confirm sudo for ssh to grizzly for nimble update") {
		t.Errorf("sudo: %q", got)
	}
	if got := signRequest(req([]byte("challenge")), "ssh to grizzly"); !strings.HasPrefix(got, "sign for ssh to grizzly") {
		t.Errorf("other data through ssh: %q", got)
	}
	if got := signRequest(req(login), "git in iTerm"); !strings.HasPrefix(got, "log in as debian for git in iTerm") {
		t.Errorf("local login: %q", got)
	}
	if signRequest([]byte{11}, "ssh to swan") != "" || signRequest([]byte{13, 0, 0}, "x") != "" {
		t.Error("not a sign request, or a broken one, gives a line")
	}
}

func TestKEKRequest(t *testing.T) {
	k, err := hpke.MLKEM1024P384().GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	r := seal.Recipient{Kind: seal.KindEnclave, Public: k.PublicKey().Bytes(), Handle: []byte{1, 2, 3}}
	enc := []byte("encapsulated key")
	got, gotEnc, prompt, err := parseKEKRequest(kekRequest(r, enc, "open token gh for git"))
	if err != nil || got.Kind != r.Kind || !bytes.Equal(got.Public, r.Public) || !bytes.Equal(got.Handle, r.Handle) ||
		!bytes.Equal(gotEnc, enc) || prompt != "open token gh for git" {
		t.Fatalf("round trip: %+v %q %q %v", got, gotEnc, prompt, err)
	}
	if _, _, _, err := parseKEKRequest("a\nb\n"); err == nil {
		t.Error("a malformed request is taken")
	}
}
