package token

import (
	"bytes"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"sync"

	"github.com/nimblescape/nimble/pkg/config"
	"github.com/nimblescape/nimble/pkg/keys"
	"github.com/nimblescape/nimble/pkg/nimble"
	"github.com/nimblescape/nimble/pkg/sudoconfirm"
	"github.com/nimblescape/nimble/seal"
)

// Who asks for a key: the Touch ID dialog for a sealed token names the token and who asks
// for it (the reason nimble passes to macOS). For every key use it sees — a sealed token,
// an ssh login, a signature for sudo on a host, whose dialogs macOS's agent words without
// saying who — nimble agent writes a line into its log naming who asks (the program, or the
// host of an ssh session) and what for.

// A key used by nimble itself, not through the agent (nimble token print, the check of
// nimble token setup, the test of a new sealing key) names nimble's own process the same
// way: "nimble token print in iTerm".
func init() {
	seal.Requester = func() string {
		who := describeArgs(os.Args)
		if origin := originOf(os.Getppid(), psProc); origin != "" {
			who += " " + origin
		}
		return who
	}
}

// describePeer names the process pid: the program — the host of an ssh connection, the
// command nimble token run starts, git for git's credential helper — and where it was
// started ("in iTerm", "for nimble update"): "ssh to swan in iTerm".
func describePeer(pid int) string {
	if pid <= 0 {
		return ""
	}
	p, ok := psProc(pid)
	if !ok {
		return ""
	}
	who := describeArgs(p.args)
	if origin := originOf(p.ppid, psProc); origin != "" {
		who += " " + origin
	}
	return who
}

// proc is a process as ps shows it.
type proc struct {
	ppid int
	comm string   // the executable's path
	args []string // its command line, split at spaces
}

func psProc(pid int) (proc, bool) {
	out, err := exec.Command("ps", "-o", "ppid=,comm=", "-p", strconv.Itoa(pid)).Output()
	if err != nil {
		return proc{}, false
	}
	ppid, comm, _ := strings.Cut(strings.TrimSpace(string(out)), " ")
	p := proc{comm: strings.TrimSpace(comm)}
	p.ppid, _ = strconv.Atoi(ppid)
	if a, err := exec.Command("ps", "-o", "args=", "-p", strconv.Itoa(pid)).Output(); err == nil {
		p.args = strings.Fields(string(a))
	}
	return p, p.comm != ""
}

// passThrough are the programs between a requester and whoever started it: shells, sudo,
// git's helpers, nimble's own wrapper. originOf looks past them.
var passThrough = map[string]bool{"zsh": true, "-zsh": true, "bash": true, "-bash": true, "sh": true, "dash": true,
	"fish": true, "login": true, "sudo": true, "env": true, "xargs": true, "git": true, "git-remote-https": true,
	"git-remote-http": true, "ssh": true}

// originOf says where the process pid (a requester's parent) comes from: the first app up
// its parents ("in iTerm", "in Visual Studio Code", "in claude"), a nimble command ("for
// nimble update"), else the first program that isn't a shell or a helper ("in tmux").
func originOf(pid int, lookup func(int) (proc, bool)) string {
	for i := 0; i < 12 && pid > 1; i++ {
		p, ok := lookup(pid)
		if !ok {
			return ""
		}
		if app := appName(p.comm); app != "" {
			return "in " + app
		}
		base := filepath.Base(p.comm)
		switch {
		case base == "nimble" && len(p.args) > 1 && p.args[1] == "token":
			// nimble's own wrapper (token run, git-credential): look past it
		case base == "nimble" && len(p.args) > 1:
			return "for nimble " + p.args[1]
		case base == "nimble":
		case !passThrough[base]:
			return "in " + base
		}
		pid = p.ppid
	}
	return ""
}

// appName is the macOS app an executable belongs to: the outermost folder of its path that
// ends in .app, when the executable is an app's own program, in Contents/MacOS — of the app
// or of a helper app inside it ("/Applications/iTerm.app/Contents/MacOS/iTerm2": iTerm). A
// command-line tool an app ships isn't the app: /usr/bin/git runs
// "/Applications/Xcode.app/Contents/Developer/usr/bin/git", git for whoever called it. Or
// the app whose support folder it is in ("~/Library/Application Support/iTerm2/
// iTermServer-3.7.9", the server iTerm runs its shells under: iTerm2); "" for none.
func appName(path string) string {
	parts := strings.Split(path, "/")
	outer := ""
	for i, part := range parts {
		if name, ok := strings.CutSuffix(part, ".app"); ok && name != "" {
			if outer == "" {
				outer = name
			}
			if i+3 < len(parts) && parts[i+1] == "Contents" && parts[i+2] == "MacOS" {
				return outer
			}
			continue
		}
		if outer == "" && part == "Application Support" && i > 0 && parts[i-1] == "Library" && i+2 < len(parts) {
			return parts[i+1]
		}
	}
	return ""
}

func describeArgs(args []string) string {
	if len(args) == 0 {
		return ""
	}
	prog := filepath.Base(args[0])
	switch {
	case prog == "ssh":
		if h := sshHost(args[1:]); h != "" {
			return "ssh to " + h
		}
		return "ssh"
	case prog == "ssh:" && len(args) > 1: // a shared connection's process: "ssh: <control path> [mux]"
		if h := muxHost(args[1]); h != "" {
			return "ssh to " + h
		}
		return "ssh"
	case prog == "nimble" && len(args) > 2 && args[1] == "token" && args[2] == "run":
		for i, a := range args {
			if a == "--" && i+1 < len(args) {
				return filepath.Base(args[i+1])
			}
		}
		return "nimble token run"
	case prog == "nimble" && len(args) > 2 && args[1] == "token" && args[2] == "git-credential":
		return "git"
	case prog == "nimble" && len(args) > 2:
		return "nimble " + args[1] + " " + args[2]
	}
	return prog
}

// muxHosts remembers which host a shared connection's control path belongs to.
var muxHosts struct {
	sync.Mutex
	m map[string]string
}

// muxHost is the host whose shared ssh connection (ControlMaster) uses the control path
// path. The path is a hash of host, user and port (ssh/defaults: cm-%C), so it is compared
// with the one ssh -G gives each host in hosts/. "" if none matches.
func muxHost(path string) string {
	muxHosts.Lock()
	defer muxHosts.Unlock()
	if h, ok := muxHosts.m[path]; ok {
		return h
	}
	if muxHosts.m == nil {
		muxHosts.m = map[string]string{}
	}
	hs, _ := config.Hosts()
	for _, h := range hs {
		if h.Workstation() || h.Address == "" {
			continue
		}
		out, err := exec.Command("ssh", "-G", h.Name).Output()
		if err != nil {
			continue
		}
		for _, l := range strings.Split(string(out), "\n") {
			if p, ok := strings.CutPrefix(l, "controlpath "); ok && p == path {
				muxHosts.m[path] = h.Name
				return h.Name
			}
		}
	}
	return ""
}

// sshHost is the destination of an ssh command line: its first argument that is neither an
// option nor an option's value, without user@.
func sshHost(args []string) string {
	const withValue = "BbcDEeFIiJLlmOoPpQRSWw" // ssh's options that take a value
	for i := 0; i < len(args); i++ {
		a := args[i]
		if a == "--" {
			if i+1 < len(args) {
				a = args[i+1]
			} else {
				return ""
			}
		} else if strings.HasPrefix(a, "-") && len(a) > 1 {
			if len(a) == 2 && strings.ContainsRune(withValue, rune(a[1])) {
				i++ // its value is the next argument
			}
			continue
		}
		if at := strings.LastIndex(a, "@"); at >= 0 {
			a = a[at+1:]
		}
		return a
	}
	return ""
}

// signRequest is the line for an ssh signature request (SSH_AGENTC_SIGN_REQUEST): what the
// data is (signReason) and the key. "" for other requests.
func signRequest(msg []byte, who string) string {
	const signRequestType = 13
	if len(msg) == 0 || msg[0] != signRequestType {
		return ""
	}
	blob, data, ok := twoStrings(msg[1:])
	if !ok {
		return ""
	}
	return strings.ReplaceAll(signReason(data, who), "\n", " ") + " — " + keyName(blob)
}

// signReason is the Touch ID dialog's reason for a signature, after macOS's "nimble-enclave is
// trying to": what, then on a line of its own who asks. The data names what: the data of an
// ssh login names the user, the data of nimble-sudo-confirm on a host (sudoconfirm.SignedData)
// is a sudo confirmation, and any other data (git, a file) is only "sign". The host and the
// user of a sudo confirmation are inside a hash, so the line of who asks names the host.
func signReason(data []byte, who string) string {
	what := "sign"
	if user, ok := loginUser(data); ok {
		what = "log in as " + user
	} else if sudoconfirm.IsSignedData(data) {
		what = "confirm sudo"
	}
	return what + "\nfor " + who
}

// twoStrings reads two ssh strings (uint32 length, bytes).
func twoStrings(b []byte) ([]byte, []byte, bool) {
	var out [2][]byte
	for i := range out {
		if len(b) < 4 {
			return nil, nil, false
		}
		n := binary.BigEndian.Uint32(b)
		if uint64(len(b)-4) < uint64(n) {
			return nil, nil, false
		}
		out[i], b = b[4:4+n], b[4+n:]
	}
	return out[0], out[1], true
}

// loginUser reads the data of an ssh public key login (session id, SSH_MSG_USERAUTH_REQUEST,
// user, service, "publickey", …) and returns the user.
func loginUser(data []byte) (string, bool) {
	if len(data) < 4 {
		return "", false
	}
	n := binary.BigEndian.Uint32(data)
	if uint64(len(data)-4) < uint64(n)+1 {
		return "", false
	}
	rest := data[4+n:]
	if rest[0] != 50 { // SSH_MSG_USERAUTH_REQUEST
		return "", false
	}
	user, service, ok := twoStrings(rest[1:])
	if !ok || string(service) != "ssh-connection" {
		return "", false
	}
	return string(user), true
}

// keyName names an ssh public key blob: a daily key by its label (its handle in ~/.ssh), a
// registered YubiKey by its name, else its fingerprint.
func keyName(blob []byte) string {
	fp := sha256.Sum256(blob)
	want := fp[:]
	same := func(path string) bool {
		f := strings.Fields(nimble.ReadTrim(path))
		if len(f) < 2 {
			return false
		}
		b, err := base64.StdEncoding.DecodeString(f[1])
		if err != nil {
			return false
		}
		got := sha256.Sum256(b)
		return bytes.Equal(got[:], want)
	}
	for _, l := range keys.LocalDailies() {
		if bytes.Equal(l.Blob(), blob) {
			return "the " + oldOne(l.Old) + "daily key " + l.Label
		}
	}
	handles, _ := filepath.Glob(keys.SKHandlePath("*") + ".pub")
	for _, h := range handles {
		if same(h) {
			label := strings.TrimSuffix(strings.TrimPrefix(filepath.Base(h), filepath.Base(keys.SKHandlePath(""))), ".pub")
			return "the old P-256 daily key " + strings.TrimSuffix(label, ".old")
		}
	}
	for _, l := range keys.LocalPQs() {
		if bytes.Equal(l.Blob(), blob) {
			return "the " + oldOne(l.Old) + "post-quantum key " + l.Label
		}
	}
	for _, l := range keys.LocalMLDSA44s() {
		if bytes.Equal(l.Blob(), blob) {
			return "the " + oldOne(l.Old) + seal.MLDSA44Ed25519Type + " key " + l.Label
		}
	}
	yubis, _ := filepath.Glob(nimble.RepoFile("keys", "yubikey", "*.pub"))
	for _, y := range yubis {
		if same(y) {
			return "the YubiKey " + strings.TrimSuffix(filepath.Base(y), ".pub")
		}
	}
	return "the key SHA256:" + base64.RawStdEncoding.EncodeToString(want)[:12] + "…"
}
