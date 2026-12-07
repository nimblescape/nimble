package token

import (
	"bytes"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/nimblescape/nimble/pkg/nimble"
)

// The Touch ID dialog of macOS for a Secure Enclave key says only "ctkcardtoken needs to
// authenticate": not which key, not who asks, not what for. So nimble agent says it: for
// every key use it sees — a sealed token, an ssh login, a signature for sudo on a host — it
// shows a notification naming who asks (the program, or the host of an ssh session) and
// what for, and writes the same line into its log.

// describePeer names the process pid: the host of an ssh connection, the command nimble
// token run starts, git's credential helper, else the program.
func describePeer(pid int) string {
	if pid <= 0 {
		return ""
	}
	out, err := exec.Command("ps", "-o", "args=", "-p", strconv.Itoa(pid)).Output()
	if err != nil {
		return ""
	}
	return describeArgs(strings.Fields(string(out)))
}

func describeArgs(args []string) string {
	if len(args) == 0 {
		return ""
	}
	prog := filepath.Base(args[0])
	switch {
	case prog == "ssh":
		if h := sshHost(args[1:]); h != "" {
			return h + " (ssh)"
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

// signRequest is the line for an ssh signature request (SSH_AGENTC_SIGN_REQUEST): a login
// names the user, any other signature through an ssh session is sudo on that host (pam_rssh)
// or git over ssh. "" for other requests.
func signRequest(msg []byte, who string) string {
	const signRequestType = 13
	if len(msg) == 0 || msg[0] != signRequestType {
		return ""
	}
	blob, data, ok := twoStrings(msg[1:])
	if !ok {
		return ""
	}
	key := keyName(blob)
	if user, ok := loginUser(data); ok {
		if strings.HasSuffix(who, " (ssh)") {
			return "log in to " + strings.TrimSuffix(who, " (ssh)") + " as " + user + " — " + key
		}
		return who + " logs in as " + user + " — " + key
	}
	if strings.HasSuffix(who, " (ssh)") {
		return strings.TrimSuffix(who, " (ssh)") + " asks for a signature (sudo there, or git over ssh) — " + key
	}
	return who + " asks for a signature — " + key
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
	handles, _ := filepath.Glob(filepath.Join(nimble.Home(), ".ssh", "id_ecdsa_sk_rk_*.pub"))
	for _, h := range handles {
		if same(h) {
			label := strings.TrimSuffix(strings.TrimPrefix(filepath.Base(h), "id_ecdsa_sk_rk_"), ".pub")
			if strings.HasSuffix(label, ".old") {
				return "the old daily key " + strings.TrimSuffix(label, ".old")
			}
			return "the daily key " + label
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

var notified struct {
	sync.Mutex
	text string
	at   time.Time
}

// notify shows text as a macOS notification of nimble agent, unless the same text was shown
// a moment ago (an ssh login asks once per key it tries).
func notify(text string) {
	if runtime.GOOS != "darwin" || os.Getenv("NIMBLE_AGENT_QUIET") != "" {
		return
	}
	notified.Lock()
	if notified.text == text && time.Since(notified.at) < 3*time.Second {
		notified.Unlock()
		return
	}
	notified.text, notified.at = text, time.Now()
	notified.Unlock()
	esc := strings.NewReplacer(`\`, `\\`, `"`, `\"`).Replace
	script := `display notification "` + esc(text) + `" with title "nimble agent"`
	go func() { _ = exec.Command("osascript", "-e", script).Run() }()
}
