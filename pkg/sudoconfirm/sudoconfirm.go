// Package sudoconfirm confirms sudo with a key in the SSH agent that the user forwards from
// a workstation, so that sudo on a host asks for Touch ID or a touch of a hardware key in
// place of a password.
//
// The program nimble-sudo-confirm (cmd/nimble-sudo-confirm) runs this package and nothing
// else. Every nimble release for Linux ships it next to nimble (Beside), and nimble harden
// copies it to Path. pam_exec, a module of Linux-PAM, starts it for every sudo, before the
// normal password check in sudo's PAM files:
//
//	auth sufficient pam_exec.so quiet quiet_log seteuid type=auth /usr/local/lib/nimble/nimble-sudo-confirm
//
// It runs as root. Exit status 0 confirms sudo. Any other status makes sudo go on to the
// password. The steps:
//
//  1. The PAM user comes from pam_exec's environment (PAM_USER), for the PAM services sudo
//     and sudo-i only. The name must be a plain user name.
//  2. The sudo keys of the user come from the root-owned file KeyDir/USER.keys. A line with
//     options or with another key type is refused.
//  3. The calling sudo process must belong to the user (its real user ID), and its own
//     environment names the agent socket (SSH_AUTH_SOCK). Reading it needs root.
//  4. The program then drops to the user. The kernel checks that the user may open the
//     socket, and the socket must be served by a process of the user.
//  5. The first identity of the agent that is a sudo key of the user signs fresh data
//     (SignedData). The signature must verify; a signature of a FIDO2 security key must also
//     say that the user touched the key.
//
// Key types: ssh-mldsa87-p384 (ML-DSA-87 + ECDSA P-384), ssh-mldsa44-ed25519 (ML-DSA-44 +
// Ed25519), ssh-ed25519 and sk-ssh-ed25519@openssh.com.
package sudoconfirm

import (
	"crypto/rand"
	"crypto/sha256"
	"crypto/sha512"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"fmt"
	"io/fs"
	"log/syslog"
	"net"
	"os"
	"os/user"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"time"
)

const (
	// Name is the program that pam_exec starts.
	Name = "nimble-sudo-confirm"
	// Package is the Go package of the program in the nimble source.
	Package = "./cmd/" + Name
	// Path is where harden installs the program: a root-owned copy.
	Path = "/usr/local/lib/nimble/" + Name
	// KeyDir holds the sudo keys: one root-owned file USER.keys for each user.
	KeyDir = "/etc/security/authorized_keys"
	// Namespace is the SSHSIG namespace of the signed data.
	Namespace = "sudo@nimblescape.com"

	// agentLimit is how long the agent may take: the user confirms on the workstation.
	agentLimit = 120 * time.Second
	dialLimit  = 5 * time.Second
	// runLimit ends the program in any case, a little after agentLimit.
	runLimit = agentLimit + 10*time.Second
)

// Beside is where a nimble release ships the program: in the same folder as the nimble
// binary at nimblePath, such as ~/.local/bin or /usr/bin.
func Beside(nimblePath string) string {
	return filepath.Join(filepath.Dir(nimblePath), Name)
}

// Services are the PAM services the program confirms: sudo, and sudo-i for sudo -i on
// Debian and Ubuntu.
var Services = []string{"sudo", "sudo-i"}

// userName is a plain user name: what Debian's adduser accepts by default.
var userName = regexp.MustCompile(`^[a-z_][a-z0-9_-]{0,31}$`)

// expected marks the reasons that a normal sudo can have, such as a login without an agent:
// they are logged as information, not as a warning.
type expected struct{ error }

func expect(format string, a ...any) error { return expected{fmt.Errorf(format, a...)} }

// Main runs the program and returns its exit status: 0 confirms sudo.
func Main() int {
	lg := openLog()
	defer lg.Close()
	time.AfterFunc(runLimit, func() {
		lg.Warning("not confirmed: no answer within " + runLimit.String())
		os.Exit(1)
	})
	status := 1
	func() {
		defer func() {
			if r := recover(); r != nil {
				lg.Err(fmt.Sprintf("not confirmed: internal error: %v", r))
			}
		}()
		msg, err := run()
		switch {
		case err == nil:
			lg.Notice(msg)
			status = 0
		case errors.As(err, new(expected)):
			lg.Info("not confirmed: " + err.Error())
		default:
			lg.Warning("not confirmed: " + err.Error())
		}
	}()
	return status
}

// logger writes to the system log (facility auth), or nowhere when there is none.
type logger struct{ w *syslog.Writer }

func openLog() logger {
	w, _ := syslog.New(syslog.LOG_AUTH|syslog.LOG_INFO, Name)
	return logger{w}
}

func (l logger) Close() {
	if l.w != nil {
		l.w.Close()
	}
}

func (l logger) Notice(m string) {
	if l.w != nil {
		l.w.Notice(m)
	}
}

func (l logger) Info(m string) {
	if l.w != nil {
		l.w.Info(m)
	}
}

func (l logger) Warning(m string) {
	if l.w != nil {
		l.w.Warning(m)
	}
}

func (l logger) Err(m string) {
	if l.w != nil {
		l.w.Err(m)
	}
}

// run does the steps of the package comment and returns the line for the log.
func run() (string, error) {
	name, err := PAMUser(os.Environ())
	if err != nil {
		return "", err
	}
	u, err := user.Lookup(name)
	if err != nil {
		return "", fmt.Errorf("user %s: %w", name, err)
	}
	uid, err1 := strconv.Atoi(u.Uid)
	gid, err2 := strconv.Atoi(u.Gid)
	if err1 != nil || err2 != nil || uid == 0 {
		return "", fmt.Errorf("user %s: no usable user ID", name)
	}
	keys, err := ReadKeys(filepath.Join(KeyDir, name+".keys"))
	if err != nil {
		return "", err
	}

	caller := os.Getppid()
	status, err := os.ReadFile("/proc/" + strconv.Itoa(caller) + "/status")
	if err != nil {
		return "", fmt.Errorf("the calling process: %w", err)
	}
	if ruid, ok := RealUID(status); !ok || ruid != uid {
		return "", fmt.Errorf("the calling process %d does not belong to %s", caller, name)
	}
	environ, err := os.ReadFile("/proc/" + strconv.Itoa(caller) + "/environ")
	if err != nil {
		return "", fmt.Errorf("the environment of the calling process: %w", err)
	}
	socket, err := AgentSocket(environ)
	if err != nil {
		return "", err
	}

	if err := dropTo(uid, gid); err != nil {
		return "", fmt.Errorf("drop to %s: %w", name, err)
	}
	conn, err := dialAgent(socket, uid)
	if err != nil {
		return "", err
	}
	defer conn.Close()
	if err := conn.SetDeadline(time.Now().Add(agentLimit)); err != nil {
		return "", err
	}
	host, _ := os.Hostname()
	k, err := Confirm(conn, keys, host, name)
	if err != nil {
		return "", err
	}
	return "sudo for " + name + " confirmed with " + k.Type + " " + k.Fingerprint(), nil
}

// PAMUser returns the user that pam_exec names in env, after it checks that the call is the
// authentication of sudo or sudo -i.
func PAMUser(env []string) (string, error) {
	get := func(key string) (string, int) {
		value, n := "", 0
		for _, e := range env {
			if v, ok := strings.CutPrefix(e, key+"="); ok {
				value, n = v, n+1
			}
		}
		return value, n
	}
	if t, n := get("PAM_TYPE"); n != 1 || t != "auth" {
		return "", errors.New("not started by pam_exec for authentication")
	}
	service, n := get("PAM_SERVICE")
	ok := n == 1
	if ok {
		ok = false
		for _, s := range Services {
			ok = ok || service == s
		}
	}
	if !ok {
		return "", fmt.Errorf("PAM service %q: only %s", service, strings.Join(Services, " and "))
	}
	name, n := get("PAM_USER")
	if n != 1 || !userName.MatchString(name) {
		return "", fmt.Errorf("PAM user %q: not a plain user name", name)
	}
	return name, nil
}

// RealUID reads the real user ID from the text of /proc/PID/status.
func RealUID(status []byte) (int, bool) {
	for _, l := range strings.Split(string(status), "\n") {
		if rest, ok := strings.CutPrefix(l, "Uid:"); ok {
			f := strings.Fields(rest)
			if len(f) == 0 {
				return 0, false
			}
			uid, err := strconv.Atoi(f[0])
			return uid, err == nil
		}
	}
	return 0, false
}

// AgentSocket reads SSH_AUTH_SOCK from the text of /proc/PID/environ (NUL-separated): the
// first entry, as getenv(3) reads it. It must be an absolute path that fits a Unix socket
// address.
func AgentSocket(environ []byte) (string, error) {
	for _, e := range strings.Split(string(environ), "\x00") {
		v, ok := strings.CutPrefix(e, "SSH_AUTH_SOCK=")
		if !ok {
			continue
		}
		if !filepath.IsAbs(v) || filepath.Clean(v) != v || len(v) >= 108 {
			return "", fmt.Errorf("SSH_AUTH_SOCK %q: not an absolute socket path", v)
		}
		return v, nil
	}
	return "", expect("no SSH_AUTH_SOCK: no forwarded agent")
}

// dialAgent connects to the agent socket. The process at the other end must run as uid: a
// socket of another user, also of root, is refused. sshd makes the socket of a forwarded
// agent as the user, so its user ID is the user's.
func dialAgent(socket string, uid int) (net.Conn, error) {
	conn, err := net.DialTimeout("unix", socket, dialLimit)
	if errors.Is(err, fs.ErrPermission) {
		return nil, fmt.Errorf("the agent at %s: the user may not open it: %w", socket, err)
	}
	if err != nil { // most often a socket of a closed session
		return nil, expect("the agent at %s: %w", socket, err)
	}
	peer, err := peerUID(conn)
	if err != nil {
		conn.Close()
		return nil, fmt.Errorf("the agent at %s: %w", socket, err)
	}
	if peer != uid {
		conn.Close()
		return nil, fmt.Errorf("the agent at %s runs as user ID %d, not %d", socket, peer, uid)
	}
	return conn, nil
}

// SignedData is what the agent signs: the SSHSIG form of OpenSSH (PROTOCOL.sshsig) with the
// namespace Namespace, over SHA-512 of a fresh nonce, the host and the user. The form keeps
// the signature apart from every other use of the key: the data of an SSH login starts with
// the session ID, and a signature of another namespace (git, file) never verifies here.
func SignedData(nonce []byte, host, user string) []byte {
	var msg []byte
	msg = appendString(msg, nonce)
	msg = appendString(msg, []byte(host))
	msg = appendString(msg, []byte(user))
	h := sha512.Sum512(msg)
	data := []byte("SSHSIG")
	data = appendString(data, []byte(Namespace))
	data = appendString(data, nil) // reserved
	data = appendString(data, []byte("sha512"))
	return appendString(data, h[:])
}

// IsSignedData reports whether data has the form of SignedData: the nimble agent names such a
// signature "confirm sudo". It checks the form only, not who made the data.
func IsSignedData(data []byte) bool {
	if len(data) < 6 || string(data[:6]) != "SSHSIG" {
		return false
	}
	r := reader{b: data[6:]}
	ns := r.string()
	reserved := r.string()
	alg := r.string()
	hash := r.string()
	return r.done() && string(ns) == Namespace && len(reserved) == 0 &&
		string(alg) == "sha512" && len(hash) == sha512.Size
}

// Confirm asks the agent at conn to sign fresh data with the first of its identities that is
// one of keys, and verifies the signature. It returns that key.
func Confirm(conn net.Conn, keys []Key, host, user string) (Key, error) {
	ids, err := listIdentities(conn)
	if err != nil {
		return Key{}, err
	}
	k, ok := pick(ids, keys)
	if !ok {
		return Key{}, expect("the agent has none of the %d sudo keys of %s", len(keys), user)
	}
	nonce := make([]byte, 32)
	if _, err := rand.Read(nonce); err != nil {
		return Key{}, err
	}
	data := SignedData(nonce, host, user)
	sig, err := sign(conn, k.Blob, data)
	if err != nil {
		return Key{}, err
	}
	if err := k.Verify(data, sig); err != nil {
		return Key{}, fmt.Errorf("%s %s: %w", k.Type, k.Fingerprint(), err)
	}
	return k, nil
}

// pick returns the first identity of the agent that is one of keys: the agent lists its
// strongest keys first. Only one key signs, so the user confirms once.
func pick(ids [][]byte, keys []Key) (Key, bool) {
	for _, id := range ids {
		for _, k := range keys {
			if string(k.Blob) == string(id) {
				return k, true
			}
		}
	}
	return Key{}, false
}

// Fingerprint is the SHA-256 fingerprint of the key, as ssh-keygen -l prints it.
func (k Key) Fingerprint() string {
	h := sha256.Sum256(k.Blob)
	return "SHA256:" + base64.RawStdEncoding.EncodeToString(h[:])
}

// appendString appends an SSH string: a 4-byte big-endian length, then the bytes.
func appendString(b, s []byte) []byte {
	b = binary.BigEndian.AppendUint32(b, uint32(len(s)))
	return append(b, s...)
}

// reader reads SSH wire data. The first error sticks.
type reader struct {
	b   []byte
	err error
}

func (r *reader) byte() byte {
	if r.err != nil || len(r.b) < 1 {
		r.err = errors.New("short data")
		return 0
	}
	v := r.b[0]
	r.b = r.b[1:]
	return v
}

func (r *reader) uint32() uint32 {
	if r.err != nil || len(r.b) < 4 {
		r.err = errors.New("short data")
		return 0
	}
	v := binary.BigEndian.Uint32(r.b)
	r.b = r.b[4:]
	return v
}

func (r *reader) string() []byte {
	n := r.uint32()
	if r.err != nil || uint64(len(r.b)) < uint64(n) {
		r.err = errors.New("short data")
		return nil
	}
	v := r.b[:n]
	r.b = r.b[n:]
	return v
}

// done reports whether all data was read without an error.
func (r *reader) done() bool { return r.err == nil && len(r.b) == 0 }
