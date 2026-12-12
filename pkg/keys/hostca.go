package keys

import (
	"bytes"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"time"

	"github.com/nimblescape/nimble/pkg/config"
	"github.com/nimblescape/nimble/pkg/nimble"
)

// An SSH host CA vouches for the host keys of a group of hosts with certificates (the
// @cert-authority lines of OpenSSH's known_hosts):
//
//	keys/hostca/<name>.pub   one line: @cert-authority <patterns> <key type> <key> [comment]
//
// nimble writes these lines into a known_hosts file of its own (KnownHosts). The ssh entry of
// a host with an fqdn: that a CA's patterns match uses only that file, with HostKeyAlias
// <fqdn>: the host's certificate must name its fqdn as a principal, and no host key is
// learned on the first login (StrictHostKeyChecking yes). harden's audit checks the
// certificate of the host it runs on (CheckHostCert). The CA itself and the certificates are
// made elsewhere: nimble only trusts and checks them.

// KindHostCA is the inventory folder of the SSH host CAs.
const KindHostCA = "hostca"

// HostCA is one CA line in keys/hostca.
type HostCA struct {
	Name     string   // file name without .pub
	Patterns []string // host name patterns: * and ? match, a leading ! excludes
	Type     string   // the CA's public key: its type,
	Key      string   // base64 blob
	Comment  string
}

// Line is the known_hosts line.
func (ca HostCA) Line() string {
	return strings.TrimSpace("@cert-authority " + strings.Join(ca.Patterns, ",") + " " + ca.Type + " " + ca.Key + " " + ca.Comment)
}

// Path is the CA's file in the repo.
func (ca HostCA) Path() string { return nimble.RepoFile("keys", KindHostCA, ca.Name+".pub") }

var hostPatternRe = regexp.MustCompile(`^!?[a-z0-9*?]([a-z0-9*?.-]*[a-z0-9*?])?$`)

// ParseHostCA reads an @cert-authority line. A pattern that leaves out the host part (such
// as "*" or "*.*") would let the CA vouch for any host: it is refused.
func ParseHostCA(line string) (HostCA, error) {
	f := strings.Fields(line)
	if len(f) < 4 || f[0] != "@cert-authority" {
		return HostCA{}, errors.New("not an @cert-authority line: @cert-authority <patterns> <key type> <key> [comment]")
	}
	ca := HostCA{Patterns: strings.Split(strings.ToLower(f[1]), ","), Type: f[2], Key: f[3], Comment: strings.Join(f[4:], " ")}
	positive := false
	for _, p := range ca.Patterns {
		if !hostPatternRe.MatchString(p) {
			return HostCA{}, fmt.Errorf("host pattern %q: letters, digits, '.', '-', '*' and '?', a leading '!' excludes", p)
		}
		if !strings.HasPrefix(p, "!") {
			positive = true
			if strings.Trim(p, "*?.") == "" {
				return HostCA{}, fmt.Errorf("host pattern %q matches any host: name the domain, such as *.example.com", p)
			}
		}
	}
	if !positive {
		return HostCA{}, errors.New("the patterns name no host, they only exclude")
	}
	blob, err := base64.StdEncoding.DecodeString(ca.Key)
	if err != nil {
		return HostCA{}, errors.New("the CA key is not base64")
	}
	r := wire{b: blob}
	if typ := r.string(); r.err != nil || string(typ) != ca.Type || strings.Contains(ca.Type, "-cert-") {
		return HostCA{}, fmt.Errorf("the CA key is no %s public key", ca.Type)
	}
	return ca, nil
}

// HostCAs lists keys/hostca. A file that is no CA line is an error: the hosts it should
// vouch for would not connect.
func HostCAs() ([]HostCA, error) {
	files, _ := filepath.Glob(nimble.RepoFile("keys", KindHostCA, "*.pub"))
	sort.Strings(files)
	var out []HostCA
	var errs []error
	for _, f := range files {
		line, _, _ := strings.Cut(nimble.ReadTrim(f), "\n") // one CA per file
		ca, err := ParseHostCA(line)
		if err != nil {
			errs = append(errs, fmt.Errorf("keys/%s/%s: %w", KindHostCA, filepath.Base(f), err))
			continue
		}
		ca.Name = strings.TrimSuffix(filepath.Base(f), ".pub")
		out = append(out, ca)
	}
	return out, errors.Join(errs...)
}

// Matches reports whether the CA vouches for host, as ssh matches the patterns: no
// excluding pattern matches, and one other does.
func (ca HostCA) Matches(host string) bool {
	host = strings.ToLower(host)
	found := false
	for _, p := range ca.Patterns {
		if neg, ok := strings.CutPrefix(p, "!"); ok {
			if wildcard(neg, host) {
				return false
			}
		} else if wildcard(p, host) {
			found = true
		}
	}
	return found
}

// wildcard matches s against p, where * is any run of characters and ? one character.
func wildcard(p, s string) bool {
	for len(p) > 0 {
		switch p[0] {
		case '*':
			for i := len(s); i >= 0; i-- {
				if wildcard(p[1:], s[i:]) {
					return true
				}
			}
			return false
		case '?':
			if s == "" {
				return false
			}
		default:
			if s == "" || s[0] != p[0] {
				return false
			}
		}
		p, s = p[1:], s[1:]
	}
	return s == ""
}

// TrustingCAs are the CAs that vouch for fqdn (none for "").
func TrustingCAs(cas []HostCA, fqdn string) []HostCA {
	var out []HostCA
	for _, ca := range cas {
		if fqdn != "" && ca.Matches(fqdn) {
			out = append(out, ca)
		}
	}
	return out
}

// CertHost is the name ssh checks host h by: its fqdn, when a CA vouches for it ("" when
// none does, and ssh checks the host key as before).
func CertHost(h config.Host, cas []HostCA) string {
	if len(TrustingCAs(cas, h.FQDN)) == 0 {
		return ""
	}
	return h.FQDN
}

// KnownHosts is nimble's known_hosts file: the CA lines ("" without any).
func KnownHosts(cas []HostCA) string {
	if len(cas) == 0 {
		return ""
	}
	var b strings.Builder
	b.WriteString("# Generated by nimble from ~/.nimble/keys/hostca/ — don't edit. Only these lines\n" +
		"# vouch for the hosts whose ssh entry names this file: ssh learns no host key here.\n")
	for _, ca := range cas {
		b.WriteString(ca.Line() + "\n")
	}
	return b.String()
}

// WriteKnownHosts writes KnownHosts to path, or removes it without CAs. It reports whether
// the file changed.
func WriteKnownHosts(path string, cas []HostCA) (bool, error) {
	want := KnownHosts(cas)
	cur, err := os.ReadFile(path)
	if want == "" {
		if err != nil {
			return false, nil
		}
		return true, os.Remove(path)
	}
	if err == nil && string(cur) == want {
		return false, nil
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		return false, err
	}
	return true, os.WriteFile(path, []byte(want), 0o644)
}

// HostCert is an OpenSSH host certificate of an Ed25519 key.
type HostCert struct {
	Key         []byte // the certified key's blob (ssh-ed25519)
	CertType    uint32 // 2: a host certificate
	KeyID       string
	Principals  []string
	ValidAfter  uint64 // seconds since 1970; ValidBefore ^0 is forever
	ValidBefore uint64
	CAKey       []byte // the blob of the CA key that signed it
	signed, sig []byte
}

// CertTypeEd25519 is the certificate type of an Ed25519 key.
const CertTypeEd25519 = "ssh-ed25519-cert-v01@openssh.com"

// ParseHostCert reads a certificate line ("type base64 [comment]"), as sshd's HostCertificate
// file holds it. Only an Ed25519 key's certificate is read: it is the host key nimble's sshd
// config offers with a certificate.
func ParseHostCert(line string) (HostCert, error) {
	p := Parse(line)
	if p.Type != CertTypeEd25519 {
		return HostCert{}, fmt.Errorf("a %q certificate: nimble checks only %s", p.Type, CertTypeEd25519)
	}
	blob, err := base64.StdEncoding.DecodeString(p.Key)
	if err != nil {
		return HostCert{}, errors.New("the certificate is not base64")
	}
	r := wire{b: blob}
	var c HostCert
	if string(r.string()) != CertTypeEd25519 {
		return HostCert{}, errors.New("the certificate's type differs from its line")
	}
	r.string() // nonce
	pk := r.string()
	r.uint64() // serial
	c.CertType = r.uint32()
	c.KeyID = string(r.string())
	principals := wire{b: r.string()}
	c.ValidAfter, c.ValidBefore = r.uint64(), r.uint64()
	r.string() // critical options
	r.string() // extensions
	r.string() // reserved
	c.CAKey = r.string()
	c.signed = blob[:len(blob)-len(r.b)]
	c.sig = r.string()
	if r.err != nil || len(r.b) != 0 || len(pk) != ed25519.PublicKeySize {
		return HostCert{}, errors.New("malformed certificate")
	}
	for len(principals.b) > 0 {
		c.Principals = append(c.Principals, string(principals.string()))
	}
	if principals.err != nil {
		return HostCert{}, errors.New("malformed principals in the certificate")
	}
	c.Key = sshString(nil, []byte("ssh-ed25519"))
	c.Key = sshString(c.Key, pk)
	return c, nil
}

// SignedBy checks that ca made the certificate: its key and a valid signature. Only an
// Ed25519 CA's signature can be checked.
func (c HostCert) SignedBy(ca HostCA) error {
	blob, err := base64.StdEncoding.DecodeString(ca.Key)
	if err != nil || !bytes.Equal(blob, c.CAKey) {
		return errors.New("another CA signed it")
	}
	if ca.Type != "ssh-ed25519" {
		return fmt.Errorf("nimble can't check a signature of a %s CA", ca.Type)
	}
	k := wire{b: blob}
	k.string()
	pub := k.string()
	s := wire{b: c.sig}
	typ, sig := s.string(), s.string()
	if k.err != nil || s.err != nil || len(pub) != ed25519.PublicKeySize || string(typ) != "ssh-ed25519" ||
		!ed25519.Verify(ed25519.PublicKey(pub), c.signed, sig) {
		return errors.New("its signature doesn't verify")
	}
	return nil
}

// Valid reports whether the certificate is valid at t, and when it ends (zero: never).
func (c HostCert) Valid(t time.Time) (bool, time.Time) {
	var end time.Time
	if c.ValidBefore != ^uint64(0) {
		end = time.Unix(int64(min(c.ValidBefore, 1<<62)), 0)
	}
	now := uint64(max(t.Unix(), 0))
	return now >= c.ValidAfter && (end.IsZero() || now < c.ValidBefore), end
}

// wire reads the ssh wire format; the first error sticks.
type wire struct {
	b   []byte
	err error
}

func (w *wire) uint32() uint32 {
	if w.err != nil || len(w.b) < 4 {
		w.err = errors.New("short")
		return 0
	}
	v := binary.BigEndian.Uint32(w.b)
	w.b = w.b[4:]
	return v
}

func (w *wire) uint64() uint64 {
	if w.err != nil || len(w.b) < 8 {
		w.err = errors.New("short")
		return 0
	}
	v := binary.BigEndian.Uint64(w.b)
	w.b = w.b[8:]
	return v
}

func (w *wire) string() []byte {
	n := w.uint32()
	if w.err != nil || uint64(n) > uint64(len(w.b)) {
		w.err = errors.New("short")
		return nil
	}
	s := w.b[:n]
	w.b = w.b[n:]
	return s
}

func sshString(b, s []byte) []byte {
	b = binary.BigEndian.AppendUint32(b, uint32(len(s)))
	return append(b, s...)
}
