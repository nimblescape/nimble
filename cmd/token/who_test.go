package token

import (
	"bytes"
	"crypto/ecdh"
	"crypto/rand"
	"encoding/binary"
	"strings"
	"testing"

	"github.com/nimblescape/nimble/seal"
)

func TestDescribeArgs(t *testing.T) {
	for args, want := range map[string]string{
		"ssh swan": "swan (ssh)",
		"/opt/homebrew/bin/ssh -t -o ControlPath=none debian@grizzly nimble update": "grizzly (ssh)",
		"ssh -J swan -p 2222 -l debian grizzly":                                     "grizzly (ssh)",
		"ssh -A -- htldvm":                                                          "htldvm (ssh)",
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
	if got := signRequest(req(login), "swan (ssh)"); !strings.HasPrefix(got, "log in to swan as debian — the key SHA256:") {
		t.Errorf("login: %q", got)
	}
	if got := signRequest(req([]byte("pam_rssh challenge")), "grizzly (ssh)"); !strings.HasPrefix(got, "grizzly asks for a signature (sudo there, or git over ssh)") {
		t.Errorf("sudo: %q", got)
	}
	if got := signRequest(req(login), "git"); !strings.HasPrefix(got, "git logs in as debian") {
		t.Errorf("local login: %q", got)
	}
	if signRequest([]byte{11}, "swan (ssh)") != "" || signRequest([]byte{13, 0, 0}, "x") != "" {
		t.Error("not a sign request, or a broken one, gives a line")
	}
}

func TestKEKRequest(t *testing.T) {
	k, _ := ecdh.P256().GenerateKey(rand.Reader)
	r := seal.Recipient{Kind: seal.KindEnclave, Public: k.PublicKey().Bytes(), Handle: []byte{1, 2, 3}}
	eph := []byte("ephemeral")
	got, gotEph, prompt, err := parseKEKRequest(kekRequest(r, eph, "open nimble's sealed token gh for git"))
	if err != nil || got.Kind != r.Kind || !bytes.Equal(got.Public, r.Public) || !bytes.Equal(got.Handle, r.Handle) ||
		!bytes.Equal(gotEph, eph) || prompt != "open nimble's sealed token gh for git" {
		t.Fatalf("round trip: %+v %q %q %v", got, gotEph, prompt, err)
	}
	if _, _, _, err := parseKEKRequest("a\nb\n"); err == nil {
		t.Error("a malformed request is taken")
	}
}
