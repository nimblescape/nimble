package token

import (
	"bytes"
	"encoding/binary"
	"errors"

	"github.com/nimblescape/nimble/pkg/keys"
	"github.com/nimblescape/nimble/pkg/nimble"
	"github.com/nimblescape/nimble/seal"
	"github.com/nimblescape/nimble/seal/sshkey"
)

// nimble agent holds this Mac's daily keys and post-quantum keys: it lists them and answers
// their signature requests itself. The enclave helper opens a key, or signs with it, after
// one Touch ID, and its dialog says what for: "log in to swan as debian", "confirm sudo on
// swan". The helper is a process of its own, which asks for Touch ID anew (macOS remembers
// a Touch ID per process). No grant: every signature asks. Requests for any other key go to
// macOS's agent as before, also for the P-256 key of the Secure Enclave that a handover
// still keeps (ssh adds it there through macOS's provider).

const (
	agentcSignRequest = 13 // SSH_AGENTC_SIGN_REQUEST
	agentSignResponse = 14 // SSH_AGENT_SIGN_RESPONSE
	agentFailure      = 5  // SSH_AGENT_FAILURE
)

// signer makes the signatures for this Mac's keys by their key blob: has tells whether a key
// is one of this Mac's (no Touch ID), sign returns the ssh signature of data with it (Touch
// ID, reason in the dialog).
type signer struct {
	has  func(blob []byte) bool
	sign func(blob, data []byte, reason string) ([]byte, error)
}

// enclaveSigner signs with this Mac's keys in the enclave helper.
var enclaveSigner = signer{has: hasLocal, sign: helperSign}

// signFor answers a sign request for a key of this Mac: the answer to send, or nil to pass
// the request on to macOS's agent. log gets a line for every request it sees.
func signFor(msg []byte, who string, log func(string), s signer) []byte {
	line := signRequest(msg, who)
	if line == "" {
		return nil // not a sign request
	}
	blob, data, _ := twoStrings(msg[1:])
	if !s.has(blob) {
		log(line + " (macOS's agent signs)")
		return nil
	}
	log("request: " + line)
	sig, err := s.sign(blob, data, signReason(data, who))
	if err != nil {
		log("refused: " + err.Error())
		return []byte{agentFailure}
	}
	log("signed: " + line)
	return signResponse(sig)
}

// signResponse is the agent's answer with an ssh signature.
func signResponse(sig []byte) []byte {
	var b bytes.Buffer
	b.WriteByte(agentSignResponse)
	var n [4]byte
	binary.BigEndian.PutUint32(n[:], uint32(len(sig)))
	b.Write(n[:])
	b.Write(sig)
	return b.Bytes()
}

// localPQ is this Mac's post-quantum key with this blob.
func localPQ(blob []byte) (keys.LocalPQ, bool) {
	for _, l := range keys.LocalPQs() {
		if bytes.Equal(l.Blob(), blob) {
			return l, true
		}
	}
	return keys.LocalPQ{}, false
}

// localDaily is this Mac's daily key with this blob: the one in use, or the old one of a
// handover.
func localDaily(blob []byte) (keys.LocalDaily, bool) {
	for _, l := range keys.LocalDailies() {
		if bytes.Equal(l.Blob(), blob) {
			return l, true
		}
	}
	return keys.LocalDaily{}, false
}

// localMLDSA44 is this Mac's ssh-mldsa44-ed25519 key with this blob.
func localMLDSA44(blob []byte) (keys.LocalMLDSA44, bool) {
	for _, l := range keys.LocalMLDSA44s() {
		if bytes.Equal(l.Blob(), blob) {
			return l, true
		}
	}
	return keys.LocalMLDSA44{}, false
}

func hasLocal(blob []byte) bool {
	if _, ok := localPQ(blob); ok {
		return true
	}
	if _, ok := localMLDSA44(blob); ok {
		return true
	}
	_, ok := localDaily(blob)
	return ok
}

// helperSign signs with a key of this Mac in the enclave helper (Touch ID): an
// ssh-mldsa87-p384 key signs there; an ssh-mldsa44-ed25519 key and a daily key open there,
// and Go signs with them.
func helperSign(blob, data []byte, reason string) ([]byte, error) {
	pq, isPQ := localPQ(blob)
	pq44, isPQ44 := localMLDSA44(blob)
	daily, isDaily := localDaily(blob)
	if !isPQ && !isPQ44 && !isDaily {
		return nil, errors.New("no such key on this Mac")
	}
	h, err := seal.EnclaveHelper()
	if err != nil {
		return nil, err
	}
	if isPQ {
		return h.Sign(pq.Key, data, reason)
	}
	if isPQ44 {
		return h.SignMLDSA44Ed25519(pq44.Key, data, reason)
	}
	sig, err := h.SignEd25519(daily.Key, data, reason)
	if err != nil {
		return nil, err
	}
	return seal.Ed25519Signature(sig), nil
}

// localIdentities are this Mac's keys for nimble agent's list of keys: the post-quantum keys
// first (ssh-mldsa87-p384, then ssh-mldsa44-ed25519), then the daily keys, each one in use
// before its old one. ssh finds them there for their IdentityFile
// (~/.ssh/id_mldsa87_p384_<label>, ~/.ssh/id_mldsa44_ed25519_<label>,
// ~/.ssh/id_ed25519_enclave_<label>), and nimble-sudo-confirm on a host takes the first of
// them that is a sudo key of the user (one signature, one Touch ID).
func localIdentities() []seal.AgentIdentity {
	var out []seal.AgentIdentity
	add := func(blob []byte, pub, what string) {
		comment := keys.Parse(nimble.ReadTrim(pub)).Comment
		if comment == "" {
			comment = what
		}
		out = append(out, seal.AgentIdentity{Blob: blob, Comment: comment})
	}
	for _, l := range keys.LocalPQs() {
		add(l.Blob(), l.Path()+".pub", oldOne(l.Old)+"post-quantum key "+l.Label)
	}
	for _, l := range keys.LocalMLDSA44s() {
		add(l.Blob(), l.Path()+".pub", oldOne(l.Old)+sshkey.MLDSA44Ed25519Type+" key "+l.Label)
	}
	for _, l := range keys.LocalDailies() {
		add(l.Blob(), l.Path()+".pub", oldOne(l.Old)+"daily key "+l.Label)
	}
	return out
}

// oldOne names the old key of a handover: "old " for it, "" for the key in use.
func oldOne(old bool) string {
	if old {
		return "old "
	}
	return ""
}
