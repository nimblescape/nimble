package token

import (
	"bufio"
	"bytes"
	"context"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"strings"
	"time"

	"github.com/nimblescape/nimble/pkg/keys"
	"github.com/nimblescape/nimble/pkg/nimble"
	"github.com/nimblescape/nimble/seal"
	"github.com/spf13/cobra"
)

// nimble agent answers the signature requests for the daily ssh keys in this Mac's Secure
// Enclave itself, instead of macOS's ssh-agent: the Touch ID dialog then says what for —
// "log in to swan as debian", "confirm sudo on swan" — and, as for tokens, the signature is
// made in a process of its own, which asks for Touch ID anew (macOS remembers a Touch ID
// per process). No grant: every signature asks. Requests for any other key, and every one
// nimble can't make (no such key here), go to macOS's agent as before.

const (
	agentcSignRequest = 13 // SSH_AGENTC_SIGN_REQUEST
	agentSignResponse = 14 // SSH_AGENT_SIGN_RESPONSE
	agentFailure      = 5  // SSH_AGENT_FAILURE
)

// signer makes the signatures for the daily keys: has tells whether a key is one of this
// Mac's (no Touch ID), sign signs with it (Touch ID, reason in the dialog). hasPQ and
// signPQ do the same for the post-quantum keys (seal.CompositeType) by their key blob:
// signPQ returns the ssh signature.
type signer struct {
	has    func(point []byte) bool
	sign   func(point, msg []byte, reason string) ([]byte, error)
	hasPQ  func(blob []byte) bool
	signPQ func(blob, data []byte, reason string) ([]byte, error)
}

// enclaveSigner signs with the Secure Enclave: the daily keys in nimble token sign, the
// post-quantum keys in the enclave helper. Both are processes of their own.
var enclaveSigner = signer{has: seal.EnclaveHas, sign: childSign, hasPQ: hasPQ, signPQ: helperSign}

// signFor answers a sign request for a daily key or a post-quantum key of this Mac: the
// answer to send, or nil to pass the request on to macOS's agent. log gets a line for
// every request it sees.
func signFor(msg []byte, who string, log func(string), s signer) []byte {
	line := signRequest(msg, who)
	if line == "" {
		return nil // not a sign request
	}
	blob, data, _ := twoStrings(msg[1:])
	if s.hasPQ != nil && s.hasPQ(blob) {
		log("request: " + line)
		sig, err := s.signPQ(blob, data, signReason(data, who))
		if err != nil {
			log("refused: " + err.Error())
			return []byte{agentFailure}
		}
		log("signed: " + line)
		return signResponse(sig)
	}
	point, app, ok := seal.ParseSKKey(blob)
	if !ok || !s.has(point) {
		log(line + " (macOS's agent signs)")
		return nil
	}
	reason := signReason(data, who)
	log("request: " + line)
	signed := seal.SKSignedData(app, seal.SKFlags, 0, data)
	der, err := s.sign(point, signed, reason)
	if err != nil {
		log("refused: " + err.Error())
		return []byte{agentFailure}
	}
	sig, err := seal.SKSignature(der, seal.SKFlags, 0)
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

func hasPQ(blob []byte) bool {
	_, ok := localPQ(blob)
	return ok
}

// helperSign signs with a post-quantum key of this Mac in the enclave helper (Touch ID).
func helperSign(blob, data []byte, reason string) ([]byte, error) {
	l, ok := localPQ(blob)
	if !ok {
		return nil, errors.New("no such post-quantum key on this Mac")
	}
	h, err := seal.BuildHelper(nimble.CacheDir("enclave-helper"))
	if err != nil {
		return nil, err
	}
	return h.Sign(l.Key, data, reason)
}

// pqIdentities are this Mac's post-quantum keys, for nimble agent's list of keys: ssh
// finds them there for the IdentityFile ~/.ssh/id_mldsa87_p384_<label>.
func pqIdentities() []seal.AgentIdentity {
	var out []seal.AgentIdentity
	for _, l := range keys.LocalPQs() {
		comment := keys.Parse(nimble.ReadTrim(keys.PQPath(l.Label) + ".pub")).Comment
		if comment == "" {
			comment = "post-quantum key " + l.Label
		}
		out = append(out, seal.AgentIdentity{Blob: l.Blob(), Comment: comment})
	}
	return out
}

// signRequestLines is the child's input: one base64 line each.
func signRequestLines(point, msg []byte, reason string) string {
	e := base64.StdEncoding.EncodeToString
	return e(point) + "\n" + e(msg) + "\n" + e([]byte(reason)) + "\n"
}

func newSign() *cobra.Command {
	return &cobra.Command{
		Use:         "sign",
		Short:       "Sign one ssh request with a daily key for nimble agent, in a process of its own",
		Hidden:      true,
		Annotations: nimble.ForPrograms(),
		Args:        cobra.NoArgs,
		RunE: func(cmd *cobra.Command, args []string) error {
			sc := bufio.NewScanner(os.Stdin)
			sc.Buffer(make([]byte, 0, 64*1024), 1<<20)
			var f [][]byte
			for sc.Scan() {
				b, err := base64.StdEncoding.DecodeString(sc.Text())
				if err != nil {
					return errors.New("malformed sign request")
				}
				f = append(f, b)
			}
			if len(f) != 3 {
				return errors.New("malformed sign request")
			}
			der, err := seal.EnclaveSign(f[0], f[1], string(f[2]))
			if err != nil {
				return err
			}
			_, err = fmt.Fprintln(os.Stdout, base64.StdEncoding.EncodeToString(der))
			return err
		},
	}
}

// childSign signs in nimble token sign (Touch ID there) and returns the DER signature.
func childSign(point, msg []byte, reason string) ([]byte, error) {
	exe, err := os.Executable()
	if err != nil {
		return nil, err
	}
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Minute)
	defer cancel()
	cmd := exec.CommandContext(ctx, exe, "token", "sign")
	cmd.Stdin = strings.NewReader(signRequestLines(point, msg, reason))
	var stderr strings.Builder
	cmd.Stderr = &stderr
	out, err := cmd.Output()
	if err != nil {
		msg := strings.TrimSpace(stderr.String())
		if i := strings.LastIndex(msg, "error: "); i >= 0 {
			msg = msg[i+len("error: "):]
		}
		if msg == "" {
			msg = err.Error()
		}
		return nil, errors.New(msg)
	}
	return base64.StdEncoding.DecodeString(strings.TrimSpace(string(out)))
}
