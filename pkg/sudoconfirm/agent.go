package sudoconfirm

import (
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"

	"github.com/nimblescape/nimble/seal/sshkey"
)

// The messages of the SSH agent protocol (draft-ietf-sshm-ssh-agent) that the program uses.
const (
	agentFailure          = 5
	agentRequestIdentites = 11
	agentIdentitiesAnswer = 12
	agentSignRequest      = 13
	agentSignResponse     = 14
)

const (
	// maxMessage limits an answer of the agent: an ssh-mldsa87-p384 signature is about
	// 4.8 KiB, a key about 2.7 KiB.
	maxMessage = 256 * 1024
	// maxIdentities limits the identities the program looks at.
	maxIdentities = 100
)

// listIdentities asks the agent for its keys and returns their blobs, in its order.
func listIdentities(conn net.Conn) ([][]byte, error) {
	answer, err := call(conn, []byte{agentRequestIdentites})
	if err != nil {
		return nil, err
	}
	r := sshkey.NewReader(answer)
	if r.Byte() != agentIdentitiesAnswer {
		return nil, errors.New("the agent did not list its keys")
	}
	n := r.Uint32()
	if r.Err() != nil || n > maxIdentities {
		return nil, fmt.Errorf("the agent lists %d keys, at most %d are read", n, maxIdentities)
	}
	ids := make([][]byte, 0, n)
	for range n {
		blob := r.String()
		r.String() // the comment
		if r.Err() != nil {
			return nil, errors.New("the agent's list of keys is malformed")
		}
		ids = append(ids, blob)
	}
	if !r.Done() {
		return nil, errors.New("the agent's list of keys is malformed")
	}
	return ids, nil
}

// sign asks the agent to sign data with the key blob and returns the signature blob.
func sign(conn net.Conn, blob, data []byte) ([]byte, error) {
	req := []byte{agentSignRequest}
	req = sshkey.AppendString(req, blob)
	req = sshkey.AppendString(req, data)
	req = binary.BigEndian.AppendUint32(req, 0) // flags
	answer, err := call(conn, req)
	if err != nil {
		return nil, err
	}
	r := sshkey.NewReader(answer)
	switch r.Byte() {
	case agentSignResponse:
	case agentFailure:
		return nil, expect("the agent did not sign: the user declined, or the key is not usable")
	default:
		return nil, errors.New("the agent did not answer the sign request")
	}
	sig := r.String()
	if !r.Done() {
		return nil, errors.New("the agent's signature is malformed")
	}
	return sig, nil
}

// call sends one request and reads its answer.
func call(conn net.Conn, req []byte) ([]byte, error) {
	if _, err := conn.Write(sshkey.AppendString(nil, req)); err != nil {
		return nil, fmt.Errorf("the agent: %w", err)
	}
	var head [4]byte
	if _, err := io.ReadFull(conn, head[:]); err != nil {
		return nil, fmt.Errorf("the agent: %w", err)
	}
	n := binary.BigEndian.Uint32(head[:])
	if n == 0 || n > maxMessage {
		return nil, fmt.Errorf("the agent sent a message of %d bytes", n)
	}
	answer := make([]byte, n)
	if _, err := io.ReadFull(conn, answer); err != nil {
		return nil, fmt.Errorf("the agent: %w", err)
	}
	return answer, nil
}
