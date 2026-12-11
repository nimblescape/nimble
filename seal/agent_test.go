package seal

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"net"
	"path/filepath"
	"testing"
)

// identities is an SSH_AGENT_IDENTITIES_ANSWER with these keys.
func identities(ids ...AgentIdentity) []byte {
	var b bytes.Buffer
	b.WriteByte(agentIdentitiesAnswer)
	var n [4]byte
	binary.BigEndian.PutUint32(n[:], uint32(len(ids)))
	b.Write(n[:])
	for _, k := range ids {
		putString(&b, k.Blob)
		putString(&b, []byte(k.Comment))
	}
	return b.Bytes()
}

func TestWithIdentities(t *testing.T) {
	pq := AgentIdentity{Blob: []byte("pq-blob"), Comment: "mac-ssh"}
	sk := AgentIdentity{Blob: []byte("sk-blob"), Comment: "daily"}
	for _, c := range []struct {
		name         string
		answer, want []byte
		extra        []AgentIdentity
	}{
		{"in front of the upstream keys", identities(sk), identities(pq, sk), []AgentIdentity{pq}},
		{"listed once", identities(pq, sk), identities(pq, sk), []AgentIdentity{pq, pq}},
		{"no upstream agent", []byte{agentFailure}, identities(pq), []AgentIdentity{pq}},
		{"nothing to add", identities(sk), identities(sk), nil},
		{"unreadable answer unchanged", append(identities(sk), 0), append(identities(sk), 0), []AgentIdentity{pq}},
		{"short answer unchanged", []byte{agentIdentitiesAnswer, 0, 0, 0, 2}, []byte{agentIdentitiesAnswer, 0, 0, 0, 2}, []AgentIdentity{pq}},
		{"other answer unchanged", []byte{agentSuccess}, []byte{agentSuccess}, []AgentIdentity{pq}},
	} {
		if got := withIdentities(c.answer, c.extra); !bytes.Equal(got, c.want) {
			t.Errorf("%s: %x, want %x", c.name, got, c.want)
		}
	}
}

// The agent lists Identities in front of the upstream agent's keys, and alone without one.
func TestAgentIdentities(t *testing.T) {
	dir := t.TempDir()
	sk := AgentIdentity{Blob: []byte("sk-blob"), Comment: "daily"}
	pq := AgentIdentity{Blob: []byte("pq-blob"), Comment: "mac-ssh"}
	up := filepath.Join(dir, "up.sock")
	l, err := net.Listen("unix", up)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { l.Close() })
	go func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			go func() {
				defer c.Close()
				for {
					if _, err := readMessage(c); err != nil {
						return
					}
					writeMessage(c, identities(sk))
				}
			}()
		}
	}()
	list := func() []AgentIdentity { return []AgentIdentity{pq} }
	for i, c := range []struct {
		upstream string
		want     []byte
	}{{up, identities(pq, sk)}, {"", identities(pq)}} {
		sock := filepath.Join(dir, fmt.Sprintf("agent%d.sock", i))
		serve(t, sock, AgentOptions{Upstream: c.upstream, Identities: list})
		conn, err := net.Dial("unix", sock)
		if err != nil {
			t.Fatal(err)
		}
		writeMessage(conn, []byte{agentcRequestIdentities})
		got, err := readMessage(conn)
		conn.Close()
		if err != nil || !bytes.Equal(got, c.want) {
			t.Errorf("upstream %q: %x %v, want %x", c.upstream, got, err, c.want)
		}
	}
}
