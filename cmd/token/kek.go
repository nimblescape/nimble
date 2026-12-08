package token

import (
	"bufio"
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"strings"
	"time"

	"github.com/nimblescape/nimble/pkg/nimble"
	"github.com/nimblescape/nimble/seal"
	"github.com/spf13/cobra"
)

// macOS remembers a Touch ID for a key per process: a long-running agent asked once would
// be answered by the Secure Enclave without Touch ID from then on — after the screen
// locked, after the grant ran out. So nimble agent runs each key agreement that no grant
// answers in a process of its own, nimble token kek, which asks anew and ends.

// kekRequest is the child's input: one base64 line each.
func kekRequest(r seal.Recipient, eph []byte, prompt string) string {
	e := base64.StdEncoding.EncodeToString
	return strings.Join([]string{e([]byte(r.Kind)), e(r.Public), e(r.Handle), e(eph), e([]byte(prompt))}, "\n") + "\n"
}

func parseKEKRequest(in string) (seal.Recipient, []byte, string, error) {
	lines := strings.Split(strings.TrimRight(in, "\n"), "\n")
	if len(lines) != 5 {
		return seal.Recipient{}, nil, "", errors.New("malformed key agreement request")
	}
	var f [5][]byte
	for i, l := range lines {
		b, err := base64.StdEncoding.DecodeString(l)
		if err != nil {
			return seal.Recipient{}, nil, "", errors.New("malformed key agreement request")
		}
		f[i] = b
	}
	r := seal.Recipient{Name: string(f[0]) + "/request", Kind: string(f[0]), Public: f[1], Handle: f[2]}
	return r, f[3], string(f[4]), nil
}

func newKEK() *cobra.Command {
	return &cobra.Command{
		Use:         "kek",
		Short:       "Run one key agreement for nimble agent, in a process of its own",
		Hidden:      true,
		Annotations: nimble.ForPrograms(),
		Args:        cobra.NoArgs,
		RunE: func(cmd *cobra.Command, args []string) error {
			sc := bufio.NewScanner(os.Stdin)
			var b strings.Builder
			for sc.Scan() {
				b.WriteString(sc.Text() + "\n")
			}
			r, eph, prompt, err := parseKEKRequest(b.String())
			if err != nil {
				return err
			}
			kek, err := seal.LocalKEK(r, eph, prompt)
			if err != nil {
				return err
			}
			defer clearBytes(kek)
			_, err = fmt.Fprintln(os.Stdout, base64.StdEncoding.EncodeToString(kek))
			return err
		},
	}
}

// childKEK runs the key agreement in nimble token kek (Touch ID there) and returns the
// key-wrapping key. The child has three minutes, as long as an agent client waits.
func childKEK(r seal.Recipient, eph []byte, prompt string) ([]byte, error) {
	exe, err := os.Executable()
	if err != nil {
		return nil, err
	}
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Minute)
	defer cancel()
	cmd := exec.CommandContext(ctx, exe, "token", "kek")
	cmd.Stdin = strings.NewReader(kekRequest(r, eph, prompt))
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
	kek, err := base64.StdEncoding.DecodeString(strings.TrimSpace(string(out)))
	clearBytes(out)
	if err != nil || len(kek) != 32 {
		return nil, errors.New("the key agreement process sent a malformed answer")
	}
	return kek, nil
}
