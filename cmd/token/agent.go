package token

import (
	"errors"
	"fmt"
	"net"
	"os"
	"os/signal"
	"path/filepath"
	"syscall"
	"time"

	"github.com/MakeNowJust/heredoc"
	"github.com/nimblescape/nimble/cli"
	"github.com/nimblescape/nimble/pkg/config"
	"github.com/nimblescape/nimble/pkg/nimble"
	"github.com/nimblescape/nimble/seal"
	"github.com/spf13/cobra"
)

// AgentSocket is where nimble agent listens by default: in a folder only its owner reaches.
func AgentSocket() string { return nimble.CacheDir("agent", "agent.sock") }

func NewCmdAgent() *cobra.Command {
	var socket string
	cmd := &cobra.Command{
		Use:         "agent",
		Annotations: nimble.ForPrograms(), // launchd runs it
		Short:       "An ssh agent that also opens sealed tokens for the machines you ssh to",
		Long: heredoc.Doc(`
			Run an ssh agent in front of the one in SSH_AUTH_SOCK: it passes every ssh request
			(logins, sudo on the hosts) to that agent, and it answers requests to open a sealed
			token with the keys of this machine — after Touch ID here, or the PIN and a touch
			of a YubiKey when it runs in a terminal. Forward it, and a program on a host opens
			a token sealed for this Mac without the token or the key ever being on the host:

			  export SSH_AUTH_SOCK=~/.nimble/cache/agent/agent.sock   # in this shell
			  ssh swan                                                # ForwardAgent: managed hosts

			On the host, nimble token and every program that uses the package
			github.com/nimblescape/nimble/seal ask the forwarded agent when no key of the host
			opens the token. The agent shows each request here; Touch ID confirms each one. A
			forwarded agent reaches only the processes of that ssh login, while it lasts.

			After one confirmed use, the same token opens again without Touch ID for
			tokenGrant of nimble.yaml (default 15m; 0 asks every time), and every use extends
			that by another slice. Locking the screen or sleep ends every grant.

			On a Mac workstation nimble apply runs it as a launchd agent
			(com.nimblescape.nimble.agent) and points SSH_AUTH_SOCK at it in every shell.

			On Linux in a terminal, it also lists the post-quantum keys of the YubiKey backups
			(keys/yubikey-pq/, ssh-mldsa87-p384) and signs with the one of the YubiKey plugged
			in: its PIV PIN and its FIDO2 PIN are asked here, and the YubiKey wants two touches.
			ssh offers such a key only where it knows the type.
		`),
		Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, args []string) error {
			if socket == "" {
				socket = AgentSocket()
			}
			socket = expand(socket)
			upstream := os.Getenv("SSH_AUTH_SOCK")
			if abs(upstream) == abs(socket) {
				return errors.New("SSH_AUTH_SOCK is this agent's own socket — start it with the agent that holds the ssh keys in SSH_AUTH_SOCK")
			}
			if err := os.MkdirAll(filepath.Dir(socket), 0o700); err != nil {
				return err
			}
			if err := os.Chmod(filepath.Dir(socket), 0o700); err != nil {
				return err
			}
			if c, err := net.DialTimeout("unix", socket, time.Second); err == nil {
				c.Close()
				return errors.New("an agent listens at " + nimble.Tilde(socket) + " already")
			}
			_ = os.Remove(socket) // left by an agent that ended without cleaning up
			l, err := net.Listen("unix", socket)
			if err != nil {
				return err
			}
			if err := os.Chmod(socket, 0o600); err != nil {
				l.Close()
				return err
			}
			sig := make(chan os.Signal, 1)
			signal.Notify(sig, syscall.SIGINT, syscall.SIGTERM, syscall.SIGHUP)
			go func() {
				<-sig
				l.Close()
			}()
			defer os.Remove(socket)

			log := func(s string) { fmt.Fprintf(os.Stderr, "%s %s\n", time.Now().Format("15:04:05"), s) }
			// a token opens again without Touch ID for tokenGrant of nimble.yaml, read anew for
			// every grant; locking the screen or sleep ends the grants
			grants := &seal.Grants{Slice: func() time.Duration {
				if c, err := config.Load(); err == nil {
					return c.Grant()
				}
				return config.DefaultTokenGrant
			}}
			stop := make(chan struct{})
			defer close(stop)
			go grants.Watch(stop, 2*time.Second, log)
			opt := seal.AgentOptions{Upstream: upstream, FIDO2: cli.Interactive(), Log: log, Grants: grants,
				// who is asking: the program, or the host of an ssh session
				Peer: func(c net.Conn) string { return describePeer(peerPID(c)) },
				// a stanza that no grant answers opens in a process of its own, which asks for
				// Touch ID anew; the dialog says what for and for whom
				KEK: func(r seal.Recipient, enc []byte, prompt, who string) ([]byte, error) {
					reason := prompt + "\nfor " + who // the Touch ID dialog: "open token gh", then "for git in iTerm"
					if r.Kind == seal.KindFIDO2 {     // the YubiKey's PIN is asked on this terminal
						return seal.LocalKEK(r, enc, reason)
					}
					return childKEK(r, enc, reason)
				},
				// the signatures for this Mac's daily keys and post-quantum keys — ssh logins,
				// sudo on a host — nimble makes itself with the enclave helper, its Touch ID
				// dialog saying what for; on Linux in a terminal also those of the YubiKeys'
				// post-quantum keys (yubikey.go); every other key's go to the agent upstream
				// (logged)
				Answer: func(msg []byte, who string) []byte { return signFor(msg, who, log, agentSigner) },
				// these keys are in no other agent: nimble lists them in front of the others
				Identities: func() []seal.AgentIdentity { return append(localIdentities(), yubikeyIdentities()...) },
			}
			cli.Say("nimble agent at " + nimble.Tilde(socket))
			if upstream != "" {
				cli.Step("ssh requests go to " + nimble.Tilde(upstream))
			} else {
				cli.Warn("SSH_AUTH_SOCK is not set: the agent opens tokens, but answers no ssh request")
			}
			if cli.Interactive() { // not under launchd
				cli.Step("use it: export SSH_AUTH_SOCK=" + nimble.Tilde(socket) + " — Ctrl+C ends it")
			}
			for {
				c, err := l.Accept()
				if err != nil {
					if errors.Is(err, net.ErrClosed) {
						return nil
					}
					return err
				}
				go func() {
					if err := seal.ServeAgent(c, opt); err != nil {
						log("connection: " + err.Error())
					}
				}()
			}
		},
	}
	cmd.Flags().StringVar(&socket, "socket", "", "the socket to listen at (default ~/.nimble/cache/agent/agent.sock)")
	return cmd
}

func abs(p string) string {
	if p == "" {
		return ""
	}
	if a, err := filepath.Abs(p); err == nil {
		return a
	}
	return p
}
