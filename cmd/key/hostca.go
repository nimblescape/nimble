package key

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/MakeNowJust/heredoc"
	"github.com/nimblescape/nimble/cli"
	"github.com/nimblescape/nimble/pkg/config"
	"github.com/nimblescape/nimble/pkg/keys"
	"github.com/nimblescape/nimble/pkg/nimble"
	"github.com/spf13/cobra"
)

func newHostCA() *cobra.Command {
	var remove bool
	cmd := &cobra.Command{
		Use:   "hostca [name] [line]",
		Short: "The SSH host CAs: ssh checks the hosts they vouch for by their certificates",
		Long: heredoc.Doc(`
			keys/hostca/<name>.pub holds the line of an SSH host CA, as the CA prints it:

			  @cert-authority <host patterns> <key type> <key> [comment]

			nimble writes these lines into its own known_hosts file (~/.nimble/cache/known_hosts),
			on the workstation and on the hosts. A host whose fqdn: (nimble host set <host>
			fqdn=<name>) a CA's patterns match is checked by its certificate alone: its ssh
			entry gets HostKeyAlias <fqdn>, that known_hosts file and StrictHostKeyChecking yes.
			The certificate must name the fqdn as a principal, and ssh learns no host key on the
			first login. harden's audit on such a host checks its certificate. nimble makes
			neither the CA nor the certificates.

			Without arguments: the CAs. With a name and a line: add the CA, or replace the line.
			--remove removes it. The hosts get the change with nimble push, then nimble update.
		`),
		Example: heredoc.Doc(`
			nimble key hostca
			nimble key hostca nimblesec '@cert-authority *.nimblescape.io ssh-ed25519 AAAA… nimbleSEC SSH CA'
			nimble host set grizzly fqdn=grizzly.nimblescape.io
			nimble key hostca nimblesec --remove
		`),
		Args: cobra.MaximumNArgs(2),
		RunE: func(cmd *cobra.Command, args []string) error {
			if len(args) == 0 {
				return listHostCAs()
			}
			if err := nimble.Editable(); err != nil {
				return err
			}
			name := args[0]
			if !nameRe.MatchString(name) {
				return fmt.Errorf("name %q: letters, digits, '.', '-' and '_'", name)
			}
			path := nimble.RepoFile("keys", keys.KindHostCA, name+".pub")
			switch {
			case remove && len(args) == 2:
				return errors.New("--remove takes only the name")
			case remove:
				if !nimble.Exists(path) {
					return errors.New("no host CA " + name + " (nimble key hostca)")
				}
				if err := os.Remove(path); err != nil {
					return err
				}
				cli.Say("removed keys/hostca/" + name + ".pub")
			case len(args) == 1:
				return errors.New("the CA's line is missing: nimble key hostca " + name + " '@cert-authority <patterns> <key type> <key> [comment]'")
			default:
				ca, err := keys.ParseHostCA(args[1])
				if err != nil {
					return err
				}
				if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
					return err
				}
				if err := os.WriteFile(path, []byte(ca.Line()+"\n"), 0o644); err != nil {
					return err
				}
				cli.Say("keys/hostca/" + name + ".pub: vouches for " + strings.Join(ca.Patterns, ", "))
			}
			if err := nimble.Record("keys: hostca "+name, "keys"); err != nil {
				return err
			}
			if c, err := config.Load(); err == nil {
				sshConfig(c)
			}
			cli.Step("the hosts get it with nimble push, then nimble update all")
			return nil
		},
	}
	cmd.Flags().BoolVar(&remove, "remove", false, "remove the CA")
	return cmd
}

// listHostCAs shows the CAs and the hosts each vouches for.
func listHostCAs() error {
	cas, err := keys.HostCAs()
	if err != nil {
		cli.Warn(err.Error())
	}
	cli.Header("SSH host CAs (keys/hostca/)")
	if len(cas) == 0 {
		cli.Step("none: ssh checks every host by the host key it saw first (known_hosts)")
		return nil
	}
	hs, _ := config.Hosts()
	for _, ca := range cas {
		var vouched []string
		for _, h := range hs {
			if keys.CertHost(h, []keys.HostCA{ca}) != "" {
				vouched = append(vouched, h.Name+" ("+h.FQDN+")")
			}
		}
		fmt.Printf("  %-16s %s %s  %s\n", ca.Name, ca.Type, keys.Fingerprint(ca.Type+" "+ca.Key), strings.Join(ca.Patterns, ","))
		if len(vouched) > 0 {
			fmt.Println("                   checks " + strings.Join(vouched, ", ") + " by its certificate")
		} else {
			fmt.Println("                   no host with a matching fqdn: (nimble host set <host> fqdn=<name>)")
		}
	}
	return nil
}
