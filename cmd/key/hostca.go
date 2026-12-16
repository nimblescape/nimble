package key

import (
	"encoding/base64"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strings"

	"github.com/MakeNowJust/heredoc"
	"github.com/nimblescape/nimble/cli"
	"github.com/nimblescape/nimble/pkg/config"
	"github.com/nimblescape/nimble/pkg/keys"
	"github.com/nimblescape/nimble/pkg/nimble"
	"github.com/nimblescape/nimble/seal"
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

var accessNameRe = regexp.MustCompile(`^[a-z0-9]([a-z0-9-]*[a-z0-9])?$`)

func newAccess() *cobra.Command {
	var domain string
	var yubikey bool
	cmd := &cobra.Command{
		Use:   "access <name>",
		Short: "Print the login keys for an access list (access.yaml of a nimbleSEC farm)",
		Long: heredoc.Doc(`
			Print the ssh-mldsa87-p384 keys of the domain's daily key label, of every Mac in
			keys/pq/, as the user <name> of an access list of a nimbleSEC farm (access.yaml):
			each key is a pair of an ML-DSA-87 public key (2592 bytes) and an uncompressed
			ECDSA P-384 point (97 bytes), in base64. The output goes under "users:" of
			access.yaml. It serves a login key of the nimbleSEC terminal that an older
			nimblesec linked to ~/.ssh/id_mldsa87_p384_<label>.enclave. Such a link still
			works, and after nimble key enclave renew it uses the new key, so access.yaml
			needs the new public key. A current nimblesec makes its own login key
			(nimblesec terminal key <name>) and prints its public key itself. --yubikey adds
			the keys of the YubiKey backups (keys/yubikey-pq/).
		`),
		Example: heredoc.Doc(`
			nimble key access scalarion
			nimble key access scalarion --domain work --yubikey
		`),
		Args: cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			if !accessNameRe.MatchString(args[0]) {
				return fmt.Errorf("name %q: lowercase letters, digits and '-', as access.yaml takes it", args[0])
			}
			c, err := config.Load()
			if err != nil {
				return err
			}
			d, err := c.Domain(domain)
			if err != nil {
				return err
			}
			out, err := accessBlock(args[0], keys.PostQuantum(d), yubikey)
			if err != nil {
				return fmt.Errorf("%w for the label %s of domain %s", err, d.Label, d.Name)
			}
			fmt.Print(out)
			return nil
		},
	}
	cmd.Flags().StringVar(&domain, "domain", "", "domain whose daily key label the keys belong to (default: the first)")
	cmd.Flags().BoolVar(&yubikey, "yubikey", false, "add the keys of the YubiKey backups")
	return cmd
}

// accessBlock renders the user name of access.yaml with the ssh-mldsa87-p384 keys among pq:
// the Macs' keys, and with yubikey the backups' too.
func accessBlock(name string, pq []keys.Public, yubikey bool) (string, error) {
	var b strings.Builder
	n := 0
	for _, k := range pq {
		if k.Type != seal.CompositeType || (k.Kind != keys.KindPQ && !(yubikey && k.Kind == keys.KindYubiKeyPQ)) {
			continue
		}
		blob, err := base64.StdEncoding.DecodeString(k.Key)
		if err != nil {
			return "", fmt.Errorf("keys/%s/%s.pub: %w", k.Kind, k.Name, err)
		}
		ck, err := seal.ParseCompositeKey(blob)
		if err != nil {
			return "", fmt.Errorf("keys/%s/%s.pub: %w", k.Kind, k.Name, err)
		}
		fmt.Fprintf(&b, "      # keys/%s/%s.pub\n      - mlDsa87: %s\n        p384: %s\n", k.Kind, k.Name,
			base64.StdEncoding.EncodeToString(ck.MLDSA), base64.StdEncoding.EncodeToString(ck.P384))
		n++
	}
	if n == 0 {
		return "", errors.New("no " + seal.CompositeType + " key in keys/pq/ (a Mac with macOS 26 makes one with nimble key enclave)")
	}
	return "  # nimble key access " + name + ": under users: of access.yaml\n  " + name + ":\n    loginKeys:\n" + b.String(), nil
}
