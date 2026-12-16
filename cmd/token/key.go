package token

import (
	"bytes"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strings"

	"github.com/MakeNowJust/heredoc"
	"github.com/nimblescape/nimble/cli"
	"github.com/nimblescape/nimble/pkg/hosts"
	"github.com/nimblescape/nimble/pkg/nimble"
	"github.com/nimblescape/nimble/seal"
	"github.com/spf13/cobra"
)

var keyNameRe = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]*$`)

func newKey() *cobra.Command {
	cmd := &cobra.Command{
		Use:   "key <command>",
		Short: "The keys tokens are sealed for: the Secure Enclave of each Mac, YubiKeys",
		Long: heredoc.Doc(`
			keys/seal/ in the config repo lists the public keys that nimble seals tokens for:
			keys/seal/enclave/<machine>.yaml for the sealing key in the Secure Enclave of a
			Mac (Touch ID), keys/seal/yubikey/<name>.yaml for a YubiKey (PIN and touch). They
			are other keys than the ssh keys of nimble key: a sealing key is an ML-KEM-1024 +
			P-384 key, which opens what was sealed for it. After a change, nimble token reseal
			seals the tokens for the keys registered then.
		`),
	}
	enclave := &cobra.Command{
		Use: "enclave", Short: "Create and register the sealing key of this Mac (Secure Enclave)", Args: cobra.NoArgs,
		Long: heredoc.Doc(`
			Create the sealing key of this Mac unless it has one: an ML-KEM-1024 key in its
			Secure Enclave and a P-384 key that the Secure Enclave seals, both used after one
			Touch ID. The enclave helper makes and uses them; it needs macOS 26 or later and
			the Xcode Command Line Tools. The key's file stays on this Mac in
			~/.config/nimble/keys/. A test with one Touch ID shows that the key opens what is
			sealed for it, then its public key is registered in
			keys/seal/enclave/<machine>.yaml. Then nimble token reseal on a machine that opens
			the tokens seals them for this Mac too.
		`),
		RunE: func(cmd *cobra.Command, args []string) error {
			if err := seal.EnclaveSupported(); err != nil {
				return fmt.Errorf("%w — on Linux register a YubiKey: nimble token key yubikey <name>", err)
			}
			if err := nimble.Editable(); err != nil {
				return err
			}
			return enclaveKey()
		},
	}

	enclave.AddCommand(&cobra.Command{
		Use: "renew", Short: "Replace this Mac's sealing key with a new one and seal the tokens for it", Args: cobra.NoArgs,
		Long: heredoc.Doc(`
			Make a new sealing key in the Secure Enclave of this Mac and register it under the
			name of the old one, in keys/seal/enclave/<machine>.yaml. Then every token that
			nimble token list shows is sealed again for the keys registered now: the old key
			opens it, with one Touch ID for each token. Last, the old key's file goes from this
			Mac, and with it the old key in the Secure Enclave.

			A key that an older nimble made opens with any enrolled finger, also with one added
			later. A new key opens only with the fingers enrolled when it is made: after a
			finger is added or removed, a YubiKey opens the tokens, and this command makes the
			Mac's key again (nimble token key yubikey registers a YubiKey).

			If a token can't be sealed again, the old key stays on this Mac: run the command
			again to finish. It then makes no other key.
		`),
		RunE: func(cmd *cobra.Command, args []string) error {
			if err := seal.EnclaveSupported(); err != nil {
				return err
			}
			if err := nimble.Editable(); err != nil {
				return err
			}
			return renewEnclaveKey()
		},
	})

	yubikey := &cobra.Command{
		Use: "yubikey <name>", Short: "Register a YubiKey as a sealing key (FIDO2, PIN and touch)", Args: cobra.MaximumNArgs(1),
		Long: heredoc.Doc(`
			Create a FIDO2 credential with the hmac-secret extension on the plugged-in YubiKey
			(its PIN, then two touches) and register the key nimble derives from it in
			keys/seal/yubikey/<name>.yaml. Name it like its ssh backup (nimble key yubikey).
			Needs the tools of libfido2 (fido2-token, fido2-cred, fido2-assert), which nimble
			apply installs.
		`),
		RunE: func(cmd *cobra.Command, args []string) error {
			if err := nimble.Editable(); err != nil {
				return err
			}
			name, err := cli.Arg(args, 0, "YubiKey name", nil)
			if err != nil {
				return err
			}
			if !keyNameRe.MatchString(name) {
				return fmt.Errorf("name %q: letters, digits, '.', '-' and '_'", name)
			}
			return yubikeyKey(name)
		},
	}
	cmd.AddCommand(newKeyList(), enclave, yubikey, newKeyCheck(), newKeyRemove())
	return cmd
}

func newKeyList() *cobra.Command {
	return &cobra.Command{
		Use: "list", Short: "Show the registered sealing keys, and the keys of this Mac's Secure Enclave", Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, args []string) error {
			rs, err := seal.Recipients()
			if err != nil {
				return err
			}
			cli.Header("Sealing keys — tokens are sealed for these (keys/seal/)")
			if len(rs) == 0 {
				cli.Step("none yet: nimble token key enclave (a Mac), nimble token key yubikey <name>")
			}
			for _, r := range rs {
				mark := ""
				if seal.HasEnclaveKey(r) {
					mark = cli.Green("  ← this Mac")
				}
				fmt.Printf("  %-36s %s%s\n", r.Name, r.Kind, mark)
			}
			if local := seal.EnclaveKeys(); len(local) > 0 {
				cli.Header("This Mac's sealing keys (Secure Enclave, " + nimble.Tilde(seal.LocalKeysDir()) + ")")
				for _, k := range local {
					name := cli.Red("not registered")
					for _, r := range rs {
						if seal.HasEnclaveKey(r) && bytes.Equal(r.Handle, k.ID) {
							name = r.Name
						}
					}
					if k.AnyFinger() {
						name += cli.Yellow(" — opens with any enrolled finger, also one added later: nimble token key enclave renew")
					}
					fmt.Printf("  %s.enclave  %s\n", hex.EncodeToString(k.ID), name)
				}
			}
			return nil
		},
	}
}

// enclaveKey makes sure this Mac has a sealing key in its Secure Enclave and registers it.
func enclaveKey() error {
	machine := hosts.MachineName()
	name := "enclave/" + machine
	have, err := seal.Recipients()
	if err != nil {
		return err
	}
	for _, r := range have { // registered already, and here
		if seal.HasEnclaveKey(r) {
			cli.Step("this Mac's sealing key is registered as " + r.Name)
			return nil
		}
	}
	if msg, old := oldKeyHere(have); old {
		return errors.New(msg)
	}
	path := filepath.Join(seal.KeysDir(), "enclave", machine+".yaml")
	if nimble.Exists(path) {
		return fmt.Errorf("keys/seal/%s.yaml is another Mac's key or a lost one — nimble token key remove %s first", name, name)
	}
	cli.Step("create the sealing key in the Secure Enclave (ML-KEM-1024, P-384 sealed by it, Touch ID for every use)")
	r, err := seal.NewEnclaveKey(name)
	if err != nil {
		return err
	}
	cli.Step("test the key: open one test seal (Touch ID)")
	if err := seal.Probe(r); err != nil {
		return fmt.Errorf("the new sealing key failed its test: %w", err)
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		return err
	}
	if err := os.WriteFile(path, r.Marshal(), 0o644); err != nil {
		return err
	}
	cli.Say("registered " + name + " → " + nimble.Tilde(path))
	if err := nimble.Record("keys: add seal/"+name, "keys"); err != nil {
		return err
	}
	if ts, _ := seal.List(); len(ts) > 0 {
		cli.Step("seal the tokens for this Mac too: nimble token reseal (where a key opens them)")
	}
	return nil
}

// renewEnclaveKey replaces this Mac's sealing key: a new key under the old one's name, every
// token sealed again for the registered keys, then the old key's file removed. While this Mac
// still keeps a sealing key that is not registered, an earlier run stopped after its new key:
// it finishes that run and makes no other key.
func renewEnclaveKey() error {
	rs, err := seal.Recipients()
	if err != nil {
		return err
	}
	var cur seal.Recipient
	for _, r := range rs {
		if seal.HasEnclaveKey(r) {
			cur = r
			break
		}
	}
	if cur.Name == "" {
		if msg, old := oldKeyHere(rs); old {
			return errors.New(msg)
		}
		return errors.New("this Mac has no registered sealing key — nimble token key enclave")
	}
	stale := unregistered(rs)
	if len(stale) == 0 {
		cli.Step("create the new sealing key in the Secure Enclave (ML-KEM-1024, P-384 sealed by it, Touch ID with a finger enrolled now for every use)")
		r, err := seal.NewEnclaveKey(cur.Name)
		if err != nil {
			return err
		}
		cli.Step("test the new key: open one test seal (Touch ID)")
		if err := seal.Probe(r); err != nil {
			if _, rmErr := seal.RemoveEnclaveKey(r); rmErr != nil {
				cli.Warn("the new key's file stays: " + rmErr.Error())
			}
			return fmt.Errorf("the new sealing key failed its test, the old one stays: %w", err)
		}
		path := filepath.Join(seal.KeysDir(), cur.Name+".yaml")
		if err := os.WriteFile(path, r.Marshal(), 0o644); err != nil {
			return err
		}
		cli.Say("registered the new key as " + cur.Name + " → " + nimble.Tilde(path))
		if err := nimble.Record("keys: renew seal/"+cur.Name, "keys"); err != nil {
			return err
		}
		if rs, err = seal.Recipients(); err != nil {
			return err
		}
		stale = unregistered(rs)
	} else {
		cli.Step("an earlier renewal registered the new key already: finishing it")
	}
	ts, err := seal.List()
	if err != nil { // a token that can't be read may be sealed for the old key alone
		return fmt.Errorf("%w — the old key stays on this Mac until every token can be read", err)
	}
	if _, err := resealTokens(ts, rs, false); err != nil {
		return fmt.Errorf("%w — the old key stays on this Mac: nimble token key enclave renew again to finish", err)
	}
	for _, k := range stale {
		path, err := seal.RemoveEnclaveKey(k.Recipient("old"))
		if err != nil {
			return err
		}
		cli.Say("removed the old key " + nimble.Tilde(path) + ", and with it its key in the Secure Enclave")
	}
	return nil
}

// unregistered are this Mac's sealing keys that are not registered: the old key that a
// renewal keeps until every token is sealed for the new one.
func unregistered(rs []seal.Recipient) []seal.EnclaveSealKey {
	var out []seal.EnclaveSealKey
	for _, k := range seal.EnclaveKeys() {
		registered := false
		for _, r := range rs {
			registered = registered || (r.Kind == seal.KindEnclave && bytes.Equal(r.Handle, k.ID) && bytes.Equal(r.Public, k.Public()))
		}
		if !registered {
			out = append(out, k)
		}
	}
	return out
}

// oldKeyHere finds a registered sealing key whose file on this Mac an older nimble made: the
// helper can't use it, and it is no other Mac's key. It returns what to do about it.
func oldKeyHere(registered []seal.Recipient) (string, bool) {
	for _, r := range registered {
		if seal.OldEnclaveKey(r) {
			return "keys/seal/" + r.Name + ".yaml is this Mac's sealing key, made by an older nimble that the enclave helper can't use any more — nimble token key remove " + r.Name + ", then nimble token key enclave", true
		}
	}
	return "", false
}

// yubikeyKey registers the plugged-in YubiKey as the sealing key yubikey/<name>.
func yubikeyKey(name string) error {
	if !seal.FIDO2Tools() {
		return errors.New("the tools of libfido2 are missing (fido2-token, fido2-cred, fido2-assert) — nimble apply installs them")
	}
	path := filepath.Join(seal.KeysDir(), "yubikey", name+".yaml")
	if nimble.Exists(path) {
		return fmt.Errorf("keys/seal/yubikey/%s.yaml exists — another name, or nimble token key remove yubikey/%s first", name, name)
	}
	devs, err := seal.FIDO2Devices()
	if err != nil {
		return err
	}
	for len(devs) != 1 {
		if !cli.Interactive() {
			return fmt.Errorf("%d FIDO2 devices are plugged in — plug in only the YubiKey %s", len(devs), name)
		}
		cli.Pause(fmt.Sprintf("%d FIDO2 devices are plugged in — plug in only the YubiKey '%s'", len(devs), name))
		if devs, err = seal.FIDO2Devices(); err != nil {
			return err
		}
	}
	cli.Step("create the sealing credential: enter the YubiKey's PIN and touch it, then once more for the test")
	r, err := seal.NewFIDO2("yubikey/"+name, devs[0])
	if err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		return err
	}
	if err := os.WriteFile(path, r.Marshal(), 0o644); err != nil {
		return err
	}
	cli.Say("registered yubikey/" + name + " → " + nimble.Tilde(path))
	if err := nimble.Record("keys: add seal/yubikey/"+name, "keys"); err != nil {
		return err
	}
	if ts, _ := seal.List(); len(ts) > 0 {
		cli.Step("seal the tokens for it too: nimble token reseal")
	}
	return nil
}

func newKeyCheck() *cobra.Command {
	return &cobra.Command{
		Use:   "check [name…]",
		Short: "Test the sealing keys of this machine: one test seal each (Touch ID, YubiKey)",
		Long: heredoc.Doc(`
			Seal a test key for each registered sealing key that this machine reaches (or the
			ones named), open it with the key and compare: it shows that the key opens the
			tokens sealed for it.
		`),
		RunE: func(cmd *cobra.Command, args []string) error {
			rs, err := seal.Recipients()
			if err != nil {
				return err
			}
			want := map[string]bool{}
			for _, a := range args {
				want[a] = true
			}
			fido := false
			if seal.FIDO2Tools() {
				devs, _ := seal.FIDO2Devices()
				fido = len(devs) > 0
			}
			r := &cli.Report{}
			tested := 0
			for _, k := range rs {
				if len(want) > 0 && !want[k.Name] {
					continue
				}
				here := (k.Kind == seal.KindFIDO2 && fido) || seal.HasEnclaveKey(k)
				if !here {
					if len(want) > 0 {
						r.Bad(k.Name, "not reachable on this machine")
					}
					continue
				}
				tested++
				if err := seal.Probe(k); err != nil {
					r.Bad(k.Name, err.Error())
				} else {
					r.OK(k.Name, "opens its tokens here")
				}
			}
			if tested == 0 && len(want) == 0 {
				cli.Step("no registered sealing key is reachable here — nimble token key list")
			}
			return r.Done("")
		},
	}
}

func newKeyRemove() *cobra.Command {
	return &cobra.Command{
		Use: "remove <kind/name>", Short: "Retire a sealing key (an old Mac, a lost YubiKey)", Args: cobra.ExactArgs(1),
		ValidArgsFunction: func(*cobra.Command, []string, string) ([]string, cobra.ShellCompDirective) {
			rs, _ := seal.Recipients()
			var out []string
			for _, r := range rs {
				out = append(out, r.Name)
			}
			return out, cobra.ShellCompDirectiveNoFileComp
		},
		RunE: func(cmd *cobra.Command, args []string) error {
			if err := nimble.Editable(); err != nil {
				return err
			}
			// by its file, so that a file nimble can't read any more goes as well
			name := args[0]
			kind, base, ok := strings.Cut(name, "/")
			path := filepath.Join(seal.KeysDir(), kind, base+".yaml")
			if !ok || !keyNameRe.MatchString(kind) || !keyNameRe.MatchString(base) || !nimble.Exists(path) {
				return errors.New("no sealing key " + name + " (nimble token key list)")
			}
			rs, err := seal.Recipients()
			if err == nil && len(rs) == 1 {
				cli.Warn("this is the last sealing key: no new token can be sealed until another one is registered")
			}
			if err := os.Remove(path); err != nil {
				return err
			}
			cli.Say("removed keys/seal/" + name + ".yaml")
			if err := nimble.Record("keys: remove seal/"+name, "keys"); err != nil {
				return err
			}
			for _, r := range rs { // this Mac's file of a key an older nimble made: it opens nothing
				if r.Name != name {
					continue
				}
				if old, err := seal.RemoveOldEnclaveKey(r); err != nil {
					cli.Warn("the old key file stays: " + err.Error())
				} else if old != "" {
					cli.Say("removed the old key file " + nimble.Tilde(old))
				}
			}
			cli.Step("tokens stay sealed for it until nimble token reseal seals them for the remaining keys")
			return nil
		},
	}
}
