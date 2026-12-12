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
			name, err := nimble.Arg(args, 0, "YubiKey name", nil)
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
			nimble.Header("Sealing keys — tokens are sealed for these (keys/seal/)")
			if len(rs) == 0 {
				nimble.Step("none yet: nimble token key enclave (a Mac), nimble token key yubikey <name>")
			}
			for _, r := range rs {
				mark := ""
				if seal.HasEnclaveKey(r) {
					mark = nimble.Green("  ← this Mac")
				}
				fmt.Printf("  %-36s %s%s\n", r.Name, r.Kind, mark)
			}
			if local := seal.EnclaveKeys(); len(local) > 0 {
				nimble.Header("This Mac's sealing keys (Secure Enclave, " + nimble.Tilde(seal.LocalKeysDir()) + ")")
				for _, k := range local {
					name := nimble.Red("not registered")
					for _, r := range rs {
						if seal.HasEnclaveKey(r) && bytes.Equal(r.Handle, k.ID) {
							name = r.Name
						}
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
			nimble.Step("this Mac's sealing key is registered as " + r.Name)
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
	nimble.Step("create the sealing key in the Secure Enclave (ML-KEM-1024, P-384 sealed by it, Touch ID for every use)")
	r, err := seal.NewEnclaveKey(name)
	if err != nil {
		return err
	}
	nimble.Step("test the key: open one test seal (Touch ID)")
	if err := seal.Probe(r); err != nil {
		return fmt.Errorf("the new sealing key failed its test: %w", err)
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		return err
	}
	if err := os.WriteFile(path, r.Marshal(), 0o644); err != nil {
		return err
	}
	nimble.Say("registered " + name + " → " + nimble.Tilde(path))
	if err := nimble.Record("keys: add seal/"+name, "keys"); err != nil {
		return err
	}
	if ts, _ := seal.List(); len(ts) > 0 {
		nimble.Step("seal the tokens for this Mac too: nimble token reseal (where a key opens them)")
	}
	return nil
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
		if !nimble.Interactive() {
			return fmt.Errorf("%d FIDO2 devices are plugged in — plug in only the YubiKey %s", len(devs), name)
		}
		nimble.Pause(fmt.Sprintf("%d FIDO2 devices are plugged in — plug in only the YubiKey '%s'", len(devs), name))
		if devs, err = seal.FIDO2Devices(); err != nil {
			return err
		}
	}
	nimble.Step("create the sealing credential: enter the YubiKey's PIN and touch it, then once more for the test")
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
	nimble.Say("registered yubikey/" + name + " → " + nimble.Tilde(path))
	if err := nimble.Record("keys: add seal/yubikey/"+name, "keys"); err != nil {
		return err
	}
	if ts, _ := seal.List(); len(ts) > 0 {
		nimble.Step("seal the tokens for it too: nimble token reseal")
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
			r := &nimble.Report{}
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
				nimble.Step("no registered sealing key is reachable here — nimble token key list")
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
				nimble.Warn("this is the last sealing key: no new token can be sealed until another one is registered")
			}
			if err := os.Remove(path); err != nil {
				return err
			}
			nimble.Say("removed keys/seal/" + name + ".yaml")
			if err := nimble.Record("keys: remove seal/"+name, "keys"); err != nil {
				return err
			}
			for _, r := range rs { // this Mac's file of a key an older nimble made: it opens nothing
				if r.Name != name {
					continue
				}
				if old, err := seal.RemoveOldEnclaveKey(r); err != nil {
					nimble.Warn("the old key file stays: " + err.Error())
				} else if old != "" {
					nimble.Say("removed the old key file " + nimble.Tilde(old))
				}
			}
			nimble.Step("tokens stay sealed for it until nimble token reseal seals them for the remaining keys")
			return nil
		},
	}
}
