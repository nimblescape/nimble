package key

import (
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"strings"
	"time"

	"github.com/MakeNowJust/heredoc"
	"github.com/nimblescape/nimble/cli"
	"github.com/nimblescape/nimble/pkg/config"
	"github.com/nimblescape/nimble/pkg/hosts"
	"github.com/nimblescape/nimble/pkg/keys"
	"github.com/nimblescape/nimble/pkg/nimble"
	"github.com/nimblescape/nimble/pkg/setup"
	"github.com/nimblescape/nimble/seal"
	"github.com/spf13/cobra"
)

func NewCmdKey() *cobra.Command {
	cmd := &cobra.Command{
		Use:   "key <command>",
		Short: "The hardware keys in use: daily keys on workstations, YubiKey backups",
		Long: heredoc.Doc(`
			keys/ is the inventory of every hardware key in use: keys/enclave/<machine>-<label>.pub
			for a workstation's daily key (Secure Enclave, Touch ID), keys/pq/<machine>-<label>.pub
			for its post-quantum key next to it, keys/yubikey/<name>.pub for a backup in a safe.
			A host trusts its domain's daily keys, their post-quantum keys and every backup;
			after a change, nimble update all adds new keys there and revokes removed ones.
			keys/hostca/<name>.pub holds the line of an SSH host CA, which vouches for hosts
			by their certificates (nimble key hostca).
		`),
	}
	cmd.AddCommand(newList(), newEnclave(), newYubikey(), newRemove(), newPQCheck(), newHostCA(), newAccess())
	return cmd
}

var nameRe = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]*$`)

func validity(e keys.Enclave) string {
	switch {
	case !e.Valid:
		return cli.Red("expired / not valid")
	case e.ValidTo.IsZero():
		return "valid"
	default:
		return "valid until " + e.ValidTo.Format("2006-01-02")
	}
}

func newList() *cobra.Command {
	return &cobra.Command{
		Use: "list", Short: "Show the keys by domain, and the daily keys of this Mac", Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, args []string) error {
			c, err := config.Load()
			if err != nil {
				return err
			}
			local := map[string]bool{}
			if runtime.GOOS == "darwin" {
				for _, d := range c.Domains {
					paths := append(keys.DailyIdentities(d.Label), keys.PQPath(d.Label), keys.MLDSA44Path(d.Label))
					for _, path := range append(paths, keys.OldPostQuantum(d.Label)...) {
						if p := keys.Parse(nimble.ReadTrim(path + ".pub")); p.Key != "" {
							local[p.ID()] = true
						}
					}
				}
			}
			mark := func(k keys.Public) string {
				if local[k.ID()] {
					return cli.Green("  ← this Mac")
				}
				return ""
			}
			for _, d := range c.Domains {
				cli.Header("Domain " + d.Name + " — daily key label " + d.Label)
				for _, k := range keys.Repo() {
					if k.Kind == "enclave" && k.Label == d.Label {
						fmt.Printf("  %-36s %s%s\n", "enclave/"+k.Name, k.Type, mark(k))
					}
				}
				for _, k := range keys.PostQuantum(d) {
					if k.Kind == keys.KindPQ || k.Kind == keys.KindMLDSA44 { // the YubiKeys' are listed with the backups
						fmt.Printf("  %-36s %s%s\n", k.Kind+"/"+k.Name, k.Type+" (used where ssh and sshd know the type)", mark(k))
					}
				}
			}
			cli.Header("YubiKey backups — trusted in every domain")
			for _, k := range keys.Repo() {
				switch k.Kind {
				case "yubikey":
					fmt.Printf("  %-36s %s%s\n", k.Kind+"/"+k.Name, k.Type, mark(k))
				case keys.KindYubiKeyPQ, keys.KindYubiKeyMLDSA44:
					fmt.Printf("  %-36s %s%s\n", k.Kind+"/"+k.Name, k.Type+" (used where ssh and sshd know the type)", mark(k))
				}
			}
			if runtime.GOOS == "darwin" {
				cli.Header("This Mac's keys — in its Secure Enclave or sealed there")
				line := func(label, path string, old bool, access seal.KeyAccess) {
					role := cli.Green("  ← in use")
					if old {
						role = cli.Yellow("  ← the old key, kept for the handover")
					}
					if access.AnyFinger() && !old {
						role += cli.Yellow(" — opens with any enrolled finger, also one added later: nimble key enclave renew")
					}
					fmt.Printf("  %-16s %s%s\n", label, nimble.Tilde(path), role)
				}
				for _, l := range keys.LocalDailies() {
					line(l.Label, l.Path(), l.Old, l.Key.KeyAccess)
				}
				for _, l := range keys.LocalPQs() {
					line(l.Label, l.Path(), l.Old, l.Key.KeyAccess)
				}
				for _, l := range keys.LocalMLDSA44s() {
					line(l.Label, l.Path(), l.Old, l.Key.KeyAccess)
				}
				old := map[string]bool{} // fingerprints of the P-256 keys that a handover keeps
				for _, d := range c.Domains {
					for _, p := range keys.OldDailies(d.Label) {
						old[keys.Fingerprint(nimble.ReadTrim(p+".pub"))] = true
					}
				}
				if es := keys.Enclaves(); len(es) > 0 {
					cli.Header("P-256 keys of this Mac's Secure Enclave (sc_auth) — nimble doesn't use them alone")
					for _, e := range es {
						role := ""
						if old[e.Fingerprint] {
							role = cli.Yellow("  ← the old daily key, kept for the handover")
						}
						fmt.Printf("  %-16s protection %-5s %s%s\n", e.Label, e.Protection, validity(e), role)
					}
				}
			}
			if hs := keys.Handovers(); len(hs) > 0 {
				cli.Header("Handovers — renewed keys, the old one still kept")
				for _, h := range hs {
					fmt.Printf("  %-36s renewed %s\n", h.Key, h.Since.Format("2006-01-02"))
					line := "    " + h.Describe(c)
					if h.Overdue() && len(h.Waiting(c)) > 0 {
						line = cli.Yellow(line)
					}
					fmt.Println(line)
				}
			}
			return nil
		},
	}
}

func newEnclave() *cobra.Command {
	var dropOld, renew bool
	var handover string
	cmd := &cobra.Command{
		Use:   "enclave [domain]",
		Short: "Create, renew or hand over this workstation's daily key for a domain",
		Long: heredoc.Doc(`
			Make sure this Mac has the domain's daily key: an Ed25519 key (ssh-ed25519) that the
			enclave helper seals in the Secure Enclave with ML-KEM-1024 + P-256 (Touch ID for every
			use). Create one if there is none, save it in ~/.ssh/id_ed25519_enclave_<label>, add
			its public key to keys/enclave/ and commit. nimble agent signs with it. It needs
			macOS 26 or later and the Xcode Command Line Tools.
			nimble key enclave renew renews it now.

			A Mac whose daily key is still the P-256 key of the Secure Enclave (sc_auth,
			~/.ssh/id_ecdsa_sk_rk_<label>) gets the Ed25519 key with a handover, as in a renewal:
			no host relies on a P-256 key of the Secure Enclave alone any more.

			A renewal hands over from the old key to the new one. The new key is the primary one
			at once: it replaces the old one in keys/enclave/ and ssh offers it first, so every
			host trusts it from its next nimble update. The old key stays on this Mac for the
			handover time (--handover, 14 days by default): ~/.ssh/id_ed25519_enclave_<label>.old,
			and ssh offers it next, so the hosts that weren't updated yet stay reachable. nimble
			update and init note each host that has the new key; once every managed host of the
			domain has it, the next nimble update removes the old key from this Mac by itself.
			nimble key list shows how far it is. nimble key enclave retire retires it earlier,
			after a warning naming the hosts that would then need a YubiKey.

			On a new Mac a YubiKey backup gets you onto the hosts for that first nimble update all
			(nimble update all --yubikey). Without a domain: the default domain (the first in
			nimble.yaml), which every host without a domain: line belongs to.

			The Mac also gets two post-quantum keys for the label, once each:
			  - ssh-mldsa87-p384: ML-DSA-87 in the Secure Enclave, and P-384 sealed there with
			    ML-KEM-1024 + P-256 (~/.ssh/id_mldsa87_p384_<label>, keys/pq/).
			  - ssh-mldsa44-ed25519: ML-DSA-44 + Ed25519, made by nimble and sealed in the Secure
			    Enclave with ML-KEM-1024 + P-256, because the enclave has neither
			    (~/.ssh/id_mldsa44_ed25519_<label>, keys/mldsa44-ed25519/).
			Touch ID confirms each use, as for the daily key; nimble agent signs with them. A host
			authorizes only the keys of the highest level that its sshd accepts: ssh-mldsa87-p384,
			else ssh-mldsa44-ed25519, else Ed25519. ssh offers each of them in this order when
			the ssh of this Mac knows its type. A renewal renews them with the daily key.

			Only the fingers enrolled in Touch ID when a key is made open it: after a finger is
			added or removed, the Secure Enclave refuses the key for good, a YubiKey backup
			reaches the hosts, and nimble key enclave renew makes new keys. A key that an older
			nimble made opens with any enrolled finger, also one added later: nimble key list
			names it, and a renewal replaces it.
		`),
		Example: heredoc.Doc(`
			nimble key enclave                              # the default domain
			nimble key enclave lab                          # the domain lab
			nimble key enclave renew --handover 7d          # a new key now; the old one for a week at most
			nimble key enclave retire                       # retire the old key early
		`),
		Args: cobra.MaximumNArgs(1),
		ValidArgsFunction: func(*cobra.Command, []string, string) ([]string, cobra.ShellCompDirective) {
			return domainNames(), cobra.ShellCompDirectiveNoFileComp
		},
		RunE: func(cmd *cobra.Command, args []string) error {
			if runtime.GOOS != "darwin" {
				return errors.New("daily keys on Debian workstations come later — use a YubiKey meanwhile (nimble key yubikey)")
			}
			c, err := config.Load()
			if err != nil {
				return err
			}
			name := ""
			if len(args) == 1 {
				name = args[0]
			}
			d, err := c.Domain(name)
			if err != nil {
				return err
			}
			label := d.Label
			path := keys.DailyPath(label)
			machine := hosts.MachineName() + "-" + label
			if dropOld {
				return dropOldKey(c, label, "enclave/"+machine)
			}
			span, err := keys.ParseHandover(handover)
			if err != nil {
				return err
			}
			cur, err := keys.LoadDaily(label)
			legacy := nimble.Exists(keys.SKHandlePath(label) + ".pub")
			switch {
			case err != nil && !errors.Is(err, os.ErrNotExist):
				return err
			case err == nil && !renew:
				cli.Step("daily key " + nimble.Tilde(path) + " — " + seal.Ed25519Type + ", sealed in the Secure Enclave")
			case err == nil || legacy: // a new key, and a handover from the old one, which stays until the hosts have the new one
				return handOver(c, label, machine, cur, err == nil, span)
			default:
				if _, err := createDaily(path, machine); err != nil {
					return err
				}
			}
			added, err := addToRepo(path+".pub", "enclave", machine)
			if err != nil {
				return err
			}
			var made []string
			if added {
				made = append(made, "enclave/"+machine)
			}
			made = append(made, postQuantumKeys(label, machine)...)
			if len(made) == 0 {
				return nil
			}
			if err := nimble.Record("keys: add "+strings.Join(made, ", "), "keys"); err != nil {
				return err
			}
			cli.Step("roll it out: nimble update all")
			return nil
		},
	}
	cmd.Flags().StringVar(&handover, "handover", "14d", "how long a handover keeps the old key at most (e.g. 7d, 2w)")
	// the earlier flags, still taken
	cmd.Flags().BoolVar(&renew, "renew", false, "create a new key now")
	cmd.Flags().BoolVar(&dropOld, "drop-old", false, "end a handover now")
	_ = cmd.Flags().MarkDeprecated("renew", "use nimble key enclave renew [domain]")
	_ = cmd.Flags().MarkDeprecated("drop-old", "use nimble key enclave retire [domain]")

	renewCmd := &cobra.Command{
		Use:   "renew [domain]",
		Short: "Renew this Mac's keys now and hand over from the old ones",
		Long: heredoc.Doc(`
			Create a new daily key and new post-quantum keys (ssh-mldsa87-p384,
			ssh-mldsa44-ed25519) for the domain's label now and hand over to them: the new keys
			are in use at once, the old ones stay on this Mac for --handover (14 days by
			default), so the hosts that weren't updated yet stay reachable. A post-quantum key
			that also logs in outside ssh (the login key of an access list) needs its new public
			key there too: nimble names the file. Refused while an earlier handover of the same
			keys is still running. Without a domain: the default domain.
		`),
		Example: heredoc.Doc(`
			nimble key enclave renew                   # the default domain
			nimble key enclave renew lab --handover 7d
		`),
		Args:              cobra.MaximumNArgs(1),
		ValidArgsFunction: cmd.ValidArgsFunction,
		RunE: func(_ *cobra.Command, args []string) error {
			renew = true
			return cmd.RunE(cmd, args)
		},
	}
	renewCmd.Flags().StringVar(&handover, "handover", "14d", "how long the old key stays at most (e.g. 7d, 2w)")
	retireCmd := &cobra.Command{
		Use:   "retire [domain]",
		Short: "Retire the old keys now: remove them from this Mac",
		Long: heredoc.Doc(`
			Remove the old keys that a handover kept on this Mac, before every host has the new
			ones (nimble update removes them by itself once every host has them). If hosts are
			still waiting, nimble names them (afterwards only a YubiKey reaches them) and asks,
			default no. An old P-256 key of the Secure Enclave goes from the Secure Enclave too.
			Without a domain: the default domain.
		`),
		Args:              cobra.MaximumNArgs(1),
		ValidArgsFunction: cmd.ValidArgsFunction,
		RunE: func(_ *cobra.Command, args []string) error {
			dropOld = true
			return cmd.RunE(cmd, args)
		},
	}
	cmd.AddCommand(renewCmd, retireCmd)
	return cmd
}

// subcommandNames can't be a domain's or a YubiKey's name: nimble key enclave|yubikey <name>
// would run the subcommand.
var subcommandNames = map[string]bool{"renew": true, "retire": true}

func domainNames() []string {
	c, err := config.Load()
	if err != nil {
		return nil
	}
	return c.DomainNames()
}

// createDaily makes a daily key for machine and saves it to path: an Ed25519 key that the
// enclave helper seals with ML-KEM-1024 + P-256 of the Secure Enclave.
func createDaily(path, machine string) (keys.LocalDaily, error) {
	if v := seal.MacOSMajor(); v < 26 {
		return keys.LocalDaily{}, errors.New("the daily key needs macOS 26 or later (this Mac: " + nimble.Output("sw_vers", "-productVersion") +
			") — use a YubiKey meanwhile (nimble update all --yubikey)")
	}
	h, err := seal.EnclaveHelper()
	if err != nil {
		return keys.LocalDaily{}, fmt.Errorf("the enclave helper didn't build (xcode-select --install): %w", err)
	}
	cli.Step("create the daily key " + nimble.Tilde(path) + " (" + seal.Ed25519Type + ", sealed in the Secure Enclave with ML-KEM-1024 + P-256)")
	k, err := h.CreateEd25519()
	if err != nil {
		return keys.LocalDaily{}, err
	}
	if err := keys.SaveDaily(path, k, machine); err != nil {
		return keys.LocalDaily{}, err
	}
	return keys.LocalDaily{Key: k}, nil
}

// handOver makes a new daily key for label and hands over to it from the old one: the
// sealed key in use (sealed) or the P-256 key of the Secure Enclave (not sealed). The new key
// is the primary one at once; the old one stays on this Mac until every host has the new
// one, at most span.
func handOver(c *config.Config, label, machine string, cur keys.LocalDaily, sealed bool, span time.Duration) error {
	path := keys.DailyPath(label)
	var oldLine string
	if sealed {
		if old := keys.OldKeys(label); len(old) > 0 {
			return errors.New("a handover from an earlier key is still running (" + nimble.Tilde(old[0]) + ") — let it end, or end it: nimble key enclave retire [domain]")
		}
		cli.Step("renewing the daily key " + nimble.Tilde(path))
		if _, err := createDaily(path+".new", machine); err != nil { // first the new key, then the switch
			return err
		}
		if err := keys.MoveKey(path, path+".old"); err != nil { // ssh keeps offering the old key
			return err
		}
		if err := keys.MoveKey(path+".new", path); err != nil {
			return err
		}
		oldLine = cur.Line()
	} else {
		cli.Step("the daily key is the P-256 key of the Secure Enclave (" + nimble.Tilde(keys.SKHandlePath(label)) + ") — no host shall rely on it alone: replacing it")
		if _, err := createDaily(path, machine); err != nil {
			return err
		}
		oldLine = nimble.ReadTrim(keys.SKHandlePath(label) + ".pub")
	}
	n, err := keys.LoadDaily(label)
	if err != nil {
		return err
	}
	if err := os.WriteFile(nimble.RepoFile("keys", "enclave", machine+".pub"), []byte(n.Line()+" "+machine+"\n"), 0o644); err != nil {
		return err
	}
	what := "renew enclave/" + machine
	var renewedPQ []string
	if sealed { // a renewal renews the post-quantum keys with the daily key
		for _, pk := range macPQKeys {
			if change, renewed := pk.renew(label, machine); change != "" {
				what += ", " + change
				if renewed {
					renewedPQ = append(renewedPQ, pk.path(label))
				}
			}
		}
	} else {
		for _, m := range postQuantumKeys(label, machine) {
			what += ", add " + m
		}
	}
	sshConfig(c)
	until := time.Now().Add(span)
	h := keys.Handover{Key: "enclave/" + machine, Old: keys.Fingerprint(oldLine), Since: time.Now(), Until: until}
	if err := keys.StartHandover(h); err != nil {
		return err
	}
	if err := nimble.Record("keys: "+what, "keys"); err != nil {
		return err
	}
	cli.Say("the new keys are in use now; the old ones stay on this Mac until every host has the new ones, at most until " + until.Format("2006-01-02"))
	for _, p := range renewedPQ {
		cli.Step("where " + nimble.Tilde(p) + " is a login key outside ssh (an access list), add its new public key there: " + nimble.Tilde(p) + ".pub")
	}
	cli.Step("roll it out: nimble update all — the old keys open the hosts until they have the new ones; then nimble removes them")
	return nil
}

// sshConfig regenerates the ssh config: it lists a kept old key next to the new one.
func sshConfig(c *config.Config) {
	if err := setup.SSHConfig(c); err != nil {
		cli.Warn("ssh config: " + err.Error())
	}
}

// dropOldKey ends a handover early: it removes the old keys of label that this Mac keeps (the
// daily key and the post-quantum keys). The hosts that don't have the new keys yet can then
// only be reached with a YubiKey, so nimble names them and asks first.
func dropOldKey(c *config.Config, label, key string) error {
	old := keys.OldKeys(label)
	if len(old) == 0 {
		cli.Step("no old key is kept")
		return keys.EndHandover(key)
	}
	for _, p := range old {
		what := "the old key " + nimble.Tilde(p)
		if e, ok := keys.SKKey(p); ok {
			what += " and its P-256 key " + e.Label + " in the Secure Enclave"
		}
		cli.Step("remove " + what)
	}
	h, tracked := keys.FindHandover(key)
	switch waiting := h.Waiting(c); {
	case !tracked: // renewed by an older nimble: it didn't note the updated hosts
		if !cli.Confirm("Has every managed host had nimble update since the renewal? A host that hasn't can then only be reached with a YubiKey backup.", false) {
			return errors.New("kept the old key")
		}
	case len(waiting) > 0:
		cli.Warn("still without the new key: " + strings.Join(waiting, ", ") + " — after this only a YubiKey backup reaches them")
		if !cli.Confirm("Remove the old key anyway?", false) {
			return errors.New("kept the old key — nimble update " + strings.Join(waiting, " ") + " first")
		}
	}
	if err := keys.DropOldKeys(label); err != nil {
		return err
	}
	sshConfig(c)
	cli.Say("removed the old keys")
	return keys.EndHandover(key)
}

// macPQKey is one kind of post-quantum key of a Mac: its inventory folder, its type, how it
// is kept, and its file path for a label (without .pub or .enclave).
type macPQKey struct {
	kind, typ, how string
	path           func(label string) string
	// load reads the key for label and returns how to (re)write its public key line
	load func(label string) (writePublic func(comment string) error, err error)
	// create makes the key for label with the enclave helper and saves it, with comment
	create func(h seal.Helper, label, comment string) error
}

// macPQKeys are the post-quantum keys of a Mac, the highest standard first.
var macPQKeys = []macPQKey{
	{
		kind: keys.KindPQ, typ: seal.CompositeType, path: keys.PQPath,
		how: "ML-DSA-87 in the Secure Enclave, P-384 sealed there with ML-KEM-1024 + P-256",
		load: func(label string) (func(string) error, error) {
			l, err := keys.LoadPQ(label)
			return func(comment string) error { return keys.WritePQPublic(l, comment) }, err
		},
		create: func(h seal.Helper, label, comment string) error {
			k, err := h.Create()
			if err != nil {
				return err
			}
			return keys.SavePQ(label, k, comment)
		},
	},
	{
		kind: keys.KindMLDSA44, typ: seal.MLDSA44Ed25519Type, path: keys.MLDSA44Path,
		how: "ML-DSA-44 + Ed25519, sealed in the Secure Enclave with ML-KEM-1024 + P-256",
		load: func(label string) (func(string) error, error) {
			l, err := keys.LoadMLDSA44(label)
			return func(comment string) error { return keys.WriteMLDSA44Public(l, comment) }, err
		},
		create: func(h seal.Helper, label, comment string) error {
			k, err := h.CreateMLDSA44Ed25519()
			if err != nil {
				return err
			}
			return keys.SaveMLDSA44(label, k, comment)
		},
	},
}

// postQuantumKeys makes this Mac's post-quantum keys for label (macPQKeys), each once, and adds
// them to keys/ as machine. It returns the keys it added there (<kind>/<machine>). Without
// macOS 26 or the Xcode Command Line Tools it says why and goes on: the daily key works
// alone.
func postQuantumKeys(label, machine string) []string {
	var added []string
	for _, pk := range macPQKeys {
		if pk.make(label, machine) {
			added = append(added, pk.kind+"/"+machine)
		}
	}
	return added
}

// make makes the key for label, once, and adds it to keys/<kind>/ as machine. It reports
// whether keys/ changed.
func (pk macPQKey) make(label, machine string) bool {
	writePublic, err := pk.load(label)
	switch {
	case err == nil:
		if err := writePublic(machine); err != nil {
			cli.Warn(pk.typ + " key: " + err.Error())
			return false
		}
	case errors.Is(err, seal.ErrOldHelperKey):
		cli.Warn(pk.typ + " key: " + err.Error() + ": rm " + nimble.Tilde(pk.path(label)) + ".enclave " +
			nimble.Tilde(pk.path(label)) + ".pub, then nimble key enclave")
		return false
	case !errors.Is(err, os.ErrNotExist):
		cli.Warn(pk.typ + " key: " + err.Error() + " — left as it is")
		return false
	default:
		if v := seal.MacOSMajor(); v < 26 {
			cli.Step("no " + pk.typ + " key: it needs macOS 26 or later (this Mac: " + nimble.Output("sw_vers", "-productVersion") + ")")
			return false
		}
		h, err := seal.EnclaveHelper()
		if err != nil {
			cli.Warn("no " + pk.typ + " key: the enclave helper didn't build (xcode-select --install): " + err.Error())
			return false
		}
		cli.Step("create the post-quantum key " + nimble.Tilde(pk.path(label)) + " (" + pk.typ + ": " + pk.how + ")")
		if err := pk.create(h, label, machine); err != nil {
			cli.Warn("no " + pk.typ + " key: " + err.Error())
			return false
		}
	}
	added, err := addToRepo(pk.path(label)+".pub", pk.kind, machine)
	if err != nil {
		cli.Warn(pk.typ + " key: " + err.Error())
		return false
	}
	return added
}

// renew makes a new key for label in place of the one in use, which stays on this Mac as the
// old key of the handover (ssh offers it after the new one), and puts the new public key into
// keys/<kind>/ as machine. Without a key in use that nimble can use, it makes the key as make
// does. It returns the change to keys/ ("renew <kind>/<machine>", "add …" or "") and whether
// it renewed a key.
func (pk macPQKey) renew(label, machine string) (string, bool) {
	if _, err := pk.load(label); err != nil {
		if pk.make(label, machine) {
			return "add " + pk.kind + "/" + machine, false
		}
		return "", false
	}
	h, err := seal.EnclaveHelper()
	if err != nil {
		cli.Warn("the " + pk.typ + " key stays as it is: the enclave helper didn't build (xcode-select --install): " + err.Error())
		return "", false
	}
	path := pk.path(label)
	cli.Step("renewing the post-quantum key " + nimble.Tilde(path) + " (" + pk.typ + ": " + pk.how + ")")
	if err := keys.MoveKey(path, path+".old"); err != nil {
		cli.Warn("the " + pk.typ + " key stays as it is: " + err.Error())
		return "", false
	}
	if err := pk.create(h, label, machine); err != nil {
		cli.Warn("the " + pk.typ + " key stays as it is: " + err.Error())
		if err := keys.MoveKey(path+".old", path); err != nil {
			cli.Warn("the old " + pk.typ + " key is " + nimble.Tilde(path) + ".old now: " + err.Error())
		}
		return "", false
	}
	if _, err := addToRepo(path+".pub", pk.kind, machine); err != nil {
		cli.Warn(pk.typ + " key: " + err.Error())
		return "", false
	}
	return "renew " + pk.kind + "/" + machine, true
}

// addToRepo copies a public key into keys/<kind>/<name>.pub unless it is already trusted.
func addToRepo(pubFile, kind, name string) (bool, error) {
	p := keys.Parse(nimble.ReadTrim(pubFile))
	if p.Key == "" {
		return false, errors.New("no public key in " + pubFile)
	}
	for _, k := range keys.Repo() {
		if k.ID() == p.ID() {
			cli.Step("already in the inventory as keys/" + k.Kind + "/" + k.Name + ".pub")
			return false, nil
		}
	}
	dst := nimble.RepoFile("keys", kind, name+".pub")
	if err := os.MkdirAll(filepath.Dir(dst), 0o755); err != nil {
		return false, err
	}
	if err := os.WriteFile(dst, []byte(p.Type+" "+p.Key+" "+name+"\n"), 0o644); err != nil {
		return false, err
	}
	cli.Say("added keys/" + kind + "/" + name + ".pub")
	return true, nil
}

func newYubikey() *cobra.Command {
	var renew, dropOld bool
	var handover string
	cmd := &cobra.Command{
		Use:   "yubikey [name]",
		Short: "Set up, register and renew YubiKeys as backups (guided)",
		Long: heredoc.Doc(`
			Guides you through one YubiKey after another: plug it in; if it is new, choose its
			FIDO2 PIN; nimble creates a resident key on it (PIN and touch needed for every use)
			and adds its public key to keys/yubikey/. Then label it and put it in its safe. A
			YubiKey that carries a nimble key already is registered as it is, not overwritten.
			This key is ssh-ed25519-sk (Ed25519).

			On Linux, the YubiKey also gets two post-quantum keys:
			  - ssh-mldsa87-p384 (ML-DSA-87 + ECDSA P-384), in keys/yubikey-pq/: P-384 in PIV
			    slot 9a (PIN once, touch for every signature), and the ML-DSA-87 key sealed for
			    this YubiKey with HPKE ML-KEM-1024 + P-384 (ML-KEM-1024 from the hmac-secret of
			    a FIDO2 credential, P-384 in PIV slot 9d).
			  - ssh-mldsa44-ed25519 (ML-DSA-44 + Ed25519), in keys/yubikey-mldsa44-ed25519/:
			    made by nimble and sealed for the same ML-KEM-1024 + P-384 key (FIDO2 PIN and
			    one touch for every signature).
			nimble talks to the PIV part through pcscd. A PIV PIN or PUK that still has its
			factory value is replaced first. A YubiKey registered before gets the post-quantum
			keys it lacks when you run nimble key yubikey <name> again on Linux.

			Every host trusts every registered backup after the next nimble update all. To
			reach the hosts with a backup — on a new workstation, or when the daily key is lost
			or expired — add --yubikey to the command: nimble update all --yubikey.

			nimble key yubikey renew <name> gives a registered YubiKey a new key, handed over
			like a daily key: the new key goes on the YubiKey next to the old one and replaces it
			in keys/yubikey/, so every host trusts it from its next nimble update; until then the
			old one still opens the hosts (--yubikey offers both). nimble update and init note
			each host that has the new key; nimble key list shows how far the handover is, and
			says when every managed host has it (--handover is the deadline, 14 days by
			default). Then plug the YubiKey in once more: nimble key yubikey retire <name>
			deletes the old key from it.

			Uses ykman and an OpenSSH that talks to FIDO keys, which nimble apply sets up on
			every workstation.
		`),
		Example: heredoc.Doc(`
			nimble key yubikey safe-home                 # register a YubiKey
			nimble key yubikey renew safe-home           # give it a new key, hand over from the old one
			nimble key yubikey retire safe-home          # every host has the new key: delete the old one
		`),
		Args: cobra.MaximumNArgs(1),
		ValidArgsFunction: func(*cobra.Command, []string, string) ([]string, cobra.ShellCompDirective) {
			return yubikeyNames(), cobra.ShellCompDirectiveNoFileComp
		},
		RunE: func(cmd *cobra.Command, args []string) error {
			_, keygen, ok := keys.FIDOSSH()
			if _, err := exec.LookPath("ykman"); !ok || err != nil {
				return errors.New("YubiKeys need ykman and an OpenSSH that talks to FIDO keys — nimble apply sets them up, then again")
			}
			if !cli.Interactive() {
				return errors.New("a YubiKey takes a guided dialog (PIN, touch) — run it in a terminal")
			}
			if renew || dropOld {
				if renew && dropOld {
					return errors.New("renew or retire, not both")
				}
				name, err := cli.Arg(args, 0, "YubiKey", yubikeyNames())
				if err != nil {
					return err
				}
				if renew {
					span, err := keys.ParseHandover(handover)
					if err != nil {
						return err
					}
					return renewYubikey(keygen, name, span)
				}
				return dropOldYubikey(keygen, name)
			}
			name := ""
			if len(args) == 1 {
				name = args[0]
			}
			var added []string
			for {
				if name == "" {
					name = cli.Ask("Name for this YubiKey (e.g. where its safe is)?", "")
					if name == "" {
						break
					}
				}
				if !nameRe.MatchString(name) { // it becomes a file name: keys/yubikey/<name>.pub
					return fmt.Errorf("name %q: letters, digits, '.', '-' and '_'", name)
				}
				if subcommandNames[name] {
					return fmt.Errorf("name %q is a subcommand of nimble key yubikey — another name", name)
				}
				var ok bool
				if nimble.Exists(nimble.RepoFile("keys", "yubikey", name+".pub")) {
					_, errPQ := keys.LoadYubiKeyPQ(name)
					_, err44 := keys.LoadYubiKeyMLDSA44(name)
					if (errPQ == nil && err44 == nil) || runtime.GOOS != "linux" {
						return fmt.Errorf("keys/yubikey/%s.pub exists — another name, or nimble key remove %s first", name, name)
					}
					cli.Step("'" + name + "' is registered: it gets the post-quantum keys it lacks now")
					plugIn(name)
					ok = yubikeyPQ(name)
				} else {
					var err error
					if ok, err = registerYubikey(keygen, name); err != nil {
						return err
					}
				}
				if ok {
					added = append(added, name)
				}
				cli.Pause("Done — unplug '" + name + "', label it and put it in its safe")
				if !cli.Confirm("Register another YubiKey?", false) {
					break
				}
				name = ""
			}
			if len(added) == 0 {
				return nil
			}
			if err := nimble.Record("keys: add yubikey "+strings.Join(added, ", "), "keys"); err != nil {
				return err
			}
			cli.Step("roll them out: nimble update all — then try one: nimble status <host> --yubikey")
			return nil
		},
	}
	// the earlier flags, still taken
	cmd.Flags().BoolVar(&renew, "renew", false, "give a registered YubiKey a new key")
	cmd.Flags().StringVar(&handover, "handover", "14d", "with --renew: the deadline for every host to get the new key")
	cmd.Flags().BoolVar(&dropOld, "drop-old", false, "end a handover")
	_ = cmd.Flags().MarkDeprecated("renew", "use nimble key yubikey renew <name>")
	_ = cmd.Flags().MarkDeprecated("handover", "use nimble key yubikey renew <name> --handover …")
	_ = cmd.Flags().MarkDeprecated("drop-old", "use nimble key yubikey retire <name>")

	renewCmd := &cobra.Command{
		Use:   "renew [name]",
		Short: "Give a registered YubiKey a new key and hand over from the old one",
		Long: heredoc.Doc(`
			Plug the registered YubiKey <name> in alone: it gets a new resident key next to its
			old one, whose public key replaces keys/yubikey/<name>.pub. Every host trusts the new
			key from its next nimble update; until then the old one still opens the hosts.
			--handover is the deadline for every host to have it (14 days by default). Then:
			nimble key yubikey retire <name>. Without a name: a list to pick from.
		`),
		Example:           "  nimble key yubikey renew safe-home --handover 30d",
		Args:              cobra.MaximumNArgs(1),
		ValidArgsFunction: cmd.ValidArgsFunction,
		RunE: func(_ *cobra.Command, args []string) error {
			renew = true
			return cmd.RunE(cmd, args)
		},
	}
	renewCmd.Flags().StringVar(&handover, "handover", "14d", "the deadline for every host to get the new key (e.g. 30d, 4w)")
	retireCmd := &cobra.Command{
		Use:   "retire [name]",
		Short: "Retire a YubiKey's old key: delete it from the YubiKey",
		Long: heredoc.Doc(`
			Plug the YubiKey <name> in alone: nimble checks it is <name> and deletes every nimble
			credential on it but the registered one. If hosts don't have the new key yet, nimble
			names them and asks, default no. Without a name: a list to pick from.
		`),
		Args:              cobra.MaximumNArgs(1),
		ValidArgsFunction: cmd.ValidArgsFunction,
		RunE: func(_ *cobra.Command, args []string) error {
			dropOld = true
			return cmd.RunE(cmd, args)
		},
	}
	cmd.AddCommand(renewCmd, retireCmd)
	return cmd
}

func yubikeyNames() []string {
	var names []string
	for _, k := range keys.Repo() {
		if k.Kind == "yubikey" {
			names = append(names, k.Name)
		}
	}
	return names
}

// plugIn waits until exactly one YubiKey — the one called name — is plugged in.
func plugIn(name string) {
	cli.Pause("Plug in the YubiKey '" + name + "' — only this one")
	for n := keys.Plugged(); n != 1 && n >= 0; n = keys.Plugged() {
		if n == 0 {
			cli.Pause("No YubiKey found — plug it in")
		} else {
			cli.Pause(fmt.Sprintf("%d YubiKeys plugged in — unplug all but '%s'", n, name))
		}
	}
}

// identify reads the nimble keys on the plugged-in YubiKey (asks for its PIN) and checks
// that it is the registered backup name: its handles, the registered one first.
func identify(keygen, name, dir string) ([]string, error) {
	cli.Step("read its nimble keys: enter the YubiKey's PIN")
	handles, err := keys.BackupHandles(keygen, dir)
	if err != nil {
		return nil, err
	}
	if len(handles) > 0 {
		if k, ok := keys.Registered(handles[0] + ".pub"); ok && k.Name == name {
			return handles, nil
		}
	}
	return nil, errors.New("this YubiKey isn't '" + name + "': none of its keys is keys/yubikey/" + name + ".pub — plug in the right one")
}

// renewYubikey gives the registered YubiKey name a new resident key next to its old one
// (an application of its own, so the old credential stays), puts the new public key into
// keys/yubikey/<name>.pub and starts the handover.
func renewYubikey(keygen, name string, span time.Duration) error {
	key := "yubikey/" + name
	if h, ok := keys.FindHandover(key); ok {
		return errors.New("a handover of " + name + " since " + h.Since.Format("2006-01-02") + " isn't finished — end it first: nimble key yubikey retire " + name)
	}
	plugIn(name)
	tmp, err := os.MkdirTemp("", "nimble-yubikey")
	if err != nil {
		return err
	}
	defer os.RemoveAll(tmp)
	handles, err := identify(keygen, name, tmp)
	if err != nil {
		return err
	}
	old := handles[0]
	now := time.Now()
	cli.Step("create the new key: enter the PIN, then touch the YubiKey when it blinks")
	if err := nimble.Run(keygen, "-t", "ed25519-sk", "-O", "resident", "-O", "verify-required",
		"-O", "application="+keys.RenewedApplication(now), "-C", "yubikey-"+name, "-N", "", "-f", filepath.Join(tmp, "renewed")); err != nil {
		return fmt.Errorf("%w — is the PIN right?", err)
	}
	p := keys.Parse(nimble.ReadTrim(filepath.Join(tmp, "renewed.pub")))
	if p.Key == "" {
		return errors.New("ssh-keygen wrote no public key")
	}
	if err := os.WriteFile(nimble.RepoFile("keys", "yubikey", name+".pub"), []byte(p.Type+" "+p.Key+" "+name+"\n"), 0o644); err != nil {
		return err
	}
	h := keys.Handover{Key: key, Old: keys.Fingerprint(nimble.ReadTrim(old + ".pub")), OldApp: keys.Application(old), Since: now, Until: now.Add(span)}
	if err := keys.StartHandover(h); err != nil {
		return err
	}
	if err := nimble.Record("keys: renew yubikey/"+name, "keys"); err != nil {
		return err
	}
	cli.Say("'" + name + "' carries the new key and, until the handover ends, the old one")
	cli.Pause("Unplug '" + name + "' — it can go back into its safe")
	cli.Step("roll it out: nimble update all (by " + h.Until.Format("2006-01-02") + ") — nimble key list shows which hosts still trust only the old key")
	cli.Step("then delete the old key from it: nimble key yubikey retire " + name)
	return nil
}

// dropOldYubikey ends a handover: it deletes every nimble key but the registered one from
// the YubiKey name. A host that doesn't trust the new key yet can then no longer be reached
// with this YubiKey, so nimble names them and asks first.
func dropOldYubikey(keygen, name string) error {
	c, err := config.Load()
	if err != nil {
		return err
	}
	key := "yubikey/" + name
	if h, ok := keys.FindHandover(key); ok {
		if waiting := h.Waiting(c); len(waiting) > 0 {
			cli.Warn("still without the new key: " + strings.Join(waiting, ", ") + " — after this, '" + name + "' no longer reaches them")
			if !cli.Confirm("Delete the old key anyway?", false) {
				return errors.New("kept the old key — nimble update " + strings.Join(waiting, " ") + " first")
			}
		}
	}
	plugIn(name)
	tmp, err := os.MkdirTemp("", "nimble-yubikey")
	if err != nil {
		return err
	}
	defer os.RemoveAll(tmp)
	handles, err := identify(keygen, name, tmp)
	if err != nil {
		return err
	}
	current := keys.Application(handles[0])
	cli.Step("list its credentials: enter the PIN once more")
	creds, err := keys.Credentials()
	if err != nil {
		return err
	}
	dropped := 0
	for _, cr := range creds {
		if !strings.HasPrefix(cr.App, keys.BackupApplication) || cr.App == current || current == "" {
			continue // not nimble's, or the key in use
		}
		cli.Step("delete the old key " + cr.App + " (enter the PIN)")
		if err := keys.DeleteCredential(cr); err != nil {
			return err
		}
		dropped++
	}
	if dropped == 0 {
		cli.Say("'" + name + "' carries no old nimble key")
	} else {
		cli.Say("deleted the old key from '" + name + "'")
	}
	cli.Pause("Unplug '" + name + "' — it can go back into its safe")
	return keys.EndHandover(key)
}

// registerYubikey sets one YubiKey up and adds its key to keys/yubikey/<name>.pub: a FIDO2
// PIN if it has none, then the nimble key it carries already, else a new resident key.
func registerYubikey(keygen, name string) (bool, error) {
	plugIn(name)
	if set, known := keys.FIDOPin(); known && !set {
		cli.Step("this YubiKey has no FIDO2 PIN yet: choose one (at least 4 characters). It is asked for at every use, and 8 wrong tries in a row block the key")
		if err := nimble.Run("ykman", "fido", "access", "change-pin"); err != nil {
			return false, err
		}
	}
	tmp, err := os.MkdirTemp("", "nimble-yubikey")
	if err != nil {
		return false, err
	}
	defer os.RemoveAll(tmp)

	// A new key with the same application would replace the one on the YubiKey, and a public
	// key registered for it would stop working: look first.
	cli.Step("look for a nimble key on it: enter the YubiKey's PIN")
	pub := ""
	if handles, err := keys.BackupHandles(keygen, tmp); err != nil {
		cli.Warn(err.Error() + " — creating a new key")
	} else if len(handles) > 0 { // the registered one, else the newest
		cli.Step("it carries a nimble key already: registering that one")
		pub = handles[0] + ".pub"
	}
	if pub == "" {
		cli.Step("create the key: enter the PIN, then touch the YubiKey when it blinks")
		err := nimble.Run(keygen, "-t", "ed25519-sk", "-O", "resident", "-O", "verify-required",
			"-O", "application="+keys.BackupApplication, "-C", "yubikey-"+name, "-N", "", "-f", filepath.Join(tmp, "new"))
		if err != nil {
			return false, fmt.Errorf("%w — is the PIN right? (set or change it: ykman fido access change-pin)", err)
		}
		pub = filepath.Join(tmp, "new.pub")
	}
	added, err := addToRepo(pub, "yubikey", name)
	if err != nil {
		return added, err
	}
	return yubikeyPQ(name) || added, nil
}

func newRemove() *cobra.Command {
	return &cobra.Command{
		Use: "remove <name>", Short: "Remove a key from the registry (lost YubiKey, old Mac)", Args: cobra.MaximumNArgs(1),
		Long: heredoc.Doc(`
			Remove a key from keys/, and from every host at its next nimble update. The name of a
			Mac's daily key (<machine>-<label>) also removes the post-quantum keys of that Mac and
			label: pq/<machine>-<label> (ssh-mldsa87-p384) and mldsa44-ed25519/<machine>-<label>
			(ssh-mldsa44-ed25519). Each of these names removes only its own key. The name of a
			YubiKey also removes its post-quantum keys, yubikey-pq/<name> (ssh-mldsa87-p384) and
			yubikey-mldsa44-ed25519/<name> (ssh-mldsa44-ed25519), each with its record. The last
			key that a domain trusts is refused.
		`),
		ValidArgsFunction: func(*cobra.Command, []string, string) ([]string, cobra.ShellCompDirective) {
			var out []string
			for _, k := range keys.Repo() {
				if qualified(k.Kind) {
					out = append(out, k.Kind+"/"+k.Name+"\t"+k.Kind)
				} else {
					out = append(out, k.Name+"\t"+k.Kind)
				}
			}
			return out, cobra.ShellCompDirectiveNoFileComp
		},
		RunE: func(cmd *cobra.Command, args []string) error {
			name, err := cli.Arg(args, 0, "key", keyNames())
			if err != nil {
				return err
			}
			c, err := config.Load()
			if err != nil {
				return err
			}
			targets := removeTargets(keys.Repo(), name)
			if len(targets) == 0 {
				return errors.New("no key " + name + " (nimble key list)")
			}
			for _, d := range c.Domains {
				if lastKey(keys.Trusted(d), targets) {
					return errors.New("that's the last key domain " + d.Name + " trusts — add another one first, or you lose access")
				}
			}
			var removed []string
			for _, t := range targets {
				if err := os.Remove(t.Path()); err != nil {
					return err
				}
				if record := yubikeyRecord(t); record != "" { // its record goes with it
					if err := os.Remove(record); err != nil && !errors.Is(err, os.ErrNotExist) {
						return err
					}
				}
				cli.Say("removed keys/" + t.Kind + "/" + t.Name + ".pub")
				if err := keys.EndHandover(t.Kind + "/" + t.Name); err != nil { // nothing left to hand over to
					return err
				}
				removed = append(removed, t.Kind+"/"+t.Name)
			}
			if err := nimble.Record("keys: remove "+strings.Join(removed, ", "), "keys"); err != nil {
				return err
			}
			cli.Step("revoke it on the hosts: nimble update all")
			return nil
		},
	}
}

// qualified reports whether nimble key remove names a key of kind as <kind>/<name>: the
// post-quantum keys, whose names are the names of their Mac's daily key or of their YubiKey.
func qualified(kind string) bool {
	switch kind {
	case keys.KindPQ, keys.KindMLDSA44, keys.KindYubiKeyPQ, keys.KindYubiKeyMLDSA44:
		return true
	}
	return false
}

// yubikeyRecord is the file of the record that goes with the post-quantum key k of a YubiKey,
// or "" for any other key.
func yubikeyRecord(k keys.Public) string {
	switch k.Kind {
	case keys.KindYubiKeyPQ:
		return keys.YubiKeyPQPath(k.Name) + ".yubikey"
	case keys.KindYubiKeyMLDSA44:
		return keys.YubiKeyMLDSA44Path(k.Name) + ".yubikey"
	}
	return ""
}

// keyNames are the names nimble key remove takes: a post-quantum key as <kind>/<name>
// (qualified).
func keyNames() []string {
	var names []string
	for _, k := range keys.Repo() {
		if qualified(k.Kind) {
			names = append(names, k.Kind+"/"+k.Name)
		} else {
			names = append(names, k.Name)
		}
	}
	return names
}

// removeTargets are the keys that nimble key remove name removes: every key named name (a
// Mac's daily key and its post-quantum key), or the one key named kind/name.
func removeTargets(repo []keys.Public, name string) []keys.Public {
	var out []keys.Public
	for _, k := range repo {
		if k.Name == name || k.Kind+"/"+k.Name == name {
			out = append(out, k)
		}
	}
	return out
}

// lastKey reports whether removing targets leaves a domain that trusts keys now with none.
func lastKey(trusted, targets []keys.Public) bool {
	left := 0
	for _, k := range trusted {
		gone := false
		for _, t := range targets {
			gone = gone || (t.Kind == k.Kind && t.Name == k.Name)
		}
		if !gone {
			left++
		}
	}
	return len(trusted) > 0 && left == 0
}
