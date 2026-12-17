// Package harden locks down a Debian host:
//
//   - root cannot log in at all: root password locked, no root login over SSH
//   - SSH accepts keys only; the keys in keys/ are authorized for the user
//   - only the user may sudo; sudo is confirmed with a hardware key through the
//     forwarded SSH agent (package sudoconfirm, started by pam_exec), and falls back to
//     the user's password without one
//
// It runs as root and is safe to re-run; it also syncs added or removed keys. Which keys
// a host trusts depends on its administration domain (see package keys).
package harden

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"os/exec"
	"os/user"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/nimblescape/nimble/cli"
	"github.com/nimblescape/nimble/pkg/config"
	"github.com/nimblescape/nimble/pkg/hosts"
	"github.com/nimblescape/nimble/pkg/keys"
	"github.com/nimblescape/nimble/pkg/nimble"
	"github.com/nimblescape/nimble/pkg/sudoconfirm"
)

const (
	sudoKeysDir  = sudoconfirm.KeyDir                      // root-owned: the user can't add sudo keys
	sshdConf     = "/etc/ssh/sshd_config.d/10-nimble.conf" // before 50-cloud-init.conf; first value wins
	sudoersConf  = "/etc/sudoers.d/10-nimble"
	sudoPAM      = "/etc/pam.d/sudo"
	sudoLoginPAM = "/etc/pam.d/sudo-i" // sudo -i (sudo's pam_login_service on Debian and Ubuntu)
	blockBegin   = "# >>> nimble keys (managed by nimble harden) >>>"
	blockEnd     = "# <<< nimble keys <<<"
)

// Run hardens this host for the given user. as is the host's name in the inventory (""
// = the name remembered from the last run); it decides the domain and so the trusted keys.
func Run(userName, as string) error {
	if os.Geteuid() != 0 {
		return errors.New("needs root: sudo nimble harden")
	}
	if !nimble.IsDebian() {
		return errors.New("not a Debian or Ubuntu host")
	}
	u, err := user.Lookup(userName)
	if err != nil {
		return fmt.Errorf("user %q: %w", userName, err)
	}
	if !inGroup(userName, "sudo") {
		return fmt.Errorf("%s is not in the sudo group", userName)
	}
	// the password is the sudo fallback without a forwarded agent — without it, locking root could lock you out
	if nimble.Field(nimble.Output("passwd", "-S", userName), 1) != "P" {
		return fmt.Errorf("%s has no password; set one first: sudo passwd %s", userName, userName)
	}
	repo := filepath.Join(u.HomeDir, ".nimble")
	os.Setenv("NIMBLE_HOME", repo) // the user's config: its host file, keys, domains
	h, d, err := thisHost(as)
	if err != nil {
		return err
	}
	var trusted []string
	for _, k := range keys.Trusted(d) {
		trusted = append(trusted, k.Line())
	}
	if len(trusted) == 0 {
		return fmt.Errorf("no trusted keys for domain %s in %s/keys", d.Name, repo)
	}
	cli.Step("domain " + d.Name + ": " + fmt.Sprint(len(trusted)) + " trusted key(s)")

	level := h.HardenLevel()
	if level == "sudo" { // a host others administer: the user's own login keys and sudo with the hardware key
		cli.Step("harden: sudo only, and the login keys of " + userName + " (hosts/ file: harden: sudo)")
	}
	login, err := loginKeys(append(trusted, postQuantum(d)...))
	if err != nil {
		return err
	}
	// 1. SSH login keys, in nimble's block of the user's own authorized_keys: also on a host
	// others administer, so that a renewed key reaches every host before the old one goes
	if err := authorizedKeys(u, login); err != nil {
		return err
	}
	if err := otherKeys(u, h.LoginKeysAllowed); err != nil { // and only them, if the user agrees
		return err
	}
	if err := sudoConfirm(); err != nil { // 2. the program that confirms sudo, before anything else changes
		return err
	}
	sudoKeyLines := SudoKeys(append(trusted, postQuantum(d)...))
	if level == "sudo" { // nothing else: sshd, root and the other accounts stay as they are
		if err := sudoKeys(userName, sudoKeyLines); err != nil {
			return err
		}
		return report(Audit(userName, h))
	}
	allowed := h.SudoAllowed
	if err := sudo(userName, sudoKeyLines, allowed); err != nil { // 3. sudo via a hardware key, only this user (and sudoAllowed)
		return err
	}
	if nimble.Field(nimble.Output("passwd", "-S", "root"), 1) != "L" { // 4. root
		cli.Say("lock the root password (no console login, no su)")
		if err := (nimble.Cmd{Name: "passwd", Args: []string{"-l", "root"}, Quiet: true}).Do(); err != nil {
			return err
		}
	}
	if err := sshd(); err != nil { // 5. no root login, keys only, post-quantum key exchange
		return err
	}
	if err := rootKeys(); err != nil { // 6. root's authorized_keys, unused from here on
		return err
	}
	return report(Audit(userName, h)) // 7. check the effective config, whatever wrote it
}

// postQuantum returns the authorized_keys lines of the domain's post-quantum keys
// (ML-DSA-87 + ECDSA P-384 and ML-DSA-44 + Ed25519).
func postQuantum(d config.Domain) []string {
	var lines []string
	for _, k := range keys.PostQuantum(d) {
		lines = append(lines, k.Line())
	}
	return lines
}

// loginKeys keeps the lines of the highest standard sshd here takes (LoginKeys) and says so.
// Only the login: sudo gets its keys from SudoKeys.
func loginKeys(lines []string) ([]string, error) {
	known, err := sshKnows()
	if err != nil {
		return nil, err
	}
	login, err := LoginKeys(lines, known)
	if err != nil {
		return nil, err
	}
	types := UserKeyTypes(known)
	cli.Step(fmt.Sprintf("authorized_keys: %d key(s) of %s, the highest standard sshd here takes", len(login), strings.Join(types, ", ")))
	if !slices.Contains(types, "ssh-ed25519") && !keys.BackupHas(types) {
		cli.Warn("no YubiKey backup has a key of " + strings.Join(types, ", ") + " yet: only the Macs log in here, and only with an ssh that knows the type (nimble key yubikey <name> on Linux gives a YubiKey one)")
	}
	return login, nil
}

// rootKeys offers to remove /root/.ssh/authorized_keys: with root login off its keys are
// unused, but they would work again the moment someone allows root login (cloud images
// often put the default user's key there too). The admin's key login was checked before
// harden runs, so this can't lock anyone out. Without a terminal, or declined, the file
// stays and the audit reports it.
func rootKeys() error {
	ask := func() bool {
		return cli.Interactive() && cli.Confirm("Remove it? (a backup goes to /var/backups/nimble)", true)
	}
	return removeRootKeys("/root/.ssh/authorized_keys", "/var/backups/nimble", ask)
}

// removeRootKeys removes path if the user agrees, after a backup in backups (the first
// original is kept: a later run never overwrites it).
func removeRootKeys(path, backups string, ask func() bool) error {
	b, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	cli.Warn(path + " exists — unused while root can't log in, but its keys would work again if root login were allowed")
	if !ask() {
		return nil
	}
	backup := backupPath(path, backups)
	if err := os.MkdirAll(backups, 0o700); err != nil {
		return err
	}
	if !nimble.Exists(backup) {
		if err := os.WriteFile(backup, b, 0o600); err != nil {
			return err
		}
	}
	if err := os.Remove(path); err != nil {
		return err
	}
	cli.Say("removed " + path + " (backup: " + backup + ")")
	return nil
}

// Check only audits (sudo nimble harden --check).
func Check(userName, as string) error {
	if os.Geteuid() != 0 {
		return errors.New("needs root: sudo nimble harden --check")
	}
	if u, err := user.Lookup(userName); err == nil {
		os.Setenv("NIMBLE_HOME", filepath.Join(u.HomeDir, ".nimble")) // the admin's config: its host file
	}
	h, _, err := thisHost(as)
	if err != nil {
		h = config.Host{} // no host file: the full hardening, nothing allowed besides it
	}
	return report(Audit(userName, h))
}

// Ready reports whether this machine can be hardened: it has a host file and its domain
// trusts at least one key (key-only SSH and sudo with a hardware key need one to trust).
// Otherwise missing says what to do first.
func Ready() (name, missing string) {
	h, ok := hosts.Self("")
	if !ok {
		return "", "this machine has no host file (nimble host create " + hosts.MachineName() + " --mode workstation)"
	}
	c, err := config.Load()
	if err != nil {
		return "", err.Error()
	}
	d, err := c.Domain(h.Domain)
	if err != nil {
		return "", err.Error()
	}
	if len(keys.Trusted(d)) == 0 {
		return "", "domain " + d.Name + " trusts no key yet (nimble key yubikey)"
	}
	return h.Name, ""
}

func report(findings []Finding) error {
	cli.Header("Audit: the effective configuration")
	r := &cli.Report{}
	for _, f := range findings {
		if f.OK {
			r.OK(f.Name, f.Detail)
		} else {
			r.Bad(f.Name, f.Detail)
		}
	}
	return r.Done("the host is not fully hardened — fix the lines above, then nimble update <host>")
}

// thisHost finds this host's inventory entry and its domain: the name passed with --as,
// else the one nimble apply remembered in ~/.nimble/cache/host. Root only reads there.
func thisHost(as string) (config.Host, config.Domain, error) {
	if as == "" {
		as = nimble.ReadTrim(nimble.CacheDir("host"))
	}
	h, ok := config.FindHost(as)
	if !ok {
		return h, config.Domain{}, fmt.Errorf("host %q is not in the inventory (%s) — pass --as <name>", as, nimble.RepoFile("hosts"))
	}
	c, err := config.Load()
	if err != nil {
		return h, config.Domain{}, err
	}
	d, err := c.Domain(h.Domain)
	return h, d, err
}

func inGroup(userName, group string) bool {
	for _, g := range strings.Fields(nimble.Output("id", "-nG", userName)) {
		if g == group {
			return true
		}
	}
	return false
}

// blockRE matches nimble's block of keys in an authorized_keys file, with its end of line.
var blockRE = regexp.MustCompile(`(?s)` + regexp.QuoteMeta(blockBegin) + `.*?` + regexp.QuoteMeta(blockEnd) + `\n?`)

// ManagedBlock replaces (or appends) nimble's block of keys in an authorized_keys file.
// Lines outside the block that authorize one of the same keys (e.g. added by hand
// before nimble) are dropped, so each key is listed once; other lines stay untouched.
func ManagedBlock(current string, keys []string) string {
	managed := map[string]bool{}
	for _, k := range keys {
		managed[keyID(k)] = true
	}
	rest := blockRE.ReplaceAllLiteralString(current, "")
	var kept []string
	for _, l := range strings.Split(strings.TrimRight(rest, "\n"), "\n") {
		if l != "" && !managed[keyID(l)] {
			kept = append(kept, l)
		}
	}
	block := blockBegin + "\n" + strings.Join(keys, "\n") + "\n" + blockEnd + "\n"
	if len(kept) == 0 {
		return block
	}
	return strings.Join(kept, "\n") + "\n" + block
}

// keyID is "type base64" of an authorized_keys line ("" for comments and options-only lines).
func keyID(line string) string {
	f := strings.Fields(line)
	for i := 0; i+1 < len(f); i++ {
		if strings.HasPrefix(f[i], "ssh-") || strings.HasPrefix(f[i], "ecdsa-") || strings.HasPrefix(f[i], "sk-") {
			return f[i] + " " + f[i+1]
		}
	}
	return ""
}

func authorizedKeys(u *user.User, keys []string) error {
	uid, _ := strconv.Atoi(u.Uid)
	gid, _ := strconv.Atoi(u.Gid)
	dir := filepath.Join(u.HomeDir, ".ssh")
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	if err := userPath(dir, nil, 0o700, uid, gid); err != nil {
		return err
	}
	path := filepath.Join(dir, "authorized_keys")
	cur, _ := os.ReadFile(path)
	want := ManagedBlock(string(cur), keys)
	if want == string(cur) {
		return userPath(path, nil, 0o600, uid, gid)
	}
	cli.Say(fmt.Sprintf("authorize %d key(s) for %s", len(keys), u.Username))
	return userPath(path, []byte(want), 0o600, uid, gid)
}

// otherKeys offers to remove the login keys of the user that nimble doesn't manage: the
// lines of ~/.ssh/authorized_keys outside nimble's block (put there by hand or by ssh-copy-id,
// such as a key that was renewed since), and ~/.ssh/authorized_keys2, which sshd reads too.
// Then the user logs in only with nimble's keys, the highest standard the host takes. The
// question defaults to no: a key that the user still needs, from a machine nimble doesn't
// know, must not go without a word. Without a terminal, or declined, the keys stay and the
// audit reports them. A key whose fingerprint the host file allows (loginKeysAllowed)
// stays without a question.
func otherKeys(u *user.User, allowed []string) error {
	ask := func() bool {
		return cli.Interactive() && cli.Confirm("Remove them? (a backup goes to /var/backups/nimble)", false)
	}
	return removeOtherKeys(u, allowed, "/var/backups/nimble", time.Now(), ask)
}

// removeOtherKeys removes the keys of OtherKeys that allowed doesn't name if the user
// agrees, after a backup of each changed file in backups, named with the time now (an
// earlier backup is never overwritten).
func removeOtherKeys(u *user.User, allowed []string, backups string, now time.Time, ask func() bool) error {
	uid, _ := strconv.Atoi(u.Uid)
	gid, _ := strconv.Atoi(u.Gid)
	path, path2 := LoginKeyFiles(u.HomeDir)
	cur, err := readUserFile(path)
	if err != nil {
		return err
	}
	cur2, err := readUserFile(path2)
	if err != nil {
		return err
	}
	want, others := Prune(string(cur), allowed)
	want2, others2 := Prune(string(cur2), allowed)
	n := len(others) + len(others2)
	if n == 0 {
		return nil
	}
	if OnlyBlock(string(cur)) == "" { // authorizedKeys writes it first: never leave the user with no key
		return fmt.Errorf("%s has no block of nimble's keys", path)
	}
	cli.Warn(fmt.Sprintf("%d login key(s) of %s that nimble doesn't manage (the host file's loginKeysAllowed keeps a key on purpose):", n, u.Username))
	for _, l := range others {
		cli.Say("  " + DescribeKey(l) + " (" + path + ")")
	}
	for _, l := range others2 {
		cli.Say("  " + DescribeKey(l) + " (" + path2 + ")")
	}
	if !ask() {
		return nil
	}
	if err := os.MkdirAll(backups, 0o700); err != nil {
		return err
	}
	stamp := "." + now.Format("20060102-150405")
	if len(others) > 0 {
		if err := os.WriteFile(backupPath(path, backups)+stamp, cur, 0o600); err != nil {
			return err
		}
		if err := userPath(path, []byte(want), 0o600, uid, gid); err != nil {
			return err
		}
	}
	if len(others2) > 0 {
		if err := os.WriteFile(backupPath(path2, backups)+stamp, cur2, 0o600); err != nil {
			return err
		}
		if len(KeyLines(want2)) == 0 {
			err = os.Remove(path2)
		} else {
			err = userPath(path2, []byte(want2), 0o600, uid, gid)
		}
		if err != nil {
			return err
		}
	}
	cli.Say(fmt.Sprintf("removed %d key(s) (backup: %s/*%s)", n, backups, stamp))
	return nil
}

// LoginKeyFiles are the files of home that sshd takes login keys from by default:
// authorized_keys, which holds nimble's block, and authorized_keys2.
func LoginKeyFiles(home string) (string, string) {
	dir := filepath.Join(home, ".ssh")
	return filepath.Join(dir, "authorized_keys"), filepath.Join(dir, "authorized_keys2")
}

// readUserFile reads a file in a user's home as root without following a symlink: the user
// owns the folder, so a link there could point root at any file. A missing file is nil.
func readUserFile(path string) ([]byte, error) {
	f, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NOFOLLOW, 0)
	if errors.Is(err, fs.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("%w (nimble doesn't read through a symlink there)", err)
	}
	defer f.Close()
	return io.ReadAll(io.LimitReader(f, 1<<20))
}

// KeyLines returns the lines of an authorized_keys file that sshd may take as keys: every
// line that is not empty and no comment.
func KeyLines(content string) []string {
	var out []string
	for _, l := range strings.Split(content, "\n") {
		if t := strings.TrimSpace(l); t != "" && !strings.HasPrefix(t, "#") {
			out = append(out, l)
		}
	}
	return out
}

// Prune removes the key lines of an authorized_keys file that nimble doesn't manage: those
// outside nimble's block whose fingerprint allowed doesn't name. It returns the content that
// stays (the allowed keys and the comments, then nimble's block) and the lines it removed.
func Prune(content string, allowed []string) (string, []string) {
	block := OnlyBlock(content)
	var kept, removed []string
	for _, l := range strings.Split(blockRE.ReplaceAllLiteralString(content, ""), "\n") {
		switch {
		case strings.TrimSpace(l) == "":
		case len(KeyLines(l)) > 0 && !slices.Contains(allowed, keys.Fingerprint(keyID(l))):
			removed = append(removed, l)
		default:
			kept = append(kept, l)
		}
	}
	if len(kept) == 0 {
		return block, removed
	}
	return strings.Join(kept, "\n") + "\n" + block, removed
}

// OnlyBlock returns nimble's block of an authorized_keys file without the lines around it
// ("" if it has none).
func OnlyBlock(content string) string {
	return blockRE.FindString(content)
}

// DescribeKey names the key of an authorized_keys line without its key data: the type, the
// SHA-256 fingerprint as ssh-keygen -l prints it, and the comment.
func DescribeKey(line string) string {
	id := keyID(line)
	f := strings.Fields(line)
	for i := 0; id != "" && i+1 < len(f); i++ {
		if f[i]+" "+f[i+1] == id {
			desc := f[i] + " " + keys.Fingerprint(id)
			if comment := strings.Join(f[i+2:], " "); comment != "" {
				desc += " " + comment
			}
			return desc
		}
	}
	return "a line with no key of a known type"
}

// userPath writes a file (data != nil) or only sets the owner and mode of a file or folder
// in the user's home, as root, without following a symlink: the user owns the folder, so a
// link there could point root at any file on the system.
func userPath(path string, data []byte, perm os.FileMode, uid, gid int) error {
	flags := os.O_RDONLY | syscall.O_NOFOLLOW
	if data != nil {
		flags = os.O_WRONLY | os.O_CREATE | os.O_TRUNC | syscall.O_NOFOLLOW
	}
	f, err := os.OpenFile(path, flags, perm)
	if err != nil {
		return fmt.Errorf("%w (nimble doesn't write through a symlink there)", err)
	}
	defer f.Close()
	if data != nil {
		if _, err := f.Write(data); err != nil {
			return err
		}
	}
	if err := f.Chmod(perm); err != nil {
		return err
	}
	return f.Chown(uid, gid)
}

// sudoConfirm installs the program that confirms sudo (package sudoconfirm): a root-owned
// copy at sudoconfirm.Path of the program that came with this nimble, which pam_exec starts.
// Nothing is built or downloaded on the host.
func sudoConfirm() error {
	self, err := os.Executable()
	if err != nil {
		return err
	}
	src := sudoconfirm.Beside(self)
	want, err := os.ReadFile(src)
	if errors.Is(err, fs.ErrNotExist) {
		return fmt.Errorf("%s is missing: every nimble release for Linux ships it next to nimble", src)
	}
	if err != nil {
		return err
	}
	if cur, err := os.ReadFile(sudoconfirm.Path); err == nil && bytes.Equal(cur, want) {
		return nil
	}
	cli.Say("sudo confirmed with a hardware key → " + sudoconfirm.Path)
	if err := os.MkdirAll(filepath.Dir(sudoconfirm.Path), 0o755); err != nil {
		return err
	}
	if err := sudoconfirm.RootOwned(filepath.Dir(sudoconfirm.Path)); err != nil {
		return err
	}
	// a new file renamed into place: a sudo that is running keeps the program it started
	return replaceFile(sudoconfirm.Path, want, 0o755)
}

// SudoConfirmLine is the PAM line that asks the program first, through pam_exec (Linux-PAM):
// quiet and quiet_log because the program logs its own reasons, seteuid so that it runs with
// root's real user ID, type=auth so that only the authentication starts it.
const SudoConfirmLine = "auth sufficient pam_exec.so quiet quiet_log seteuid type=auth " + sudoconfirm.Path

// pamRsshModule is the PAM module nimble shipped before its own program: harden takes its
// lines out of sudo's PAM files and then removes it (removePamRssh).
const pamRsshModule = "libpam_rssh.so"

// removePamRssh removes the pam_rssh module and its marker, once no PAM file of sudo names it.
func removePamRssh() {
	for _, file := range SudoPAMFiles() {
		if PamLine(nimble.ReadTrim(file), pamRsshModule) >= 0 {
			return
		}
	}
	old, _ := filepath.Glob("/usr/lib/*/security/" + pamRsshModule)
	more, _ := filepath.Glob("/lib/*/security/" + pamRsshModule)
	for _, f := range append(append(old, more...), "/usr/local/share/pam_rssh.version") {
		if err := os.Remove(f); err == nil {
			cli.Say("removed " + f + " (pam_rssh: nimble confirms sudo itself now)")
		}
	}
}

// sudo: the sudo keys, the PAM line, agent socket for sudo, only this user in group sudo.
func sudo(userName string, keys, allowed []string) error {
	if err := sudoKeys(userName, keys); err != nil {
		return err
	}
	return sudoOnlyAdmin(userName, allowed)
}

// SudoPAMFiles are the PAM files that sudo authenticates with: /etc/pam.d/sudo, and
// /etc/pam.d/sudo-i where the system has it. Debian and Ubuntu ship sudo-i for `sudo -i`
// (sudo's pam_login_service), so a login shell through sudo doesn't read /etc/pam.d/sudo.
func SudoPAMFiles() []string {
	files := []string{sudoPAM}
	if nimble.Exists(sudoLoginPAM) {
		files = append(files, sudoLoginPAM)
	}
	return files
}

// sudoConfirmLine puts SudoConfirmLine into a PAM file of sudo, before its normal password
// check (`sufficient`: an agent signature is enough, else the password). The file's original
// is kept as FILE.before-nimble, from the first change.
func sudoConfirmLine(file string) error {
	pam := nimble.ReadTrim(file)
	next, changed, err := WithSudoConfirm(pam)
	if err != nil {
		return fmt.Errorf("%s: %w", file, err)
	}
	if !changed {
		return nil
	}
	cli.Say("sudo: confirmed with a hardware key through the forwarded agent → " + file)
	if !nimble.Exists(file + ".before-nimble") {
		_ = os.WriteFile(file+".before-nimble", []byte(pam+"\n"), 0o644)
	}
	return replaceFile(file, []byte(next+"\n"), 0o644)
}

// WithSudoConfirm is a PAM file of sudo with SudoConfirmLine right before its
// `@include common-auth` line, and without the active lines of pam_rssh, which nimble used
// before. changed is false when the file is like that already.
func WithSudoConfirm(pam string) (out string, changed bool, err error) {
	var lines []string
	for _, l := range strings.Split(pam, "\n") {
		if PamLine(l, pamRsshModule) == 0 || strings.TrimSpace(l) == SudoConfirmLine {
			continue
		}
		lines = append(lines, l)
	}
	at := PamLine(strings.Join(lines, "\n"), "@include common-auth")
	if at < 0 {
		return "", false, errors.New("no @include common-auth line")
	}
	lines = slices.Insert(lines, at, SudoConfirmLine)
	out = strings.Join(lines, "\n")
	return out, out != pam, nil
}

// sudoKeys: the root-owned sudo keys, the confirmation in sudo's PAM files, the agent socket
// for the commands that sudo runs.
func sudoKeys(userName string, keys []string) error {
	if err := os.MkdirAll(sudoKeysDir, 0o755); err != nil {
		return err
	}
	keyFile := filepath.Join(sudoKeysDir, userName+".keys")
	want := strings.Join(keys, "\n") + "\n"
	if nimble.ReadTrim(keyFile)+"\n" != want {
		cli.Say("sudo keys → " + keyFile)
		if err := os.WriteFile(keyFile, []byte(want), 0o644); err != nil {
			return err
		}
	}

	for _, file := range SudoPAMFiles() {
		if err := sudoConfirmLine(file); err != nil {
			return err
		}
	}
	removePamRssh()

	sudoers := "# managed by nimble harden\n# commands that sudo runs, such as nimble, use the forwarded agent socket\nDefaults env_keep += \"SSH_AUTH_SOCK\"\n"
	if nimble.ReadTrim(sudoersConf)+"\n" != sudoers {
		tmp := sudoersConf + ".tmp"
		if err := os.WriteFile(tmp, []byte(sudoers), 0o440); err != nil {
			return err
		}
		if err := exec.Command("visudo", "-cqf", tmp).Run(); err != nil {
			os.Remove(tmp)
			return errors.New("sudoers snippet failed validation")
		}
		if err := os.Rename(tmp, sudoersConf); err != nil {
			return err
		}
	}

	return nil
}

// PamLine is the index of the first active (not commented-out) line of a PAM file that
// contains needle, or -1.
func PamLine(pam, needle string) int {
	for i, l := range strings.Split(pam, "\n") {
		if t := strings.TrimSpace(l); !strings.HasPrefix(t, "#") && strings.Contains(t, needle) {
			return i
		}
	}
	return -1
}

// sudoOnlyAdmin: only the admin (and sudoAllowed accounts) in group sudo; NOPASSWD offered for removal.
func sudoOnlyAdmin(userName string, allowed []string) error {
	if f := strings.Split(nimble.Output("getent", "group", "sudo"), ":"); len(f) >= 4 && f[3] != "" {
		for _, m := range strings.Split(f[3], ",") {
			if m != userName && !contains(allowed, m) {
				cli.Say("remove " + m + " from group sudo")
				if err := (nimble.Cmd{Name: "gpasswd", Args: []string{"-d", m, "sudo"}, Quiet: true}).Do(); err != nil {
					return err
				}
			}
		}
	}
	return nopasswd(allowed)
}

func contains(list []string, s string) bool {
	for _, x := range list {
		if x == s {
			return true
		}
	}
	return false
}

// nopasswd offers to comment out NOPASSWD rules: they skip authentication, so sudo would
// never ask for the hardware key (cloud images often add one for the default user). The
// admin user's password stays the fallback, so nobody is locked out. Without a terminal, or
// declined, the rule stays and the audit reports it.
func nopasswd(allowed []string) error {
	ask := func(string) bool {
		return cli.Interactive() && cli.Confirm("Comment it out? (sudo then asks for the hardware key, the password as fallback)", true)
	}
	validate := func() error { return exec.Command("visudo", "-cq").Run() } // the whole sudoers must still parse
	return disableNopasswd(append([]string{"/etc/sudoers"}, globSorted("/etc/sudoers.d/*")...), "/var/backups/nimble", ask, validate, allowed)
}

// disableNopasswd comments out NOPASSWD rules the user agrees to — never those of accounts
// in allowed (the host file's sudoAllowed).
func disableNopasswd(files []string, backups string, ask func(rule string) bool, validate func() error, allowed []string) error {
	for _, file := range files {
		if strings.Contains(filepath.Base(file), ".") || strings.HasSuffix(file, "~") {
			continue // sudo ignores these
		}
		b, err := os.ReadFile(file)
		if err != nil {
			continue
		}
		lines := strings.Split(string(b), "\n")
		changed := false
		for i, l := range lines {
			if !NopasswdRule(l) || contains(allowed, strings.Fields(l)[0]) {
				continue
			}
			cli.Warn(file + ": " + strings.TrimSpace(l) + " — skips authentication, so sudo never asks for the hardware key")
			if !ask(l) {
				continue
			}
			lines[i] = "# disabled by nimble harden (skipped authentication): " + l
			changed = true
		}
		if !changed {
			continue
		}
		backup := backupPath(file, backups)
		if err := os.MkdirAll(filepath.Dir(backup), 0o700); err != nil {
			return err
		}
		if !nimble.Exists(backup) { // keep the original from the first change
			if err := os.WriteFile(backup, b, 0o600); err != nil {
				return err
			}
		}
		fi, err := os.Stat(file)
		if err != nil {
			return err
		}
		if err := replaceFile(file, []byte(strings.Join(lines, "\n")), fi.Mode().Perm()); err != nil {
			return err
		}
		if err := validate(); err != nil {
			_ = replaceFile(file, b, fi.Mode().Perm())
			return fmt.Errorf("%s failed validation after the change — restored it", file)
		}
		cli.Say("disabled the NOPASSWD rule(s) in " + file + " (backup: " + backup + ")")
	}
	return nil
}

// backupPath is where harden keeps the original of a file it changes: in backups, named
// after its path (/etc/sudoers.d/x → etc_sudoers.d_x).
func backupPath(path, backups string) string {
	return filepath.Join(backups, strings.ReplaceAll(strings.TrimPrefix(path, "/"), "/", "_"))
}

// replaceFile writes a file atomically: a temp file (its name has a dot, so sudo would ignore
// a leftover) renamed over the original.
func replaceFile(path string, data []byte, perm os.FileMode) error {
	tmp := path + ".nimble-tmp"
	if err := os.WriteFile(tmp, data, perm); err != nil {
		return err
	}
	if err := os.Chmod(tmp, perm); err != nil {
		return err
	}
	return os.Rename(tmp, path)
}

// NopasswdRule reports whether a sudoers line is an active rule with NOPASSWD.
func NopasswdRule(line string) bool {
	t := strings.TrimSpace(line)
	return t != "" && !strings.HasPrefix(t, "#") && !strings.HasPrefix(t, "Defaults") && strings.Contains(t, "NOPASSWD")
}

// The exact algorithm lists of nimble's sshd, in the order of preference. A name stays only
// where the host's OpenSSH knows it (ssh -Q), so the same lists hold on every release nimble
// supports. Nothing else comes in: a new algorithm of a new OpenSSH needs a change here, and
// the central security watch (nimblescape/security-watch) names it with the recommended action.
var (
	// SSHDKex are the key exchanges: each a hybrid of a post-quantum KEM and X25519, at the
	// strength stock OpenSSH has (no OpenSSH has ML-KEM-1024 + P-384).
	SSHDKex = []string{
		"mlkem768x25519-sha256",              // ML-KEM-768 + X25519, OpenSSH 10.0 and later
		"sntrup761x25519-sha512",             // sntrup761 + X25519, OpenSSH 9.9 and later
		"sntrup761x25519-sha512@openssh.com", // the same under its old name, OpenSSH 8.5 and later
	}
	// SSHDUserKeys are the user key types by standard, the highest first. The rule: an
	// authorized key is always and only of the highest standard that the host accepts. So a
	// host takes only the first level whose first type its OpenSSH has: ML-DSA-87 + ECDSA
	// P-384 (ssh-mldsa87-p384, OpenSSH after 10.6), else ML-DSA-44 + Ed25519
	// (ssh-mldsa44-ed25519, OpenSSH 10.6), else Ed25519, also on a FIDO2 security key (the
	// YubiKey backups). Its authorized_keys holds only keys of that level (LoginKeys), and
	// sshd's list only its types.
	SSHDUserKeys = [][]string{
		{"ssh-mldsa87-p384"},
		{"ssh-mldsa44-ed25519", "ssh-mldsa44-ed25519-cert"},
		{"ssh-ed25519", "sk-ssh-ed25519@openssh.com", "ssh-ed25519-cert-v01@openssh.com", "sk-ssh-ed25519-cert-v01@openssh.com"},
	}
	// SSHDHostKeys are the host key types by standard, the highest first: sshd offers only
	// the first level for which it has a host key.
	SSHDHostKeys = [][]string{
		{"ssh-mldsa87-p384"},
		{"ssh-mldsa44-ed25519", "ssh-mldsa44-ed25519-cert"},
		{"ssh-ed25519", "ssh-ed25519-cert-v01@openssh.com"},
	}
)

// Ed25519 is the lowest level of SSHDUserKeys.
var Ed25519 = SSHDUserKeys[len(SSHDUserKeys)-1]

// SudoKeys returns the lines of the sudo keys: the keys of the highest level of SSHDUserKeys
// that lines have, of the types the sudo confirmation takes (sudoconfirm.Types), as the login
// takes only the highest standard. It does not depend on the host's OpenSSH: nimble checks
// the signatures itself.
func SudoKeys(lines []string) []string {
	has := func(name string) bool { return len(OfTypes(lines, []string{name})) > 0 }
	takes := func(name string) bool { return slices.Contains(sudoconfirm.Types, name) }
	return OfTypes(lines, highest(SSHDUserKeys, has, takes))
}

// highest returns the first level whose first type has says the host has, with only the
// names known says its OpenSSH knows; nil if there is none.
func highest(levels [][]string, has, known func(name string) bool) []string {
	for _, l := range levels {
		if !has(l[0]) {
			continue
		}
		var out []string
		for _, n := range l {
			if known(n) {
				out = append(out, n)
			}
		}
		if len(out) > 0 {
			return out
		}
	}
	return nil
}

// UserKeyTypes returns the user key types the host takes: the highest level of SSHDUserKeys
// its OpenSSH has (known is ssh -Q, by query).
func UserKeyTypes(known func(query, name string) bool) []string {
	k := func(n string) bool { return known("PubkeyAcceptedAlgorithms", n) }
	return highest(SSHDUserKeys, k, k)
}

// SSHDConf is nimble's sshd settings file: no root login, keys only, the key exchanges of
// SSHDKex, and only the highest level of SSHDUserKeys and of SSHDHostKeys the host has.
// known says whether the host's OpenSSH has a name of an ssh -Q list (kex,
// HostKeyAlgorithms or PubkeyAcceptedAlgorithms), hostKey whether sshd has a host key of a
// type. No ECDSA key alone (P-256 or another NIST curve), no RSA, and no classical key
// exchange. A client without one of the key exchanges can't connect.
func SSHDConf(known func(query, name string) bool, hostKey func(typ string) bool) (string, error) {
	inList := func(query string) func(string) bool { return func(n string) bool { return known(query, n) } }
	var kex []string
	for _, n := range SSHDKex {
		if known("kex", n) {
			kex = append(kex, n)
		}
	}
	hostTypes := highest(SSHDHostKeys, func(t string) bool { return known("HostKeyAlgorithms", t) && hostKey(t) }, inList("HostKeyAlgorithms"))
	for _, l := range []struct {
		key   string
		names []string
	}{{"KexAlgorithms", kex}, {"HostKeyAlgorithms", hostTypes}, {"PubkeyAcceptedAlgorithms", UserKeyTypes(known)}} {
		if len(l.names) == 0 {
			return "", errors.New("this OpenSSH has none of nimble's " + l.key + ", or sshd has no host key of them")
		}
	}
	return "# managed by nimble harden\n" +
		"PermitRootLogin no\n" +
		"PasswordAuthentication no\n" +
		"KbdInteractiveAuthentication no\n" +
		"# key exchange: ML-KEM-768 + X25519, sntrup761 + X25519\n" +
		"KexAlgorithms " + strings.Join(kex, ",") + "\n" +
		"# host keys and user keys: only the highest standard this OpenSSH has:\n" +
		"# ML-DSA-87 + ECDSA P-384 (ssh-mldsa87-p384), else ML-DSA-44 + Ed25519\n" +
		"# (ssh-mldsa44-ed25519), else Ed25519\n" +
		"HostKeyAlgorithms " + strings.Join(hostTypes, ",") + "\n" +
		"PubkeyAcceptedAlgorithms " + strings.Join(UserKeyTypes(known), ",") + "\n", nil
}

// LoginKeys picks the authorized_keys lines of the highest standard the host takes
// (UserKeyTypes) from lines: the other lines are left out. An error if none is left.
func LoginKeys(lines []string, known func(query, name string) bool) ([]string, error) {
	types := UserKeyTypes(known)
	out := OfTypes(lines, types)
	if len(out) == 0 {
		return nil, fmt.Errorf("sshd here takes only %s, and none of the keys has that type", strings.Join(types, ", "))
	}
	return out, nil
}

// OfTypes returns the authorized_keys lines whose key type is one of types.
func OfTypes(lines, types []string) []string {
	var out []string
	for _, l := range lines {
		if id := keyID(l); id != "" && slices.Contains(types, strings.Fields(id)[0]) {
			out = append(out, l)
		}
	}
	return out
}

// sshKnows reads the algorithms the host's OpenSSH has: ssh -Q kex, HostKeyAlgorithms and
// PubkeyAcceptedAlgorithms. The client comes with the server in the same OpenSSH release.
func sshKnows() (func(query, name string) bool, error) {
	have := map[string]bool{}
	for _, q := range []string{"kex", "HostKeyAlgorithms", "PubkeyAcceptedAlgorithms"} {
		out, err := exec.Command("ssh", "-Q", q).Output()
		if err != nil {
			return nil, errors.New("ssh -Q " + q + ": " + err.Error())
		}
		for _, n := range strings.Fields(string(out)) {
			have[q+" "+n] = true
		}
	}
	return func(query, name string) bool { return have[query+" "+name] }, nil
}

func sshd() error {
	if !regexp.MustCompile(`(?m)^\s*Include\s+/etc/ssh/sshd_config\.d/\*\.conf`).MatchString(nimble.ReadTrim("/etc/ssh/sshd_config")) {
		cli.Warn("/etc/ssh/sshd_config doesn't include sshd_config.d/*.conf — " + sshdConf + " won't apply")
	}
	known, err := sshKnows()
	if err != nil {
		return err
	}
	want, err := SSHDConf(known, hostKey)
	if err != nil {
		return errors.New(err.Error() + " (ssh-keygen -A makes the missing host keys)")
	}
	if nimble.ReadTrim(sshdConf)+"\n" == want {
		return nil
	}
	cli.Say("sshd: no root login, keys only, the exact lists of key exchanges, host keys and user keys")
	if err := os.WriteFile(sshdConf, []byte(want), 0o644); err != nil {
		return err
	}
	if err := exec.Command("sshd", "-t").Run(); err != nil {
		os.Remove(sshdConf)
		return errors.New("sshd rejected the new settings; removed " + sshdConf + ", SSH is unchanged")
	}
	if exec.Command("systemctl", "is-active", "-q", "ssh").Run() == nil {
		return nimble.Cmd{Name: "systemctl", Args: []string{"reload", "ssh"}}.Do()
	}
	return nil
}

// hostKey reports whether one of sshd's host keys (sshd -T: hostkey) is of type typ.
func hostKey(typ string) bool {
	out, err := exec.Command("/usr/sbin/sshd", "-T").Output()
	if err != nil {
		return false
	}
	return HasHostKey(string(out), typ, func(file string) string { return nimble.ReadTrim(file) })
}

// HasHostKey reads the host keys of sshd -T output and reports whether the public key of one
// of them (read) is of type typ.
func HasHostKey(out, typ string, read func(file string) string) bool {
	for _, l := range strings.Split(out, "\n") {
		k, v, ok := strings.Cut(strings.TrimSpace(l), " ")
		if ok && strings.EqualFold(k, "hostkey") && strings.HasPrefix(read(strings.TrimSpace(v)+".pub"), typ+" ") {
			return true
		}
	}
	return false
}
