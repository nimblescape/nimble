package harden

import (
	"bufio"
	"bytes"
	"encoding/base64"
	"fmt"
	"os"
	"os/exec"
	"os/user"
	"path/filepath"
	"slices"
	"sort"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/nimblescape/nimble/pkg/config"
	"github.com/nimblescape/nimble/pkg/keys"
	"github.com/nimblescape/nimble/pkg/nimble"
	"github.com/nimblescape/nimble/pkg/sudoconfirm"
)

// Finding is one result of the audit.
type Finding struct {
	OK           bool
	Name, Detail string
}

// Audit checks that the host really is hardened — the effective configuration, not just the
// files nimble wrote: sshd's resolved settings (sshd -T, Match blocks included), the admin's
// login keys, every account's sudo rights as sudo itself evaluates them (sudo -l), the PAM
// stack, the accounts and the sudo key file. Something else (cloud-init, an image's defaults,
// a package, a hand edit) may have overridden nimble's files. h is the host file: its
// hardening level ("full", or "sudo": only the admin's login keys and the sudo part: PAM, the
// sudo keys, no NOPASSWD rule for the admin), sudoAllowed, loginKeysAllowed, and the full
// name: when a CA in keys/hostca vouches for it, the audit checks the host certificate sshd
// offers. Needs root.
func Audit(admin string, h config.Host) []Finding {
	allowed, fqdn := h.SudoAllowed, h.FQDN
	var f []Finding
	add := func(ok bool, name, detail string) { f = append(f, Finding{ok, name, detail}) }
	if h.HardenLevel() == "sudo" {
		if strings.Contains(nimble.OutputC("sudo", "-l", "-U", admin), "NOPASSWD") {
			add(false, "sudo ("+admin+")", "a NOPASSWD rule skips authentication: "+nopasswdFiles())
		}
		f = append(f, loginKeysFinding(admin, h.LoginKeysAllowed))
		return append(f, sudoAudit(admin)...)
	}

	// sshd: the resolved settings for root, the admin user and anyone else
	want := map[string]string{
		"permitrootlogin": "no", "passwordauthentication": "no", "kbdinteractiveauthentication": "no",
		"permitemptypasswords": "no", "pubkeyauthentication": "yes",
	}
	var order []string
	who := map[string][]string{} // violation → the users it applies to (Match blocks differ)
	for _, u := range []string{"root", admin, "nobody"} {
		out, err := exec.Command("/usr/sbin/sshd", "-T", "-C", "user="+u+",host=localhost,addr=127.0.0.1").Output()
		if err != nil {
			add(false, "sshd", "sshd -T failed — the config may not even load: "+err.Error())
			break
		}
		bads := append(SSHDViolations(string(out), want), KexViolations(string(out))...)
		for _, bad := range append(bads, KeyViolations(string(out))...) {
			if who[bad] == nil {
				order = append(order, bad)
			}
			who[bad] = append(who[bad], u)
		}
	}
	for _, bad := range order {
		add(false, "sshd", bad+" (for "+strings.Join(who[bad], ", ")+")"+culprit(strings.Fields(bad)[0]))
	}
	if !hasBad(f, "sshd") {
		add(true, "sshd", "effective config: no root login, keys only, no empty passwords, only nimble's key exchanges, host keys and user keys")
	}
	// the host certificate, where a CA vouches for the host: the ssh entries of the
	// workstation and of other hosts check this host by it alone
	if cas, err := keys.HostCAs(); err != nil {
		add(false, "host certificate", err.Error())
	} else if len(keys.TrustingCAs(cas, fqdn)) > 0 {
		out, err := exec.Command("/usr/sbin/sshd", "-T", "-C", "user="+admin+",host=localhost,addr=127.0.0.1").Output()
		if err != nil {
			add(false, "host certificate", "sshd -T failed: "+err.Error())
		} else {
			f = append(f, HostCertFinding(string(out), fqdn, cas, time.Now(), os.ReadFile))
		}
	}
	// the backup: where sshd takes only a level above Ed25519 (ML-DSA-87 + ECDSA P-384, or
	// ML-DSA-44 + Ed25519), a YubiKey needs a key of it
	if known, err := sshKnows(); err == nil && len(UserKeyTypes(known)) > 0 && !slices.Contains(UserKeyTypes(known), "ssh-ed25519") {
		types := UserKeyTypes(known)
		only := "sshd here takes only " + strings.Join(types, ", ")
		if keys.BackupHas(types) {
			add(true, "backup", only+": a YubiKey backup has a key of it")
		} else {
			add(false, "backup", only+", and no YubiKey backup has the type yet: only the Macs log in (nimble key yubikey <name> on Linux gives a YubiKey one)")
		}
	}

	// accounts
	if st := nimble.Field(nimble.Output("passwd", "-S", "root"), 1); st == "L" {
		add(true, "root password", "locked")
	} else {
		add(false, "root password", "not locked ("+st+")")
	}
	if b, err := os.ReadFile("/etc/passwd"); err == nil {
		if extra := UIDZero(string(b)); len(extra) > 0 {
			add(false, "uid 0", "accounts besides root with uid 0: "+strings.Join(extra, ", "))
		}
	}
	if b, err := os.ReadFile("/etc/shadow"); err == nil {
		if empty := EmptyPasswords(string(b)); len(empty) > 0 {
			add(false, "empty passwords", strings.Join(empty, ", ")+" can log in without a password where passwords are accepted")
		} else {
			add(true, "empty passwords", "none")
		}
	}
	if nimble.Exists("/root/.ssh/authorized_keys") {
		add(false, "root authorized_keys", "/root/.ssh/authorized_keys exists — unused while root can't log in, but remove it (nimble harden offers to)")
	}
	f = append(f, loginKeysFinding(admin, h.LoginKeysAllowed))

	// sudo, as sudo itself evaluates the rules (all of sudoers, its includes, groups)
	var others []string
	for _, u := range LoginUsers() {
		out := nimble.OutputC("sudo", "-l", "-U", u) // the C locale: sudo translates its messages
		switch {
		case u == admin && strings.Contains(out, "NOPASSWD"):
			add(false, "sudo ("+u+")", "a NOPASSWD rule skips authentication: "+nopasswdFiles())
		case u != admin && contains(allowed, u) && SudoAllowed(out):
			add(true, "sudo ("+u+")", "allowed by the host file (sudoAllowed)")
		case u != admin && SudoAllowed(out):
			others = append(others, u)
		}
	}
	if len(others) > 0 {
		add(false, "sudo", "others may sudo: "+strings.Join(others, ", ")+" (sudo -l -U <user>)")
	} else if !hasBad(f, "sudo") {
		add(true, "sudo", "only "+admin+", with authentication")
	}

	f = append(f, sudoAudit(admin)...)
	return f
}

// certRenewal is how long before its end a host certificate is reported: time to sign a new
// one before ssh refuses the host.
const certRenewal = 30 * 24 * time.Hour

// HostCertFinding checks the host certificate that sshd offers (sshdT: the output of sshd
// -T) for the host fqdn: a certificate of the Ed25519 host key, signed by a CA of cas that
// vouches for fqdn, with fqdn as a principal, valid now and for 30 more days. read reads a
// file. nimble writes no HostCertificate itself: it only checks the one that is there.
func HostCertFinding(sshdT, fqdn string, cas []keys.HostCA, now time.Time, read func(string) ([]byte, error)) Finding {
	bad := func(detail string) Finding { return Finding{false, "host certificate", detail} }
	var hostKeys, certs []string
	for _, l := range strings.Split(sshdT, "\n") {
		switch k, v, _ := strings.Cut(strings.TrimSpace(l), " "); k {
		case "hostkey":
			hostKeys = append(hostKeys, v)
		case "hostcertificate":
			certs = append(certs, v)
		}
	}
	var ed25519Key []byte
	for _, p := range hostKeys {
		if b, err := read(p + ".pub"); err == nil {
			if k := keys.Parse(string(b)); k.Type == "ssh-ed25519" {
				ed25519Key, _ = base64.StdEncoding.DecodeString(k.Key)
			}
		}
	}
	switch {
	case len(ed25519Key) == 0:
		return bad("sshd has no Ed25519 host key, so no certificate of it")
	case len(certs) == 0:
		return bad("sshd offers no host certificate, and ssh checks " + fqdn + " by its certificate only: a certificate of the Ed25519 host key with the principal " + fqdn + " and HostCertificate in /etc/ssh/sshd_config.d/")
	}
	var cert keys.HostCert
	var found bool
	var problems []string
	for _, p := range certs {
		b, err := read(p)
		if err == nil {
			line, _, _ := strings.Cut(strings.TrimSpace(string(b)), "\n")
			if cert, err = keys.ParseHostCert(line); err == nil && bytes.Equal(cert.Key, ed25519Key) {
				found = true
				break
			}
		}
		if err != nil {
			problems = append(problems, p+": "+err.Error())
		}
	}
	if !found {
		return bad("no certificate of the Ed25519 host key among " + strings.Join(certs, ", ") + " " + strings.Join(problems, "; "))
	}
	if cert.CertType != 2 {
		return bad("the certificate is a user certificate, not a host certificate")
	}
	var signer string
	var why []string
	for _, ca := range keys.TrustingCAs(cas, fqdn) {
		if err := cert.SignedBy(ca); err != nil {
			why = append(why, "keys/hostca/"+ca.Name+": "+err.Error())
		} else {
			signer = ca.Name
			break
		}
	}
	if signer == "" {
		return bad("no CA in keys/hostca that vouches for " + fqdn + " signed it (" + strings.Join(why, "; ") + ")")
	}
	if !slices.Contains(cert.Principals, fqdn) {
		return bad("it names " + strings.Join(cert.Principals, ", ") + ", not " + fqdn + ": ssh refuses the host")
	}
	valid, end := cert.Valid(now)
	until := "no end"
	if !end.IsZero() {
		until = end.Local().Format("2006-01-02 15:04")
	}
	switch {
	case !valid:
		return bad("not valid now (ends " + until + "): sign a new one")
	case !end.IsZero() && end.Sub(now) < certRenewal:
		return bad("ends " + until + ", in less than 30 days: sign a new one")
	}
	return Finding{true, "host certificate", "of the Ed25519 host key, for " + fqdn + ", signed by keys/hostca/" + signer + ", valid until " + until}
}

func hasBad(f []Finding, prefix string) bool {
	for _, x := range f {
		if !x.OK && strings.HasPrefix(x.Name, prefix) {
			return true
		}
	}
	return false
}

// SSHDViolations compares sshd -T output with the wanted values ("key have, want x").
func SSHDViolations(out string, want map[string]string) []string {
	have := map[string]string{}
	for _, l := range strings.Split(out, "\n") {
		if k, v, ok := strings.Cut(strings.TrimSpace(l), " "); ok {
			have[strings.ToLower(k)] = strings.TrimSpace(v)
		}
	}
	var bad []string
	for k, w := range want {
		if have[k] != w {
			bad = append(bad, k+" "+have[k]+", want "+w)
		}
	}
	sort.Strings(bad)
	return bad
}

// KexViolations reads the key exchanges sshd -T offers and reports every one outside SSHDKex.
func KexViolations(out string) []string { return outside(out, "kexalgorithms", SSHDKex) }

// KeyViolations reads the host key and user key types sshd -T takes and reports every one
// that is not of the highest level of SSHDHostKeys and SSHDUserKeys in the list: ECDSA alone
// (P-256 among them), RSA, a type nimble doesn't know, or Ed25519 next to ML-DSA-87 + P-384.
func KeyViolations(out string) []string {
	return append(levelViolations(out, "hostkeyalgorithms", SSHDHostKeys), levelViolations(out, "pubkeyacceptedalgorithms", SSHDUserKeys)...)
}

// levelViolations reports the names of key in sshd -T output that are not in the highest
// level of levels that the list has a name of.
func levelViolations(out, key string, levels [][]string) []string {
	for _, l := range strings.Split(out, "\n") {
		k, v, ok := strings.Cut(strings.TrimSpace(l), " ")
		if !ok || !strings.EqualFold(k, key) {
			continue
		}
		names := strings.Split(strings.TrimSpace(v), ",")
		for _, level := range levels {
			if slices.ContainsFunc(names, func(n string) bool { return slices.Contains(level, n) }) {
				return outside(out, key, level)
			}
		}
		return outside(out, key, levels[len(levels)-1])
	}
	return nil
}

// outside reports the names of key in sshd -T output that are not in want.
func outside(out, key string, want []string) []string {
	for _, l := range strings.Split(out, "\n") {
		k, v, ok := strings.Cut(strings.TrimSpace(l), " ")
		if !ok || !strings.EqualFold(k, key) {
			continue
		}
		var bad []string
		for _, a := range strings.Split(strings.TrimSpace(v), ",") {
			if a != "" && !slices.Contains(want, a) {
				bad = append(bad, a)
			}
		}
		if len(bad) > 0 {
			return []string{key + " " + strings.Join(bad, ",") + ", want only " + strings.Join(want, ",")}
		}
	}
	return nil
}

// culprit names the sshd config lines that set key, so a failure points at the file to fix.
func culprit(key string) string {
	files := append([]string{"/etc/ssh/sshd_config"}, globSorted("/etc/ssh/sshd_config.d/*.conf")...)
	var hits []string
	for _, file := range files {
		b, _ := os.ReadFile(file)
		for i, l := range strings.Split(string(b), "\n") { // every line counts, blank ones too
			if fields := strings.Fields(l); len(fields) > 1 && strings.EqualFold(fields[0], key) {
				hits = append(hits, file+":"+strconv.Itoa(i+1)+" "+strings.TrimSpace(l))
			}
		}
	}
	if len(hits) == 0 {
		return " — sshd's default, set nowhere"
	}
	return " — set in " + strings.Join(hits, "; ")
}

func globSorted(pattern string) []string {
	m, _ := filepath.Glob(pattern)
	sort.Strings(m)
	return m
}

// UIDZero lists accounts other than root with uid 0 (/etc/passwd).
func UIDZero(passwd string) []string {
	var out []string
	for _, l := range strings.Split(passwd, "\n") {
		if f := strings.Split(l, ":"); len(f) > 2 && f[2] == "0" && f[0] != "root" {
			out = append(out, f[0])
		}
	}
	return out
}

// EmptyPasswords lists accounts whose password field is empty (/etc/shadow).
func EmptyPasswords(shadow string) []string {
	var out []string
	for _, l := range strings.Split(shadow, "\n") {
		if f := strings.Split(l, ":"); len(f) > 1 && f[0] != "" && f[1] == "" {
			out = append(out, f[0])
		}
	}
	return out
}

// LoginUsers lists the people's accounts: uid 1000–59999 with a real shell.
func LoginUsers() []string {
	var out []string
	sc := bufio.NewScanner(strings.NewReader(nimble.Output("getent", "passwd")))
	for sc.Scan() {
		f := strings.Split(sc.Text(), ":")
		if len(f) < 7 {
			continue
		}
		uid, _ := strconv.Atoi(f[2])
		shell := filepath.Base(f[6])
		if (uid >= 1000 && uid < 60000) && shell != "nologin" && shell != "false" {
			out = append(out, f[0])
		}
	}
	return out
}

// SudoAllowed reads `sudo -l -U <user>`: may the user run anything?
func SudoAllowed(out string) bool {
	return strings.Contains(out, "may run the following commands")
}

// SudoConfirmProblem says what is wrong with the sudo confirmation in a PAM file of sudo (""
// for nothing): it needs SudoConfirmLine, before common-auth, so that the hardware key comes
// before the password, and no active line of pam_rssh.
func SudoConfirmProblem(pam string) string {
	at, common := -1, PamLine(pam, "common-auth")
	for i, l := range strings.Split(pam, "\n") {
		if strings.TrimSpace(l) == SudoConfirmLine {
			at = i
			break
		}
	}
	switch {
	case at < 0:
		return "has no line for " + sudoconfirm.Name
	case common >= 0 && at > common:
		return "asks " + sudoconfirm.Name + " after common-auth"
	case PamLine(pam, pamRsshModule) >= 0:
		return "still has a pam_rssh line"
	}
	return ""
}

// sudoConfirmProgram says what is wrong with the program that confirms sudo ("" for
// nothing): root must own it and its folder, and it must be the program that came with this
// nimble.
func sudoConfirmProgram() string {
	for _, p := range []string{filepath.Dir(sudoconfirm.Path), sudoconfirm.Path} {
		if err := sudoconfirm.RootOwned(p); err != nil {
			return err.Error()
		}
	}
	self, err := os.Executable()
	if err != nil {
		return err.Error()
	}
	want, err1 := os.ReadFile(sudoconfirm.Beside(self))
	have, err2 := os.ReadFile(sudoconfirm.Path)
	if err1 != nil || err2 != nil || !bytes.Equal(want, have) {
		return sudoconfirm.Path + " is not the program that came with this nimble: nimble update"
	}
	return ""
}

// PermitAll finds an auth line that lets authentication succeed on its own.
func PermitAll(pam string) string {
	for _, l := range nimble.Lines(pam) {
		f := strings.Fields(l)
		if len(f) >= 3 && f[0] == "auth" && f[1] == "sufficient" && strings.HasSuffix(f[2], "pam_permit.so") {
			return strings.Join(f, " ")
		}
	}
	return ""
}

// nopasswdFiles names the sudoers files with NOPASSWD rules.
func nopasswdFiles() string {
	var hits []string
	for _, file := range append([]string{"/etc/sudoers"}, globSorted("/etc/sudoers.d/*")...) {
		for _, l := range nimble.Lines(nimble.ReadTrim(file)) {
			if !strings.HasPrefix(strings.TrimSpace(l), "#") && strings.Contains(l, "NOPASSWD") {
				hits = append(hits, file+": "+strings.TrimSpace(l))
			}
		}
	}
	if len(hits) == 0 {
		return "see sudo -l"
	}
	return strings.Join(hits, "; ")
}

// loginKeysFinding checks that the admin logs in only with nimble's keys (OtherKeysFinding).
func loginKeysFinding(admin string, allowed []string) Finding {
	u, err := user.Lookup(admin)
	if err != nil {
		return Finding{false, "login keys", "user " + admin + ": " + err.Error()}
	}
	return OtherKeysFinding(admin, u.HomeDir, allowed)
}

// OtherKeysFinding reports the login keys of the user name in home that nimble doesn't
// manage and allowed (the host file's loginKeysAllowed) doesn't name: lines of
// ~/.ssh/authorized_keys outside nimble's block, and of ~/.ssh/authorized_keys2.
func OtherKeysFinding(name, home string, allowed []string) Finding {
	path, path2 := LoginKeyFiles(home)
	var where []string
	n, kept := 0, 0
	for _, p := range []string{path, path2} {
		cur, err := readUserFile(p)
		if err != nil {
			return Finding{false, "login keys", err.Error()}
		}
		_, others := Prune(string(cur), nil)
		_, removed := Prune(string(cur), allowed)
		kept += len(others) - len(removed)
		if len(removed) > 0 {
			n += len(removed)
			where = append(where, p)
		}
	}
	if n > 0 {
		return Finding{false, "login keys", fmt.Sprintf("%d key(s) of %s that nimble doesn't manage (%s) — nimble harden lists them and offers to remove them; loginKeysAllowed in the host file keeps one on purpose",
			n, name, strings.Join(where, ", "))}
	}
	detail := "only nimble's keys for " + name
	if kept > 0 {
		detail += fmt.Sprintf(", and %d allowed by the host file (loginKeysAllowed)", kept)
	}
	return Finding{true, "login keys", detail}
}

// sudoAudit checks the sudo part: the hardware key first in sudo's PAM files, nothing
// letting authentication pass by itself, the root-owned program and sudo keys.
func sudoAudit(admin string) []Finding {
	var f []Finding
	add := func(ok bool, name, detail string) { f = append(f, Finding{ok, name, detail}) }
	// PAM: sudo (also sudo -i) asks the hardware key first, and nothing lets authentication pass by itself
	sudoFiles := SudoPAMFiles()
	for _, file := range sudoFiles {
		if problem := SudoConfirmProblem(nimble.ReadTrim(file)); problem != "" {
			add(false, "PAM", file+" "+problem)
		}
	}
	if problem := sudoConfirmProgram(); problem != "" {
		add(false, "PAM", problem)
	}
	if !hasBad(f, "PAM") {
		add(true, "PAM", "sudo: the hardware key ("+sudoconfirm.Name+"), then the password ("+strings.Join(sudoFiles, ", ")+")")
	}
	for _, file := range append(sudoFiles, "/etc/pam.d/common-auth", "/etc/pam.d/sshd", "/etc/pam.d/su") {
		if l := PermitAll(nimble.ReadTrim(file)); l != "" {
			add(false, "PAM", file+": "+l+" lets anyone authenticate")
		}
	}

	// the sudo keys: only root may change them
	keyFile := filepath.Join(sudoKeysDir, admin+".keys")
	for _, p := range []string{sudoKeysDir, keyFile} {
		fi, err := os.Stat(p)
		if err != nil {
			add(false, "sudo keys", p+" missing")
			continue
		}
		if st, ok := fi.Sys().(*syscall.Stat_t); ok && st.Uid != 0 || fi.Mode().Perm()&0o022 != 0 {
			add(false, "sudo keys", p+" can be changed by others than root ("+fi.Mode().Perm().String()+")")
		}
	}
	if !hasBad(f, "sudo keys") {
		add(true, "sudo keys", keyFile+", root-owned")
	}
	return f
}
