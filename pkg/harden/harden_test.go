package harden

import (
	"os"
	"os/user"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/nimblescape/nimble/pkg/keys"
)

func TestManagedBlock(t *testing.T) {
	enclave := "sk-ecdsa-sha2-nistp256@openssh.com AAAAenclave mac"
	yubi := "sk-ssh-ed25519@openssh.com AAAAyubi yubikey-a"
	other := "ssh-ed25519 AAAAother someone"

	// a host that already has the enclave key by hand, plus someone else's key
	got := ManagedBlock(other+"\n"+enclave+"\n", []string{enclave, yubi})
	want := other + "\n" + blockBegin + "\n" + enclave + "\n" + yubi + "\n" + blockEnd + "\n"
	if got != want {
		t.Fatalf("first run:\n%s\nwant:\n%s", got, want)
	}

	// re-run is stable; removing a key drops it from the block
	if again := ManagedBlock(got, []string{enclave, yubi}); again != got {
		t.Fatalf("not stable:\n%s", again)
	}
	removed := ManagedBlock(got, []string{enclave})
	if want := other + "\n" + blockBegin + "\n" + enclave + "\n" + blockEnd + "\n"; removed != want {
		t.Fatalf("remove:\n%s\nwant:\n%s", removed, want)
	}

	// options in front of a key still identify it
	if keyID(`from="10.0.0.1" `+enclave) != keyID(enclave) {
		t.Fatal("keyID with options")
	}
}

func TestRemoveRootKeys(t *testing.T) {
	dir := t.TempDir()
	keys, backups := filepath.Join(dir, "root", ".ssh", "authorized_keys"), filepath.Join(dir, "backups")
	write := func(body string) {
		if err := os.MkdirAll(filepath.Dir(keys), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(keys, []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	asked := 0
	answer := func(yes bool) func() bool { return func() bool { asked++; return yes } }
	run := func(yes bool) {
		t.Helper()
		if err := removeRootKeys(keys, backups, answer(yes)); err != nil {
			t.Fatal(err)
		}
	}

	run(true) // no file: nothing to ask
	if asked != 0 {
		t.Fatal("asked without a file")
	}

	write("ssh-ed25519 AAAAcloud cloud-init\n")
	run(false) // declined: the file stays, no backup
	if _, err := os.Stat(keys); err != nil || asked != 1 {
		t.Fatalf("declined: %v, asked %d", err, asked)
	}

	run(true) // agreed: removed, the original backed up
	if _, err := os.Stat(keys); !os.IsNotExist(err) {
		t.Fatalf("still there: %v", err)
	}
	b, err := os.ReadFile(backupPath(keys, backups))
	if err != nil || string(b) != "ssh-ed25519 AAAAcloud cloud-init\n" {
		t.Fatalf("backup %q %v", b, err)
	}

	write("ssh-ed25519 AAAAlater\n")
	run(true) // a later run keeps the first original
	if b, _ := os.ReadFile(backupPath(keys, backups)); string(b) != "ssh-ed25519 AAAAcloud cloud-init\n" {
		t.Fatalf("backup overwritten: %q", b)
	}
}

func TestPrune(t *testing.T) {
	mine := "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIMine mac"
	old := "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIOld mac-old"
	withOptions := `from="10.0.0.1",no-pty ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIOpt swan`
	block := ManagedBlock("", []string{mine})
	content := "# a comment\n" + old + "\n\n" + block + withOptions + "\n"

	// nothing allowed: only the comment and nimble's block stay
	kept, removed := Prune(content, nil)
	if len(removed) != 2 || removed[0] != old || removed[1] != withOptions {
		t.Fatalf("removed: %q", removed)
	}
	if kept != "# a comment\n"+block {
		t.Fatalf("kept: %q", kept)
	}
	// an allowed fingerprint stays, before the block
	kept, removed = Prune(content, []string{keys.Fingerprint(keyID(withOptions))})
	if len(removed) != 1 || removed[0] != old || kept != "# a comment\n"+withOptions+"\n"+block {
		t.Fatalf("allowed: kept %q, removed %q", kept, removed)
	}
	// only the block: nothing to remove; no block (authorized_keys2): the kept lines only
	if kept, removed := Prune(block, nil); kept != block || len(removed) != 0 {
		t.Fatalf("only the block: %q %q", kept, removed)
	}
	if kept, removed := Prune(old+"\n", nil); kept != "" || len(removed) != 1 {
		t.Fatalf("no block: %q %q", kept, removed)
	}
	if block := OnlyBlock(content); block != ManagedBlock("", []string{mine}) {
		t.Fatalf("OnlyBlock: %q", block)
	}
	if OnlyBlock(old+"\n") != "" {
		t.Fatal("a file with no block")
	}

	want := "ssh-ed25519 " + keys.Fingerprint(withOptions[len(`from="10.0.0.1",no-pty `):]) + " swan"
	if d := DescribeKey(withOptions); d != want {
		t.Fatalf("DescribeKey: %q, want %q", d, want)
	}
	if d := DescribeKey(old); strings.Contains(d, "AAAA") || !strings.HasPrefix(d, "ssh-ed25519 SHA256:") {
		t.Fatalf("DescribeKey shows key data or no fingerprint: %q", d)
	}
	if d := DescribeKey("no-pty"); d != "a line with no key of a known type" {
		t.Fatalf("DescribeKey of no key: %q", d)
	}
}

func TestRemoveOtherKeys(t *testing.T) {
	me, err := user.Current()
	if err != nil {
		t.Fatal(err)
	}
	home := t.TempDir()
	u := &user.User{Uid: me.Uid, Gid: me.Gid, Username: me.Username, HomeDir: home}
	backups := filepath.Join(t.TempDir(), "backups")
	path, path2 := LoginKeyFiles(home)
	block := ManagedBlock("", []string{"ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIMine mac"})
	old := "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIOld mac-old\n"
	write := func(p, body string) {
		t.Helper()
		if err := os.MkdirAll(filepath.Dir(p), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	read := func(p string) string { b, _ := os.ReadFile(p); return string(b) }
	asked := 0
	var allowed []string
	run := func(yes bool, now time.Time) error {
		return removeOtherKeys(u, allowed, backups, now, func() bool { asked++; return yes })
	}
	now := time.Date(2026, 12, 17, 1, 30, 0, 0, time.UTC)

	write(path, block)
	if err := run(true, now); err != nil || asked != 0 {
		t.Fatalf("only nimble's keys: asked %d, %v", asked, err)
	}

	write(path, old+block)
	write(path2, old)
	if err := run(false, now); err != nil || asked != 1 {
		t.Fatalf("declined: asked %d, %v", asked, err)
	}
	if read(path) != old+block || read(path2) != old {
		t.Fatal("declined, but the files changed")
	}
	if f := OtherKeysFinding("me", home, nil); f.OK || !strings.Contains(f.Detail, "2 key(s)") {
		t.Fatalf("audit before: %+v", f)
	}

	if err := run(true, now); err != nil || asked != 2 {
		t.Fatalf("agreed: asked %d, %v", asked, err)
	}
	if read(path) != block {
		t.Fatalf("authorized_keys after: %q", read(path))
	}
	if _, err := os.Stat(path2); !os.IsNotExist(err) {
		t.Fatalf("authorized_keys2 still there: %v", err)
	}
	stamp := ".20261217-013000"
	if read(backupPath(path, backups)+stamp) != old+block || read(backupPath(path2, backups)+stamp) != old {
		t.Fatal("the backups do not hold the originals")
	}
	if f := OtherKeysFinding("me", home, nil); !f.OK {
		t.Fatalf("audit after: %+v", f)
	}

	// a key that the host file allows stays without a question, and the audit accepts it
	swan := "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAISwan debian@swan\n"
	allowed = []string{keys.Fingerprint(keyID(swan))}
	write(path, swan+block)
	if err := run(true, now.Add(time.Second)); err != nil || asked != 2 || read(path) != swan+block {
		t.Fatalf("allowed: asked %d, %v, %q", asked, err, read(path))
	}
	if f := OtherKeysFinding("me", home, allowed); !f.OK || !strings.Contains(f.Detail, "1 allowed by the host file") {
		t.Fatalf("audit of an allowed key: %+v", f)
	}
	write(path, old+swan+block)
	if err := run(true, now.Add(2*time.Second)); err != nil || asked != 3 || read(path) != swan+block {
		t.Fatalf("allowed and not: asked %d, %v, %q", asked, err, read(path))
	}
	allowed = nil

	// never leave the user with no key: without nimble's block, nothing is removed
	write(path, old)
	if err := run(true, now.Add(time.Minute)); err == nil || read(path) != old {
		t.Fatalf("no block: %v, %q", err, read(path))
	}

	// a symlink in the user's home is not followed
	if err := os.Remove(path); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(filepath.Join(t.TempDir(), "elsewhere"), path); err != nil {
		t.Fatal(err)
	}
	if err := run(true, now); err == nil {
		t.Fatal("read through a symlink")
	}
}
