package key

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// nimble key hostca adds a CA line, refuses a line that is none, and removes it.
func TestHostCACommand(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("NIMBLE_HOME", filepath.Join(home, ".nimble"))
	run := func(args ...string) error {
		cmd := NewCmdKey()
		cmd.SetArgs(append([]string{"hostca"}, args...))
		cmd.SilenceUsage, cmd.SilenceErrors = true, true
		return cmd.Execute()
	}
	const line = "@cert-authority *.example.io ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIOMqqnkVzrm0SdG6UOoqKLsabgH5C9okWi0dh2l9GKJl CA"
	path := filepath.Join(home, ".nimble", "keys", "hostca", "lab.pub")
	if err := run("lab", line); err != nil {
		t.Fatal(err)
	}
	if b, _ := os.ReadFile(path); string(b) != line+"\n" {
		t.Errorf("file %q", b)
	}
	if err := run("lab", "ssh-ed25519 AAAA"); err == nil || !strings.Contains(err.Error(), "@cert-authority") {
		t.Errorf("a plain key: %v", err)
	}
	if err := run("lab"); err == nil {
		t.Error("no line, no error")
	}
	if err := run("lab", "--remove"); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(path); !os.IsNotExist(err) {
		t.Error("still there after --remove")
	}
}
