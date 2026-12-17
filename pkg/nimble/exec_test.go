package nimble

import (
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestVerifySHA256(t *testing.T) {
	dir := t.TempDir()
	file, sums := filepath.Join(dir, "a.tgz"), filepath.Join(dir, "checksums.txt")
	os.WriteFile(file, []byte("hello\n"), 0o644)
	const sum = "5891b5b522d5df086d0ff0b110fbd9d21bb4fc7163af34d08286a2e846f6be03" // sha256 of "hello\n"
	os.WriteFile(sums, []byte("0000  other.tgz\n"+sum+"  a.tgz\n"), 0o644)
	if err := VerifySHA256(file, sums, "a.tgz"); err != nil {
		t.Error(err)
	}
	if VerifySHA256(file, sums, "b.tgz") == nil { // the sum of another file doesn't count
		t.Error("a checksum listed for another name was accepted")
	}
	os.WriteFile(file, []byte("changed\n"), 0o644)
	if VerifySHA256(file, sums, "a.tgz") == nil {
		t.Error("a changed file was accepted")
	}
}

func TestAptRetry(t *testing.T) {
	const notFound = "E: Failed to fetch http://security.ubuntu.com/ubuntu/pool/main/p/python3.12/python3.12_3.12.3-1ubuntu0.19_amd64.deb  404  Not Found\n"
	waits := []time.Duration{30 * time.Second, 90 * time.Second}
	failed := errors.New("exit status 100")
	cases := []struct {
		name   string
		stderr []string // what each run writes; a run after the last one succeeds
		fails  int      // runs that fail
		slept  []time.Duration
		err    bool
	}{
		{"first run passes", nil, 0, nil, false},
		{"404, then passes", []string{notFound}, 1, waits[:1], false},
		{"404 twice, then passes", []string{notFound, notFound}, 2, waits, false},
		{"404 every time", []string{notFound, notFound, notFound}, 3, waits, true},
		{"unknown package: no retry", []string{"E: Unable to locate package nothing\n"}, 1, nil, true},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			var slept []time.Duration
			runs := 0
			err := aptRetry(waits, func(d time.Duration) { slept = append(slept, d) }, func(stderr io.Writer) error {
				runs++
				if runs > c.fails {
					return nil
				}
				io.WriteString(stderr, c.stderr[runs-1])
				return failed
			})
			if (err != nil) != c.err {
				t.Errorf("error = %v, want an error: %v", err, c.err)
			}
			if len(slept) != len(c.slept) {
				t.Fatalf("waits = %v, want %v", slept, c.slept)
			}
			for i := range slept {
				if slept[i] != c.slept[i] {
					t.Errorf("wait %d = %s, want %s", i, slept[i], c.slept[i])
				}
			}
		})
	}
}

func TestCmdErrCopy(t *testing.T) {
	var copied strings.Builder
	err := Cmd{Name: "sh", Args: []string{"-c", "echo out; echo oops >&2; exit 3"}, Quiet: true, ErrCopy: &copied}.Do()
	if err == nil {
		t.Error("a command that exits with 3 passed")
	}
	if copied.String() != "oops\n" {
		t.Errorf("ErrCopy got %q, want only the stderr %q", copied.String(), "oops\n")
	}
}
