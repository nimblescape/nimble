package setup

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestGoToolBin(t *testing.T) {
	for pkg, want := range map[string]string{
		"golang.org/x/tools/gopls":                 "gopls",
		"github.com/go-delve/delve/cmd/dlv@v1.2.3": "dlv",
		"github.com/mikefarah/yq/v4":               "yq",
		"github.com/mikefarah/yq/v4@latest":        "yq",
		"example.com/tool":                         "tool",
	} {
		if got := GoToolBin(pkg); got != want {
			t.Errorf("GoToolBin(%s) = %s, want %s", pkg, got, want)
		}
	}
}

func TestParseTSDryRun(t *testing.T) {
	for _, c := range []struct {
		out  string
		code int
		ok   bool
		want tsPlan
	}{
		{"current 6.0.3 6.0.3 (the TypeScript of VS Code 1.150.0)\n", 0, true, tsPlan{false, "6.0.3", "6.0.3"}},
		{"install 6.0.4 6.0.3 (the TypeScript of VS Code 1.151.0)\n", 100, true, tsPlan{true, "6.0.4", "6.0.3"}},
		{"install 6.0.3 none (the TypeScript of VS Code when this ts was built; offline)\n", 100, true, tsPlan{true, "6.0.3", ""}},
		{"install 6.1.0-beta 6.0.3 (…)", 100, true, tsPlan{true, "6.1.0-beta", "6.0.3"}},
		{"current 6.0.3 6.0.3\n", 0, true, tsPlan{false, "6.0.3", "6.0.3"}}, // the reason may go
		{"", 2, false, tsPlan{}},                          // ts 0.3.5 and older: unknown option
		{"", 1, false, tsPlan{}},                          // an error
		{"current 6.0.3 6.0.3 (…)", 100, false, tsPlan{}}, // state and exit code disagree
		{"install 6.0.4 6.0.3 (…)", 0, false, tsPlan{}},
		{"maybe 6.0.4 6.0.3 (…)", 0, false, tsPlan{}},
		{"install latest 6.0.3 (…)", 100, false, tsPlan{}}, // not a version
		{"install 6.0.4 (…)", 100, false, tsPlan{}},
	} {
		got, ok := parseTSDryRun(c.out, c.code)
		if ok != c.ok || got != c.want {
			t.Errorf("parseTSDryRun(%q, %d) = %+v, %v; want %+v, %v", c.out, c.code, got, ok, c.want, c.ok)
		}
	}
}

// TestTSInstall runs tsInstall with a fake ts: ts install --global runs only when the dry run
// says TypeScript moves, or can't say.
func TestTSInstall(t *testing.T) {
	bin := t.TempDir()
	script := `#!/bin/sh
echo "$*" >> "$TS_LOG"
if [ "$*" = "install --global --dry-run" ]; then
  printf '%s' "$TS_OUT"
  [ -n "$TS_ERR" ] && echo "$TS_ERR" >&2
  exit "$TS_CODE"
fi
[ "$*" = "install --global" ] && exit 0
exit 1
`
	if err := os.WriteFile(filepath.Join(bin, "ts"), []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}
	for _, c := range []struct {
		name, out, err, code string
		installs             bool
	}{
		{"current", "current 6.0.3 6.0.3 (the TypeScript of VS Code 1.150.0)\n", "", "0", false},
		{"moves", "install 6.0.4 6.0.3 (the TypeScript of VS Code 1.151.0)\n", "", "100", true},
		{"missing", "install 6.0.3 none (…)\n", "", "100", true},
		{"older ts", "", "Unknown option --dry-run. See ts --help.", "2", true},
		{"error", "", "something failed", "1", true},
	} {
		t.Run(c.name, func(t *testing.T) {
			log := filepath.Join(t.TempDir(), "log")
			err := tsInstall(bin, []string{"TS_LOG=" + log, "TS_OUT=" + c.out, "TS_ERR=" + c.err, "TS_CODE=" + c.code})
			if err != nil {
				t.Fatal(err)
			}
			data, _ := os.ReadFile(log)
			calls := strings.Split(strings.TrimSpace(string(data)), "\n")
			want := []string{"install --global --dry-run"}
			if c.installs {
				want = append(want, "install --global")
			}
			if strings.Join(calls, "|") != strings.Join(want, "|") {
				t.Errorf("ts ran %q, want %q", calls, want)
			}
		})
	}
}
