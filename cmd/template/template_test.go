package template

import (
	"strings"
	"testing"

	"github.com/nimblescape/nimble/pkg/config"
)

func TestTemplateTable(t *testing.T) {
	got := templateTable([]config.Template{
		{Name: "base", Description: "shell and config only: no tools"},
		{Name: "dev", Description: "Entwicklung für Debian", OS: "debian", Shell: "zsh", Tools: []string{"starship", "node"}},
	}, "dev")
	lines := strings.Split(strings.TrimSuffix(got, "\n"), "\n")
	if len(lines) != 3 {
		t.Fatalf("want a header and two rows, got:\n%s", got)
	}
	// columns line up in characters, not bytes (ü)
	rows := make([][]rune, len(lines))
	for i, l := range lines {
		rows[i] = []rune(l)
	}
	cell := func(row int, col string) string {
		at := strings.Index(lines[0], col) // the header is ASCII
		rest := string(rows[row][at:])
		if f := strings.Fields(rest); col != "description" && len(f) > 0 {
			return f[0]
		}
		return strings.TrimSpace(strings.SplitN(rest, "  ", 2)[0])
	}
	for _, c := range []struct {
		row       int
		col, want string
	}{
		{1, "name", "base"}, {1, "os", "both"}, {1, "shell", "system"}, {1, "description", "shell and config only: no tools"}, {1, "tools", "-"},
		{2, "name", "dev"}, {2, "os", "debian"}, {2, "shell", "zsh"}, {2, "description", "Entwicklung für Debian"}, {2, "tools", "starship,node"},
	} {
		if got := cell(c.row, c.col); got != c.want {
			t.Errorf("row %d %s: got %q, want %q\n%s", c.row, c.col, got, c.want, strings.Join(lines, "\n"))
		}
	}
	if !strings.HasPrefix(lines[2], "* dev ") || !strings.HasPrefix(lines[1], "  base ") {
		t.Errorf("only the default is marked:\n%s", got)
	}
}
