package token

import (
	"os"
	"path/filepath"

	"github.com/nimblescape/nimble/cli"
	"github.com/nimblescape/nimble/pkg/nimble"
)

// The questions that nimble apply and update ask about tokens. They ask each one until it is
// answered with no: that is kept on this machine (~/.nimble/cache/declined/<question>), and
// from then on only nimble token setup asks again.
const (
	askSealingKey = "sealing-key"
	askSealGh     = "seal-gh"
)

func declinedFile(question string) string { return nimble.CacheDir("declined", question) }

func declined(question string) bool { return nimble.Exists(declinedFile(question)) }

// decline keeps a no. A no that can't be kept is only asked again.
func decline(question string) {
	f := declinedFile(question)
	if err := os.MkdirAll(filepath.Dir(f), 0o755); err == nil {
		_ = os.WriteFile(f, nil, 0o644)
	}
}

// confirm is nimble.Confirm; tests answer for it.
var confirm = cli.Confirm

// ask puts a question and keeps the answer: a no for the next apply, a yes takes an earlier
// no back. Escape answers nothing.
func ask(question, text string, def bool) bool {
	if confirm(text, def) {
		_ = os.Remove(declinedFile(question))
		return true
	}
	decline(question)
	cli.Step("not asked again — nimble token setup does it later")
	return false
}
