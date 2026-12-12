package cli

import (
	"bytes"
	"errors"
	"io"
	"slices"
	"strings"
	"testing"

	"github.com/nimblescape/prompt"
)

// keys gives the prompts of this package the keys of parts, each part in one read, as a
// terminal returns each key in one read, and then the end of the input.
func keys(t *testing.T, parts ...string) *bytes.Buffer {
	t.Helper()
	out := &bytes.Buffer{}
	saved := terminal
	terminal = &prompt.Terminal{In: &keyInput{parts: parts}, Out: out}
	t.Cleanup(func() { terminal = saved })
	return out
}

type keyInput struct{ parts []string }

func (k *keyInput) Read(p []byte) (int, error) {
	if len(k.parts) == 0 {
		return 0, io.EOF
	}
	n := copy(p, k.parts[0])
	if n < len(k.parts[0]) {
		k.parts[0] = k.parts[0][n:]
	} else {
		k.parts = k.parts[1:]
	}
	return n, nil
}

const down = "\x1b[B"

func TestCancelled(t *testing.T) {
	exitOnCancel("q", nil) // an answered prompt: must neither panic nor exit
	if !errors.Is(ErrCancelled, prompt.ErrCancelled) {
		t.Error("ErrCancelled is not the error of a cancelled prompt")
	}
}

// A question that gets Esc, Ctrl+C, Ctrl+D or the end of its input has no answer: never its
// default.
func TestConfirmWithoutAnswer(t *testing.T) {
	for _, sent := range []string{"\x1b", "\x03", "\x04", ""} {
		keys(t, sent)
		yes, err := ConfirmOrCancel("Publish these?", true)
		if yes || !errors.Is(err, ErrCancelled) {
			t.Errorf("%q: answer %v, error %v, want false and ErrCancelled", sent, yes, err)
		}
	}
}

func TestSelect(t *testing.T) {
	keys(t, down, "\r")
	if v, err := Select("Pick:", []string{"a", "b", "c"}, "b"); err != nil || v != "c" {
		t.Errorf("Select = %q, %v; want c (one down from the default b)", v, err)
	}
	keys(t, "\r")
	if v, err := Select("Pick:", []string{"a", "b"}, "not an option"); err != nil || v != "a" {
		t.Errorf("Select = %q, %v; want a", v, err)
	}
}

func TestMultiSelect(t *testing.T) {
	out := keys(t, "\r", " ", "\r")
	v, err := MultiSelect("Pick:", []string{"a", "b"}, nil)
	if err != nil || !slices.Equal(v, []string{"a"}) {
		t.Errorf("MultiSelect = %q, %v; want a", v, err)
	}
	if !strings.Contains(out.String(), "check at least 1 option") {
		t.Errorf("an empty answer was taken: %q", out.String())
	}
}

// The descriptions of a checklist stand in one column after the options, and the line that
// shows the answer lists only the checked options.
func TestChecklist(t *testing.T) {
	out := keys(t, "\r")
	options := []string{"go", "nimblesec", "node"}
	descs := []string{"Go + go tools", "nimbleSEC farm tool", "Node + nvm, npm"}
	v, err := Checklist("Tools", options, descs, []string{"go", "nimblesec"})
	if err != nil || !slices.Equal(v, []string{"go", "nimblesec"}) {
		t.Fatalf("Checklist = %q, %v", v, err)
	}
	for _, want := range []string{"go         Go + go tools", "nimblesec  nimbleSEC farm tool", "node       Node + nvm, npm", "? Tools go, nimblesec\r\n"} {
		if !strings.Contains(out.String(), want) {
			t.Errorf("no %q in %q", want, out.String())
		}
	}
	keys(t, "f", "a", "r", "m", "\x1b[D", "\r") // the filter matches a description; Left unchecks it
	if v, err := Checklist("Tools", options, descs, []string{"nimblesec", "node"}); err != nil || !slices.Equal(v, []string{"node"}) {
		t.Errorf("Checklist = %q, %v; want node", v, err)
	}
	keys(t, "\r")
	if v, err := Checklist("Tools", options, descs, nil); err != nil || v == nil || len(v) != 0 {
		t.Errorf("Checklist = %#v, %v; want an empty answer", v, err)
	}
}

func TestSecret(t *testing.T) {
	out := keys(t, "\r", " tok ", "\r")
	v, err := Secret("Token:")
	if err != nil || v != "tok" {
		t.Errorf("Secret = %q, %v; want tok", v, err)
	}
	if strings.Contains(out.String(), "tok") || !strings.Contains(out.String(), "a value is needed") {
		t.Errorf("screen: %q", out.String())
	}
}

func TestInput(t *testing.T) {
	keys(t, "\x15", " x ", "\r")
	if v, err := Input("Name:", "def", nil); err != nil || v != "x" {
		t.Errorf("Input = %q, %v; want x", v, err)
	}
}
