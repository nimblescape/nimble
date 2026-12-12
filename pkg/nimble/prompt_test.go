package nimble

import (
	"errors"
	"io"
	"os"
	"strings"
	"syscall"
	"testing"

	"github.com/AlecAivazis/survey/v2"
	"github.com/AlecAivazis/survey/v2/core"
	"github.com/AlecAivazis/survey/v2/terminal"
)

func TestCancelled(t *testing.T) {
	if err := cancelled(nil); err != nil {
		t.Errorf("cancelled(nil) = %v, want nil", err)
	}
	exitOnCancel("q", nil) // an answered prompt: must neither panic nor exit
	if err := cancelled(terminal.InterruptErr); !errors.Is(err, ErrCancelled) {
		t.Errorf("cancelled(InterruptErr) = %v, want ErrCancelled", err)
	}
	// the end of the input: a closed terminal, or EIO after a hangup
	for _, end := range []error{io.EOF, &os.PathError{Op: "read", Path: "/dev/stdin", Err: syscall.EIO}} {
		if err := cancelled(end); !errors.Is(err, ErrCancelled) {
			t.Errorf("cancelled(%v) = %v, want ErrCancelled", end, err)
		}
	}
	other := errors.New("boom")
	if err := cancelled(other); err != other {
		t.Errorf("cancelled(other) = %v, want it unchanged", err)
	}
}

func TestEscReader(t *testing.T) {
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	defer r.Close()
	defer w.Close()
	in := escReader{r}
	read := func(sent string) string {
		t.Helper()
		if _, err := w.Write([]byte(sent)); err != nil {
			t.Fatal(err)
		}
		b := make([]byte, 16)
		n, err := in.Read(b)
		if err != nil {
			t.Fatal(err)
		}
		return string(b[:n])
	}
	if got := read("\x1b"); got != "\x03" {
		t.Errorf("a lone Esc reads as %q, want Ctrl+C", got)
	}
	if got := read("\x1b[A"); got != "\x1b[A" {
		t.Errorf("arrow up reads as %q", got)
	}
	if got := read("q"); got != "q" {
		t.Errorf("q reads as %q", got)
	}
	if got := read("\x04"); got != "\x03" {
		t.Errorf("a lone Ctrl+D reads as %q, want Ctrl+C", got)
	}
}

// A question that gets Ctrl+D or the end of its input has no answer: never its default.
func TestConfirmWithoutAnswer(t *testing.T) {
	for _, sent := range []string{"\x04", ""} {
		r, w, err := os.Pipe()
		if err != nil {
			t.Fatal(err)
		}
		saved := promptIO
		promptIO = survey.WithStdio(escReader{r}, os.Stdout, os.Stderr)
		if _, err := w.Write([]byte(sent)); err != nil {
			t.Fatal(err)
		}
		w.Close()
		yes, err := ConfirmOrCancel("Publish these?", true)
		promptIO = saved
		r.Close()
		if yes || !errors.Is(err, ErrCancelled) {
			t.Errorf("%q: answer %v, error %v, want false and ErrCancelled", sent, yes, err)
		}
	}
}

// TestChecklistColumn renders survey's checklist with nimble's template: the descriptions
// stand in one column after the options, and the answer line lists only the options.
func TestChecklistColumn(t *testing.T) {
	if strings.Contains(survey.MultiSelectQuestionTemplate, descOption) || !strings.Contains(survey.MultiSelectQuestionTemplate, descColumn) {
		t.Fatal("survey's checklist template changed: nimble's description column is not in it")
	}
	options := []string{"go", "nimblesec", "node"}
	descs := []string{"Go + go tools", "nimbleSEC farm tool", "Node + nvm, npm"}
	data := survey.MultiSelectTemplateData{
		MultiSelect: survey.MultiSelect{Message: "Tools", Options: options},
		Checked:     map[int]bool{0: true, 1: true},
		Description: column(options, descs),
		PageEntries: core.OptionAnswerList(options),
		Config:      &survey.PromptConfig{},
	}
	_, out, err := core.RunTemplate(survey.MultiSelectQuestionTemplate, data) // the form without colors
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"go         Go + go tools", "nimblesec  nimbleSEC farm tool", "node       Node + nvm, npm"} {
		if !strings.Contains(out, want) {
			t.Errorf("no %q in\n%s", want, out)
		}
	}
	data.ShowAnswer, data.Answer = true, "go, nimblesec" // what survey makes of the checked options
	if _, out, _ = core.RunTemplate(survey.MultiSelectQuestionTemplate, data); !strings.Contains(out, "Tools go, nimblesec\n") || strings.Contains(out, "farm tool") {
		t.Errorf("answer line:\n%s", out)
	}
	// the filter matches a description too
	f := filterBoth(descs)
	if !f("FARM", "nimblesec", 1) || !f("node", "node", 2) || f("rust", "go", 0) {
		t.Error("filter")
	}
}
