package cli

import (
	"bufio"
	"errors"
	"fmt"
	"os"
	"slices"
	"strings"

	"github.com/nimblescape/prompt"
)

// The prompts come from github.com/nimblescape/prompt, the prompts of every nimblescape
// command-line program: an editable default, a validator that asks again, arrow keys and
// type-to-filter for lists. Esc, Ctrl+C, Ctrl+D and the end of the input cancel a prompt,
// and a cancelled prompt never takes its default. Without a terminal, Ask and Confirm read a
// line from stdin (scripts can pipe answers) and the Arg helpers fail on a missing value.
// Every prompt writes to stderr: stdout carries only the result of a command.

var stdin = bufio.NewReader(os.Stdin)

// terminal is where the prompts ask: stdin and stderr. Tests give it other keys.
var terminal = prompt.Std()

// ErrCancelled is returned when the user leaves a prompt with Esc, Ctrl+C or Ctrl+D, or
// when the input of the prompt ends. It is prompt.ErrCancelled.
var ErrCancelled = prompt.ErrCancelled

// exitOnCancel ends the program when a prompt without an error return is cancelled: Esc,
// Ctrl+C or Ctrl+D is a graceful exit, status 0. Any other error of the prompt ends the
// program with status 1: a question without an answer never takes its default.
func exitOnCancel(question string, err error) {
	switch {
	case err == nil:
		return
	case errors.Is(err, ErrCancelled):
		os.Exit(0)
	default:
		fmt.Fprintln(os.Stderr, Red("no answer to "+question+": "+err.Error()))
		os.Exit(1)
	}
}

// Interactive reports whether the program can ask questions: stdin is a terminal.
func Interactive() bool { return IsTerminal(os.Stdin) }

// Input asks for a value with an editable default until validate (if any) accepts it. The
// answer has no spaces at its start and at its end.
func Input(message, def string, validate func(string) error) (string, error) {
	stopSpinner()
	return terminal.Input(message, def, validate)
}

// Secret asks for a value that isn't shown while it is typed or pasted (a token). The
// answer is not empty and has no spaces at its start and at its end.
func Secret(message string) (string, error) {
	stopSpinner()
	v, err := terminal.Secret(message, func(v string) error { return notEmpty(strings.TrimSpace(v)) })
	return strings.TrimSpace(v), err
}

// Select picks one of options; def, when it is one of them, is under the cursor at the start.
func Select(message string, options []string, def string) (string, error) {
	stopSpinner()
	l := prompt.List{Message: message, Options: options, Default: indexes(options, []string{def})}
	i, err := terminal.Select(l)
	if err != nil {
		return "", err
	}
	return options[i], nil
}

// MultiSelect picks at least one of options; defaults are preselected.
func MultiSelect(message string, options, defaults []string) ([]string, error) {
	stopSpinner()
	return pick(prompt.List{Message: message, Options: options, Default: indexes(options, defaults), Min: 1})
}

// Checklist is MultiSelect where checking nothing is an answer too (everything unchecked).
// descs, one for each option, stand in a column after the options and match the filter too;
// the line that shows the answer lists only the checked options.
func Checklist(message string, options, descs, checked []string) ([]string, error) {
	stopSpinner()
	l := prompt.List{Message: message, Options: options, Default: indexes(options, checked)}
	if len(descs) == len(options) {
		l.Notes = descs
	}
	return pick(l)
}

// pick asks with MultiSelect and returns the checked options.
func pick(l prompt.List) ([]string, error) {
	checked, err := terminal.MultiSelect(l)
	if err != nil {
		return nil, err
	}
	v := make([]string, 0, len(checked))
	for _, i := range checked {
		v = append(v, l.Options[i])
	}
	return v, nil
}

// indexes returns the indexes of the options that are in values, in the order of values.
func indexes(options, values []string) []int {
	var r []int
	for _, v := range values {
		if i := slices.Index(options, v); i >= 0 && !slices.Contains(r, i) {
			r = append(r, i)
		}
	}
	return r
}

// Ask asks a question; an empty answer is def.
func Ask(question, def string) string {
	stopSpinner()
	if Interactive() {
		v, err := Input(question, def, nil)
		exitOnCancel(question, err)
		if v == "" {
			return def
		}
		return v
	}
	fmt.Fprintf(os.Stderr, "%s %s ", Cyan("?"), question)
	if def != "" {
		fmt.Fprintf(os.Stderr, "[%s] ", def)
	}
	line, _ := stdin.ReadString('\n')
	if line = strings.TrimSpace(line); line == "" {
		return def
	}
	return line
}

// Confirm asks a yes/no question; Esc, Ctrl+C, Ctrl+D or a closed terminal ends the program
// gracefully. Without an answer, it never takes the default.
func Confirm(question string, def bool) bool {
	stopSpinner()
	if Interactive() {
		v, err := ConfirmOrCancel(question, def)
		exitOnCancel(question, err)
		return v
	}
	hint := "y/N"
	if def {
		hint = "Y/n"
	}
	switch strings.ToLower(Ask(question+" ("+hint+")", "")) {
	case "y", "yes", "j", "ja":
		return true
	case "n", "no", "nein":
		return false
	}
	return def
}

// ConfirmOrCancel asks a yes/no question on the terminal and returns ErrCancelled on Esc,
// Ctrl+C, Ctrl+D or a closed terminal, for a caller that has something to undo first. With
// an error, the answer is always false.
func ConfirmOrCancel(question string, def bool) (bool, error) {
	stopSpinner()
	return terminal.Confirm(question, def)
}

// Pause shows an instruction and waits for Enter.
func Pause(instruction string) {
	stopSpinner()
	fmt.Fprintf(os.Stderr, "%s %s — then press Enter ", Cyan("→"), instruction)
	_, _ = stdin.ReadString('\n')
}

func notEmpty(v string) error {
	if v == "" {
		return errors.New("a value is needed")
	}
	return nil
}

// Arg returns args[i] or, when it is missing, asks for it on a terminal: every command takes
// its inputs from the command line and prompts for what's missing — a list to pick from when
// the choices are known. Without a terminal a missing value is an error.
func Arg(args []string, i int, what string, choices []string) (string, error) {
	if i < len(args) && strings.TrimSpace(args[i]) != "" {
		return args[i], nil
	}
	if !Interactive() {
		return "", fmt.Errorf("missing %s", what)
	}
	switch len(choices) {
	case 0:
		return Input(capital(what)+":", "", notEmpty)
	case 1:
		return Input(capital(what)+":", choices[0], notEmpty)
	}
	return Select("Select the "+what+":", choices, "")
}

// ArgList is Arg for one or more values: a multi-select of the choices.
func ArgList(args []string, what string, choices []string) ([]string, error) {
	if len(args) > 0 {
		return args, nil
	}
	if !Interactive() {
		return nil, fmt.Errorf("missing %s", what)
	}
	return MultiSelect("Select the "+what+":", choices, nil)
}

// ArgOr is Arg with a value nimble detected (e.g. the repo checked out in the current
// folder): on a terminal it is the editable default, and the answer must pass validate;
// without a terminal the detected value is used and said. A given or detected value is
// validated too.
func ArgOr(args []string, i int, what, detected, source string, validate func(string) error) (string, error) {
	check := func(v string) error {
		if err := notEmpty(v); err != nil {
			return err
		}
		if validate != nil {
			return validate(v)
		}
		return nil
	}
	if i < len(args) && strings.TrimSpace(args[i]) != "" {
		return args[i], check(args[i])
	}
	if !Interactive() {
		if detected == "" {
			return "", fmt.Errorf("missing %s", what)
		}
		Say(what + ": " + detected + " (" + source + ")")
		return detected, check(detected)
	}
	msg := capital(what) + ":"
	if detected != "" {
		msg = capital(what) + " (" + source + "):"
	}
	return Input(msg, detected, check)
}

func capital(s string) string { return strings.ToUpper(s[:1]) + s[1:] }
