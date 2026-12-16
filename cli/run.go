// Package cli is the command-line layer that nimble shares with the other command-line
// programs of nimblescape, such as nimblesec. Each program defines its commands with cobra,
// and this package gives them the same parts:
//
//   - Execute runs the root command and turns its error into the exit status.
//   - Say, Step, Warn, Banner and Wait report progress on stderr. Header, Info and Report
//     write the result of a command, a report, on stdout.
//   - Input, Secret, Select, MultiSelect, Checklist, Ask, Confirm and the Arg helpers ask on
//     the terminal, on stderr, and return ErrCancelled on Esc, Ctrl+C or Ctrl+D.
//
// So a program that reads the stdout of a command gets only its result, and progress,
// prompts, warnings and errors stay on the terminal. Shell completion comes from the cobra
// command definitions (the command completion of cobra).
package cli

import (
	"errors"
	"fmt"
	"os"
	"strings"

	"github.com/spf13/cobra"
	"github.com/spf13/pflag"
)

// StatusUsage is the exit status of a command line that is not valid: an unknown command or
// flag, a flag value of the wrong form, or a wrong number of arguments.
const StatusUsage = 2

// ErrUsage marks a command line that is not valid. Execute ends the program with
// StatusUsage when the error of a command wraps it (UsageError).
var ErrUsage = errors.New("invalid arguments")

// usageError is an invalid command line: what is wrong, without the value that was given,
// and the command whose help shows the valid form.
type usageError struct {
	reason, path string
}

func (e *usageError) Error() string {
	return ErrUsage.Error() + ": " + e.reason + " (see " + e.path + " --help)"
}

func (e *usageError) Unwrap() error { return ErrUsage }

// UsageError returns the error of an invalid command line that c finds itself. reason says
// what is wrong. It must not contain a value of the command line: the error names the
// command and its help, and the person sees what they typed in their own terminal.
func UsageError(c *cobra.Command, reason string) error {
	return &usageError{reason: reason, path: c.CommandPath()}
}

// Execute runs root with the arguments of the program. It returns the command that ran and
// the exit status: 0, or 1 after an error. It prints the error on stderr, unless the
// command has already reported its problems (ErrProblems). A cancelled prompt
// (ErrCancelled) ends the program gracefully, with status 0. Cobra prints neither the error
// nor the usage itself.
//
// A command line that is not valid ends with StatusUsage and no command: cobra refuses it
// before any hook of a command runs, so the program reads no configuration for it. The
// error is one line that starts with "invalid arguments" and names no value of the command
// line, such as an unknown word or the value of a flag (A-STACK-021 of nimbleAAA).
func Execute(root *cobra.Command) (*cobra.Command, int) {
	root.SilenceUsage, root.SilenceErrors = true, true
	root.SetFlagErrorFunc(flagError)
	started := false
	markStart(root, &started)
	ran, err := root.ExecuteC()
	if err != nil && !started && !errors.Is(err, ErrUsage) {
		err = argsError(ran, err)
	}
	switch {
	case err == nil:
		return ran, 0
	case errors.Is(err, ErrUsage):
		fmt.Fprintln(os.Stderr, Red("error:"), err)
		return nil, StatusUsage
	case errors.Is(err, ErrProblems):
		return ran, 1
	case errors.Is(err, ErrCancelled): // the prompt has ended its line with "(cancelled)"
		return ran, 0
	default:
		fmt.Fprintln(os.Stderr, Red("error:"), err)
		return ran, 1
	}
}

// markStart makes every hook of c and of its subcommands set started before it runs. Cobra
// checks the flags and the arguments of a command before its first hook, so an error while
// started is false comes from that check.
func markStart(c *cobra.Command, started *bool) {
	run := func(f func(*cobra.Command, []string)) func(*cobra.Command, []string) {
		if f == nil {
			return nil
		}
		return func(c *cobra.Command, args []string) { *started = true; f(c, args) }
	}
	runE := func(f func(*cobra.Command, []string) error) func(*cobra.Command, []string) error {
		if f == nil {
			return nil
		}
		return func(c *cobra.Command, args []string) error { *started = true; return f(c, args) }
	}
	c.PersistentPreRun, c.PersistentPreRunE = run(c.PersistentPreRun), runE(c.PersistentPreRunE)
	c.PreRun, c.PreRunE = run(c.PreRun), runE(c.PreRunE)
	c.Run, c.RunE = run(c.Run), runE(c.RunE)
	for _, sub := range c.Commands() {
		markStart(sub, started)
	}
}

// flagError is the error of a flag that cobra can't parse. It names the flag only when the
// program defines it, never an unknown flag or a value.
func flagError(c *cobra.Command, err error) error {
	var (
		unknown  *pflag.NotExistError
		noValue  *pflag.ValueRequiredError
		badValue *pflag.InvalidValueError
	)
	reason := "a flag has the wrong form"
	switch {
	case errors.As(err, &unknown):
		reason = "unknown flag"
	case errors.As(err, &noValue) && noValue.GetFlag() != nil:
		reason = "the flag --" + noValue.GetFlag().Name + " needs a value"
	case errors.As(err, &badValue) && badValue.GetFlag() != nil:
		reason = "the value of the flag --" + badValue.GetFlag().Name + " has the wrong form"
	}
	return UsageError(c, reason)
}

// argsError turns an error of cobra's check of a command line into a usage error. Cobra
// writes the words it refuses into some of its messages, so only the messages that hold
// no value of the command line pass, and every other message becomes a fixed text.
func argsError(c *cobra.Command, err error) error {
	if c == nil {
		return &usageError{reason: "the command line is not valid", path: "--help"}
	}
	msg := err.Error()
	reason := "the command line is not valid"
	switch {
	case strings.HasPrefix(msg, "unknown command"):
		reason = "unknown command"
	case strings.HasPrefix(msg, "invalid argument"):
		reason = "an argument is not one of the accepted values"
	case strings.HasPrefix(msg, "accepts "), strings.HasPrefix(msg, "requires at least "):
		reason = msg // cobra's arity messages hold only counts
	case strings.HasPrefix(msg, "required flag(s) "):
		reason = msg // the names of flags that the program defines
	}
	return UsageError(c, reason)
}

// IsHelpOrCompletion reports whether c only shows help or serves shell completion: the
// requests of the completion scripts, the command completion and its shells, help, and a
// command with --help. Such a command reads and changes nothing, so the setup of a program
// (its configuration, its folder) and its reminders leave it out.
func IsHelpOrCompletion(c *cobra.Command) bool {
	if c == nil {
		return false
	}
	switch c.Name() {
	case cobra.ShellCompRequestCmd, cobra.ShellCompNoDescRequestCmd, "completion", "help":
		return true
	}
	if p := c.Parent(); p != nil && p.Name() == "completion" {
		return true
	}
	f := c.Flags().Lookup("help")
	return f != nil && f.Changed
}
