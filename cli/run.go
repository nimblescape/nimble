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

	"github.com/spf13/cobra"
)

// Execute runs root with the arguments of the program. It returns the command that ran and
// the exit status: 0, or 1 after an error. It prints the error on stderr, unless the
// command has already reported its problems (ErrProblems). A cancelled prompt
// (ErrCancelled) ends the program gracefully, with status 0. Cobra prints neither the error
// nor the usage itself.
func Execute(root *cobra.Command) (*cobra.Command, int) {
	root.SilenceUsage, root.SilenceErrors = true, true
	ran, err := root.ExecuteC()
	switch {
	case err == nil:
		return ran, 0
	case errors.Is(err, ErrProblems):
		return ran, 1
	case errors.Is(err, ErrCancelled): // the prompt has ended its line with "(cancelled)"
		return ran, 0
	default:
		fmt.Fprintln(os.Stderr, Red("error:"), err)
		return ran, 1
	}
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
