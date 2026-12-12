package cli

import (
	"errors"
	"fmt"
	"testing"

	"github.com/spf13/cobra"
)

// Execute turns the error of a command into the exit status: a reported problem and any
// other error are 1, a cancelled prompt is a graceful end (0).
func TestExecute(t *testing.T) {
	for _, tc := range []struct {
		err    error
		status int
	}{
		{nil, 0},
		{ErrProblems, 1},
		{ErrCancelled, 0},
		{fmt.Errorf("asking for the host: %w", ErrCancelled), 0},
		{errors.New("no such host"), 1},
	} {
		root := &cobra.Command{Use: "prog"}
		root.AddCommand(&cobra.Command{Use: "run", RunE: func(*cobra.Command, []string) error { return tc.err }})
		root.SetArgs([]string{"run"})
		ran, status := Execute(root)
		if status != tc.status || ran == nil || ran.Name() != "run" {
			t.Errorf("%v: status %d, ran %v, want %d and run", tc.err, status, ran, tc.status)
		}
		if !root.SilenceUsage || !root.SilenceErrors {
			t.Errorf("%v: cobra prints the usage or the error itself", tc.err)
		}
	}
}

// Help and shell completion read and change nothing; every other command is real work.
// (cobra adds its completion commands only when it runs, so the tree is built here.)
func TestIsHelpOrCompletion(t *testing.T) {
	root := &cobra.Command{Use: "prog"}
	cmd := func(parent *cobra.Command, name string) *cobra.Command {
		c := &cobra.Command{Use: name}
		parent.AddCommand(c)
		return c
	}
	tool, completion := cmd(root, "tool"), cmd(root, "completion")
	withHelp := cmd(tool, "add")
	withHelp.InitDefaultHelpFlag()
	if err := withHelp.Flags().Parse([]string{"--help"}); err != nil {
		t.Fatal(err)
	}
	for c, want := range map[*cobra.Command]bool{
		cmd(tool, "list"):                          false,
		cmd(root, "path"):                          false,
		cmd(root, "help"):                          true,
		completion:                                 true,
		cmd(completion, "zsh"):                     true,
		cmd(root, cobra.ShellCompRequestCmd):       true,
		cmd(root, cobra.ShellCompNoDescRequestCmd): true,
		withHelp: true,
	} {
		if got := IsHelpOrCompletion(c); got != want {
			t.Errorf("IsHelpOrCompletion(%s) = %v, want %v", c.CommandPath(), got, want)
		}
	}
	if IsHelpOrCompletion(nil) {
		t.Error("IsHelpOrCompletion(nil)")
	}
}
