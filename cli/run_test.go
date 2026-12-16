package cli

import (
	"errors"
	"fmt"
	"io"
	"os"
	"strings"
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

// A command line that is not valid ends with the usage status before any hook runs, and its
// error names no value of the command line (A-STACK-021 of nimbleAAA).
func TestExecuteUsage(t *testing.T) {
	for _, tc := range []struct {
		args   []string
		status int
		reason string
	}{
		{[]string{"nosuch-secret"}, StatusUsage, "unknown command"},
		{[]string{"run", "--nosuch-secret"}, StatusUsage, "unknown flag"},
		{[]string{"run", "--count", "many-secret"}, StatusUsage, "the value of the flag --count has the wrong form"},
		{[]string{"run", "--count"}, StatusUsage, "the flag --count needs a value"},
		{[]string{"run", "a-secret", "b-secret"}, StatusUsage, "accepts at most 1 arg(s), received 2"},
		{[]string{"pick", "c-secret"}, StatusUsage, "an argument is not one of the accepted values"},
		{[]string{"run", "bad-secret"}, StatusUsage, "the host is not valid"},
		{[]string{"run", "fail"}, 1, ""},
		{[]string{"run"}, 0, ""},
	} {
		hooks := 0
		root := &cobra.Command{Use: "prog", PersistentPreRun: func(*cobra.Command, []string) { hooks++ }}
		var count int
		run := &cobra.Command{Use: "run [host]", Args: cobra.MaximumNArgs(1), RunE: func(c *cobra.Command, args []string) error {
			switch {
			case len(args) == 1 && args[0] == "bad-secret":
				return UsageError(c, "the host is not valid")
			case len(args) == 1 && args[0] == "fail":
				return errors.New("the run failed")
			}
			return nil
		}}
		run.Flags().IntVar(&count, "count", 1, "how often")
		pick := &cobra.Command{Use: "pick", ValidArgs: []string{"a", "b"}, Args: cobra.OnlyValidArgs, Run: func(*cobra.Command, []string) {}}
		root.AddCommand(run, pick)
		root.SetArgs(tc.args)
		stderr := captureStderr(t, func() {
			ran, status := Execute(root)
			if status != tc.status {
				t.Errorf("%v: status %d, want %d", tc.args, status, tc.status)
			}
			if status == StatusUsage && ran != nil {
				t.Errorf("%v: a command ran: %s", tc.args, ran.Name())
			}
		})
		if tc.status != StatusUsage {
			continue
		}
		if strings.Contains(stderr, "secret") || !strings.Contains(stderr, "invalid arguments: "+tc.reason) {
			t.Errorf("%v: stderr %q", tc.args, stderr)
		}
		if strings.Count(stderr, "\n") != 1 {
			t.Errorf("%v: %d lines, want one: %q", tc.args, strings.Count(stderr, "\n"), stderr)
		}
		if hooks != 0 && tc.reason != "the host is not valid" {
			t.Errorf("%v: a hook ran before the check", tc.args)
		}
	}
}

// captureStderr returns what f writes to os.Stderr.
func captureStderr(t *testing.T, f func()) string {
	t.Helper()
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	old := os.Stderr
	os.Stderr = w
	f()
	os.Stderr = old
	w.Close()
	b, err := io.ReadAll(r)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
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
