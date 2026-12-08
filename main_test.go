package main

import (
	"testing"

	"github.com/nimblescape/nimble/pkg/nimble"
	"github.com/spf13/cobra"
)

// Every command reminds of unpublished changes, except those whose output must stay as it is.
// (cobra adds its completion commands only when it runs, so the tree is built here.)
func TestRemind(t *testing.T) {
	root := &cobra.Command{Use: "nimble"}
	cmd := func(parent *cobra.Command, name string) *cobra.Command {
		c := &cobra.Command{Use: name}
		parent.AddCommand(c)
		return c
	}
	tool, completion, token := cmd(root, "tool"), cmd(root, "completion"), cmd(root, "token")
	forPrograms := func(c *cobra.Command) *cobra.Command { c.Annotations = nimble.ForPrograms(); return c }
	for c, want := range map[*cobra.Command]bool{
		cmd(tool, "list"):                          true,
		cmd(root, "path"):                          true,
		cmd(root, "push"):                          true,
		cmd(root, "changes"):                       false, // ends with the same warning
		cmd(root, "help"):                          false,
		cmd(completion, "zsh"):                     false,
		cmd(root, cobra.ShellCompRequestCmd):       false, // the shell parses its output
		cmd(root, cobra.ShellCompNoDescRequestCmd): false,
		cmd(token, "run"):                          true,
		forPrograms(cmd(token, "git-credential")):  false, // git shows it at every pull
		forPrograms(cmd(root, "agent")):            false,
	} {
		if got := remind(c); got != want {
			t.Errorf("remind(%s) = %v, want %v", c.CommandPath(), got, want)
		}
	}
	if remind(nil) {
		t.Error("remind(nil)")
	}
}
