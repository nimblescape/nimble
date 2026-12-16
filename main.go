// Command nimble sets up a developer workstation (macOS or Debian) and the Debian hosts it
// reaches over SSH from one config repo (~/.nimble), and keeps them identical: shell,
// linked config, pinned languages and tools, SSH keys, host hardening and services.
//
// docs/how-it-works.md describes what each part does.
package main

import (
	"os"
	"path/filepath"

	"github.com/nimblescape/nimble/cli"
	"github.com/nimblescape/nimble/cmd/push"
	"github.com/nimblescape/nimble/cmd/root"
	"github.com/nimblescape/nimble/pkg/hosts"
	"github.com/nimblescape/nimble/pkg/nimble"
	"github.com/nimblescape/nimble/pkg/sudoconfirm"
	"github.com/nimblescape/nimble/seal"
	"github.com/spf13/cobra"
)

// version is set at build time (-ldflags "-X main.version=…").
var version = "dev"

func main() {
	if filepath.Base(os.Args[0]) == sudoconfirm.Name { // pam_exec, for sudo: nothing else runs
		os.Exit(sudoconfirm.Main())
	}
	nimble.SetupEnv()
	nimble.Version = version
	seal.HelperFolder = func() string { return nimble.CacheDir("enclave-helper") }

	ran, status := cli.Execute(root.NewRootCmd(version))
	hosts.Cleanup()
	if remind(ran) && !nimble.IsChild() {
		push.WarnUnpublished() // last, on stderr: $(nimble path) stays clean
	}
	os.Exit(status)
}

// remind reports whether to warn about unpublished changes after a command: after every
// one, except shell completion (the shell parses its output), help, nimble changes (it ends
// with the same warning), and the commands that programs run (git's credential helper, the
// agent and its children).
func remind(c *cobra.Command) bool {
	return c != nil && !nimble.IsForPrograms(c.Annotations) && !cli.IsHelpOrCompletion(c) && c.Name() != "changes"
}
