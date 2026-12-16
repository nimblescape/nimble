// Command nimble-sudo-confirm confirms sudo with a key in the SSH agent that the user
// forwards from a workstation (package sudoconfirm). pam_exec starts it as root for every
// sudo. It is a program of its own, apart from nimble, so that only the code of this check
// runs as root, and so that it stays small. Every nimble release for Linux ships it next to
// nimble, and nimble harden copies it to sudoconfirm.Path.
package main

import (
	"os"

	"github.com/nimblescape/nimble/pkg/sudoconfirm"
)

func main() {
	os.Exit(sudoconfirm.Main())
}
