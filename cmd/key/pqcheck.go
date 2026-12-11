package key

import (
	"errors"
	"runtime"

	"github.com/MakeNowJust/heredoc"
	"github.com/nimblescape/nimble/pkg/nimble"
	"github.com/nimblescape/nimble/seal"
	"github.com/spf13/cobra"
)

// newPQCheck checks the enclave helper of the post-quantum ssh key on this Mac. The key type,
// ssh-mldsa87-p384, comes with an OpenSSH release that the supported systems don't ship yet,
// so nimble doesn't make or use such keys; this check only shows that the helper works.
func newPQCheck() *cobra.Command {
	return &cobra.Command{
		Use:    "pq-check",
		Hidden: true,
		Short:  "Check the enclave helper of the post-quantum ssh key on this Mac (two Touch IDs)",
		Long: heredoc.Doc(`
			Build the enclave helper, make a throwaway ssh-mldsa87-p384 key (ML-DSA-87 in the
			Secure Enclave, P-384 sealed for it) and sign with it. Then sign again with a second
			build of the helper: a key that still works there is not bound to the binary that
			made it. Needs macOS 26 or later and the Xcode Command Line Tools. Nothing is kept.
		`),
		Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, args []string) error {
			if runtime.GOOS != "darwin" {
				return errors.New("the enclave helper needs a Mac with macOS 26 or later")
			}
			nimble.Say("check the enclave helper of the post-quantum ssh key (" + seal.CompositeType + ")")
			if err := seal.CheckHelper(nimble.CacheDir("enclave-helper"), nimble.Step); err != nil {
				return err
			}
			nimble.Say("the enclave helper works on this Mac — nothing was kept")
			return nil
		},
	}
}
