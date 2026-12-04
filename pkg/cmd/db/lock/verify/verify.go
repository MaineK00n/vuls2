package verify

import (
	"github.com/MakeNowJust/heredoc"
	"github.com/pkg/errors"
	"github.com/spf13/cobra"

	db "github.com/MaineK00n/vuls2/pkg/db/lock/verify"
)

func NewCmd() *cobra.Command {
	options := struct {
		pinned bool
	}{
		pinned: false,
	}

	cmd := &cobra.Command{
		Use:   "verify <lock file>",
		Short: "check a lock",
		Long: heredoc.Doc(`
		Check the format of the lock as vuls db build does when it reads one:
		its members, and each source's name, type and the object its type
		names. Whether each commit is on its branch and each dir holds a data
		source is left to vuls db build.

		With --pinned, also check that every source is a dotgit with a
		commit: a lock that builds the same db again for as long as each
		commit stays on its branch. A dir, which holds whatever is on disk at
		the build, and a dotgit that follows its branch fail it.
		`),
		Example: heredoc.Doc(`
		$ vuls db lock verify --pinned db-nightly.lock.json
		`),
		Args: cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			if err := db.Verify(args[0], db.WithPinned(options.pinned), db.WithStdin(cmd.InOrStdin())); err != nil {
				return errors.Wrap(err, "db lock verify")
			}
			return nil
		},
	}

	cmd.Flags().BoolVarP(&options.pinned, "pinned", "", options.pinned, "also check that every source is a dotgit with a commit")

	return cmd
}
