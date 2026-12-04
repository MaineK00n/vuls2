package bump

import (
	"github.com/MakeNowJust/heredoc"
	"github.com/pkg/errors"
	"github.com/spf13/cobra"

	"github.com/MaineK00n/vuls2/pkg/cmd/db/lock/internal/lockflag"
	db "github.com/MaineK00n/vuls2/pkg/db/lock/bump"
)

func NewCmd() *cobra.Command {
	options := struct {
		from         lockflag.NonEmptyStringValue
		ifRepository lockflag.NonEmptyStringValue
		ifBranch     lockflag.NonEmptyStringValue
		write        bool
	}{
		from:         "",
		ifRepository: "",
		ifBranch:     "",
		write:        false,
	}

	cmd := &cobra.Command{
		Use:   "bump <lock file> <name> <commit>",
		Short: "move the commit of a dotgit source, as whatever maintains the lock",
		Long: heredoc.Doc(`
		Move the commit of the dotgit source <name> to <commit>, for whatever
		maintains the lock, such as a job that moves each source to the
		commit its extract made. The lock is printed, or written over the
		lock file with -w.

		A held source is left as it is (someone put it at its commit on
		purpose: vuls db lock set --hold), and so is a source already at
		<commit>; neither is an error. A source that follows its branch has no
		commit to move, and is refused.

		--from, --if-repository and --if-branch take the source as it was
		judged, as for vuls db lock set: a source left as it is may be at
		another commit than --from names, but not in another repository or
		on another branch.

		That <commit> comes after the commit the source is at is for the
		caller to check.
		`),
		Example: heredoc.Doc(`
		$ vuls db lock bump db-nightly.lock.json alma-errata <commit> --from <commit> --if-repository ghcr.io/vulsio/vuls-data-db:vuls-data-extracted-alma-errata --if-branch nightly -w
		`),
		Args: cobra.ExactArgs(3),
		RunE: func(cmd *cobra.Command, args []string) error {
			if err := db.Bump(args[0], args[1], args[2],
				db.WithFrom(options.from.String()), db.WithIfRepository(options.ifRepository.String()), db.WithIfBranch(options.ifBranch.String()),
				db.WithWrite(options.write),
				db.WithStdin(cmd.InOrStdin()), db.WithStdout(cmd.OutOrStdout()),
			); err != nil {
				return errors.Wrap(err, "db lock bump")
			}
			return nil
		},
	}

	cmd.Flags().VarP(&options.from, "from", "", "the commit (40 hex) the source was judged at: a move from another commit is refused")
	cmd.Flags().VarP(&options.ifRepository, "if-repository", "", "the repository the source was judged in: a source in another is refused")
	cmd.Flags().VarP(&options.ifBranch, "if-branch", "", "the branch the source was judged on: a source on another is refused")
	cmd.Flags().BoolVarP(&options.write, "write", "w", options.write, "write the lock over the lock file instead of printing it")

	return cmd
}
