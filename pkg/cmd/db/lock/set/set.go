package set

import (
	"github.com/MakeNowJust/heredoc"
	"github.com/pkg/errors"
	"github.com/spf13/cobra"

	"github.com/MaineK00n/vuls2/pkg/cmd/db/lock/internal/lockflag"
	"github.com/MaineK00n/vuls2/pkg/db/lock"
	db "github.com/MaineK00n/vuls2/pkg/db/lock/set"
)

func NewCmd() *cobra.Command {
	options := struct {
		from         lockflag.NonEmptyStringValue
		ifRepository lockflag.NonEmptyStringValue
		ifBranch     lockflag.NonEmptyStringValue
		hold         lockflag.HoldValue
		write        bool
	}{
		from:         "",
		ifRepository: "",
		ifBranch:     "",
		hold:         lockflag.HoldValue(lock.HoldKeep),
		write:        false,
	}

	cmd := &cobra.Command{
		Use:   "set <lock file> <name> <commit>",
		Short: "set the commit of a dotgit source, as someone who judged it",
		Long: heredoc.Doc(`
		Set the commit of the dotgit source <name>, for someone who has judged
		the commit: it may come before the commit the source is at, and a
		source that follows its branch is pinned to it. The lock is printed,
		or written over the lock file with -w.

		--from, --if-repository and --if-branch take the source as it was
		judged, and refuse it once it has changed: a source in another
		repository or on another branch is refused, written or not, and a
		source to be changed (moved, held or released) has to be at the
		commit --from names. A source already as asked is left as it is
		whatever --from says, so that a run that went through can be run
		again. A flag given empty is refused: leave it out to expect nothing.

		--hold holds the source at <commit>: whatever maintains the lock
		leaves a held source alone (vuls db lock bump does). --hold=false
		releases it. Without either, the hold stays as it is, and a held
		source is not moved: moving one takes saying whether it stays held.
		`),
		Example: heredoc.Doc(`
		$ vuls db lock set db-nightly.lock.json alma-errata <commit> --from <commit> -w
		$ vuls db lock set db-nightly.lock.json alma-errata <older commit> --from <commit> --hold -w
		`),
		Args: cobra.ExactArgs(3),
		RunE: func(cmd *cobra.Command, args []string) error {
			if err := db.Set(args[0], args[1], args[2],
				db.WithFrom(options.from.String()), db.WithIfRepository(options.ifRepository.String()), db.WithIfBranch(options.ifBranch.String()),
				db.WithHold(options.hold.Hold()), db.WithWrite(options.write),
				db.WithStdin(cmd.InOrStdin()), db.WithStdout(cmd.OutOrStdout()),
			); err != nil {
				return errors.Wrap(err, "db lock set")
			}
			return nil
		},
	}

	cmd.Flags().VarP(&options.from, "from", "", "the commit (40 hex) the source was judged at: a move from another commit is refused")
	cmd.Flags().VarP(&options.ifRepository, "if-repository", "", "the repository the source was judged in: a source in another is refused")
	cmd.Flags().VarP(&options.ifBranch, "if-branch", "", "the branch the source was judged on: a source on another is refused")
	cmd.Flags().VarP(&options.hold, "hold", "", "hold the source at <commit> (--hold=false releases it); without it, the hold stays as it is")
	cmd.Flags().BoolVarP(&options.write, "write", "w", options.write, "write the lock over the lock file instead of printing it")

	return cmd
}
