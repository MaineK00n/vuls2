package lock

import (
	"github.com/MakeNowJust/heredoc"
	"github.com/pkg/errors"
	"github.com/spf13/cobra"

	db "github.com/MaineK00n/vuls2/pkg/db/lock"
)

func NewCmd() *cobra.Command {
	cmd := &cobra.Command{
		Use:   "lock",
		Short: "read and change a lock file of vuls db build",
		Long: heredoc.Doc(`
		Read and change a lock file, the recipe vuls db build builds a db from
		(see vuls db build --help for the format). Every command reads the
		lock ("-" reads stdin) and checks its format as vuls db build does
		when it reads one. A command that prints or writes a lock does so in
		one form: two-space indented, one member per line, so that changing
		one source changes only its own lines.

		Nothing here looks at a registry, a dotgit or a dir: whether a commit
		is on its source's branch, and whether a dir holds a data source, are
		checked by vuls db build.
		`),
	}

	cmd.AddCommand(
		newShowCmd(), newSetCmd(), newBumpCmd(), newVerifyCmd(),
	)

	return cmd
}

func newShowCmd() *cobra.Command {
	cmd := &cobra.Command{
		Use:   "show <lock file> [<name>...]",
		Short: "print a lock, or the lock of some of its sources",
		Long: heredoc.Doc(`
		Print the lock. With names, print a lock of those sources only, in
		the order of the lock: a lock for vuls db build to build them alone.
		Read from stdin (vuls db build -), the lock has no directory of its
		own, so a relative path of a dir is then taken from the current
		directory.
		`),
		Example: heredoc.Doc(`
		$ vuls db lock show db-nightly.lock.json
		$ vuls db lock show db-nightly.lock.json alma-errata | vuls db build - --dbpath ./alma-errata.db
		`),
		Args: cobra.MinimumNArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			if err := db.Show(args[0], args[1:], db.WithStdin(cmd.InOrStdin()), db.WithStdout(cmd.OutOrStdout())); err != nil {
				return errors.Wrap(err, "db lock show")
			}
			return nil
		},
	}

	return cmd
}

func newSetCmd() *cobra.Command {
	options := struct {
		from         nonEmptyStringValue
		ifRepository nonEmptyStringValue
		ifBranch     nonEmptyStringValue
		hold         holdValue
		write        bool
	}{
		from:         "",
		ifRepository: "",
		ifBranch:     "",
		hold:         holdValue(db.HoldKeep),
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

func newBumpCmd() *cobra.Command {
	options := struct {
		from         nonEmptyStringValue
		ifRepository nonEmptyStringValue
		ifBranch     nonEmptyStringValue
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

func newVerifyCmd() *cobra.Command {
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
