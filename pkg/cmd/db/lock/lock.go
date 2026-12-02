package lock

import (
	"log/slog"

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
			l, err := read(cmd, args[0])
			if err != nil {
				return errors.Wrap(err, "db lock show")
			}
			if len(args) > 1 {
				l, err = l.Select(args[1:]...)
				if err != nil {
					return errors.Wrap(err, "db lock show")
				}
			}
			if err := l.Encode(cmd.OutOrStdout()); err != nil {
				return errors.Wrap(err, "db lock show")
			}
			return nil
		},
	}

	return cmd
}

// expectFlags are the flags that take a source as it was judged.
type expectFlags struct {
	from         string
	ifRepository string
	ifBranch     string
}

func (f *expectFlags) add(cmd *cobra.Command) {
	cmd.Flags().StringVarP(&f.from, "from", "", "", "the commit (40 hex) the source was judged at: a move from another commit is refused")
	cmd.Flags().StringVarP(&f.ifRepository, "if-repository", "", "", "the repository the source was judged in: a source in another is refused")
	cmd.Flags().StringVarP(&f.ifBranch, "if-branch", "", "", "the branch the source was judged on: a source on another is refused")
}

// expect returns the source as the flags of cmd take it. A flag given empty
// is refused: an empty variable is more likely than a wish to expect
// nothing, which leaving the flag out says.
func (f expectFlags) expect(cmd *cobra.Command) (db.Expect, error) {
	for _, flag := range []struct{ name, value string }{
		{name: "from", value: f.from},
		{name: "if-repository", value: f.ifRepository},
		{name: "if-branch", value: f.ifBranch},
	} {
		if cmd.Flags().Changed(flag.name) && flag.value == "" {
			return db.Expect{}, errors.Errorf("--%s is empty: leave it out to expect nothing", flag.name)
		}
	}
	return db.Expect{Commit: f.from, Repository: f.ifRepository, Branch: f.ifBranch}, nil
}

func newSetCmd() *cobra.Command {
	options := struct {
		expect expectFlags
		hold   bool
		write  bool
	}{}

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
			if options.write && args[0] == "-" {
				return errors.New("db lock set: -w writes over the lock file, and stdin is none")
			}
			hold := db.HoldKeep
			if cmd.Flags().Changed("hold") {
				hold = db.HoldRelease
				if options.hold {
					hold = db.HoldSet
				}
			}

			expect, err := options.expect.expect(cmd)
			if err != nil {
				return errors.Wrap(err, "db lock set")
			}

			l, err := read(cmd, args[0])
			if err != nil {
				return errors.Wrap(err, "db lock set")
			}
			l, c, err := l.Set(args[1], args[2], hold, expect)
			if err != nil {
				return errors.Wrap(err, "db lock set")
			}
			if err := output(cmd, args[0], options.write, l, c); err != nil {
				return errors.Wrap(err, "db lock set")
			}
			if c.Written() {
				slog.Info("Set", slog.String("name", args[1]), slog.String("from", c.Before.Commit), slog.String("to", c.After.Commit), slog.Bool("hold", c.After.Hold))
			} else {
				slog.Info("Unchanged", slog.String("name", args[1]), slog.String("commit", c.Before.Commit), slog.Bool("hold", c.Before.Hold))
			}
			return nil
		},
	}

	options.expect.add(cmd)
	cmd.Flags().BoolVarP(&options.hold, "hold", "", false, "hold the source at <commit> (--hold=false releases it); without it, the hold stays as it is")
	cmd.Flags().BoolVarP(&options.write, "write", "w", false, "write the lock over the lock file instead of printing it")

	return cmd
}

func newBumpCmd() *cobra.Command {
	options := struct {
		expect expectFlags
		write  bool
	}{}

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
			if options.write && args[0] == "-" {
				return errors.New("db lock bump: -w writes over the lock file, and stdin is none")
			}

			expect, err := options.expect.expect(cmd)
			if err != nil {
				return errors.Wrap(err, "db lock bump")
			}

			l, err := read(cmd, args[0])
			if err != nil {
				return errors.Wrap(err, "db lock bump")
			}
			l, c, err := l.Bump(args[1], args[2], expect)
			if err != nil {
				return errors.Wrap(err, "db lock bump")
			}
			if err := output(cmd, args[0], options.write, l, c); err != nil {
				return errors.Wrap(err, "db lock bump")
			}
			switch {
			case c.Written():
				slog.Info("Bumped", slog.String("name", args[1]), slog.String("from", c.Before.Commit), slog.String("to", c.After.Commit))
			case c.Before.Hold && c.Before.Commit != args[2]:
				slog.Warn("Held, left as it is", slog.String("name", args[1]), slog.String("commit", c.Before.Commit))
			default:
				slog.Info("Unchanged", slog.String("name", args[1]), slog.String("commit", c.Before.Commit))
			}
			return nil
		},
	}

	options.expect.add(cmd)
	cmd.Flags().BoolVarP(&options.write, "write", "w", false, "write the lock over the lock file instead of printing it")

	return cmd
}

func newVerifyCmd() *cobra.Command {
	options := struct {
		pinned bool
	}{}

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
			l, err := read(cmd, args[0])
			if err != nil {
				return errors.Wrap(err, "db lock verify")
			}
			if options.pinned {
				if err := l.Pinned(); err != nil {
					return errors.Wrap(err, "db lock verify")
				}
			}
			slog.Info("Verified", slog.String("lock", args[0]), slog.Int("sources", len(l.Sources)), slog.Bool("pinned", options.pinned))
			return nil
		},
	}

	cmd.Flags().BoolVarP(&options.pinned, "pinned", "", false, "also check that every source is a dotgit with a commit")

	return cmd
}

// read reads and validates the lock at path, or from the command's stdin for
// "-".
func read(cmd *cobra.Command, path string) (db.Lock, error) {
	if path == "-" {
		l, err := db.Read(cmd.InOrStdin())
		if err != nil {
			return db.Lock{}, errors.Wrap(err, "read stdin")
		}
		return l, nil
	}
	return db.ReadFile(path)
}

// output prints l, or with write writes it over the lock file at path. A
// lock whose source was left as it was is not written, so the file stays as
// it was on disk.
func output(cmd *cobra.Command, path string, write bool, l db.Lock, c db.Change) error {
	if !write {
		return l.Encode(cmd.OutOrStdout())
	}
	if !c.Written() {
		return nil
	}
	return db.WriteFile(path, l)
}
