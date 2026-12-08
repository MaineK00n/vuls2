package add

import (
	"github.com/MakeNowJust/heredoc"
	"github.com/pkg/errors"
	"github.com/spf13/cobra"

	"github.com/MaineK00n/vuls2/pkg/cmd/db/lock/internal/lockflag"
	"github.com/MaineK00n/vuls2/pkg/db/lock"
	db "github.com/MaineK00n/vuls2/pkg/db/lock/add"
)

func NewCmd() *cobra.Command {
	options := struct {
		sourceType string
		repository string
		branch     string
		commit     lockflag.CommitValue
		hold       bool
		path       string
		write      bool
	}{
		sourceType: string(lock.SourceTypeDotgit),
		repository: "",
		branch:     "",
		commit:     "",
		hold:       false,
		path:       "",
		write:      false,
	}

	cmd := &cobra.Command{
		Use:   "add <lock file> <name>",
		Short: "add a source to a lock, in name order",
		Long: heredoc.Doc(`
		Add the source <name> to the lock, before the first source whose name
		sorts after it, so that a lock in name order stays in name order.
		Where it goes matters: vuls db build adds the sources in the order of
		the lock, and a vulnerability lists its sources last added first. The
		lock is printed, or written over the lock file with -w.

		A dotgit source (--type dotgit, the default) is pulled from
		--repository, an OCI reference with a tag, and checked out at
		--commit, which has to be on --branch; without --commit, it follows
		its branch. --hold holds it at --commit: whatever maintains the lock
		leaves a held source alone (vuls db lock bump does). A dir source
		(--type dir) is the directory --path. A relative path is taken from
		the directory the lock file is in (from the current directory for
		"-"), as vuls db build takes it.

		Another type, or a flag of the other type, is refused, and so is
		--commit given empty: leave it out to follow the branch. A source is
		refused if the lock has its name already, or for a dotgit, its
		repository.
		`),
		Example: heredoc.Doc(`
		$ vuls db lock add db-nightly.lock.json alma-errata --repository ghcr.io/vulsio/vuls-data-db:vuls-data-extracted-alma-errata --branch nightly --commit <commit> -w
		$ vuls db lock add db.lock.json local --type dir --path ./extracted/local -w
		`),
		Args: cobra.ExactArgs(2),
		RunE: func(cmd *cobra.Command, args []string) error {
			if err := db.Add(args[0], args[1],
				db.WithSourceType(lock.SourceType(options.sourceType)),
				db.WithRepository(options.repository), db.WithBranch(options.branch), db.WithCommit(options.commit.String()), db.WithHold(options.hold),
				db.WithPath(options.path),
				db.WithWrite(options.write),
				db.WithStdin(cmd.InOrStdin()), db.WithStdout(cmd.OutOrStdout()),
			); err != nil {
				return errors.Wrap(err, "db lock add")
			}
			return nil
		},
	}

	cmd.Flags().StringVarP(&options.sourceType, "type", "", options.sourceType, "the type of the source: dotgit or dir")
	cmd.Flags().StringVarP(&options.repository, "repository", "", options.repository, "dotgit: the OCI reference, with a tag, the dotgit is pulled from")
	cmd.Flags().StringVarP(&options.branch, "branch", "", options.branch, "dotgit: the branch the commit has to be on, or the source follows without --commit")
	cmd.Flags().VarP(&options.commit, "commit", "", "dotgit: the commit (40 hex) the dotgit is checked out at; without it, the source follows its branch")
	cmd.Flags().BoolVarP(&options.hold, "hold", "", options.hold, "dotgit: hold the source at --commit")
	cmd.Flags().StringVarP(&options.path, "path", "", options.path, "dir: the directory, a relative path taken from the directory the lock file is in (the current directory for \"-\")")
	cmd.Flags().BoolVarP(&options.write, "write", "w", options.write, "write the lock over the lock file instead of printing it")
	// A flag given empty or false has no value to tell that it was given:
	// refuse it with a flag of the other type on its presence.
	for _, f := range []string{"repository", "branch", "commit", "hold"} {
		cmd.MarkFlagsMutuallyExclusive("path", f)
	}

	return cmd
}
