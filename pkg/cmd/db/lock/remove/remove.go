package remove

import (
	"github.com/MakeNowJust/heredoc"
	"github.com/pkg/errors"
	"github.com/spf13/cobra"

	db "github.com/MaineK00n/vuls2/pkg/db/lock/remove"
)

func NewCmd() *cobra.Command {
	options := struct {
		write bool
	}{
		write: false,
	}

	cmd := &cobra.Command{
		Use:   "remove <lock file> <name>",
		Short: "remove a source from a lock",
		Long: heredoc.Doc(`
		Remove the source <name> from the lock. The lock is printed, or
		written over the lock file with -w. The only source of a lock is not
		removed: a lock has at least one.
		`),
		Example: heredoc.Doc(`
		$ vuls db lock remove db-nightly.lock.json alma-errata -w
		`),
		Args: cobra.ExactArgs(2),
		RunE: func(cmd *cobra.Command, args []string) error {
			if err := db.Remove(args[0], args[1],
				db.WithWrite(options.write),
				db.WithStdin(cmd.InOrStdin()), db.WithStdout(cmd.OutOrStdout()),
			); err != nil {
				return errors.Wrap(err, "db lock remove")
			}
			return nil
		},
	}

	cmd.Flags().BoolVarP(&options.write, "write", "w", options.write, "write the lock over the lock file instead of printing it")

	return cmd
}
