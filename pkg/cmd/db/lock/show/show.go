package show

import (
	"github.com/MakeNowJust/heredoc"
	"github.com/pkg/errors"
	"github.com/spf13/cobra"

	db "github.com/MaineK00n/vuls2/pkg/db/lock/show"
)

func NewCmd() *cobra.Command {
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
