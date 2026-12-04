package lock

import (
	"github.com/MakeNowJust/heredoc"
	"github.com/spf13/cobra"

	addCmd "github.com/MaineK00n/vuls2/pkg/cmd/db/lock/add"
	bumpCmd "github.com/MaineK00n/vuls2/pkg/cmd/db/lock/bump"
	removeCmd "github.com/MaineK00n/vuls2/pkg/cmd/db/lock/remove"
	setCmd "github.com/MaineK00n/vuls2/pkg/cmd/db/lock/set"
	showCmd "github.com/MaineK00n/vuls2/pkg/cmd/db/lock/show"
	verifyCmd "github.com/MaineK00n/vuls2/pkg/cmd/db/lock/verify"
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
		showCmd.NewCmd(), addCmd.NewCmd(), removeCmd.NewCmd(), setCmd.NewCmd(), bumpCmd.NewCmd(), verifyCmd.NewCmd(),
	)

	return cmd
}
