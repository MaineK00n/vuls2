package build

import (
	"path/filepath"

	"github.com/MakeNowJust/heredoc"
	"github.com/pkg/errors"
	"github.com/spf13/cobra"

	utilflag "github.com/MaineK00n/vuls2/pkg/cmd/util/flag"
	db "github.com/MaineK00n/vuls2/pkg/db/build"
	utilos "github.com/MaineK00n/vuls2/pkg/util/os"
)

func NewCmd() *cobra.Command {
	options := struct {
		dbtype utilflag.DBType
		dbpath string
		dir    string
		debug  bool
	}{
		dbtype: utilflag.DBTypeBoltDB,
		dbpath: filepath.Join(utilos.UserCacheDir(), "vuls.db"),
		dir:    utilos.UserCacheDir(),
		debug:  false,
	}

	cmd := &cobra.Command{
		Use:   "build <lock file>",
		Short: "build vuls db from a lock file",
		Long: heredoc.Doc(`
		Build a vuls db from a lock file ("-" reads stdin): every data source
		of the db, each with a type that names where its data comes from.

		  {"sources": [
		     {"name": "alma-errata",
		      "type": "dotgit",
		      "dotgit": {
		        "repository": "ghcr.io/vulsio/vuls-data-db:vuls-data-extracted-alma-errata",
		        "branch": "nightly",
		        "commit": "<40 hex>"}},
		     {"name": "ubuntu-cve-tracker",
		      "type": "dotgit",
		      "dotgit": {
		        "repository": "ghcr.io/vulsio/vuls-data-db:vuls-data-extracted-ubuntu-cve-tracker",
		        "branch": "main",
		        "commit": "<40 hex>"}},
		     {"name": "new-source",
		      "type": "dir",
		      "dir": {"path": "./extracted/new-source"}}
		   ]}

		The build reads only the object the type names. The types are
		"dotgit" and "dir".

		A "dotgit" is the extracted dotgit in "dotgit", pinned to one commit
		of its branch or following the branch. Each source names its own
		branch, so one db can take a source from main and the others from
		nightly. A dotgit without "commit" follows its branch: it is built at
		the head of the branch in the dotgit pulled, so the same lock can
		build different data at different times. The commit it was built at
		is logged and recorded in the db, as a pinned one is.

		A dotgit with a commit may also carry "hold": true. It tells whatever
		maintains the lock not to move that commit; the build does not read
		it.

		A "dir" is a local directory laid out as the tree of an extracted
		repository (datasource.json at its root), such as a data source being
		considered that has no extracted repository yet. A relative path is
		taken from the directory the lock file is in, a symlink to it
		followed (from the current directory for "-"). The directory is added
		as it is, git work tree or not, and is neither changed nor removed.
		Nothing pins what it holds, so a lock with a dir does not by itself
		build the same db again.

		Sources are built one at a time, in lock order: each dotgit is pulled
		from its repository with the tree of its commit written out (the
		commit must belong to its branch), stamped into datasource.json,
		added, and removed before the next one, so one dotgit and one tree
		are on disk at a time. Every dir is checked (the directory and its
		datasource.json) before anything is pulled. The db is written to a
		scratch file and renamed to --dbpath only after every source has been
		added and verified, so a build that fails with an error leaves
		nothing behind (one killed by a signal may leave its work directory
		and scratch file). --dbpath must not exist already.
		`),
		Example: heredoc.Doc(`
		$ vuls db build db-nightly.lock.json --dbpath ./vuls.db
		$ jq '.sources |= map(select(.name == "alma-errata"))' db-nightly.lock.json | vuls db build - --dbpath ./mini.db
		`),
		Args: cobra.ExactArgs(1),
		RunE: func(_ *cobra.Command, args []string) error {
			if err := db.Build(args[0],
				db.WithDBType(options.dbtype.String()), db.WithDBPath(options.dbpath),
				db.WithDir(options.dir), db.WithDebug(options.debug),
			); err != nil {
				return errors.Wrap(err, "db build")
			}
			return nil
		},
	}

	cmd.Flags().VarP(&options.dbtype, "dbtype", "", "vuls db type (default: boltdb, accepts: [boltdb])")
	_ = cmd.RegisterFlagCompletionFunc("dbtype", utilflag.DBTypeCompletion)
	cmd.Flags().StringVarP(&options.dbpath, "dbpath", "", options.dbpath, "vuls db path")
	cmd.Flags().StringVarP(&options.dir, "dir", "", options.dir, "directory under which this build's work directory is created and removed afterwards (the pulled dotgits and restored trees go there, so avoid a tmpfs)")
	cmd.Flags().BoolVarP(&options.debug, "debug", "d", options.debug, "debug mode")

	return cmd
}
