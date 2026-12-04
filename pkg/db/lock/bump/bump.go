package bump

import (
	"io"
	"log/slog"
	"os"

	"github.com/pkg/errors"

	"github.com/MaineK00n/vuls2/pkg/db/lock"
	"github.com/MaineK00n/vuls2/pkg/db/lock/internal/util"
)

type options struct {
	from         string
	ifRepository string
	ifBranch     string
	write        bool

	stdin  io.Reader
	stdout io.Writer
}

type Option interface {
	apply(*options)
}

type fromOption string

func (o fromOption) apply(opts *options) {
	opts.from = string(o)
}

// WithFrom gives the commit the source was judged at, as lock.Expect.Commit;
// "" expects nothing.
func WithFrom(commit string) Option {
	return fromOption(commit)
}

type ifRepositoryOption string

func (o ifRepositoryOption) apply(opts *options) {
	opts.ifRepository = string(o)
}

// WithIfRepository gives the repository the source was judged in, as
// lock.Expect.Repository; "" expects nothing.
func WithIfRepository(repository string) Option {
	return ifRepositoryOption(repository)
}

type ifBranchOption string

func (o ifBranchOption) apply(opts *options) {
	opts.ifBranch = string(o)
}

// WithIfBranch gives the branch the source was judged on, as
// lock.Expect.Branch; "" expects nothing.
func WithIfBranch(branch string) Option {
	return ifBranchOption(branch)
}

type writeOption bool

func (o writeOption) apply(opts *options) {
	opts.write = bool(o)
}

// WithWrite has Bump write the lock over the lock file instead of printing it.
func WithWrite(write bool) Option {
	return writeOption(write)
}

type stdinOption struct{ r io.Reader }

func (o stdinOption) apply(opts *options) {
	opts.stdin = o.r
}

// WithStdin overrides the io.Reader that a lock path of "-" reads. Defaults to
// os.Stdin.
func WithStdin(r io.Reader) Option {
	return stdinOption{r: r}
}

type stdoutOption struct{ w io.Writer }

func (o stdoutOption) apply(opts *options) {
	opts.stdout = o.w
}

// WithStdout overrides the io.Writer that the lock is printed to. Defaults to
// os.Stdout.
func WithStdout(w io.Writer) Option {
	return stdoutOption{w: w}
}

// Bump moves the commit of the dotgit source name in the lock at lockPath
// ("-" reads stdin), as Lock.Bump does with the source as it was judged
// (WithFrom, WithIfRepository and WithIfBranch). It prints the lock, or with
// WithWrite writes it over the lock file, which is then left as it is if the
// source was. What it did is logged once the lock is out: a held source left
// at another commit than commit with a warning.
func Bump(lockPath, name, commit string, opts ...Option) error {
	options := &options{
		from:         "",
		ifRepository: "",
		ifBranch:     "",
		write:        false,
		stdin:        os.Stdin,
		stdout:       os.Stdout,
	}
	for _, o := range opts {
		o.apply(options)
	}

	if options.write && lockPath == "-" {
		return errors.New("no lock file to write: the lock is read from stdin")
	}

	l, err := util.Read(lockPath, options.stdin)
	if err != nil {
		return err
	}
	l, c, err := l.Bump(name, commit, lock.Expect{Commit: options.from, Repository: options.ifRepository, Branch: options.ifBranch})
	if err != nil {
		return err
	}
	if err := util.OutputChange(lockPath, l, c, options.write, options.stdout); err != nil {
		return err
	}

	switch {
	case c.Written():
		slog.Info("Bumped", slog.String("name", name), slog.String("from", c.Before.Commit), slog.String("to", c.After.Commit))
	case c.Before.Hold && c.Before.Commit != commit:
		slog.Warn("Held, left as it is", slog.String("name", name), slog.String("commit", c.Before.Commit))
	default:
		slog.Info("Unchanged", slog.String("name", name), slog.String("commit", c.Before.Commit))
	}
	return nil
}
