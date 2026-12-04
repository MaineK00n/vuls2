package add

import (
	"io"
	"log/slog"
	"os"
	"strings"

	"github.com/pkg/errors"

	"github.com/MaineK00n/vuls2/pkg/db/lock"
	"github.com/MaineK00n/vuls2/pkg/db/lock/internal/util"
)

type options struct {
	sourceType lock.SourceType
	repository string
	branch     string
	commit     string
	hold       bool
	path       string
	write      bool

	stdin  io.Reader
	stdout io.Writer
}

type Option interface {
	apply(*options)
}

type sourceTypeOption lock.SourceType

func (o sourceTypeOption) apply(opts *options) {
	opts.sourceType = lock.SourceType(o)
}

// WithSourceType gives the type of the source: lock.SourceTypeDotgit, the
// default, or lock.SourceTypeDir.
func WithSourceType(sourceType lock.SourceType) Option {
	return sourceTypeOption(sourceType)
}

type repositoryOption string

func (o repositoryOption) apply(opts *options) {
	opts.repository = string(o)
}

// WithRepository gives the repository of a dotgit source, as
// lock.Dotgit.Repository.
func WithRepository(repository string) Option {
	return repositoryOption(repository)
}

type branchOption string

func (o branchOption) apply(opts *options) {
	opts.branch = string(o)
}

// WithBranch gives the branch of a dotgit source, as lock.Dotgit.Branch.
func WithBranch(branch string) Option {
	return branchOption(branch)
}

type commitOption string

func (o commitOption) apply(opts *options) {
	opts.commit = string(o)
}

// WithCommit gives the commit of a dotgit source, as lock.Dotgit.Commit; ""
// has the source follow its branch.
func WithCommit(commit string) Option {
	return commitOption(commit)
}

type holdOption bool

func (o holdOption) apply(opts *options) {
	opts.hold = bool(o)
}

// WithHold holds a dotgit source at its commit, as lock.Dotgit.Hold.
func WithHold(hold bool) Option {
	return holdOption(hold)
}

type pathOption string

func (o pathOption) apply(opts *options) {
	opts.path = string(o)
}

// WithPath gives the directory of a dir source, as lock.Dir.Path.
func WithPath(path string) Option {
	return pathOption(path)
}

type writeOption bool

func (o writeOption) apply(opts *options) {
	opts.write = bool(o)
}

// WithWrite has Add write the lock over the lock file instead of printing it.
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

// Add adds the source name to the lock at lockPath ("-" reads stdin), as
// Lock.Add does: in name order. The source is of the type WithSourceType
// gives, and comes from what the options of that type give: WithRepository,
// WithBranch, WithCommit and WithHold for a dotgit, WithPath for a dir. A type
// that is neither, and an option of the other type, are refused before the
// lock is read. Add prints the lock, or with WithWrite writes it over the
// lock file. What it added is logged once the lock is out.
func Add(lockPath, name string, opts ...Option) error {
	options := &options{
		sourceType: lock.SourceTypeDotgit,
		repository: "",
		branch:     "",
		commit:     "",
		hold:       false,
		path:       "",
		write:      false,
		stdin:      os.Stdin,
		stdout:     os.Stdout,
	}
	for _, o := range opts {
		o.apply(options)
	}

	if options.write && lockPath == "-" {
		return errors.New("no lock file to write: the lock is read from stdin")
	}
	s, err := options.source(name)
	if err != nil {
		return err
	}

	l, err := util.Read(lockPath, options.stdin)
	if err != nil {
		return err
	}
	l, err = l.Add(s)
	if err != nil {
		return err
	}
	if err := util.Output(lockPath, l, options.write, options.stdout); err != nil {
		return err
	}

	slog.Info("Added", util.SourceAttrs(s)...)
	return nil
}

// source returns the source name, of the type the options give, from what the
// options of that type give. A type that is neither, and an option of the
// other type, are refused.
func (o options) source(name string) (lock.Source, error) {
	switch o.sourceType {
	case lock.SourceTypeDotgit:
		if o.path != "" {
			return lock.Source{}, errors.Errorf("a %s source has no path", o.sourceType)
		}
		return lock.Source{Name: name, Type: o.sourceType, Dotgit: &lock.Dotgit{Repository: o.repository, Branch: o.branch, Commit: o.commit, Hold: o.hold}}, nil
	case lock.SourceTypeDir:
		var given []string
		if o.repository != "" {
			given = append(given, "repository")
		}
		if o.branch != "" {
			given = append(given, "branch")
		}
		if o.commit != "" {
			given = append(given, "commit")
		}
		if o.hold {
			given = append(given, "hold")
		}
		if len(given) > 0 {
			return lock.Source{}, errors.Errorf("a %s source has no %s", o.sourceType, strings.Join(given, ", "))
		}
		return lock.Source{Name: name, Type: o.sourceType, Dir: &lock.Dir{Path: o.path}}, nil
	default:
		return lock.Source{}, errors.Errorf("unexpected type. expected: %q, actual: %q", []lock.SourceType{lock.SourceTypeDotgit, lock.SourceTypeDir}, o.sourceType)
	}
}
