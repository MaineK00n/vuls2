package lock

import (
	"io"
	"log/slog"
	"os"

	"github.com/pkg/errors"
)

type options struct {
	from         string
	ifRepository string
	ifBranch     string
	hold         Hold
	write        bool
	pinned       bool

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

// WithFrom gives the commit the source was judged at, as Expect.Commit; ""
// expects nothing.
func WithFrom(commit string) Option {
	return fromOption(commit)
}

type ifRepositoryOption string

func (o ifRepositoryOption) apply(opts *options) {
	opts.ifRepository = string(o)
}

// WithIfRepository gives the repository the source was judged in, as
// Expect.Repository; "" expects nothing.
func WithIfRepository(repository string) Option {
	return ifRepositoryOption(repository)
}

type ifBranchOption string

func (o ifBranchOption) apply(opts *options) {
	opts.ifBranch = string(o)
}

// WithIfBranch gives the branch the source was judged on, as Expect.Branch;
// "" expects nothing.
func WithIfBranch(branch string) Option {
	return ifBranchOption(branch)
}

type holdOption Hold

func (o holdOption) apply(opts *options) {
	opts.hold = Hold(o)
}

// WithHold says what Set does with the hold of the source: HoldKeep, the
// default, HoldSet or HoldRelease.
func WithHold(hold Hold) Option {
	return holdOption(hold)
}

type writeOption bool

func (o writeOption) apply(opts *options) {
	opts.write = bool(o)
}

// WithWrite has Set and Bump write the lock over the lock file instead of
// printing it.
func WithWrite(write bool) Option {
	return writeOption(write)
}

type pinnedOption bool

func (o pinnedOption) apply(opts *options) {
	opts.pinned = bool(o)
}

// WithPinned has Verify also check that every source is pinned, as
// Lock.Pinned does.
func WithPinned(pinned bool) Option {
	return pinnedOption(pinned)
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

// WithStdout overrides the io.Writer that a lock is printed to. Defaults to
// os.Stdout.
func WithStdout(w io.Writer) Option {
	return stdoutOption{w: w}
}

// Show prints the lock at lockPath ("-" reads stdin). With names, it prints a
// lock of those sources only, as Lock.Select returns it: a lock for vuls db
// build to build them alone.
func Show(lockPath string, names []string, opts ...Option) error {
	options := &options{
		from:         "",
		ifRepository: "",
		ifBranch:     "",
		hold:         HoldKeep,
		write:        false,
		pinned:       false,
		stdin:        os.Stdin,
		stdout:       os.Stdout,
	}
	for _, o := range opts {
		o.apply(options)
	}

	l, err := read(lockPath, options.stdin)
	if err != nil {
		return err
	}
	if len(names) > 0 {
		if l, err = l.Select(names...); err != nil {
			return err
		}
	}
	return printLock(l, options.stdout)
}

// Set sets the commit of the dotgit source name in the lock at lockPath ("-"
// reads stdin), as Lock.Set does with the source as it was judged (WithFrom,
// WithIfRepository and WithIfBranch) and what becomes of its hold (WithHold).
// It prints the lock, or with WithWrite writes it over the lock file, which
// is then left as it is if the source was. What it did is logged once the
// lock is out.
func Set(lockPath, name, commit string, opts ...Option) error {
	options := &options{
		from:         "",
		ifRepository: "",
		ifBranch:     "",
		hold:         HoldKeep,
		write:        false,
		pinned:       false,
		stdin:        os.Stdin,
		stdout:       os.Stdout,
	}
	for _, o := range opts {
		o.apply(options)
	}

	if options.write && lockPath == "-" {
		return errors.New("no lock file to write: the lock is read from stdin")
	}

	l, err := read(lockPath, options.stdin)
	if err != nil {
		return err
	}
	l, c, err := l.Set(name, commit, options.hold, Expect{Commit: options.from, Repository: options.ifRepository, Branch: options.ifBranch})
	if err != nil {
		return err
	}
	if err := output(lockPath, l, c, options); err != nil {
		return err
	}

	if c.Written() {
		slog.Info("Set", slog.String("name", name), slog.String("from", c.Before.Commit), slog.String("to", c.After.Commit), slog.Bool("hold", c.After.Hold))
	} else {
		slog.Info("Unchanged", slog.String("name", name), slog.String("commit", c.Before.Commit), slog.Bool("hold", c.Before.Hold))
	}
	return nil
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
		hold:         HoldKeep,
		write:        false,
		pinned:       false,
		stdin:        os.Stdin,
		stdout:       os.Stdout,
	}
	for _, o := range opts {
		o.apply(options)
	}

	if options.write && lockPath == "-" {
		return errors.New("no lock file to write: the lock is read from stdin")
	}

	l, err := read(lockPath, options.stdin)
	if err != nil {
		return err
	}
	l, c, err := l.Bump(name, commit, Expect{Commit: options.from, Repository: options.ifRepository, Branch: options.ifBranch})
	if err != nil {
		return err
	}
	if err := output(lockPath, l, c, options); err != nil {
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

// Verify checks the lock at lockPath ("-" reads stdin) as vuls db build does
// when it reads one, and with WithPinned also that every source is pinned
// (Lock.Pinned). It logs the lock it verified.
func Verify(lockPath string, opts ...Option) error {
	options := &options{
		from:         "",
		ifRepository: "",
		ifBranch:     "",
		hold:         HoldKeep,
		write:        false,
		pinned:       false,
		stdin:        os.Stdin,
		stdout:       os.Stdout,
	}
	for _, o := range opts {
		o.apply(options)
	}

	l, err := read(lockPath, options.stdin)
	if err != nil {
		return err
	}
	if options.pinned {
		if err := l.Pinned(); err != nil {
			return err
		}
	}

	slog.Info("Verified", slog.String("lock", lockPath), slog.Int("sources", len(l.Sources)), slog.Bool("pinned", options.pinned))
	return nil
}

// read reads and validates the lock at path, or from stdin for "-".
func read(path string, stdin io.Reader) (Lock, error) {
	if path != "-" {
		return ReadFile(path)
	}
	if stdin == nil {
		return Lock{}, errors.New("invalid stdin. reader: nil")
	}
	l, err := Read(stdin)
	if err != nil {
		return Lock{}, errors.Wrap(err, "read stdin")
	}
	return l, nil
}

// printLock prints l to stdout.
func printLock(l Lock, stdout io.Writer) error {
	if stdout == nil {
		return errors.New("invalid stdout. writer: nil")
	}
	return l.Encode(stdout)
}

// output prints l, or with WithWrite writes it over the lock file at path. A
// lock whose source was left as it was is not written, so that the file
// stays as it is on disk.
func output(path string, l Lock, c Change, options *options) error {
	if !options.write {
		return printLock(l, options.stdout)
	}
	if !c.Written() {
		return nil
	}
	return WriteFile(path, l)
}
