package remove

import (
	"io"
	"log/slog"
	"os"

	"github.com/pkg/errors"

	"github.com/MaineK00n/vuls2/pkg/db/lock/internal/util"
)

type options struct {
	write bool

	stdin  io.Reader
	stdout io.Writer
}

type Option interface {
	apply(*options)
}

type writeOption bool

func (o writeOption) apply(opts *options) {
	opts.write = bool(o)
}

// WithWrite has Remove write the lock over the lock file instead of printing
// it.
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

// Remove removes the source name from the lock at lockPath ("-" reads stdin),
// as Lock.Remove does. It prints the lock, or with WithWrite writes it over
// the lock file. What it removed is logged once the lock is out.
func Remove(lockPath, name string, opts ...Option) error {
	options := &options{
		write:  false,
		stdin:  os.Stdin,
		stdout: os.Stdout,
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
	l, s, err := l.Remove(name)
	if err != nil {
		return err
	}
	if err := util.Output(lockPath, l, options.write, options.stdout); err != nil {
		return err
	}

	slog.Info("Removed", util.SourceAttrs(s)...)
	return nil
}
