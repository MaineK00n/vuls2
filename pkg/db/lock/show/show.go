package show

import (
	"io"
	"os"

	"github.com/MaineK00n/vuls2/pkg/db/lock/internal/util"
)

type options struct {
	stdin  io.Reader
	stdout io.Writer
}

type Option interface {
	apply(*options)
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

// Show prints the lock at lockPath ("-" reads stdin). With names, it prints a
// lock of those sources only, as Lock.Select returns it: a lock for vuls db
// build to build them alone.
func Show(lockPath string, names []string, opts ...Option) error {
	options := &options{
		stdin:  os.Stdin,
		stdout: os.Stdout,
	}
	for _, o := range opts {
		o.apply(options)
	}

	l, err := util.Read(lockPath, options.stdin)
	if err != nil {
		return err
	}
	if len(names) > 0 {
		if l, err = l.Select(names...); err != nil {
			return err
		}
	}
	return util.Print(l, options.stdout)
}
