package verify

import (
	"io"
	"log/slog"
	"os"

	"github.com/MaineK00n/vuls2/pkg/db/lock/internal/util"
)

type options struct {
	pinned bool

	stdin io.Reader
}

type Option interface {
	apply(*options)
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

// Verify checks the lock at lockPath ("-" reads stdin) as vuls db build does
// when it reads one, and with WithPinned also that every source is pinned
// (Lock.Pinned). It logs the lock it verified.
func Verify(lockPath string, opts ...Option) error {
	options := &options{
		pinned: false,
		stdin:  os.Stdin,
	}
	for _, o := range opts {
		o.apply(options)
	}

	l, err := util.Read(lockPath, options.stdin)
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
