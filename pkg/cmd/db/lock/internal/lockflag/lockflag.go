// Package lockflag holds the flag values of the vuls db lock commands: the
// expectations, which set and bump share, the hold of set, and the commit of
// add.
package lockflag

import (
	"strconv"

	"github.com/pkg/errors"

	"github.com/MaineK00n/vuls2/pkg/db/lock"
)

// NonEmptyStringValue is the value of --from, --if-repository and
// --if-branch. It refuses to be set empty: an empty variable is more likely
// than a wish to expect nothing, which leaving the flag out says.
type NonEmptyStringValue string

func (v *NonEmptyStringValue) String() string {
	return string(*v)
}

func (v *NonEmptyStringValue) Set(s string) error {
	if s == "" {
		return errors.New("empty: leave the flag out to expect nothing")
	}
	*v = NonEmptyStringValue(s)
	return nil
}

func (v *NonEmptyStringValue) Type() string {
	return "string"
}

// CommitValue is the value of the --commit of add. It refuses to be set
// empty: an empty variable is more likely than a wish for a source that
// follows its branch, which leaving the flag out says.
type CommitValue string

func (v *CommitValue) String() string {
	return string(*v)
}

func (v *CommitValue) Set(s string) error {
	if s == "" {
		return errors.New("empty: leave the flag out to follow the branch")
	}
	*v = CommitValue(s)
	return nil
}

func (v *CommitValue) Type() string {
	return "string"
}

// HoldValue is the value of --hold, a bool flag with a third state: left out,
// the hold stays as it is (lock.HoldKeep); --hold holds the source
// (lock.HoldSet) and --hold=false releases it (lock.HoldRelease).
type HoldValue lock.Hold

func (v *HoldValue) String() string {
	switch lock.Hold(*v) {
	case lock.HoldSet:
		return "true"
	case lock.HoldRelease:
		return "false"
	default:
		return ""
	}
}

func (v *HoldValue) Set(s string) error {
	b, err := strconv.ParseBool(s)
	if err != nil {
		// as pflag's bool flags say
		return errors.New("must be true or false")
	}
	if b {
		*v = HoldValue(lock.HoldSet)
	} else {
		*v = HoldValue(lock.HoldRelease)
	}
	return nil
}

func (v *HoldValue) Type() string {
	return "bool"
}

// IsBoolFlag makes --hold, given no value, --hold=true, as for a bool flag.
func (v *HoldValue) IsBoolFlag() bool {
	return true
}

func (v *HoldValue) Hold() lock.Hold {
	return lock.Hold(*v)
}
