package lock

import (
	"strconv"

	"github.com/pkg/errors"

	db "github.com/MaineK00n/vuls2/pkg/db/lock"
)

// nonEmptyStringValue is the value of --from, --if-repository and
// --if-branch. It refuses to be set empty: an empty variable is more likely
// than a wish to expect nothing, which leaving the flag out says.
type nonEmptyStringValue string

func (v *nonEmptyStringValue) String() string {
	return string(*v)
}

func (v *nonEmptyStringValue) Set(s string) error {
	if s == "" {
		return errors.New("empty: leave the flag out to expect nothing")
	}
	*v = nonEmptyStringValue(s)
	return nil
}

func (v *nonEmptyStringValue) Type() string {
	return "string"
}

// holdValue is the value of --hold, a bool flag with a third state: left out,
// the hold stays as it is (db.HoldKeep); --hold holds the source (db.HoldSet)
// and --hold=false releases it (db.HoldRelease).
type holdValue db.Hold

func (v *holdValue) String() string {
	switch db.Hold(*v) {
	case db.HoldSet:
		return "true"
	case db.HoldRelease:
		return "false"
	default:
		return ""
	}
}

func (v *holdValue) Set(s string) error {
	b, err := strconv.ParseBool(s)
	if err != nil {
		// as pflag's bool flags say
		return errors.New("must be true or false")
	}
	if b {
		*v = holdValue(db.HoldSet)
	} else {
		*v = holdValue(db.HoldRelease)
	}
	return nil
}

func (v *holdValue) Type() string {
	return "bool"
}

// IsBoolFlag makes --hold, given no value, --hold=true, as for a bool flag.
func (v *holdValue) IsBoolFlag() bool {
	return true
}

func (v *holdValue) Hold() db.Hold {
	return db.Hold(*v)
}
