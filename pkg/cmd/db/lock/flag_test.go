package lock_test

import (
	"testing"

	"github.com/spf13/pflag"

	lockCmd "github.com/MaineK00n/vuls2/pkg/cmd/db/lock"
	db "github.com/MaineK00n/vuls2/pkg/db/lock"
)

func TestNonEmptyStringValue(t *testing.T) {
	tests := []struct {
		name    string
		args    []string
		want    string
		wantErr string
	}{
		{
			name: "given",
			args: []string{"--from", "0123456789abcdef0123456789abcdef01234567"},
			want: "0123456789abcdef0123456789abcdef01234567",
		},
		{
			name: "left out",
			args: []string{},
			want: "",
		},
		{
			name:    "given empty",
			args:    []string{"--from", ""},
			want:    "",
			wantErr: `invalid argument "" for "--from" flag: empty: leave the flag out to expect nothing`,
		},
		{
			name:    "given empty with =",
			args:    []string{"--from="},
			want:    "",
			wantErr: `invalid argument "" for "--from" flag: empty: leave the flag out to expect nothing`,
		},
		{
			name:    "given empty after a value",
			args:    []string{"--from", "0123456789abcdef0123456789abcdef01234567", "--from", ""},
			want:    "0123456789abcdef0123456789abcdef01234567",
			wantErr: `invalid argument "" for "--from" flag: empty: leave the flag out to expect nothing`,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var v lockCmd.NonEmptyStringValue
			fs := pflag.NewFlagSet("test", pflag.ContinueOnError)
			fs.VarP(&v, "from", "", "")

			err := fs.Parse(tt.args)
			if tt.wantErr != "" {
				if err == nil || err.Error() != tt.wantErr {
					t.Fatalf("Parse(%q) error = %v, wantErr %q", tt.args, err, tt.wantErr)
				}
			} else if err != nil {
				t.Fatalf("Parse(%q) error = %v", tt.args, err)
			}
			if got := v.String(); got != tt.want {
				t.Errorf("Parse(%q) = %q, want %q", tt.args, got, tt.want)
			}
		})
	}
}

func TestHoldValue(t *testing.T) {
	tests := []struct {
		name       string
		args       []string
		want       db.Hold
		wantString string
		wantErr    string
	}{
		{
			name:       "given no value",
			args:       []string{"--hold"},
			want:       db.HoldSet,
			wantString: "true",
		},
		{
			name:       "given true",
			args:       []string{"--hold=true"},
			want:       db.HoldSet,
			wantString: "true",
		},
		{
			name:       "given false",
			args:       []string{"--hold=false"},
			want:       db.HoldRelease,
			wantString: "false",
		},
		{
			name:       "left out",
			args:       []string{},
			want:       db.HoldKeep,
			wantString: "",
		},
		{
			name:       "given a value that is not a bool",
			args:       []string{"--hold=maybe"},
			want:       db.HoldKeep,
			wantString: "",
			wantErr:    `invalid argument "maybe" for "--hold" flag: must be true or false`,
		},
		{
			name:       "given empty with =",
			args:       []string{"--hold="},
			want:       db.HoldKeep,
			wantString: "",
			wantErr:    `invalid argument "" for "--hold" flag: must be true or false`,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			v := lockCmd.HoldValue(db.HoldKeep)
			fs := pflag.NewFlagSet("test", pflag.ContinueOnError)
			fs.VarP(&v, "hold", "", "")

			err := fs.Parse(tt.args)
			if tt.wantErr != "" {
				if err == nil || err.Error() != tt.wantErr {
					t.Fatalf("Parse(%q) error = %v, wantErr %q", tt.args, err, tt.wantErr)
				}
			} else if err != nil {
				t.Fatalf("Parse(%q) error = %v", tt.args, err)
			}
			if got := v.Hold(); got != tt.want {
				t.Errorf("Parse(%q) = %d, want %d", tt.args, got, tt.want)
			}
			if got := v.String(); got != tt.wantString {
				t.Errorf("Parse(%q) String() = %q, want %q", tt.args, got, tt.wantString)
			}
		})
	}
}

// TestFlagUsages pins how the values show in the help: --from as a string,
// and --hold as a bool flag, which may be given without a value.
func TestFlagUsages(t *testing.T) {
	var from lockCmd.NonEmptyStringValue
	hold := lockCmd.HoldValue(db.HoldKeep)
	fs := pflag.NewFlagSet("test", pflag.ContinueOnError)
	fs.VarP(&from, "from", "", "the commit")
	fs.VarP(&hold, "hold", "", "hold the source")

	want := "      --from string         the commit\n      --hold[=true|false]   hold the source\n"
	if got := fs.FlagUsages(); got != want {
		t.Errorf("FlagUsages() = %q, want %q", got, want)
	}
}
