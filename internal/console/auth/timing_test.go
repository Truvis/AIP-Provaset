package auth

import (
	"fmt"
	"os"
	"slices"
	"testing"
	"time"

	"provaset/internal/console/core"
)

// TestLoginTiming measures how long a login takes for a name that exists and
// for one that does not, with the real cost of a hash. It is off by default,
// because its result depends on what else the machine does:
//
//	PROVASET_TIMING=1 go test ./internal/console/auth -run TestLoginTiming -v
//
// TestUnknownNamesLookTheSame checks without a clock that both do the same
// work.
func TestLoginTiming(t *testing.T) {
	if os.Getenv("PROVASET_TIMING") == "" {
		t.Skip("PROVASET_TIMING is not set")
	}
	w := newWorld(t, func(o *Options) { o.params = defaultParams })
	w.admin()
	const rounds = 200
	took := map[string][]time.Duration{}
	for i := range rounds {
		for _, name := range []string{"m.okafor", "nobody.knows"} {
			begin := time.Now()
			_, err := w.Auth.Login(ctx, name, "a wrong password", core.Client{Address: fmt.Sprintf("2001:db8:%x::1", i)})
			took[name] = append(took[name], time.Since(begin))
			wantCode(t, err, core.CodeUnauthenticated)
		}
		w.pass(time.Hour) // no wait between two rounds
	}
	quantile := func(name string, q float64) time.Duration {
		s := slices.Sorted(slices.Values(took[name]))
		return s[int(q*float64(len(s)-1))]
	}
	for _, q := range []float64{0.1, 0.25, 0.5, 0.75} {
		known, unknown := quantile("m.okafor", q), quantile("nobody.knows", q)
		t.Logf("%2.0f%%: known %s, unknown %s, difference %s", q*100, known, unknown, known-unknown)
	}
	known, unknown := quantile("m.okafor", 0.1), quantile("nobody.knows", 0.1)
	if d := (known - unknown).Abs(); d > known/20 {
		t.Errorf("the fast logins differ by %s of %s", d, known)
	}
}
