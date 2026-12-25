package rows

import (
	"fmt"
	"strings"

	"provaset/internal/model"
	"provaset/internal/vercmp"
)

// below returns a version that sorts just below v. "~" does that in deb and
// rpm versions, also behind a release. Alpine has no such sign. There the
// pre-release suffix _alpha does it, and it has to stand before the hash and
// the revision.
func below(scheme, v string) string {
	if scheme != model.SchemeAPK {
		return v + "~0"
	}
	cut := len(v)
	if i := strings.IndexAny(v, "~-"); i >= 0 {
		cut = i
	}
	return v[:cut] + "_alpha" + v[cut:]
}

// checkVersion runs the two boundary tests of SPEC section 7.1, rule 5: the
// version itself is not below the bound, and a version just below it is. A
// version that does not parse, or that the comparison treats in an
// unexpected way, fails here and not on a host.
func checkVersion(scheme, v string) error {
	if c, err := vercmp.Compare(scheme, v, v); err != nil {
		return err
	} else if c != 0 {
		return fmt.Errorf("version %q is not equal to itself", v)
	}
	lower := below(scheme, v)
	if c, err := vercmp.Compare(scheme, lower, v); err != nil {
		return fmt.Errorf("boundary test: %w", err)
	} else if c >= 0 {
		return fmt.Errorf("boundary test: %q does not sort below %q", lower, v)
	}
	return nil
}

// less reports whether a sorts below b.
func less(scheme, a, b string) (bool, error) {
	c, err := vercmp.Compare(scheme, a, b)
	return c < 0, err
}
