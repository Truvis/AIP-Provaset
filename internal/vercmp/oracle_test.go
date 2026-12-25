package vercmp

import (
	"errors"
	"fmt"
	"math/rand/v2"
	"os"
	"os/exec"
	"regexp"
	"strconv"
	"strings"
	"testing"

	apklib "github.com/knqyf263/go-apk-version"
	deblib "github.com/knqyf263/go-deb-version"
	rpmlib "github.com/knqyf263/go-rpm-version"
)

// This file checks Compare against outside opinions.
//
// 1. The provisioned Go libraries, always (TestLibrariesAgree). They are a
//    second opinion on the input where they are right.
// 2. The native tools, when the environment names them (TestOracle*). These
//    tests never run by default, so "go test" starts no external program:
//
//	PROVASET_ORACLE_DPKG  path of dpkg            (dpkg --compare-versions)
//	PROVASET_ORACLE_RPM   rpm command line        (rpm --eval with rpm.vercmp)
//	PROVASET_ORACLE_APK   path of apk-tools 3     (apk version -t)
//	PROVASET_ORACLE_APK2  path of apk-tools 2.14  (apk version -t)
//	PROVASET_ORACLE_PAIRS generated pairs per tool, default 400
//
// PROVASET_ORACLE_RPM is split on spaces, so it can carry flags such as
// "--rcfile <file> --macros <file>" for an rpm that is unpacked and not
// installed.

// generator produces valid versions for one scheme from small alphabets, so
// that two independent versions often share a prefix and differ in one
// detail.
type generator struct {
	scheme string
	r      *rand.Rand
	// apk2 limits apk versions to what apk-tools 2.14 and 3 agree on: no
	// hash and no later numeric component with a leading zero.
	apk2 bool
	// tape records the choices made while building one version. replay
	// holds choices to repeat before fresh ones are drawn, which is how
	// pair builds a second version that shares a prefix with the first.
	tape, replay []int
}

func newGenerator(scheme string, seed uint64) *generator {
	return &generator{scheme: scheme, r: rand.New(rand.NewPCG(seed, 0x76736361))}
}

func (g *generator) intn(n int) int {
	var v int
	if len(g.replay) > 0 {
		v, g.replay = g.replay[0]%n, g.replay[1:]
	} else {
		v = g.r.IntN(n)
	}
	g.tape = append(g.tape, v)
	return v
}

func (g *generator) pick(list ...string) string { return list[g.intn(len(list))] }

func (g *generator) chance(percent int) bool { return g.intn(100) < percent }

// pair returns two valid versions. Half of the time the second repeats the
// first up to a random point and then goes its own way, so that the
// comparison is decided late.
func (g *generator) pair() (string, string) {
	g.tape, g.replay = nil, nil
	a := g.version()
	tape := g.tape
	g.tape = nil
	if g.r.IntN(2) == 0 {
		g.replay = append([]int(nil), tape[:g.r.IntN(len(tape)+1)]...)
	}
	b := g.version()
	g.tape, g.replay = nil, nil
	return a, b
}

func (g *generator) version() string {
	switch g.scheme {
	case "deb":
		return g.deb()
	case "rpm":
		return g.rpm()
	case "apk":
		return g.apk()
	}
	return g.generic()
}

func (g *generator) number() string {
	return g.pick("0", "1", "2", "3", "9", "10", "01", "00", "20240101")
}

func (g *generator) word() string {
	return g.pick("a", "b", "z", "A", "rc", "beta", "deb", "u", "ubuntu", "bpo", "nmu", "git", "el", "p")
}

func (g *generator) token() string {
	if g.chance(60) {
		return g.number()
	}
	return g.word()
}

func (g *generator) deb() string {
	var b strings.Builder
	if g.chance(20) {
		b.WriteString(g.pick("0", "1", "2", "10") + ":")
	}
	b.WriteString(g.number())
	for n := g.intn(4); n > 0; n-- {
		b.WriteString(g.pick(".", ".", "+", "~", "", "-"))
		b.WriteString(g.token())
	}
	if g.chance(5) {
		b.WriteString(g.pick("~", "+", "."))
	}
	if g.chance(60) {
		b.WriteString("-" + g.token())
		for n := g.intn(3); n > 0; n-- {
			b.WriteString(g.pick(".", "+", "~", ""))
			b.WriteString(g.token())
		}
		if g.chance(5) {
			b.WriteString(g.pick("~", "+", "."))
		}
	}
	return b.String()
}

func (g *generator) rpm() string {
	part := func(max int) string {
		var b strings.Builder
		b.WriteString(g.token())
		for n := g.intn(max); n > 0; n-- {
			b.WriteString(g.pick(".", ".", "_", "+", "~", "^", ""))
			b.WriteString(g.token())
		}
		if g.chance(5) {
			b.WriteString(g.pick("~", "^", "."))
		}
		return b.String()
	}
	s := ""
	if g.chance(20) {
		s = g.pick("0", "1", "2", "10") + ":"
	}
	s += part(4)
	if g.chance(60) {
		s += "-" + part(3)
	}
	return s
}

func (g *generator) apk() string {
	var b strings.Builder
	b.WriteString(g.pick("0", "1", "2", "9", "10", "01"))
	for n := g.intn(4); n > 0; n-- {
		if g.apk2 {
			b.WriteString("." + g.pick("0", "1", "2", "9", "10", "20"))
		} else {
			b.WriteString("." + g.pick("0", "1", "2", "9", "10", "20", "01", "00", "010", "09"))
		}
	}
	if g.chance(20) {
		b.WriteString(g.pick("a", "b", "z"))
	}
	for n := g.intn(3); n > 0; n-- {
		b.WriteString("_" + g.pick("alpha", "beta", "pre", "rc", "cvs", "svn", "git", "hg", "p"))
		b.WriteString(g.pick("", "", "0", "1", "2", "10", "01"))
	}
	if !g.apk2 && g.chance(15) {
		b.WriteString("~" + g.pick("ab", "abc", "abd", "0a1b", "0a1c", "9"))
	}
	if g.chance(50) {
		b.WriteString("-r" + g.pick("0", "1", "2", "10", "01"))
	}
	return b.String()
}

func (g *generator) generic() string {
	var parts []string
	for n := 1 + g.intn(4); n > 0; n-- {
		parts = append(parts, g.pick("0", "1", "2", "9", "10", "01", "20"))
	}
	s := strings.Join(parts, ".")
	if g.chance(40) {
		s += g.pick("p", "a", "w", "rc", "beta", "alpha", "dev", "pre", "RC", "fips")
		if g.chance(60) {
			s += g.pick("0", "1", "2", "10")
		}
	}
	return s
}

// ---- the provisioned libraries as a second opinion ----

var longDigits = regexp.MustCompile(`[0-9]{10,}`)

func libDeb(a, b string) (int, bool) {
	// The library parses digit runs with strconv.Atoi and ignores the range
	// error, so it is only consulted for runs that fit.
	if longDigits.MatchString(a) || longDigits.MatchString(b) {
		return 0, false
	}
	va, err := deblib.NewVersion(a)
	if err != nil {
		return 0, false
	}
	vb, err := deblib.NewVersion(b)
	if err != nil {
		return 0, false
	}
	return sign(va.Compare(vb)), true
}

func libRPM(a, b string) (int, bool) {
	return sign(rpmlib.NewVersion(a).Compare(rpmlib.NewVersion(b))), true
}

var (
	apkLeadingZero = regexp.MustCompile(`\.0[0-9]`)
	apkBareSuffix  = regexp.MustCompile(`_[a-z]+$`)
	apkPreRelease  = regexp.MustCompile(`_(alpha|beta|pre|rc)`)
)

func libAPK(a, b string) (int, bool) {
	// The library follows apk-tools 2: no hash, and a different rule for
	// later components that start with a zero.
	for _, v := range []string{a, b} {
		if strings.Contains(v, "~") || apkLeadingZero.MatchString(v) {
			return 0, false
		}
	}
	// The library also orders a release before its own pre-release
	// ("1.0" before "1.0_rc1") and mishandles a version that ends in a
	// suffix without a number. TestLibraryDifferences has both cases.
	for _, v := range []string{a, b} {
		if apkPreRelease.MatchString(v) || apkBareSuffix.MatchString(v) {
			return 0, false
		}
	}
	va, err := apklib.NewVersion(a)
	if err != nil {
		return 0, false
	}
	vb, err := apklib.NewVersion(b)
	if err != nil {
		return 0, false
	}
	return sign(va.Compare(vb)), true
}

func TestLibrariesAgree(t *testing.T) {
	libs := map[string]func(a, b string) (int, bool){"deb": libDeb, "rpm": libRPM, "apk": libAPK}
	for scheme, lib := range libs {
		checked := 0
		check := func(a, b string) {
			want, ok := lib(a, b)
			if !ok {
				return
			}
			got, err := Compare(scheme, a, b)
			if err != nil {
				t.Errorf("%s: Compare(%q, %q): %v", scheme, a, b, err)
				return
			}
			checked++
			if got != want {
				t.Errorf("%s: Compare(%q, %q) = %d, the library says %d", scheme, a, b, got, want)
			}
		}
		for _, c := range cases {
			if c.scheme == scheme {
				check(c.a, c.b)
			}
		}
		g := newGenerator(scheme, 7)
		g.apk2 = true // the apk library follows apk-tools 2
		for i := 0; i < 20000; i++ {
			check(g.pair())
		}
		if checked < 4000 {
			t.Errorf("%s: only %d pairs were comparable with the library", scheme, checked)
		}
		t.Logf("%s: %d pairs agree with the library", scheme, checked)
	}
}

// TestLibraryDifferences records why Compare does not delegate to the
// libraries. Each row is an input the library accepts and answers
// differently from the native tool. The native answers were checked with
// the oracle tests below. The test fails only when Compare is wrong. A
// library that changes its answer is logged, not failed.
func TestLibraryDifferences(t *testing.T) {
	rows := []struct {
		scheme   string
		a, b     string
		want     int  // what Compare must return
		wantErr  bool // or: Compare must refuse
		lib      func(a, b string) int
		libToday int
		note     string
	}{
		{
			scheme: "deb", a: "1.0.99999999999999999999", b: "1.0.99999999999999999998", want: 1,
			lib: func(a, b string) int {
				va, _ := deblib.NewVersion(a)
				vb, _ := deblib.NewVersion(b)
				return sign(va.Compare(vb))
			},
			libToday: 0,
			note:     "digit runs longer than an int overflow and compare equal",
		},
		{
			scheme: "rpm", a: "x:1.0-1", b: "1.0-1", wantErr: true,
			lib:      func(a, b string) int { return sign(rpmlib.NewVersion(a).Compare(rpmlib.NewVersion(b))) },
			libToday: 0,
			note:     "an epoch that is not a number silently becomes 0",
		},
		{
			scheme: "apk", a: "1.0", b: "1.00", want: -1,
			lib: func(a, b string) int {
				va, _ := apklib.NewVersion(a)
				vb, _ := apklib.NewVersion(b)
				return sign(va.Compare(vb))
			},
			libToday: 1,
			note:     "apk-tools 2 rule for components with a leading zero, apk-tools 3 says older",
		},
		{
			scheme: "apk", a: "1.0_rc", b: "1.0", want: -1,
			lib: func(a, b string) int {
				va, _ := apklib.NewVersion(a)
				vb, _ := apklib.NewVersion(b)
				return sign(va.Compare(vb))
			},
			libToday: 1,
			note:     "a pre-release suffix without a number sorts after the release",
		},
		{
			scheme: "apk", a: "1.0", b: "1.0_rc1", want: 1,
			lib: func(a, b string) int {
				va, _ := apklib.NewVersion(a)
				vb, _ := apklib.NewVersion(b)
				return sign(va.Compare(vb))
			},
			libToday: -1,
			note:     "a release sorts before its own release candidate",
		},
		{
			scheme: "apk", a: "1.0~abc", b: "1.0", want: 1,
			lib: func(a, b string) int {
				if _, err := apklib.NewVersion(a); err != nil {
					return -2 // rejected
				}
				return 0
			},
			libToday: -2,
			note:     "the ~hash component of apk-package(5) is rejected",
		},
	}
	for _, row := range rows {
		got, err := Compare(row.scheme, row.a, row.b)
		switch {
		case row.wantErr && !errors.Is(err, ErrInvalidVersion):
			t.Errorf("%s: Compare(%q, %q) = %d, %v, want ErrInvalidVersion", row.scheme, row.a, row.b, got, err)
		case !row.wantErr && (err != nil || got != row.want):
			t.Errorf("%s: Compare(%q, %q) = %d, %v, want %d", row.scheme, row.a, row.b, got, err, row.want)
		}
		if lib := row.lib(row.a, row.b); lib != row.libToday {
			t.Logf("%s: the library now answers %d for (%q, %q), it used to answer %d: %s",
				row.scheme, lib, row.a, row.b, row.libToday, row.note)
		} else {
			t.Logf("%s: library answers %d for (%q, %q): %s", row.scheme, lib, row.a, row.b, row.note)
		}
	}
}

// ---- the native tools ----

// oracle compares two versions with a native tool. ok is false when the
// tool refuses one of them.
type oracle struct {
	name    string
	scheme  string
	apk2    bool
	compare func(pairs [][2]string) ([]int, error)
}

func oracles(t *testing.T) []oracle {
	var out []oracle
	if path := os.Getenv("PROVASET_ORACLE_DPKG"); path != "" {
		out = append(out, oracle{name: "dpkg", scheme: "deb", compare: func(pairs [][2]string) ([]int, error) {
			res := make([]int, len(pairs))
			for i, p := range pairs {
				lt, err := dpkgRel(path, p[0], "lt", p[1])
				if err != nil {
					return nil, err
				}
				eq, err := dpkgRel(path, p[0], "eq", p[1])
				if err != nil {
					return nil, err
				}
				switch {
				case lt:
					res[i] = -1
				case eq:
					res[i] = 0
				default:
					res[i] = 1
				}
			}
			return res, nil
		}})
	}
	if cmdline := os.Getenv("PROVASET_ORACLE_RPM"); cmdline != "" {
		argv := strings.Fields(cmdline)
		out = append(out, oracle{name: "rpm", scheme: "rpm", compare: func(pairs [][2]string) ([]int, error) {
			return rpmBatch(argv, pairs)
		}})
	}
	apk := func(env string, apk2 bool) {
		path := os.Getenv(env)
		if path == "" {
			return
		}
		name := "apk-tools 3"
		if apk2 {
			name = "apk-tools 2"
		}
		out = append(out, oracle{name: name, scheme: "apk", apk2: apk2, compare: func(pairs [][2]string) ([]int, error) {
			res := make([]int, len(pairs))
			for i, p := range pairs {
				outb, err := exec.Command(path, "version", "-t", p[0], p[1]).Output()
				if err != nil {
					return nil, fmt.Errorf("%s version -t %q %q: %w", path, p[0], p[1], err)
				}
				switch strings.TrimSpace(string(outb)) {
				case "<":
					res[i] = -1
				case "=":
					res[i] = 0
				case ">":
					res[i] = 1
				default:
					return nil, fmt.Errorf("%s version -t %q %q printed %q", path, p[0], p[1], outb)
				}
			}
			return res, nil
		}})
	}
	apk("PROVASET_ORACLE_APK", false)
	apk("PROVASET_ORACLE_APK2", true)
	if len(out) == 0 {
		t.Skip("no native tool named in PROVASET_ORACLE_DPKG, PROVASET_ORACLE_RPM, PROVASET_ORACLE_APK or PROVASET_ORACLE_APK2")
	}
	return out
}

func dpkgRel(path, a, rel, b string) (bool, error) {
	cmd := exec.Command(path, "--compare-versions", a, rel, b)
	out, err := cmd.CombinedOutput()
	var exit *exec.ExitError
	switch {
	case err == nil:
		return true, nil
	case errors.As(err, &exit) && exit.ExitCode() == 1:
		return false, nil
	}
	return false, fmt.Errorf("dpkg --compare-versions %q %s %q: %v: %s", a, rel, b, err, out)
}

var rpmSafe = regexp.MustCompile(`^[A-Za-z0-9._+~^:-]+$`)

func rpmBatch(argv []string, pairs [][2]string) ([]int, error) {
	res := make([]int, 0, len(pairs))
	for start := 0; start < len(pairs); start += 100 {
		end := min(start+100, len(pairs))
		var lua strings.Builder
		for _, p := range pairs[start:end] {
			if !rpmSafe.MatchString(p[0]) || !rpmSafe.MatchString(p[1]) {
				return nil, fmt.Errorf("refusing to pass %q, %q to rpm", p[0], p[1])
			}
			fmt.Fprintf(&lua, `print(rpm.vercmp("%s","%s")..",");`, p[0], p[1])
		}
		args := append(append([]string{}, argv[1:]...), "--eval", "%{lua:"+lua.String()+"}")
		out, err := exec.Command(argv[0], args...).Output()
		if err != nil {
			return nil, fmt.Errorf("rpm --eval: %w", err)
		}
		fields := strings.Split(strings.TrimRight(strings.Join(strings.Fields(string(out)), ""), ","), ",")
		if len(fields) != end-start {
			return nil, fmt.Errorf("rpm printed %d results for %d pairs: %q", len(fields), end-start, out)
		}
		for _, f := range fields {
			n, err := strconv.Atoi(f)
			if err != nil {
				return nil, fmt.Errorf("rpm printed %q", f)
			}
			res = append(res, n)
		}
	}
	return res, nil
}

// TestOracleTable checks every deb, rpm and apk row of the case table and
// every pair of the chains against the native tool.
func TestOracleTable(t *testing.T) {
	for _, o := range oracles(t) {
		var pairs [][2]string
		var want []int
		for _, c := range cases {
			if c.scheme != o.scheme || (o.apk2 && c.apk3) {
				continue
			}
			pairs = append(pairs, [2]string{c.a, c.b})
			want = append(want, c.want)
		}
		for _, chain := range chains {
			if chain.scheme != o.scheme || (o.apk2 && chain.apk3) {
				continue
			}
			for i, a := range chain.versions {
				for j, b := range chain.versions {
					pairs = append(pairs, [2]string{a, b})
					want = append(want, sign(i-j))
				}
			}
		}
		got, err := o.compare(pairs)
		if err != nil {
			t.Fatalf("%s: %v", o.name, err)
		}
		for i, p := range pairs {
			if got[i] != want[i] {
				t.Errorf("%s says Compare(%q, %q) = %d, the table says %d", o.name, p[0], p[1], got[i], want[i])
			}
		}
		t.Logf("%s confirms %d table and chain pairs", o.name, len(pairs))
	}
}

// TestOracleGenerated compares generated pairs with the native tool.
func TestOracleGenerated(t *testing.T) {
	n := 400
	if s := os.Getenv("PROVASET_ORACLE_PAIRS"); s != "" {
		v, err := strconv.Atoi(s)
		if err != nil || v <= 0 {
			t.Fatalf("PROVASET_ORACLE_PAIRS=%q is not a positive number", s)
		}
		n = v
	}
	for _, o := range oracles(t) {
		g := newGenerator(o.scheme, 42)
		g.apk2 = o.apk2
		pairs := make([][2]string, n)
		for i := range pairs {
			a, b := g.pair()
			pairs[i] = [2]string{a, b}
		}
		want, err := o.compare(pairs)
		if err != nil {
			t.Fatalf("%s: %v", o.name, err)
		}
		differ := 0
		for i, p := range pairs {
			got, err := Compare(o.scheme, p[0], p[1])
			if err != nil {
				t.Errorf("%s: Compare(%q, %q): %v", o.scheme, p[0], p[1], err)
				continue
			}
			if got != want[i] {
				t.Errorf("%s: Compare(%q, %q) = %d, %s says %d", o.scheme, p[0], p[1], got, o.name, want[i])
			}
			if want[i] != 0 {
				differ++
			}
		}
		t.Logf("%s agrees on %d generated pairs (%d of them unequal)", o.name, n, differ)
	}
}

// TestOracleAPKValidity checks that the apk parser accepts and rejects the
// same strings as "apk version -c" of apk-tools 3.
func TestOracleAPKValidity(t *testing.T) {
	path := os.Getenv("PROVASET_ORACLE_APK")
	if path == "" {
		t.Skip("PROVASET_ORACLE_APK is not set")
	}
	valid := func(v string) bool {
		return exec.Command(path, "version", "-c", v).Run() == nil
	}
	g := newGenerator("apk", 99)
	for i := 0; i < 200; i++ {
		v := g.version()
		if !valid(v) {
			t.Errorf("apk-tools rejects generated version %q", v)
		}
	}
	for _, v := range invalid["apk"] {
		if v == "" {
			continue // "apk version -c" with an empty argument checks nothing
		}
		if valid(v) {
			t.Errorf("apk-tools accepts %q, parseAPK rejects it", v)
		}
	}
	for _, c := range cases {
		if c.scheme == "apk" && (!valid(c.a) || !valid(c.b)) {
			t.Errorf("apk-tools rejects a table version: %q or %q", c.a, c.b)
		}
	}
}
