// Package scheme compares versions of systems and programs that are no packages of a
// distribution: network systems, hypervisors, the products of Microsoft and programs
// that their maker ships himself. docs/PLATFORMS.md section 2.4 has the table.
//
// A comparison has four answers: below, equal, above and "not comparable". The last one
// is never read as "not affected". Every scheme parses first. A text that does not fit
// is no version, and nothing is guessed from one that only looks similar.
//
// pipeline/provaforge/cvelist/schemes.py is the reference: it writes the files. The two
// are held against each other (internal/makers/testdata, tests/test_judge_vectors.py).
//
// To add a scheme, add it to both tables and to the vectors. The files name their
// scheme, and a file with a name that is not in the table is refused as a whole.
package scheme

import (
	"cmp"
	"regexp"
	"slices"
	"strconv"
	"strings"
)

// Part is one place of a version: a number, or a word that has its own order.
type Part struct {
	Num  int
	Text string
}

func (a Part) compare(b Part) int {
	return cmp.Or(cmp.Compare(a.Num, b.Num), strings.Compare(a.Text, b.Text))
}

// Key is a version that was read. Two versions of different lines are not comparable.
type Key struct {
	Line  []Part
	Order []Part
}

// Scheme is one way of writing versions.
type Scheme struct {
	Name string
	// Ordered is false when the records name single versions and no ranges, as Cisco does.
	// Then nothing follows from a branch that nobody speaks about.
	Ordered bool

	parse func(string) (Key, bool)
	// train is how many places of the order name a branch too, where the versions of
	// all branches are one line.
	train int
}

// Get returns a scheme by its name. ok is false for one that this engine does not know.
func Get(name string) (s *Scheme, ok bool) {
	s, ok = schemes[name]
	return s, ok
}

// Names returns the names of all schemes, sorted.
func Names() []string {
	out := make([]string, 0, len(schemes))
	for name := range schemes {
		out = append(out, name)
	}
	slices.Sort(out)
	return out
}

// maxLen is the longest text that can be a version.
const maxLen = 64

// Parse reads a version. ok is false when the text is none.
func (s *Scheme) Parse(text string) (k Key, ok bool) {
	if text == "" || len(text) > maxLen || text[0] == ' ' || text[len(text)-1] == ' ' {
		return Key{}, false
	}
	for i := 0; i < len(text); i++ {
		if text[i] < ' ' || text[i] > '~' {
			return Key{}, false
		}
	}
	return s.parse(text)
}

// Branch returns the branch that a maker cares for as one: 13.1 for NetScaler, 4.32 for
// EOS. A higher one is newer (CompareBranches).
func (s *Scheme) Branch(k Key) []Part {
	return slices.Concat(k.Line, k.Order[:min(s.train, len(k.Order))])
}

// Compare returns -1, 0 or 1. ok is false when the two are not comparable.
func Compare(a, b Key) (order int, ok bool) {
	if CompareBranches(a.Line, b.Line) != 0 {
		return 0, false
	}
	return CompareBranches(a.Order, b.Order), true
}

// CompareBranches orders two branches of one scheme. A branch that goes on where the
// other ends is the later one: 15.1X49 comes after 15.1.
func CompareBranches(a, b []Part) int { return slices.CompareFunc(a, b, Part.compare) }

// --- the schemes, in the order of schemes.py ---------------------------------------------

func number(s string) Part {
	n, _ := strconv.Atoi(s) // the patterns allow at most seven digits, and "" counts as 0
	return Part{Num: n}
}

func numbers(list ...string) []Part {
	out := make([]Part, len(list))
	for i, s := range list {
		out[i] = number(s)
	}
	return out
}

func word(s string) Part { return Part{Text: s} }

// form makes the reader of a scheme from a pattern that has to fit the whole text.
func form(pattern string, key func(m []string) Key) func(string) (Key, bool) {
	re := regexp.MustCompile(`^(?:` + pattern + `)$`)
	return func(s string) (Key, bool) {
		m := re.FindStringSubmatch(s)
		if m == nil {
			return Key{}, false
		}
		return key(m), true
	}
}

// either reads a version by the first form that fits.
func either(forms ...func(string) (Key, bool)) func(string) (Key, bool) {
	return func(s string) (Key, bool) {
		for _, f := range forms {
			if k, ok := f(s); ok {
				return k, true
			}
		}
		return Key{}, false
	}
}

// listed is a version that is only ever equal: the numbers of IOS, IOS XR and NX-OS name
// trains and platforms, and a higher one can be older.
var listedForm = form(`[0-9]{1,2}\.[0-9]{1,3}(?:[.(][0-9]{1,3}[a-z]{0,2}\)?[A-Za-z0-9.()]{0,24})?`, only)

func only(m []string) Key { return Key{Line: []Part{word(m[0])}} }

func listed(s string) (Key, bool) {
	if strings.Count(s, "(") != strings.Count(s, ")") {
		return Key{}, false
	}
	return listedForm(s)
}

// ftd: 7.4.2.1, and 9.16(4)104 as the device writes it. The first two numbers are the train.
var ftd = form(`([0-9]{1,2})\.([0-9]{1,2})(?:\.([0-9]{1,3})(?:\.([0-9]{1,3}))?|\(([0-9]{1,3})\)([0-9]{1,3})?)`, func(m []string) Key {
	return Key{numbers(m[1], m[2]), numbers(cmp.Or(m[3], m[5]), cmp.Or(m[4], m[6]))}
})

// asa: a build from 120 on is a hot fix made from an older build, and only equal to itself.
// 9.20.4.235 is affected where 9.20.4.54 is repaired.
func asa(s string) (Key, bool) {
	k, ok := ftd(s)
	if ok && k.Order[1].Num >= 120 {
		k = Key{Line: slices.Concat(k.Line, k.Order)}
	}
	return k, ok
}

// iosxe: 17.9.4a comes after 17.9.4. The letters w to z and double letters are builds
// for one platform, and only equal to themselves.
var iosxe = either(
	form(`(1[6-9]|2[0-9])\.([0-9]{1,2})\.([0-9]{1,2})([a-v]?)`, func(m []string) Key {
		return Key{numbers(m[1], m[2]), []Part{number(m[3]), word(m[4])}}
	}),
	form(`(3)\.([0-9]{1,2})\.([0-9]{1,2})([a-v]?)(E|S|SE|SG|SQ|XO)`, func(m []string) Key {
		return Key{[]Part{number(m[1]), number(m[2]), word(m[5])}, []Part{number(m[3]), word(m[4])}}
	}),
	listed,
)

// junos: 23.4R2-S8.13, and 15.1X49-D100 on the special branch 15.1X49.
var junos = either(
	form(`([0-9]{2})\.([0-9])(?:R([0-9]{1,2})(?:-S([0-9]{1,2}))?(?:\.([0-9]{1,3}))?)?`, func(m []string) Key {
		return Key{numbers(m[1], m[2]), numbers(m[3:]...)}
	}),
	form(`([0-9]{2})\.([0-9])X([0-9]{1,3})(?:-D([0-9]{1,3})(?:\.([0-9]{1,3}))?)?`, func(m []string) Key {
		return Key{[]Part{number(m[1]), number(m[2]), word("X"), number(m[3])}, numbers(m[4:]...)}
	}),
)

// sonicos: 7.0.1-5035, and for the older generations 6.5.4.14-109n and, on virtual
// machines, 6.5.4.4-44v-21-1452.
var sonicos = either(
	form(`([78])\.([0-9])\.([0-9]{1,2})-([0-9]{1,5})`, func(m []string) Key {
		return Key{numbers(m[1], m[2]), numbers(m[3], m[4])}
	}),
	form(`([56])\.([0-9])\.([0-9]{1,2})\.([0-9]{1,2})-([0-9]{1,3})(?:([no])|v-([0-9]{1,2})-([0-9]{1,4}))`, func(m []string) Key {
		return Key{[]Part{number(m[1]), number(m[2]), word(cmp.Or(m[6], "v"))}, numbers(m[3], m[4], m[5], m[7], m[8])}
	}),
)

// vsphere: 8.0.3-24674464. Up to 6.7 a machine says 6.7.0 whatever the update is, so 6.7.3
// is a name that somebody put together, and no version.
func vsphere(s string) (Key, bool) {
	k, ok := vsphereForm(s)
	return k, ok && !(k.Line[0].Num < 7 && k.Order[0].Num != 0)
}

var vsphereForm = form(`([0-9]{1,2})\.([0-9]{1,2})\.([0-9]{1,2})-([0-9]{5,10})`, func(m []string) Key {
	return Key{numbers(m[1], m[2]), numbers(m[3], m[4])}
})

// routeros: 7.24.2, 6.49 and 7.24rc2. What comes before a release stands below it.
var routeros = form(`([0-9]{1,2})\.([0-9]{1,3})(?:\.([0-9]{1,3}))?(?:(beta|rc)([0-9]{1,3}))?`, func(m []string) Key {
	rank := slices.Index([]string{"beta", "rc"}, m[4])
	if rank < 0 {
		rank = 9
	}
	return Key{Order: []Part{number(m[1]), number(m[2]), number(m[3]), {Num: rank}, number(m[5])}}
})

// dotted reads the versions of programs: numbers between dots, and trailing zeros mean
// nothing. What comes before a release sorts below it, and a patch above it.
func dotted(tail string, rank func(m []string) []Part) func(string) (Key, bool) {
	return form(`([0-9]{1,9}(?:\.[0-9]{1,9}){0,5})`+tail, func(m []string) Key {
		const places = 6
		order := numbers(strings.Split(m[1], ".")...)
		for len(order) < places {
			order = append(order, Part{})
		}
		return Key{Order: append(order, rank(m[2:])...)}
	})
}

// released are the places behind the numbers of a release: it stands above every
// version before it, and below its patches.
var released = []Part{{Num: 9}, {}}

var plain = dotted(``, func([]string) []Part { return released })

// early: 9.0.0.M1, 9.0.0-RC2, 2.4.0-alpha, 9.3.0-eap01.
var early = dotted(`(?:[.-](eap|alpha|beta|M|RC|rc)([0-9]{0,4}))?`, func(m []string) []Part {
	if m[0] == "" {
		return released
	}
	return []Part{{Num: slices.Index(stages, strings.ToLower(m[0]))}, number(m[1])}
})

// stages are the words for what comes before a release, in their order.
var stages = []string{"eap", "alpha", "beta", "m", "rc"}

// patched: 9.0.0-P41 is patch 41 of 9.0.0 and comes after it.
var patched = dotted(`(?:-P([0-9]{1,3}))?`, func(m []string) []Part {
	return []Part{released[0], number(m[0])}
})

// jenkins: 2.440 is a weekly release and 2.440.1 a long term one. They are two lines: a
// repair of one says nothing about the other.
var jenkins = form(`([0-9]{1,2})\.([0-9]{1,4})(?:\.([0-9]{1,3}))?`, func(m []string) Key {
	if m[3] == "" {
		return Key{[]Part{{Num: 2}}, numbers(m[1], m[2])}
	}
	return Key{[]Part{{Num: 3}}, numbers(m[1:]...)}
})

// nagiosxi: three ways of counting, one after the other. 2009R1 to 2014R2.7, then 5R1.0 and
// 5.2.0 to 5.11.3 since September 2015, then 2024R1 to 2026R2.1.1
// (https://assets.nagios.com/downloads/nagiosxi/CHANGES-5.TXT).
var nagiosxi = either(
	form(`(20[0-9]{2})R([0-9]{1,2})((?:\.[0-9]{1,3}){0,3})`, func(m []string) Key {
		if m[1] < "2015" {
			return era("0", m[1]+"."+m[2]+m[3])
		}
		return era("2", m[1]+"."+m[2]+m[3])
	}),
	form(`5R([12])(?:\.([0-9]{1,2}))?`, func(m []string) Key { return era("1", "5.0."+m[1]+"."+cmp.Or(m[2], "0")) }),
	form(`[0-9]{1,2}(?:\.[0-9]{1,3}){1,3}`, func(m []string) Key { return era("1", m[0]) }),
)

// era puts a number in front of the places.
func era(n, s string) Key {
	return Key{Order: append(numbers(n), places(s).Order...)}
}

// places fills numbers between dots up with zeros.
func places(s string) Key {
	order := numbers(strings.Split(s, ".")...)
	for len(order) < 6 {
		order = append(order, Part{})
	}
	return Key{Order: order}
}

// drupal: 7.98 is release 98 of the branch 7. From 8 on there are three numbers, and 10.6
// is a branch beside 10.5.
func drupal(s string) (Key, bool) {
	m := drupalRE.FindStringSubmatch(s)
	if m == nil {
		return Key{}, false
	}
	order := numbers(m[1], m[2], m[3])
	if order[0].Num < 8 {
		if m[3] != "" {
			return Key{}, false
		}
		order = numbers(m[1], "0", m[2])
	}
	tail := released
	if m[4] != "" {
		tail = []Part{{Num: slices.Index(stages, m[4])}, number(m[5])}
	}
	return Key{Order: append(order, tail...)}, true
}

var drupalRE = regexp.MustCompile(`^([0-9]{1,2})\.([0-9]{1,3})(?:\.([0-9]{1,3}))?(?:-(alpha|beta|rc)([0-9]{1,2}))?$`)

var schemes = map[string]*Scheme{}

func init() {
	add := func(name string, ordered bool, train int, parse func(string) (Key, bool)) {
		schemes[name] = &Scheme{Name: name, Ordered: ordered, train: train, parse: parse}
	}
	two := func(m []string) Key { return Key{numbers(m[1], m[2]), numbers(m[3:]...)} }
	three := func(m []string) Key { return Key{numbers(m[1], m[2], m[3]), numbers(m[4:]...)} }

	add("winbuild", true, 0, form(`([0-9]{1,5})\.([0-9]{1,5})\.([0-9]{1,5})\.(0|[1-9][0-9]{0,6})`, three))
	add("fortios", true, 0, form(`([0-9]{1,2})\.([0-9]{1,2})\.([0-9]{1,3})`, two))
	add("panos", true, 0, form(`([0-9]{1,2})\.([0-9]{1,2})\.([0-9]{1,3})(?:-h([0-9]{1,3}))?`, two))
	add("netscaler", true, 0, form(`([0-9]{1,2})\.([0-9])-([0-9]{1,3})\.([0-9]{1,4})( FIPS)?`, func(m []string) Key {
		second := "0"
		if m[5] != "" {
			second = "1" // the FIPS and NDcPP builds are a line of their own
		}
		return Key{numbers(m[1], m[2], second), numbers(m[3], m[4])}
	}))
	add("vsphere", true, 0, vsphere)
	add("junos", true, 0, junos)
	add("junos-evo", true, 0, func(s string) (Key, bool) { return junos(strings.TrimSuffix(s, "-EVO")) })
	add("bigip", true, 0, form(`([0-9]{2})\.([0-9]{1,2})\.([0-9]{1,2})(?:\.([0-9]{1,3}))?(?:\.([0-9]{1,3}))?`, two))
	add("eos", true, 2, form(`([0-9])\.([0-9]{1,2})\.([0-9]{1,2})(?:\.([0-9]{1,3}))?[FM]?`, func(m []string) Key { return Key{Order: numbers(m[1:]...)} }))
	add("gaia", true, 0, form(`R([0-9]{2})(?:\.([0-9]{2}))?(?: Take ([0-9]{1,4}))?`, two))
	add("sonicos", true, 0, sonicos)
	add("sma100", true, 0, form(`([0-9]{1,2})\.([0-9])\.([0-9])\.([0-9]{1,2})(?:-([0-9]{1,3})sv)?`, three))
	add("sma1000", true, 0, form(`([0-9]{2})\.([0-9])\.([0-9])-([0-9]{4,5})`, three))
	add("ivanti", true, 0, form(`([0-9]{1,2})\.([0-9]{1,2})(?:R|\.)([0-9]{1,2})(?:\.([0-9]{1,3}))?`, two))
	add("ios", false, 0, listed)
	add("iosxe", false, 0, iosxe)
	add("asa", false, 0, asa)
	add("ftd", false, 0, ftd)
	add("iosxr", false, 0, listed)
	add("nxos", false, 0, listed)
	add("fmc", false, 0, ftd)
	add("ise", false, 0, form(`([1-9])\.([0-9])(?:\.0)?(?: ?(?:Patch|P|p) ?([0-9]{1,2}))?`, two))
	add("cisco", false, 0, form(`[0-9]{1,2}(?:\.[0-9]{1,5}){0,4}[a-z]?(?:[(][0-9]{1,2}[a-z]?[)])?(?:SU[0-9]{1,2}[a-z]?|EFT[0-9]{1,2})?(?:[-_][0-9A-Za-z]{1,8}){0,3}`, only))

	// All versions of the next four are one line, because one range of a record goes over
	// several branches. The first two numbers name the branch.
	one := func(m []string) Key { return Key{Order: numbers(m[1:]...)} }
	add("routeros", true, 2, routeros)
	// Sophos Firewall: "18.5 MR3" is 18.5.3, and the device adds the build.
	add("sfos", true, 2, form(`([0-9]{1,2})\.([0-9]{1,2})\.([0-9]{1,3})(?:-([0-9]{1,5}))?`, one))
	// Synology: 7.2.1-69057-5 is the small update 5 of a build. The third number does not
	// count, because over SNMP the device leaves it out, and the builds of a branch grow.
	add("dsm", true, 2, form(`([0-9]{1,2})\.([0-9])(?:\.[0-9]{1,2})?-([0-9]{1,6})(?:-([0-9]{1,2}))?`, one))
	add("qts", true, 2, form(`([0-9]{1,2})\.([0-9]{1,2})\.([0-9]{1,2})\.([0-9]{1,5})`, one))

	// Programs. The number behind the name says how many places name a branch: Confluence
	// cares for 8.5 and 8.9 side by side, Firefox ESR for 115 and 128, and Firefox for one.
	add("dotted", true, 0, plain)
	add("dotted1", true, 1, plain)
	add("early2", true, 2, early)
	add("zimbra", true, 2, patched)
	add("jenkins", true, 0, jenkins)
	add("nagiosxi", true, 0, nagiosxi)
	add("drupal", true, 2, drupal)
	// The products of Microsoft. Their branches stand in the file (makers.Branches).
	add("numbers", true, 0, form(`([0-9]{1,5})\.([0-9]{1,6})\.([0-9]{1,6})(?:\.([0-9]{1,6}))?`, func(m []string) Key {
		if m[4] == "" {
			m = m[:4]
		}
		return Key{Order: numbers(m[1:]...)}
	}))
}
