package scan

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"time"

	"provaset/internal/collect"
	"provaset/internal/model"
	"provaset/internal/outside/sweep"
	"provaset/internal/policy"
	"provaset/internal/realtest"
	"provaset/internal/realtest/ask"
)

// Real tests (docs/REAL_TESTS.md). They come when it is known which flaws a machine has, and
// only those that answer for one of them are asked. A result never closes a finding and never
// lowers one.

// Limits for one machine in one scan (section 5 there).
const (
	maxTries = 24
	tryTime  = 60 * time.Second
)

// candidate is a test that answers for findings of this machine.
type candidate struct {
	realtest.Loaded
	flaws    []string // ids of findings, sorted
	attacked int      // how many of them are used in attacks
}

// place is how tests reach one target.
type place struct {
	runner *ask.Runner
	// kernel is why the kernel of the machine cannot be asked, "" when it can.
	kernel string
	// service finds the server that a test is about.
	// unasked is true when it could not look, so that nobody knows whether the server is there.
	service func(ctx context.Context, t *realtest.Test) (spot ask.Spot, why string, unasked bool)
	from    string
	target  string // for a line that a person can type
	subject policy.Subject
	// lost says that the connection of the scan is gone.
	lost func() error
	// doubt says why the one who answers may be another program than the one of the test, "" when
	// the machine has named it.
	doubt func(ctx context.Context, t *realtest.Test, spot ask.Spot) string
	// also are the other ports on which the test of the last call to service could have been asked.
	also []int
}

// EarlierTry is a door that an earlier scan of the target has found open.
type EarlierTry struct {
	model.Tried
	// Installed has the version of each of its flaws that was installed then, by the id of the
	// finding.
	Installed map[string]string
}

// overTime is the reason of a test after the end of the time of its machine.
const overTime = "the time for this machine was over"

// keep puts the last answer in the place of one that did not come: a limit, the time or the
// network stood in between, and that says nothing about the door. Without it "Scan again",
// which is what people press after a repair, would turn a proven Yes into "Not checked". It
// counts for the flaws whose version is still the one of then, and until a scan asks again.
func keep(t *model.Tried, last EarlierTry, findings []model.Finding) {
	if last.Test == "" || last.Version != t.Version {
		return
	}
	flaws := last.sameVersion(t.Flaws, findings)
	if len(flaws) == 0 {
		return
	}
	x := last.Tried
	x.Title, x.Class, x.Reviewed, x.Flaws, x.Kept = t.Title, t.Class, t.Reviewed, flaws, cmp.Or(cutText(t.Reason, 300), "nobody knows why")
	if x.Exchange == nil {
		x.Exchange = []model.Exchange{}
	}
	*t = x
}

// sameVersion are the flaws whose version is still the one of then.
func (last EarlierTry) sameVersion(flaws []string, findings []model.Finding) (out []string) {
	for _, id := range flaws {
		if slices.ContainsFunc(findings, func(f model.Finding) bool {
			return f.ID == id && f.InstalledVersion != "" && last.Installed[id] == f.InstalledVersion
		}) {
			out = append(out, id)
		}
	}
	return out
}

// keptSays says behind the words of a test that they are from an earlier scan.
func keptSays(t model.Tried) string {
	when := "in an earlier scan"
	if !t.At.IsZero() {
		when = "on " + t.At.UTC().Format("2 January 2006, 15:04") + " UTC"
	}
	return "That was " + when + ", and it could not be asked again: " + strings.TrimSuffix(t.Kept, ".") + "."
}

// tries runs the real tests that answer for findings of this target and writes the results
// into the report and into what goes to the caller.
func (s *scanner) tries(ctx context.Context, tr *model.TargetReport, found answers, p *place) {
	y := trying{scanner: s, place: p, left: tryTime}
	y.run(ctx, tr, true)
	y.done(tr, found)
}

// trying are the real tests of one target. On a machine with a login they come in two
// halves: first those of the part that persons have read, then the detections of the part
// that may only add, which read for themselves and can lose the connection, then what is
// left. So nothing of the second part takes time, a place or the connection from a test of
// the first one.
type trying struct {
	*scanner
	place *place
	left  time.Duration // of tryTime
	n     int           // how many were listed, also those that were not asked
	gone  bool          // whether the connection was lost
	// last are the doors that were open in the last scan, nil before the first half.
	last map[string]EarlierTry
}

// run asks what is not asked yet. Without unread it leaves out the tests of the part that may
// only add.
func (y *trying) run(ctx context.Context, tr *model.TargetReport, unread bool) {
	s, p := y.scanner, y.place
	if y.last == nil {
		y.last = map[string]EarlierTry{}
		if s.opts.LastTried != nil {
			for _, x := range s.opts.LastTried(tr.Target) {
				if x.Result == model.TryOpen && x.Doubt == "" {
					y.last[x.Test] = x
				}
			}
		}
	}
	last := y.last
	var list []candidate
	for _, c := range s.candidates(tr.Findings) {
		i := slices.IndexFunc(tr.Tried, func(t model.Tried) bool { return t.Test == c.ID })
		switch {
		case i < 0:
			if unread || !c.Added {
				list = append(list, c)
			}
		case tr.Tried[i].Kept != "": // an answer from before counts for the versions of then alone
			tr.Tried[i].Flaws = last[c.ID].sameVersion(c.flaws, tr.Findings)
		default:
			tr.Tried[i].Flaws = c.flaws // more findings can have come since
		}
	}
	if len(list) == 0 {
		return
	}
	s.step(tr.Target, StepTry)
	// A door that was open last time is asked first: somebody may have shut it, and the count of
	// connections may not last for every test.
	was := func(c candidate) int {
		if _, open := last[c.ID]; open {
			return 1
		}
		return 0
	}
	slices.SortStableFunc(list, func(a, b candidate) int { return cmp.Or(added(a)-added(b), was(b)-was(a)) })
	began := time.Now()
	defer func() { y.left -= time.Since(began) }()
	tctx, cancel := context.WithTimeout(ctx, max(y.left, 0))
	defer cancel()
	gone := y.gone || p.lost != nil && p.lost() != nil
	defer func() { y.gone = gone }()
	for _, c := range list {
		i := y.n
		y.n++
		t := model.Tried{Test: c.ID, Version: c.Version, Title: c.Title, Door: c.Door, Class: c.Class, Result: model.TryNotChecked, Flaws: c.flaws, Reviewed: c.Reviewed(), Exchange: []model.Exchange{}}
		unasked := true // nobody has asked, or nothing came back
		switch why := s.held(c, p); {
		case why != "": // somebody has decided so, or the machine is none to ask
			t.Reason, unasked = why, false
		case ctx.Err() != nil:
			t.Reason = overTime
		case gone:
			t.Reason = "the connection to the machine was lost before"
		case i >= maxTries:
			t.Reason = fmt.Sprintf("a scan has at most %d real tests for one machine", maxTries)
		case tctx.Err() != nil:
			t.Reason = fmt.Sprintf("the time for real tests, %s for one machine, was over", tryTime)
		default:
			unasked = s.try(tctx, c, p, &t)
			switch {
			case t.Result != model.TryNotChecked:
			case ctx.Err() != nil: // the end of the time has closed the connection, and nobody else
				t.Reason, unasked = overTime, true
			case p.lost != nil && p.lost() != nil:
				unasked = true
			}
		}
		if t.Result == model.TryNotChecked && unasked {
			keep(&t, last[c.ID], tr.Findings)
		}
		if t.Reason != "" {
			t.Reason = cutText(t.Reason, 500)
		}
		if s.opts.OnTried != nil {
			s.opts.OnTried(tr.Target, t)
		}
		tr.Tried = append(tr.Tried, t)
		if p.lost != nil && !gone {
			if err := p.lost(); err != nil {
				if gone = true; ctx.Err() != nil {
					tr.Incomplete = append(slices.Clone(tr.Incomplete), "the time for this machine was over while real tests ran. What was read before that counts, and no further test was made")
					continue
				}
				tr.Incomplete = append(slices.Clone(tr.Incomplete), fmt.Sprintf("the connection to the machine was lost while the real test %s ran. What was read before that counts, and no further test was made", c.ID))
			}
		}
	}
}

// done puts the results in order and writes them to the findings.
func (y *trying) done(tr *model.TargetReport, found answers) {
	if len(tr.Tried) == 0 {
		return
	}
	order := map[model.TryResult]int{model.TryOpen: 0, model.TryShut: 1, model.TryNotChecked: 2}
	slices.SortStableFunc(tr.Tried, func(a, b model.Tried) int {
		return cmp.Or(cmp.Compare(order[a.Result], order[b.Result]), strings.Compare(a.Test, b.Test))
	})
	y.conclude(tr, found)
}

// candidates are the tests that answer for a finding of the target. Those of the part that
// persons have read come first. Among them, and among the others, those for flaws that are
// used in attacks go first, then those that answer for the most.
func (s *scanner) candidates(findings []model.Finding) []candidate {
	if len(s.tests) == 0 {
		return nil
	}
	open := map[string]*model.Finding{}
	for i := range findings {
		f := &findings[i]
		if f.Kind == model.FindingPlatform || !f.Verdict.Listed() {
			continue
		}
		for _, id := range append([]string{f.ID}, f.Aliases...) {
			if open[id] == nil {
				open[id] = f
			}
		}
	}
	var out []candidate
	for _, t := range s.tests {
		c := candidate{Loaded: t}
		for _, flaw := range t.Flaws {
			if f := open[flaw.ID]; f != nil && !slices.Contains(c.flaws, f.ID) {
				c.flaws = append(c.flaws, f.ID)
				if f.KEV {
					c.attacked++
				}
			}
		}
		if len(c.flaws) > 0 {
			slices.Sort(c.flaws)
			out = append(out, c)
		}
	}
	slices.SortStableFunc(out, func(a, b candidate) int {
		return cmp.Or(added(a)-added(b), cmp.Compare(b.attacked, a.attacked), cmp.Compare(len(b.flaws), len(a.flaws)), strings.Compare(a.ID, b.ID))
	})
	return out
}

// added is 1 for a test that came with a key that may only add. Those go last: a machine is
// asked a limited number of questions, and who may only add must not use them up.
func added(c candidate) int {
	if c.Added {
		return 1
	}
	return 0
}

// held says why a test is not run at all, before anything is asked.
func (s *scanner) held(c candidate, p *place) string {
	if why := c.Refused(); why != "" { // the loader has left such a test out already
		return why
	}
	if s.eval.ContentExpired {
		return "the content is past its expiry, and a question to a machine needs content that is still wanted"
	}
	if s.opts.NoTests {
		return "switched off for this scan"
	}
	f := policy.TestsAsk
	if realtest.ClassOf(c.Steps) != model.ClassAsks {
		f = policy.TestsTouch
	}
	if d := s.opts.Rules.Decide(f, p.subject, s.opts.Now()); !d.On {
		if d.Why == "built in" {
			return "switched off: a test that touches the program runs only where a person has switched it on"
		}
		return "switched off by " + d.Why
	}
	if c.At.Place == realtest.PlaceMachine {
		return p.kernel
	}
	return ""
}

// try puts the questions of one test. unasked is true when a limit, the time or the network has
// kept the answer away.
func (s *scanner) try(ctx context.Context, c candidate, p *place, t *model.Tried) (unasked bool) {
	limit := ask.TestTime
	if c.TimeS > 0 {
		limit = min(limit, time.Duration(c.TimeS)*time.Second)
	}
	ctx, cancel := context.WithTimeout(ctx, limit)
	defer cancel()
	var spot ask.Spot
	if c.At.Place != realtest.PlaceMachine {
		var why string
		if spot, why, unasked = p.service(ctx, c.Test); why != "" {
			t.Reason = why
			return unasked
		}
	}
	began := s.opts.Now()
	t.At = began.UTC().Truncate(time.Second)
	answers := Tries(ctx, p.runner, c.Test, spot, t)
	t.TookMS = max(0, s.opts.Now().Sub(began).Milliseconds())
	t.From = p.from
	switch {
	case c.At.Place == realtest.PlaceMachine:
		t.As, t.From, t.To = p.runner.Account(), "the machine itself", "the kernel of this machine"
	case spot.Address == "":
		t.As, t.To = "nobody (the beginning of the login)", "the SSH server of the login"
	default:
		t.As, t.To = "nobody (without a login)", spot.Address
	}
	for i, x := range c.Steps {
		// A question that a guard held back is none to type by hand either.
		if i < len(t.Exchange) && t.Exchange[i].Outcome != string(realtest.NotAsked) && t.Repeat == "" {
			t.Repeat = ask.Repeat(x, spot, p.target)
		}
	}
	if !slices.ContainsFunc(t.Exchange, func(x model.Exchange) bool { return x.Outcome != string(realtest.NotAsked) }) {
		t.As, t.From, t.At = "", "", time.Time{} // nothing was asked by anybody
	}
	t.Result, t.Reason = c.Judge(answers)
	switch t.Result {
	case model.TryOpen:
		t.Text, t.ShutBy = c.Says.Open, c.Says.ShutBy
	case model.TryShut:
		if len(p.also) > 0 { // one port is asked, and the door can be open on the others
			_, port, _ := net.SplitHostPort(spot.Address)
			t.Result, t.Reason = model.TryNotChecked, fmt.Sprintf("the door was not open on port %s, and the machine has such a server on port %s too, where nobody has asked", port, portList(p.also))
			return false
		}
		if t.Text = c.Says.Shut; !t.Reviewed {
			// A sentence that no person has read never says that somebody cannot get in.
			t.Title, t.Text = ask.Asked(c.Steps), ask.ShutWords(c.Test, answers)
		}
	default:
		return slices.ContainsFunc(t.Exchange, func(x model.Exchange) bool {
			return slices.Contains([]string{string(realtest.NotAsked), string(realtest.Silent), string(realtest.Refused)}, x.Outcome)
		})
	}
	if p.doubt != nil && spot.Address != "" {
		t.Doubt = p.doubt(ctx, c.Test, spot)
	}
	return false
}

// Tries puts the steps of a test one after the other, and stops at the first that brings no
// answer, because the rest could no longer decide. It is for the lab and its proofs too.
func Tries(ctx context.Context, r *ask.Runner, test *realtest.Test, spot ask.Spot, t *model.Tried) map[string]realtest.Answer {
	answers := map[string]realtest.Answer{}
	for _, x := range test.Steps {
		a, sent := r.Ask(ctx, x, spot)
		answers[x.ID] = a
		t.Exchange = append(t.Exchange, model.Exchange{Step: x.Step, Sent: sent, Outcome: string(a.Outcome), Got: a.Fields, Why: a.Why})
		if a.Outcome != realtest.Answered {
			break
		}
	}
	return answers
}

// conclude writes the results to the findings. An open door that is all that a flaw needs
// makes an unknown answer a yes, when it is sure that the program with the flaw has answered.
// Nothing here makes an answer weaker.
func (s *scanner) conclude(tr *model.TargetReport, found answers) {
	tests := map[string]realtest.Loaded{}
	for _, t := range s.tests {
		tests[t.ID] = t
	}
	byFlaw := map[string][]model.Tried{}
	for _, t := range tr.Tried {
		for _, id := range t.Flaws {
			byFlaw[id] = append(byFlaw[id], t)
		}
	}
	apply := func(f *model.Finding) {
		// What counts is what the checks said, and not what an earlier test has made of it:
		// two tests that nobody has read are still tests that nobody has read.
		said := f.Verdict
		for _, t := range byFlaw[f.ID] {
			text := t.Text
			if t.Result == model.TryNotChecked {
				text = "not checked: " + t.Reason
			}
			if t.Doubt != "" {
				text += " " + t.Doubt
			}
			if t.Kept != "" {
				text += " " + keptSays(t)
			}
			f.Tried = append(f.Tried, model.TriedDoor{Test: t.Test, Door: t.Door, Result: t.Result, Text: text, Reviewed: t.Reviewed})
			if flaw := tests[t.Test].Flaw(f.ID); t.Result == model.TryOpen && t.Doubt == "" && flaw != nil && flaw.Alone {
				stronger(f, t, said)
			}
		}
	}
	same := map[*model.Finding]bool{}
	for i := range tr.Findings {
		f := &tr.Findings[i]
		same[f] = true
		before := f.Verdict
		apply(f)
		if f.Verdict != before {
			tr.Counts.Take(before)
			tr.Counts.Add(f.Verdict)
		}
	}
	for _, r := range found { // a detection has a copy of its own
		if r.Finding != nil && !same[r.Finding] && r.Finding.Verdict.Listed() {
			same[r.Finding] = true
			apply(r.Finding)
		}
	}
}

// stronger says what an open door does to a finding when the flaw needs nothing else. before
// is the verdict of the checks.
func stronger(f *model.Finding, t model.Tried, before model.Verdict) {
	switch {
	case f.Verdict == model.VerdictExposed: // another test has said so already
		return
	case before == model.VerdictAffectedExposureUnknown:
		f.Verdict, f.Basis = model.VerdictExposed, model.BasisTriedOpen
		f.Notes = append(f.Notes, "nobody could tell from the settings whether the flaw can be reached. The real test "+t.Test+" found its door open")
		f.MissingFacts = []string{}
	case before == model.VerdictAffectedNotExposed:
		if t.Reviewed {
			f.Verdict, f.Basis = model.VerdictExposed, model.BasisTriedOpen
			f.Notes = append(f.Notes, "the settings say that the flaw cannot be reached here. The real test "+t.Test+" found its door open, and what was tried counts")
			if len(f.MissingFacts) > 0 {
				f.MissingFacts = []string{}
			}
			break
		}
		if f.Verdict != before {
			return // the two statements stand there already
		}
		// Nobody has read this test, and a reviewed check says something else. Two statements
		// stand against each other, so nobody knows.
		var read []string
		for _, e := range f.Evidence {
			if ref, ok := model.ParseUnknownPath(e.Path); ok && ref.Fact != "" && !slices.Contains(read, e.Path) {
				read = append(read, e.Path)
			}
		}
		if len(read) == 0 {
			read = []string{model.UnknownPkg}
		}
		f.Verdict, f.Basis, f.MissingFacts = model.VerdictAffectedExposureUnknown, model.BasisExposureUnknown, read
		f.Notes = append(f.Notes, "the settings say that the flaw cannot be reached here. The real test "+t.Test+", which no person has read, found its door open. One of the two is wrong")
	default:
		return
	}
	f.Priority, f.Lowering = f.Severity.Label, ""
}

// hostPlace is the way to a machine that the scan reads through a transport.
func (s *scanner) hostPlace(t collect.Transport, tr *model.TargetReport, facts *model.Facts) *place {
	p := &place{from: "the scanner", subject: s.subject(tr.Target)}
	r := &ask.Runner{Ledger: s.opts.ledger(), Rest: s.opts.testRest}
	p.runner = r
	r.Machine.Run = func(ctx context.Context, argv []string, limit time.Duration) (*ask.Output, error) {
		res, err := t.Run(collect.Fresh(ctx), argv, limit) // whether a door is open now
		if errors.Is(err, collect.ErrCommandNotFound) {
			return nil, ask.ErrNoCommand
		}
		if err != nil {
			return nil, err
		}
		return &ask.Output{Stdout: res.Stdout, Stderr: res.Stderr, ExitCode: res.ExitCode}, nil
	}
	if l, ok := t.(interface{ Lost() error }); ok {
		p.lost = l.Lost
	}
	login, ok := t.(collect.Login)
	if !ok {
		p.service = func(context.Context, *realtest.Test) (ask.Spot, string, bool) {
			return ask.Spot{}, "only a target with ssh:// or a web address has a server that can be asked over the network", false
		}
		return p
	}
	r.Machine.Hello = login.ServerHello
	r.Machine.Dial = s.opts.Open.Dial
	if r.Machine.Dial == nil {
		r.Machine.Dial = (&net.Dialer{}).DialContext
	}
	if u, err := url.Parse(tr.Target); err == nil {
		p.target = u.Hostname()
		if u.Port() != "" && u.Port() != "22" {
			p.target = "-p " + u.Port() + " " + p.target
		}
	}
	// Where the machine is and what listens on it is asked once, and only for a test that
	// needs it.
	var address netip.Addr
	var listening *model.Facts
	var asked error // why the machine did not say which address it has
	same, looked := false, false
	named := false // whether the machine has named the program of the test at hand
	owners := map[string]string{}
	p.doubt = func(ctx context.Context, test *realtest.Test, spot ask.Spot) string {
		_, port, err := net.SplitHostPort(spot.Address)
		if named || err != nil {
			return ""
		}
		key := protoOf(test) + " " + port
		if _, asked := owners[key]; !asked {
			n, _ := strconv.Atoi(port)
			owners[key] = collect.PortOwner(ctx, t, protoOf(test), n)
		}
		if realtest.RunsAs(test.At.Programs, owners[key]) {
			return ""
		}
		return "The machine does not say which program has port " + port + "."
	}
	look := func(ctx context.Context) {
		if looked {
			return
		}
		looked = true
		address, same, asked = login.SameAddress(ctx)
		listening = &model.Facts{Target: facts.Target, OS: facts.OS, Listeners: facts.Listeners}
		if same && listening.Listeners == nil {
			if err := collect.Extend(ctx, t, listening, []model.FactRequest{{Fact: model.FactListeners}}); err != nil {
				listening.Listeners = nil
			}
		}
	}
	p.subject.Address = login.Address()
	p.service = func(ctx context.Context, test *realtest.Test) (ask.Spot, string, bool) {
		p.also = nil
		if !slices.ContainsFunc(test.Steps, func(x realtest.Step) bool { return x.Step != realtest.StepSSHHello }) {
			return ask.Spot{}, "", false // the login of the scan has the answer
		}
		look(ctx)
		switch {
		case asked != nil:
			return ask.Spot{}, "the machine could not be asked which address it has", true
		case !same:
			return ask.Spot{}, "the machine does not name the address of the login as its own. Somebody translates addresses on the way, and another port there can belong to another machine", false
		}
		port, also, known, why := listener(test, listening.Listeners, address)
		if why != "" {
			return ask.Spot{}, why, listening.Listeners == nil
		}
		named, p.also = known, also
		return ask.Spot{Address: netip.AddrPortFrom(address, uint16(port)).String(), Host: p.hostName(tr.Target), TLS: port == 443 || port == 8443}, "", false
	}
	return p
}

func (p *place) hostName(target string) string {
	if h := hostOf(target); net.ParseIP(h) == nil {
		return h
	}
	return ""
}

func hostOf(target string) string {
	u, err := url.Parse(target)
	if err != nil {
		return ""
	}
	return u.Hostname()
}

// listener finds the port of the server that a test is about among those on which the
// machine says that it listens. Where the machine tells the name of the program, it has to
// be one of the test, and then it may listen on another port too, when the program speaks one
// language only. A web server, a proxy or Java can speak anything there: a question of the web
// can reach a database, or another machine behind a proxy, and block the scanner there. Ports
// of machine controls and printers are never asked. known says whether the machine told the
// name of the program. also are the other ports that would have done as well: the usual ones of
// the test, and for a program of one language each port that it has.
func listener(test *realtest.Test, listeners []model.Listener, address netip.Addr) (port int, also []int, known bool, why string) {
	if listeners == nil {
		return 0, nil, false, "nobody knows on which ports the machine listens"
	}
	proto := protoOf(test)
	best, elsewhere := 0, 0
	local, other := false, ""
	for _, l := range listeners {
		usual := slices.Contains(test.At.Ports, l.Port)
		named := slices.Contains(test.At.Programs, l.Process)
		if l.Proto != proto || !usual && !named || slices.Contains(sweep.IndustrialPorts(), l.Port) || slices.Contains(sweep.PrinterPorts(), l.Port) || l.Port < 1 {
			continue
		}
		if !usual && !realtest.MayAsk(l.Process, l.Port) {
			elsewhere = l.Port
			continue
		}
		if l.Process != "" && !named {
			other = fmt.Sprintf("port %d belongs to another program, %s", l.Port, cutText(l.Process, 40))
			continue
		}
		a, err := netip.ParseAddr(l.Address)
		switch {
		case err != nil || !a.IsUnspecified() && a.Unmap().WithZone("") != address.WithZone(""):
			local = true
			continue
		case a.Is6() && !a.Is4In6() && a.IsUnspecified() && address.Is4() && proto == "udp":
			// "::" mostly takes IPv4 too. When it does not, nothing answers, which is said.
		}
		if (usual || realtest.OneLanguage(l.Process)) && !slices.Contains(also, l.Port) {
			also = append(also, l.Port)
		}
		if best == 0 || usual && !slices.Contains(test.At.Ports, best) || slices.Index(test.At.Ports, l.Port) >= 0 && slices.Index(test.At.Ports, l.Port) < slices.Index(test.At.Ports, best) {
			best, known = l.Port, named
		}
	}
	switch {
	case best > 0:
		slices.Sort(also)
		return best, slices.DeleteFunc(also, func(p int) bool { return p == best }), known, ""
	case other != "":
		return 0, nil, false, other
	case local:
		return 0, nil, false, "the server listens on other addresses only, such as 127.0.0.1, and not on the one that the scanner reaches"
	case elsewhere > 0:
		return 0, nil, false, fmt.Sprintf("the server listens on port %d, and nobody knows what it speaks there", elsewhere)
	}
	return 0, nil, false, "no server listens on port " + portList(test.At.Ports)
}

func protoOf(test *realtest.Test) string {
	if slices.ContainsFunc(test.Steps, func(x realtest.Step) bool { return x.Step == realtest.StepUDPAsk }) {
		return "udp"
	}
	return "tcp"
}

func portList(ports []int) string {
	var out []string
	for _, p := range ports {
		out = append(out, strconv.Itoa(p))
	}
	return strings.Join(out, ", ")
}

// webPlace is the way to a web address. A name is looked up once, and everything that follows
// is about the address that came: what a person has switched for a network holds for a name in
// it too, the connections to a machine are counted together whatever name it was called by, and
// all questions go to one machine.
func (s *scanner) webPlace(ctx context.Context, target string) *place {
	p := &place{from: "the scanner", subject: s.subject(target), runner: &ask.Runner{Ledger: s.opts.ledger(), Rest: s.opts.testRest}}
	p.kernel = "a web address has no login through which its kernel could be asked"
	switch {
	case s.opts.Dial != nil:
		p.runner.Machine.Dial = s.opts.Dial
	case s.opts.HTTPClient == nil:
		p.runner.Machine.Dial = (&net.Dialer{}).DialContext
	}
	u, err := url.Parse(target)
	if err != nil {
		u = &url.URL{}
	}
	p.subject.Address = s.address(ctx, u.Hostname())
	p.service = func(_ context.Context, test *realtest.Test) (ask.Spot, string, bool) {
		if p.runner.Machine.Dial == nil {
			return ask.Spot{}, "the scan has no connection that it may use for it", false
		}
		if test.At.Place != realtest.PlaceWeb || u.Hostname() == "" {
			return ask.Spot{}, "a web address is asked only as a web server", false
		}
		if !p.subject.Address.IsValid() {
			return ask.Spot{}, "the name has no address that the scanner may connect to", true
		}
		port := u.Port()
		if port == "" {
			port = map[bool]string{true: "443", false: "80"}[u.Scheme == "https"]
		}
		n, _ := strconv.Atoi(port)
		if slices.Contains(sweep.IndustrialPorts(), n) || slices.Contains(sweep.PrinterPorts(), n) {
			return ask.Spot{}, "the port is one of machine controls and printers, which are not tested", false
		}
		if u.Scheme != "https" && slices.ContainsFunc(test.Steps, func(x realtest.Step) bool { return x.Step == realtest.StepTLSHello }) {
			return ask.Spot{}, "the address is one without TLS", false
		}
		return ask.Spot{Address: net.JoinHostPort(p.subject.Address.String(), port), Host: p.hostName(target), TLS: u.Scheme == "https"}, "", false
	}
	return p
}

// clouds are addresses of the services with which a cloud tells a machine its secrets. Others
// are link-local.
var clouds = []netip.Addr{netip.MustParseAddr("fd00:ec2::254"), netip.MustParseAddr("fd20:ce::254"), netip.MustParseAddr("100.100.100.200"), netip.MustParseAddr("168.63.129.16")}

// lookupOutside leaves out what a name can lead to and nobody has named: the scanner itself and
// the services of a cloud around it. Whoever owns the name could change it between the scan and
// the question. A number in a target is the word of the person who typed it.
func lookupOutside(ctx context.Context, host string) ([]netip.Addr, error) {
	list, err := net.DefaultResolver.LookupNetIP(ctx, "ip", host)
	if h := strings.ToLower(strings.TrimSuffix(host, ".")); h == "localhost" || strings.HasSuffix(h, ".localhost") {
		return list, err
	}
	return slices.DeleteFunc(list, inside), err
}

func inside(a netip.Addr) bool {
	a = a.Unmap().WithZone("")
	return a.IsLoopback() || a.IsUnspecified() || a.IsLinkLocalUnicast() || a.IsMulticast() || slices.Contains(clouds, a)
}

// address is where a web address leads: one IP address, or none that is valid.
func (s *scanner) address(ctx context.Context, host string) netip.Addr {
	if a, err := netip.ParseAddr(host); err == nil {
		return a.Unmap()
	}
	if host == "" {
		return netip.Addr{}
	}
	lookup := s.opts.Lookup
	if lookup == nil {
		lookup = lookupOutside
	}
	ctx, cancel := context.WithTimeout(ctx, ask.ConnectTime)
	defer cancel()
	list, err := lookup(ctx, host)
	if err != nil || len(list) == 0 {
		return netip.Addr{}
	}
	// IPv4 first: a name often has an IPv6 address that the scanner has no way to.
	if i := slices.IndexFunc(list, func(a netip.Addr) bool { return a.Unmap().Is4() }); i >= 0 {
		return list[i].Unmap()
	}
	return list[0]
}

func (s *scanner) subject(target string) policy.Subject {
	out := policy.Subject{Target: target}
	if s.opts.Subject != nil {
		out = s.opts.Subject(target)
		out.Target = target
	}
	return out
}

func (o Options) ledger() *ask.Ledger {
	if o.testLedger != nil {
		return o.testLedger
	}
	return ask.Shared
}

func cutText(s string, most int) string {
	if r := []rune(s); len(r) > most {
		return string(r[:most-3]) + "..."
	}
	return s
}
