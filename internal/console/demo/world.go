package demo

import (
	"cmp"
	"context"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"provaset/internal/console/core"
	"provaset/internal/model"
	"provaset/internal/policy"
)

// Size names an estate of the sample.
type Size string

const (
	// Unclaimed has no user yet: the first start.
	Unclaimed Size = "setup"
	// Empty has users and no machine.
	Empty Size = "none"
	Small Size = "3"
	Usual Size = "41"
	Large Size = "500"
	// One is a single server with 1,178 open CVEs in its kernel. Waiting is the same one with
	// the newest kernel: nothing can be fixed, and packages wait for their maker.
	One     Size = "1"
	Waiting Size = "1w"
)

// Sizes returns every size.
func Sizes() []Size { return []Size{Unclaimed, Empty, Small, Usual, Large, One, Waiting} }

// Options change an estate, for pages that show something out of the
// ordinary.
type Options struct {
	Size Size
	// Stale: the detection content is 9 days old.
	Stale bool
	// AllRead: every machine was checked.
	AllRead bool
	// Pace is how long the check of one machine takes in real time. 0 means
	// 1 second for each of its 4 steps.
	Pace time.Duration
	// Hostile puts markup and control characters into every text that comes
	// from machines, content and people, to test the pages.
	Hostile bool
	// Broken is what happens to the list of findings: "slow" never gets ready,
	// "fail" ends with an error of the server. For the error pages.
	Broken string
	// Many gives the 500 machines about 50,000 findings: each flaw of the
	// version data is there 16 times, under numbers of its own that no
	// detection has. For the speed of the pages.
	Many bool
	// Stopped: somebody has stopped everything.
	Stopped bool
	// Gaps: containers that nobody looked into, a program with the old code, a clock that
	// ran ahead and files of the content that could not be used. See leaveGaps.
	Gaps bool
	// Unread: nobody has read the checks of the content, and they say what they should not.
	Unread bool
}

// copies is how often Options.Many has each flaw of the version data.
const copies = 16

// World is one estate with everything that belongs to it. All methods of the
// services lock it, so it can be used by a browser with several requests at
// once.
type World struct {
	mu   sync.Mutex
	opts Options
	// unread are the checks of the sample as Options.Unread has them.
	unread struct {
		sync.Mutex
		made map[string]*model.Detection
	}
	// wrongTokens counts the tries to claim the console.
	wrongTokens int
	// later moves the clock of the sample when work has been done.
	later time.Duration

	machines []*machine
	findings []*finding
	// findingAt finds a finding by its id.
	findingAt map[string]*finding
	rows      lastRows
	machineAt map[string]*machine

	exceptions   []*exception
	scans        []*scan
	changed      map[string][]core.ScanThing // what each scan changed, by its id
	schedules    []core.Schedule
	policies     []core.TargetPolicy // the newest first
	filters      []core.SavedFilter
	credentials  []core.Credential
	hostKeys     []core.HostKey
	reports      []core.Report
	templates    []core.ReportTemplate
	brands       []core.Brand
	logos        map[string][]byte // by brand
	plans        []core.ReportPlan
	baskets      map[string][]core.BasketItem // by the id of a user
	pictures     map[string][]byte            // logos of single reports
	reporting    core.ReportSettings
	drawn        sync.Map // what report_files.go has read and drawn for a report, by its id
	users        []*user
	sessions     map[string]*session
	tokens       []core.APIToken
	audit        []core.AuditEntry // the newest first
	discoveries  []core.Discovery
	leftOut      []core.LeftOutAddress
	hosts        map[string][]core.DiscoveredHost
	destinations []core.Destination
	deliveries   []core.Delivery
	reviews      []core.Review // the newest first
	drafts       []*reviewFile
	history      sampleHistory
	setupToken   string
	desk         desk
	stop         *core.Stop // set while everything is stopped
	testRules    core.TestRules

	// The logs, made when somebody looks at them for the first time: see logs.go.
	logs    map[string]*runRecord // by scan and place
	logList []*runRecord          // the newest first
	said    map[string]*drafted
	// services is what listens and runs, by machine: see running.go.
	services map[string]watchedServices
	watched  []core.LogWatch
}

type machine struct {
	core.Machine
	address  string
	platform string // "debian-12"
	packages map[string][2]string
	unknown  []model.UnknownFact
	raw      string // the error text of the last scan
	waiting  time.Time
	result   core.AccessResult
	// conditions are what the scan read for its answers, by their ids.
	conditions map[string]model.ConditionRead
}

type finding struct {
	core.Finding
	place   int // the order in which findings were stored
	machine *machine
	result  *model.Finding
	events  []core.FindingEvent // the oldest first
}

type exception struct {
	core.Exception
	covered []core.CoveredFinding
}

// New makes an estate.
func New(opts Options) *World {
	if opts.Size == "" {
		opts.Size = Usual
	}
	if opts.Pace == 0 {
		opts.Pace = 4 * time.Second
	}
	w := &World{opts: opts, findingAt: map[string]*finding{}, machineAt: map[string]*machine{}, sessions: map[string]*session{}, hosts: map[string][]core.DiscoveredHost{}, testRules: core.TestRules{Policies: []policy.Rule{}}}
	w.build()
	if opts.Gaps {
		w.leaveGaps()
	}
	w.addDesk()
	w.watchOne()
	if opts.Hostile {
		w.makeHostile()
		w.makeDeskHostile()
	}
	return w
}

// now is the clock of the sample.
func (w *World) now() time.Time { return Now.Add(w.later) }

func (w *World) stale() bool { return w.opts.Stale }

type worldKey struct{}

// With puts an estate into a context. The services use the one they find
// there.
func With(ctx context.Context, w *World) context.Context {
	return context.WithValue(ctx, worldKey{}, w)
}

// services is what every stand-in embeds.
type services struct{ usual *World }

// open locks the estate of a request and lets its running work go on.
func (s services) open(ctx context.Context) (*World, func()) {
	w, _ := ctx.Value(worldKey{}).(*World)
	if w == nil {
		w = s.usual
	}
	w.mu.Lock()
	w.goOn()
	for _, m := range w.machineAt {
		m.Outdated = core.Outdated(m.LastGoodScanAt, w.now())
	}
	return w, w.mu.Unlock
}

// Services returns a stand-in behind every interface. A context without an
// estate gets w.
func Services(w *World) core.Services {
	s := services{usual: w}
	all := new(core.Services)
	*all = others(s)
	desks(s, all, func() time.Time { return Now })
	return *all
}

// others are the stand-ins that are written here. desks adds the real services
// for work, activity and appearance.
func others(s services) core.Services {
	return core.Services{
		Setup: setup{services: s}, Auth: auth{services: s}, Users: users{services: s}, Tokens: tokens{services: s}, Machines: machines{services: s},
		Credentials: credentials{services: s}, HostKeys: hostKeys{services: s}, Scans: scans{services: s}, Schedules: schedules{services: s},
		Findings: findings{services: s}, Exceptions: exceptions{services: s}, Targets: targets{services: s}, SavedFilters: savedFilters{services: s},
		Content: content{services: s}, Reviews: reviews{services: s}, Reports: reports{services: s}, Discoveries: discoveries{services: s},
		Destinations: destinations{services: s}, Audit: audit{services: s}, Dashboard: dashboard{services: s},
		InUse: inUse{services: s},
	}
}

// page cuts one page out of a list. The cursor is the number of the first
// row, together with the name of the list, so that it fits no other one.
func page[T any](name string, items []T, p core.Page) (core.List[T], error) {
	from := 0
	if p.Cursor != "" {
		n, ok := strings.CutPrefix(p.Cursor, name+"-")
		var err error
		if from, err = strconv.Atoi(n); !ok || err != nil || from < 0 {
			return core.List[T]{Items: []T{}}, core.Invalidf("cursor", "The position in the list is not valid. Open the list again.")
		}
	}
	from = min(from, len(items))
	to := min(from+p.Size(), len(items))
	out := core.List[T]{Items: append([]T{}, items[from:to]...)}
	if to < len(items) {
		out.Next = name + "-" + strconv.Itoa(to)
	}
	return out, nil
}

// find returns the place of the element that f accepts, or an error that says
// what was not found.
func find[T any](items []T, what string, f func(T) bool) (int, error) {
	i := slices.IndexFunc(items, f)
	if i < 0 {
		return -1, core.NotFoundf("There is no such %s, or no longer.", what)
	}
	return i, nil
}

func fold(a, b string) int { return cmp.Compare(strings.ToLower(a), strings.ToLower(b)) }

func contains(text, part string) bool {
	return strings.Contains(strings.ToLower(text), strings.ToLower(part))
}

// record adds an entry to the audit log of the estate.
func (w *World) record(p core.Principal, action core.Action, kind, id, name string, details map[string]string) {
	e := p.Entry(w.now(), action, core.Object{Kind: kind, ID: id, Name: name})
	e.Details = details
	w.audit = append([]core.AuditEntry{e}, w.audit...)
}
