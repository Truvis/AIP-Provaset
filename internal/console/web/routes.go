package web

import (
	"errors"
	"fmt"
	"net/http"
	"slices"
	"strings"

	"provaset/internal/console/core"
)

// Handler answers one route. It runs after the request was admitted, so
// r.Principal has the role that the route declares. An error becomes an error
// page or a JSON error, depending on the route. A handler returns an error
// before it has written anything, or not at all.
type Handler func(w http.ResponseWriter, r *Request) error

// Route is one line of the route table. The table is the only way to serve
// something: a route without a declared access stops the console at start.
type Route struct {
	// Method is GET, POST, PATCH or DELETE. GET also answers HEAD. A GET
	// route must not change anything.
	Method string
	// Pattern is a path in the syntax of http.ServeMux.
	Pattern string
	// Access says who may call it. The zero value is an error.
	Access Access
	// Proof asks for a proof of identity that is not older than
	// core.ProofMaxAge.
	Proof bool
	// Live marks an answer that a page polls. Such a request does not count
	// as activity of the user, so an open page does not keep a session alive.
	Live bool
	// Urgent marks a page that has to come when the database cannot be written: the
	// stop of everything. Activity is not noted for it, because that waits for the
	// database and refuses the request when it stays busy.
	Urgent bool
	// MaxBody is the most bytes of the request body. 0 means DefaultMaxBody.
	MaxBody int64
	// Handler is nil while the page is not built. The route then answers with
	// not_implemented, after the same checks.
	Handler Handler
	// Coming says that the page is not built yet, and that this is no mistake.
	Coming bool
	// Doc describes a route of the API. docs/openapi.yaml is made from it.
	Doc Doc
}

// Doc describes a route of the API.
type Doc struct {
	Summary string
	// Query names the parameters, each "name: what it does".
	Query []string
	// Body and Answer are zero values of the types that the route reads and
	// sends. A nil Answer means a file, or no content.
	Body, Answer any
	// Status is the status of a success. 0 means 200.
	Status int
	// File is the content type of an answer that is a file.
	File string
}

const (
	// DefaultMaxBody is the limit of a request body.
	DefaultMaxBody = 1 << 20
	// ImportMaxBody is the limit for the CSV import of machines.
	ImportMaxBody = 5 << 20
)

// Access says who may call a route. Use one of the values below or Need.
type Access struct {
	kind  accessKind
	roles []core.Role
}

type accessKind int

const (
	accessUndeclared accessKind = iota
	accessAlways
	accessSetup
	accessPublic
	accessAnySession
	accessCodePending
	accessSignedIn
	accessRoles
)

var (
	// Always needs nothing, not even a finished setup: the health check and
	// the static files.
	Always = Access{kind: accessAlways}
	// SetupOnly works while the console has no user, and never again.
	SetupOnly = Access{kind: accessSetup}
	// Public needs no session: the login page.
	Public = Access{kind: accessPublic}
	// AnySession needs a session, also one that waits for the one-time code:
	// signing out.
	AnySession = Access{kind: accessAnySession}
	// CodePending needs a session that waits for the one-time code.
	CodePending = Access{kind: accessCodePending}
	// SignedIn needs a session of any user, also of one who has to set a
	// password or one-time codes first: the account page.
	SignedIn = Access{kind: accessSignedIn}
)

// Need asks for at least one of the roles. A role that includes another one
// counts: see core.Roles.
func Need(roles ...core.Role) Access { return Access{kind: accessRoles, roles: roles} }

func (a Access) String() string {
	switch a.kind {
	case accessAlways:
		return "always"
	case accessSetup:
		return "setup only"
	case accessPublic:
		return "public"
	case accessAnySession:
		return "any session"
	case accessCodePending:
		return "code pending"
	case accessSignedIn:
		return "signed in"
	case accessRoles:
		names := make([]string, len(a.roles))
		for i, r := range a.roles {
			names[i] = string(r)
		}
		return strings.Join(names, " or ")
	}
	return "UNDECLARED"
}

// Roles returns the roles that Need was given.
func (a Access) Roles() []core.Role { return slices.Clone(a.roles) }

// openRoutes lists every route that works without a session. To open one
// more, both the table and this list must change.
var openRoutes = []string{
	"GET /healthz",
	"GET /static/{path...}",
	"GET /setup",
	"POST /setup",
	"GET /login",
	"POST /login",
	// The colours of the organisation, which the page for signing in needs.
	"GET /appearance/{file}",
	// A wall screen has a key of its own and no session (routes_wall.go).
	"GET /wall",
	"GET /wall/open",
	"GET /wall/data",
}

// API tells whether the route belongs to the JSON API. Its errors are JSON
// and it accepts tokens.
func (r Route) API() bool { return strings.HasPrefix(r.Pattern, "/api/") }

// limited tells whether the route is a page that has to be ready within
// Options.PageLimit. Files take as long as they take.
func (r Route) limited() bool {
	return r.Method == http.MethodGet && !r.API() && !strings.HasSuffix(r.Pattern, "/export") && !strings.HasSuffix(r.Pattern, "/file") && r.Pattern != "/tasks/calendar" && !strings.Contains(r.Pattern, "/files/") && r.Pattern != "/reports/draft"
}

func (r Route) name() string { return r.Method + " " + r.Pattern }

// check returns every problem of one route.
func (r Route) check() error {
	var problems []error
	problem := func(format string, args ...any) {
		problems = append(problems, fmt.Errorf("route %s: %s", r.name(), fmt.Sprintf(format, args...)))
	}
	if !slices.Contains([]string{http.MethodGet, http.MethodPost, http.MethodPatch, http.MethodDelete}, r.Method) {
		problem("the method must be GET, POST, PATCH or DELETE")
	}
	if !strings.HasPrefix(r.Pattern, "/") || strings.ContainsAny(r.Pattern, " \t") {
		problem("the pattern must be a path")
	}
	if strings.HasSuffix(r.Pattern, "/") {
		problem("a pattern that ends in / matches everything below it. Write /{$} for the start page")
	}
	switch r.Access.kind {
	case accessUndeclared:
		problem("it does not declare who may call it")
	case accessRoles:
		if len(r.Access.roles) == 0 {
			problem("it names no role")
		}
		for _, role := range r.Access.roles {
			if !role.Valid() {
				problem("there is no role %q", role)
			}
		}
	case accessAlways, accessSetup, accessPublic:
		if !slices.Contains(openRoutes, r.name()) {
			problem("it needs no session and is not on the list of open routes")
		}
		if r.Proof {
			problem("a proof of identity needs a session")
		}
	}
	if r.API() && r.Access.kind != accessRoles {
		problem("a route of the API must name a role")
	}
	if r.API() && (r.Doc.Summary == "") {
		problem("a route of the API needs a description")
	}
	if r.Live && r.Method != http.MethodGet {
		problem("only GET can be live")
	}
	if r.MaxBody < 0 {
		problem("the limit of the body is negative")
	}
	return errors.Join(problems...)
}

// checkRoutes checks the whole table.
func checkRoutes(routes []Route) error {
	var problems []error
	seen := map[string]bool{}
	for _, r := range routes {
		if err := r.check(); err != nil {
			problems = append(problems, err)
		}
		if seen[r.name()] {
			problems = append(problems, fmt.Errorf("route %s: it is in the table twice", r.name()))
		}
		seen[r.name()] = true
	}
	return errors.Join(problems...)
}

// area is a part of the table with a name. Each has a file of its own,
// routes_<area>.go, next to it the handlers and a file in testdata/routes with
// who may do what.
type area struct {
	name   string
	routes []Route
}

func (s *Server) areas() []area {
	return []area{
		{"system", s.systemRoutes()},
		{"account", s.accountRoutes()},
		{"look", s.frameRoutes()},
		{"dashboard", s.dashboardRoutes()},
		{"findings", s.findingRoutes()},
		{"machines", s.machineRoutes()},
		{"credentials", s.credentialRoutes()},
		{"scans", s.scanRoutes()},
		{"schedules", s.scheduleRoutes()},
		{"log_pages", s.logPageRoutes()},
		{"discovery", s.discoveryRoutes()},
		{"tasks", s.taskRoutes()},
		{"activity", s.activityRoutes()},
		{"reports", slices.Concat(s.reportRoutes(), s.customReportRoutes())},
		{"own_reports", s.ownReportRoutes()},
		{"detections", s.detectionRoutes()},
		{"review", s.reviewRoutes()},
		{"settings", s.settingRoutes()},
		{"wall", s.wallRoutes()},
		{"api", s.apiRoutes()},
		{"api_reports", s.customReportAPI()},
		{"api_work", s.workRoutes()},
		{"api_logs", s.logRoutes()},
		{"api_attacks", s.attackRoutes()},
	}
}

// Routes returns the whole table, one area after the other. The matrix test
// and the comparison with docs/openapi.yaml read it.
func (s *Server) Routes() []Route {
	var all []Route
	for _, a := range s.areas() {
		all = append(all, a.routes...)
	}
	return all
}

// Short names for the tables.
const (
	get    = http.MethodGet
	post   = http.MethodPost
	patch  = http.MethodPatch
	remove = http.MethodDelete
)

var (
	viewer      = Need(core.RoleViewer)
	contributor = Need(core.RoleContributor)
	operator    = Need(core.RoleOperator)
	reviewer    = Need(core.RoleReviewer)
	admin       = Need(core.RoleAdmin)
	// auditor is for the audit log, which an admin reads too.
	auditor = Need(core.RoleAdmin, core.RoleAuditor)
)
