package web

import (
	"context"
	"errors"
	"net/http"
	"net/url"
	"slices"
	"strings"

	"provaset/internal/console/core"
	"provaset/internal/model"
)

// One CVE on all machines: which have it and whether it applies there, of which nobody
// knows, and which do not have it, each with its reason. The search leads here.

// cvePage is the data of areas/vulnerabilities/cve.html.
type cvePage struct {
	core.CVEPage
	Rated   bool // somebody has given a severity
	Summary string
	Attack  *vulnAttack
	Record  string // the address at cve.org
	// Head says how many machines have it, and NoData that nothing names the number.
	Head          string
	NoData        bool
	NoContent     bool // nobody can say so yet
	Watching      bool
	Groups        []cveGroup
	Fix           *Button
	Nothing       *Empty
	One           bool // the list of one group, with its pages
	Back          string
	Foot          Pager
	AttackMissing string
	Containers    string // on machines that no scan looks into
	Check         string // the page of a check for it that nobody has read
}

type cveGroup struct {
	Title, Href string
	N           int
	Rows        []cveRow
}

type cveRow struct {
	Name, Href, System, Icon string
	Answer                   core.Answer // "" for a machine that does not have it
	Why                      string
	Code                     string // what was read, before Why
	Tried                    string // what a real test said, when, and who has read the test
}

// cveShown is how many machines of a group the page shows at first.
const cveShown = 10

var cveGroups = []struct {
	show, title string
	mark        model.WhyMark
}{{"has", "Has it", model.MarkHas}, {"unknown", "Not known", model.MarkUnknown}, {"clear", "Does not have it", model.MarkHasNot}}

func (s *Server) cvePage(w http.ResponseWriter, r *Request) error {
	id := r.PathValue("id")
	m := cveNumber.FindStringSubmatch(id)
	if m == nil || !core.IsCVE(strings.ToUpper(m[1])) { // an entry of a feed that has no number
		if len(id) > 200 {
			return core.NotFoundf("There is no such number.")
		}
		det, err := s.opts.Services.Content.Detection(r.Context(), r.Principal, id)
		if errors.Is(err, core.ErrNotFound) {
			return core.NotFoundf("There is no such number.")
		} else if err != nil {
			return err
		}
		SeeOther(w, r, "/settings/content/checks/"+url.PathEscape(det.Row.ID))
		return nil
	}
	if up := strings.ToUpper(m[1]); up != id {
		SeeOther(w, r, "/cve/"+up)
		return nil
	}
	ctx, p, services := r.Context(), r.Principal, s.opts.Services
	x, err := services.Attacks.CVE(ctx, p, id)
	if err != nil {
		return err
	}
	page := &cvePage{CVEPage: x, Rated: x.Severity.Label.Rank() > 0, Record: "https://www.cve.org/CVERecord?id=" + id, Summary: title(x.Title, 400)}
	if page.Summary == id {
		page.Summary = ""
	}
	if x.Automatic != "" {
		page.Check = checkHref(x.Automatic)
	}
	if page.Watching, err = services.Inbox.Watching(ctx, p, core.On{Kind: core.OnCVE, ID: id}); err != nil {
		return err
	}
	if x.Attacks.Answer == core.AttackUsed {
		if page.Attack, err = s.vulnAttack(ctx, r, []string{id}); err != nil {
			return err
		}
	}
	if missing := x.Attacks.Missing; missing != "" && x.Known { // the page says already that nobody knows the number
		page.AttackMissing = sentence(core.AttacksMissingText(missing))
	}
	show := r.URL.Query().Get("show")
	switch {
	case !x.Known:
		status, err := services.Content.Status(ctx, p)
		if err != nil {
			return err
		}
		if status.Active {
			page.NoData = true
			break
		}
		// Without content nobody can say that there is no data about the number.
		page.NoContent = true
		page.Nothing = &Empty{Icon: "layers", Head: "The detection content is not loaded yet", Text: "Update it in the settings, then this page knows about the number."}
		if status.Loading {
			page.Nothing.Text = "That takes a moment after a start. Open this page again then."
		} else if s.mayOpen(p, "/settings/content") {
			page.Nothing.Actions = []Button{{Href: "/settings/content", Text: "Detection content", Icon: "layers"}}
		}
	case x.Machines == 0:
		page.Nothing = &Empty{Icon: "machines", Head: "No machine yet"}
		if s.mayOpen(p, "/machines/new") {
			page.Nothing.Actions = []Button{{Href: "/machines/new", Text: "Add a machine", Icon: "plus", Main: true}}
		}
	default:
		page.Head = cveHead(x)
		if page.Containers, err = s.containersAnywhere(ctx, r); err != nil {
			return err
		}
		for _, g := range cveGroups {
			if show != "" && show != g.show {
				continue
			}
			group := cveGroup{Title: g.title}
			if group.N = map[model.WhyMark]int{model.MarkHas: x.Have, model.MarkUnknown: x.Unknown, model.MarkHasNot: x.Clear}[g.mark]; group.N == 0 {
				continue
			}
			ask := core.Page{Limit: cveShown}
			if page.One = show == g.show; page.One {
				ask = core.Page{Limit: 50, Cursor: r.URL.Query().Get("cursor")}
			}
			marks := []model.WhyMark{g.mark}
			if g.mark == model.MarkUnknown {
				marks = append(marks, model.MarkSee)
			}
			list, err := services.Attacks.Machines(ctx, p, id, core.CVEMachineFilter{Marks: marks}, ask)
			if err != nil {
				return err
			}
			for _, y := range list.Items {
				row, err := s.cveRow(ctx, r, y)
				if err != nil {
					return err
				}
				group.Rows = append(group.Rows, row)
			}
			if page.One {
				page.Back, page.Foot = "/cve/"+id, newPager(r, len(list.Items), list.Next, count(group.N, "machine", "machines"))
			} else if list.Next != "" {
				group.Href = "/cve/" + id + "?show=" + g.show
			}
			page.Groups = append(page.Groups, group)
		}
	}
	return s.Render(w, r, http.StatusOK, "cve", id, page)
}

// cveHead is the answer in one line. "No machine has it" needs every machine to be known, also
// those that are paused.
func cveHead(x core.CVEPage) string {
	var head string
	switch {
	case x.Have == 0 && x.Unknown == 0 && x.Machines == 1:
		return "The machine does not have it"
	case x.Have == 0 && x.Unknown == 0:
		return "None of your " + num(x.Machines) + " machines has it"
	case x.Have == 0:
		head = "No machine is known to have it"
	default:
		head = plural(x.Have, "1 machine has it", "%s machines have it")
	}
	if x.Unknown > 0 {
		head += ", " + num(x.Unknown) + " not known"
	}
	return head
}

// cveRow is one machine. For one that has the CVE it says what was read, as the page of the
// vulnerability does.
func (s *Server) cveRow(ctx context.Context, r *Request, m core.CVEMachine) (cveRow, error) {
	row := cveRow{Name: core.Visible(m.Machine.Name, 100), Href: "/machines/" + m.Machine.ID, System: core.Visible(m.OS, 60), Icon: machineIcon(m.Kind, m.OS), Why: core.Visible(m.Reason, 300)}
	if m.Mark == model.MarkUnknown {
		row.Answer = core.AnswerNotChecked
	}
	if m.FindingID != "" {
		row.Answer, row.Href = m.Applies, vulnHrefOn(m.Vulnerability, m.Machine.ID)+"#on-"+m.Machine.ID
		d, err := s.opts.Services.Findings.Get(ctx, r.Principal, m.FindingID)
		if err != nil && !errors.Is(err, core.ErrNotFound) {
			return row, err
		}
		conditions := core.ConditionsOf(d.Finding, d.Result, d.Detection, "", d.Conditions)
		if a := core.Explain(d.Finding, conditions); err == nil && a.Answer == m.Applies && a.Why != "" {
			row.Why = core.Visible(a.Why, 200)
			if slices.ContainsFunc(conditions, func(c core.AppliesCondition) bool { return c.Code && c.Read == a.Why }) {
				if row.Code, row.Why = row.Why, ""; m.Applies == core.AnswerProtected {
					row.Why = "stands in the way"
				}
			}
		} else if m.Installed != "" {
			row.Code, row.Why = m.Installed, "has the flaw"
		}
		if len(d.Tried) > 0 && d.Tried[0].Result != model.TryNotChecked {
			t := triedRows(r.Now, d.Tried[:1], d.Finding.DetectionID)[0]
			if row.Tried = t.About; strings.TrimSuffix(t.Answer, ".") != strings.TrimSuffix(row.Why, ".") {
				row.Tried = t.Answer + " " + t.About
			}
		}
	} else if m.Mark == model.MarkHasNot && m.Installed != "" && m.Fixed != "" {
		row.Code, row.Why = m.Installed, "has the fix"
	}
	switch {
	case m.Paused && m.CheckedAt.IsZero():
		row.Why = join(row.Why, "paused, never scanned")
	case m.Paused:
		row.Why = join(row.Why, "paused, read "+atTime(r.Now, m.CheckedAt))
	case m.FindingID != "" && m.Trouble != core.TroubleNone, !m.CheckedAt.IsZero() && m.Mark == model.MarkHas && daysFrom(r.Now, m.CheckedAt) < 0:
		row.Why = join(row.Why, "read "+atTime(r.Now, m.CheckedAt)) + sinceThen(m.Trouble)
	}
	return row, nil
}

func join(a, b string) string {
	if a == "" {
		return b
	}
	return strings.TrimSuffix(a, ".") + ", " + b
}

// machineIcon is the picture of a machine, by how it is reached and its system.
func machineIcon(kind core.AccessKind, system string) string {
	low := strings.ToLower(system)
	has := func(list ...string) bool {
		return slices.ContainsFunc(list, func(s string) bool { return strings.Contains(low, s) })
	}
	switch {
	case kind == core.AccessWeb:
		return "globe"
	case strings.HasPrefix(low, "windows") && !has("server"):
		return "desktop"
	case has("fortios", "pan-os", "ios xe", "junos", "routeros", "firewall"):
		return "net"
	}
	return "server"
}

// cveWatch is "Tell me when there is": a message as soon as the content names the number.
func (s *Server) cveWatch(w http.ResponseWriter, r *Request) error {
	id := strings.ToUpper(r.PathValue("id"))
	if !core.IsCVE(id) {
		return core.NotFoundf("There is no such number.")
	}
	form, err := FormOf(r)
	if err != nil {
		return err
	}
	yes := form.Get("watch") != "no"
	if err := s.opts.Services.Inbox.Watch(r.Context(), r.Principal, core.On{Kind: core.OnCVE, ID: id}, yes); err != nil {
		return err
	}
	return s.Done(w, r, "/cve/"+id, Flash{Lead: map[bool]string{true: "You get a message when there is something", false: "You get no message"}[yes]})
}
