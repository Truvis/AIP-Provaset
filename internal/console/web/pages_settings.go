package web

import (
	"fmt"
	"net"
	"net/http"
	"net/url"
	"reflect"
	"slices"
	"strconv"
	"strings"

	"provaset/internal/console/core"
	"provaset/internal/model"
)

// DetectionsPage lists what the active content can check. The filter has q,
// severity, tier, kev, reviewed, probe, conditions, platform, found, origin,
// group, product, type and tag. Words has what the last four can be.
type DetectionsPage struct {
	Filter     Query                `json:"filter"`
	Content    core.ContentStatus   `json:"content"`
	Counts     core.DetectionCounts `json:"counts"`
	Words      core.DetectionWords  `json:"words"`
	Detections []core.DetectionRow  `json:"detections"`
	Next       string               `json:"next,omitempty"`
}

// detectionFilters are the parameters that detectionFilter reads.
var detectionFilters = []string{"q", "severity", "tier", "kev", "reviewed", "probe", "conditions", "platform", "found", "origin", "group", "product", "type", "tag"}

func detectionFilter(q Query) (f core.DetectionFilter, err error) {
	if err := only(q, detectionFilters...); err != nil {
		return f, err
	}
	severity, err := pick(q, "severity", "", strs(model.Levels())...)
	if err != nil {
		return f, err
	}
	f = core.DetectionFilter{Query: q.Get("q"), Severity: model.Level(severity), Tier: model.Tier(q.Get("tier")), Platform: q.Get("platform"),
		Group: q.Get("group"), Product: q.Get("product"), Type: q.Get("type"), Tag: q.Get("tag")}
	origin, err := pick(q, "origin", "", string(core.OriginDetection), string(core.OriginFeed))
	if err != nil {
		return f, err
	}
	f.Origin = core.Origin(origin)
	for name, to := range map[string]**bool{"kev": &f.KEV, "reviewed": &f.Reviewed, "probe": &f.Probe, "conditions": &f.Conditions, "found": &f.Found} {
		v, err := pick(q, name, "", "true", "false")
		if err != nil {
			return f, err
		}
		if v != "" {
			yes := v == "true"
			*to = &yes
		}
	}
	return f, nil
}

func (s *Server) detections(w http.ResponseWriter, r *Request) error {
	q := queryOf(r, nil)
	f, err := detectionFilter(q)
	if err != nil {
		return err
	}
	content := s.opts.Services.Content
	data := DetectionsPage{Filter: q}
	if data.Content, err = content.Status(r.Context(), r.Principal); err != nil {
		return err
	}
	if data.Counts, err = content.Counts(r.Context(), r.Principal, f); err != nil {
		return err
	}
	if data.Words, err = content.Words(r.Context(), r.Principal); err != nil {
		return err
	}
	list, err := content.Detections(r.Context(), r.Principal, f, r.Page())
	if err != nil {
		return err
	}
	data.Detections, data.Next = list.Items, next(r, list.Next)
	return s.Render(w, r, http.StatusOK, "detections", "Detections", data)
}

// DetectionPage is one detection: how it decides, on what it rests, who
// reviewed it and which machines it hits.
type DetectionPage struct {
	core.DetectionDetail
	Findings []core.Finding      `json:"findings"`
	Next     string              `json:"next,omitempty"`
	Counts   []core.FindingCount `json:"counts"`
}

func (s *Server) detection(w http.ResponseWriter, r *Request) error {
	id := r.PathValue("id")
	d, err := s.opts.Services.Content.Detection(r.Context(), r.Principal, id)
	if err != nil {
		return err
	}
	f := core.FindingFilter{DetectionID: id, States: []core.FindingState{core.FindingOpen}}
	list, err := s.opts.Services.Findings.List(r.Context(), r.Principal, f, core.SortFindingUrgency, core.Descending, r.Page())
	if err != nil {
		return err
	}
	data := DetectionPage{DetectionDetail: d, Findings: list.Items, Next: next(r, list.Next)}
	if data.Counts, err = s.opts.Services.Findings.Count(r.Context(), r.Principal, core.FindingFilter{DetectionID: id}); err != nil {
		return err
	}
	return s.Render(w, r, http.StatusOK, "detection", core.Visible(d.Row.ID, 100), data)
}

// ReviewPage lists the detection files that wait for a person, and the
// decisions of the past.
type ReviewPage struct {
	Items   []core.ReviewItem `json:"items"`
	Decided []core.Review     `json:"decided"`
	Next    string            `json:"next,omitempty"`
}

func (s *Server) review(w http.ResponseWriter, r *Request) error {
	items, err := s.opts.Services.Reviews.List(r.Context(), r.Principal)
	if err != nil {
		return err
	}
	list, err := s.opts.Services.Reviews.History(r.Context(), r.Principal, r.Page())
	if err != nil {
		return err
	}
	return s.Render(w, r, http.StatusOK, "review", "Review", ReviewPage{Items: items, Decided: list.Items, Next: next(r, list.Next)})
}

// ReviewForm is a decision about the bytes with the digest SHA256. Answers has
// the numbers, from 0, of the questions of the checklist that are answered with
// yes. Notes has one line for each question, in their order, or nothing.
// Decision is "approved" or "rejected".
type ReviewForm struct {
	SHA256   string   `form:"sha256" json:"sha256"`
	Answers  []int    `form:"yes" also:"answers" json:"yes"`
	Notes    []string `form:"notes" json:"notes"`
	Decision string   `form:"decision" json:"decision"`
	Comment  string   `form:"comment" json:"comment"`
}

// TryForm runs a detection against the facts of one machine, read now.
type TryForm struct {
	MachineID string `form:"machine_id" json:"machine_id"`
}

// ReviewItemPage is one detection file with everything that a reviewer needs.
type ReviewItemPage struct {
	core.ReviewDetail
	Machines []core.Machine `json:"machines"`
	Try      TryForm        `json:"try"`
	// Result is what the detection says about the machine of Try. Tried is
	// true when it ran: no result then means that the detection does not
	// apply to the machine.
	Tried    bool           `json:"tried"`
	Result   *model.Finding `json:"result"`
	Chain    *core.Chain    `json:"chain,omitempty"`
	Form     ReviewForm     `json:"form"`
	Problems Problems       `json:"problems"`
}

func (s *Server) reviewData(r *Request, id string, f ReviewForm, p Problems) (data ReviewItemPage, err error) {
	data.Form, data.Problems = f, p
	if data.ReviewDetail, err = s.opts.Services.Reviews.Get(r.Context(), r.Principal, id); err != nil {
		return data, err
	}
	if data.Form.SHA256 == "" {
		data.Form.SHA256 = data.Item.SHA256
	}
	data.Machines, err = s.machineChoice(r)
	return data, err
}

func (s *Server) reviewItem(w http.ResponseWriter, r *Request) error {
	id := r.PathValue("id")
	data, err := s.reviewData(r, id, ReviewForm{}, Problems{})
	if err != nil {
		return err
	}
	return s.Render(w, r, http.StatusOK, "review-item", "Review of "+core.Visible(id, 100), data)
}

func (s *Server) tryDetection(w http.ResponseWriter, r *Request) error {
	id := r.PathValue("id")
	var f TryForm
	err := readForm(r, &f)
	var result *model.Finding
	if err == nil {
		result, err = s.opts.Services.Reviews.Evaluate(r.Context(), r.Principal, id, f.MachineID)
	}
	data := func(p Problems) (any, error) {
		d, err := s.reviewData(r, id, ReviewForm{}, p)
		d.Try, d.Tried, d.Result = f, !p.Any(), result
		if result != nil {
			c := core.ChainOf(result, d.Detection, "")
			d.Chain = &c
		}
		return d, err
	}
	if err != nil {
		return s.again(w, r, err, "review-item", "Review of "+core.Visible(id, 100), data)
	}
	d, err := data(Problems{})
	if err != nil {
		return err
	}
	return s.Render(w, r, http.StatusOK, "review-item", "Review of "+core.Visible(id, 100), d)
}

func (s *Server) decideReview(w http.ResponseWriter, r *Request) error {
	id := r.PathValue("id")
	var f ReviewForm
	err := readForm(r, &f)
	if err == nil {
		var detail core.ReviewDetail
		if detail, err = s.opts.Services.Reviews.Get(r.Context(), r.Principal, id); err != nil {
			return err
		}
		in := core.ReviewInput{DetectionID: id, SHA256: f.SHA256, Decision: core.ReviewDecision(f.Decision), Comment: f.Comment}
		for i, q := range detail.Checklist {
			a := core.ChecklistAnswer{Question: q, Yes: slices.Contains(f.Answers, i)}
			if i < len(f.Notes) {
				a.Note = f.Notes[i]
			}
			in.Answers = append(in.Answers, a)
		}
		_, err = s.opts.Services.Reviews.Decide(r.Context(), r.Principal, in)
	}
	if err != nil {
		return s.again(w, r, err, "review-item", "Review of "+core.Visible(id, 100), func(p Problems) (any, error) { return s.reviewData(r, id, f, p) })
	}
	return done(w, r, "/review", "review_recorded", 1)
}

// UsersPage lists the accounts.
type UsersPage struct {
	Users []core.User `json:"users"`
	Next  string      `json:"next,omitempty"`
}

func (s *Server) users(w http.ResponseWriter, r *Request) error {
	list, err := s.opts.Services.Users.List(r.Context(), r.Principal, r.Page())
	if err != nil {
		return err
	}
	return s.Render(w, r, http.StatusOK, "settings-users", "Users", UsersPage{Users: list.Items, Next: next(r, list.Next)})
}

// UserNewForm makes an account. The console makes its one-time password.
type UserNewForm struct {
	Name        string   `form:"name" json:"name"`
	DisplayName string   `form:"display_name" json:"display_name"`
	Roles       []string `form:"roles" json:"roles"`
}

// UserNewPage asks for a new account.
type UserNewPage struct {
	Form     UserNewForm `json:"form"`
	Roles    []core.Role `json:"roles"`
	Problems Problems    `json:"problems"`
}

func (s *Server) userNew(w http.ResponseWriter, r *Request) error {
	return s.Render(w, r, http.StatusOK, "settings-user-new", "Add a user", UserNewPage{Form: UserNewForm{Roles: []string{string(core.RoleViewer)}}, Roles: core.AllRoles()})
}

// OneTimePasswordPage shows a one-time password, once. It works for 48 hours
// and only for choosing a new password.
type OneTimePasswordPage struct {
	User     core.User `json:"user"`
	Password string    `json:"password"`
	Hours    int       `json:"hours"`
	// New is true for an account that was just made.
	New bool `json:"new"`
}

func (s *Server) createUser(w http.ResponseWriter, r *Request) error {
	var f UserNewForm
	err := readForm(r, &f)
	var u core.User
	password := ""
	if err == nil {
		var roles core.Roles
		if roles, err = core.ParseRoles(f.Roles); err == nil {
			u, password, err = s.opts.Services.Users.Create(r.Context(), r.Principal, core.NewUser{Name: f.Name, DisplayName: f.DisplayName, Roles: roles})
		}
	}
	if err != nil {
		return s.again(w, r, err, "settings-user-new", "Add a user", func(p Problems) (any, error) { return UserNewPage{f, core.AllRoles(), p}, nil })
	}
	return s.Render(w, r, http.StatusOK, "settings-password", "The account is made", OneTimePasswordPage{User: u, Password: password, Hours: int(core.OneTimePasswordLife.Hours()), New: true})
}

// UserForm changes an account. Enabled is a box.
type UserForm struct {
	DisplayName string   `form:"display_name" json:"display_name"`
	Roles       []string `form:"roles" json:"roles"`
	Enabled     bool     `form:"enabled" json:"enabled"`
}

// UserPage is one account, with its sessions and what it did lately.
type UserPage struct {
	User     core.User          `json:"user"`
	Self     bool               `json:"self"`
	Sessions []core.SessionInfo `json:"sessions"`
	Lately   []core.AuditEntry  `json:"lately"`
	Roles    []core.Role        `json:"roles"`
	Form     UserForm           `json:"form"`
	Problems Problems           `json:"problems"`
}

func (s *Server) userData(r *Request, id string, f *UserForm, p Problems) (data UserPage, err error) {
	data.Problems, data.Roles, data.Self = p, core.AllRoles(), id == r.Principal.UserID
	users := s.opts.Services.Users
	if data.User, err = users.Get(r.Context(), r.Principal, id); err != nil {
		return data, err
	}
	if data.Sessions, err = users.Sessions(r.Context(), r.Principal, id); err != nil {
		return data, err
	}
	list, err := s.opts.Services.Audit.List(r.Context(), r.Principal, core.AuditFilter{ActorID: id}, core.Page{Limit: 10})
	if err != nil {
		return data, err
	}
	data.Lately = list.Items
	if f == nil {
		f = &UserForm{DisplayName: data.User.DisplayName, Roles: strs([]core.Role(data.User.Roles)), Enabled: !data.User.Disabled}
	}
	data.Form = *f
	return data, nil
}

func (s *Server) user(w http.ResponseWriter, r *Request) error {
	id, err := r.PathID()
	if err != nil {
		return err
	}
	data, err := s.userData(r, id, nil, Problems{})
	if err != nil {
		return err
	}
	return s.Render(w, r, http.StatusOK, "settings-user", core.Visible(data.User.DisplayName, 100), data)
}

func (s *Server) changeUser(w http.ResponseWriter, r *Request) error {
	id, err := r.PathID()
	if err != nil {
		return err
	}
	var f UserForm
	if err = readForm(r, &f); err == nil {
		var roles core.Roles
		if roles, err = core.ParseRoles(f.Roles); err == nil {
			disabled := !f.Enabled
			_, err = s.opts.Services.Users.Update(r.Context(), r.Principal, id, core.UserChange{DisplayName: &f.DisplayName, Roles: &roles, Disabled: &disabled})
		}
	}
	if err != nil {
		return s.again(w, r, err, "settings-user", "User", func(p Problems) (any, error) { return s.userData(r, id, &f, p) })
	}
	return done(w, r, "/settings/users/"+id, "user_saved", 1)
}

func (s *Server) resetPassword(w http.ResponseWriter, r *Request) error {
	id, err := r.PathID()
	if err != nil {
		return err
	}
	if err := readForm(r, &struct{}{}); err != nil {
		return err
	}
	password, err := s.opts.Services.Users.ResetPassword(r.Context(), r.Principal, id)
	if err != nil {
		return err
	}
	u, err := s.opts.Services.Users.Get(r.Context(), r.Principal, id)
	if err != nil {
		return err
	}
	return s.Render(w, r, http.StatusOK, "settings-password", "A one-time password", OneTimePasswordPage{User: u, Password: password, Hours: int(core.OneTimePasswordLife.Hours())})
}

func (s *Server) resetCodes(w http.ResponseWriter, r *Request) error {
	id, err := r.PathID()
	if err != nil {
		return err
	}
	if err := readForm(r, &struct{}{}); err != nil {
		return err
	}
	if err := s.opts.Services.Users.ResetTOTP(r.Context(), r.Principal, id); err != nil {
		return err
	}
	return done(w, r, "/settings/users/"+id, "user_codes_off", 1)
}

func (s *Server) endUserSessions(w http.ResponseWriter, r *Request) error {
	id, err := r.PathID()
	if err != nil {
		return err
	}
	var f EndSessionForm
	if err := readForm(r, &f); err != nil {
		return err
	}
	if err := s.opts.Services.Users.EndSessions(r.Context(), r.Principal, id, f.ID); err != nil {
		return err
	}
	return done(w, r, "/settings/users/"+id, "user_sessions_ended", 1)
}

func (s *Server) deleteUser(r *Request, id string) error {
	return s.opts.Services.Users.Delete(r.Context(), r.Principal, id)
}

// TokenForm makes an API token. Roles are at most those of the person who
// makes it.
type TokenForm struct {
	Name    string   `form:"name" json:"name"`
	Roles   []string `form:"roles" json:"roles"`
	Expires Date     `form:"expires_at" json:"expires_at"`
}

// TokensPage lists the API tokens and has the form for a new one.
type TokensPage struct {
	Tokens []core.APIToken `json:"tokens"`
	Next   string          `json:"next,omitempty"`
	// Roles are those that a token of this person can have.
	Roles    []core.Role `json:"roles"`
	LastDay  Date        `json:"last_day"`
	Form     TokenForm   `json:"form"`
	Problems Problems    `json:"problems"`
}

func (s *Server) tokensData(r *Request, f TokenForm, p Problems) (data TokensPage, err error) {
	list, err := s.opts.Services.Tokens.List(r.Context(), r.Principal, r.Page())
	data = TokensPage{Tokens: list.Items, Next: next(r, list.Next), Roles: []core.Role{}, LastDay: dateOf(r.Now.Add(core.MaxTokenLife).AddDate(0, 0, -1)), Form: f, Problems: p}
	for _, role := range core.AllRoles() {
		if r.Principal.Roles.Has(role) {
			data.Roles = append(data.Roles, role)
		}
	}
	return data, err
}

func (s *Server) tokens(w http.ResponseWriter, r *Request) error {
	data, err := s.tokensData(r, TokenForm{Roles: []string{string(core.RoleViewer)}, Expires: dateOf(r.Now.AddDate(0, 0, 90))}, Problems{})
	if err != nil {
		return err
	}
	return s.Render(w, r, http.StatusOK, "settings-tokens", "API tokens", data)
}

// TokenMadePage shows the text of a token, once.
type TokenMadePage struct {
	Token core.APIToken `json:"token"`
	Text  string        `json:"text"`
}

func (s *Server) createToken(w http.ResponseWriter, r *Request) error {
	var f TokenForm
	err := readForm(r, &f)
	var t core.APIToken
	text := ""
	if err == nil {
		var roles core.Roles
		if roles, err = core.ParseRoles(f.Roles); err == nil {
			t, text, err = s.opts.Services.Tokens.Create(r.Context(), r.Principal, core.NewToken{Name: f.Name, Roles: roles, ExpiresAt: f.Expires.End()})
		}
	}
	if err != nil {
		return s.again(w, r, err, "settings-tokens", "API tokens", func(p Problems) (any, error) { return s.tokensData(r, f, p) })
	}
	return s.Render(w, r, http.StatusOK, "settings-token", "The token is made", TokenMadePage{Token: t, Text: text})
}

func (s *Server) revokeToken(r *Request, id string) error {
	return s.opts.Services.Tokens.Revoke(r.Context(), r.Principal, id)
}

// ContentPage is the state of the detection content and what earlier versions
// changed.
type ContentPage struct {
	Status core.ContentStatus `json:"status"`
	// PullEvery and MaxAge are durations such as "1h0m0s".
	PullEvery string                `json:"pull_every"`
	MaxAge    string                `json:"max_age"`
	Versions  []core.ContentVersion `json:"versions"`
	Next      string                `json:"next,omitempty"`
	Counts    core.DetectionCounts  `json:"counts"`
	Problems  Problems              `json:"problems"`
}

func (s *Server) contentData(r *Request, p Problems) (data ContentPage, err error) {
	data.Problems = p
	content := s.opts.Services.Content
	if data.Status, err = content.Status(r.Context(), r.Principal); err != nil {
		return data, err
	}
	data.PullEvery, data.MaxAge = data.Status.PullInterval.String(), data.Status.MaxAge.String()
	list, err := content.Versions(r.Context(), r.Principal, r.Page())
	if err != nil {
		return data, err
	}
	data.Versions, data.Next = list.Items, next(r, list.Next)
	data.Counts, err = content.Counts(r.Context(), r.Principal, core.DetectionFilter{})
	return data, err
}

func (s *Server) content(w http.ResponseWriter, r *Request) error {
	data, err := s.contentData(r, Problems{})
	if err != nil {
		return err
	}
	return s.Render(w, r, http.StatusOK, "settings-content", "Detection content", data)
}

func (s *Server) pullContent(w http.ResponseWriter, r *Request) error {
	if err := readForm(r, &struct{}{}); err != nil {
		return err
	}
	if _, err := s.opts.Services.Content.Pull(r.Context(), r.Principal); err != nil {
		return s.again(w, r, err, "settings-content", "Detection content", func(p Problems) (any, error) { return s.contentData(r, p) })
	}
	return done(w, r, "/settings/content", "content_pulled", 1)
}

// DueDatesForm is a table of days. A row is a priority or "known exploited",
// a column is every machine, important ones, or those reachable from the
// internet. An empty cell is no rule, and the shortest one that fits counts.
// Do is "preview", "save" or "off".
type DueDatesForm struct {
	KevAll           string `form:"kev_all" json:"kev_all"`
	KevHigh          string `form:"kev_important" json:"kev_important"`
	KevInternet      string `form:"kev_internet" json:"kev_internet"`
	CriticalAll      string `form:"critical_all" json:"critical_all"`
	CriticalHigh     string `form:"critical_important" json:"critical_important"`
	CriticalInternet string `form:"critical_internet" json:"critical_internet"`
	HighAll          string `form:"high_all" json:"high_all"`
	HighHigh         string `form:"high_important" json:"high_important"`
	HighInternet     string `form:"high_internet" json:"high_internet"`
	MediumAll        string `form:"medium_all" json:"medium_all"`
	MediumHigh       string `form:"medium_important" json:"medium_important"`
	MediumInternet   string `form:"medium_internet" json:"medium_internet"`
	LowAll           string `form:"low_all" json:"low_all"`
	LowHigh          string `form:"low_important" json:"low_important"`
	LowInternet      string `form:"low_internet" json:"low_internet"`
	Do               string `form:"do" json:"do,omitempty"`
}

// cell is one cell of the table with the rule that a number in it makes.
type cell struct {
	name string
	rule core.TargetRule
	text *string
}

func (f *DueDatesForm) cells() []cell {
	var out []cell
	v := reflect.ValueOf(f).Elem()
	for i := range v.NumField() {
		row, column, ok := strings.Cut(v.Type().Field(i).Tag.Get("form"), "_")
		if !ok {
			continue
		}
		c := cell{name: row + "_" + column, text: v.Field(i).Addr().Interface().(*string)}
		if row == "kev" {
			c.rule.Name, c.rule.KnownExploited = "Known exploited", true
		} else {
			c.rule.Name, c.rule.Priorities = strings.ToUpper(row[:1])+row[1:], []model.Level{model.Level(row)}
		}
		switch column {
		case "important":
			c.rule.Name, c.rule.Importance = c.rule.Name+", important machine", []core.Importance{core.ImportanceHigh}
		case "internet":
			c.rule.Name, c.rule.Reachable = c.rule.Name+", reachable from the internet", []core.Reach{core.ReachYes}
		}
		out = append(out, c)
	}
	return out
}

func (f *DueDatesForm) rules() ([]core.TargetRule, error) {
	var problems core.Problems
	rules := []core.TargetRule{}
	for _, c := range f.cells() {
		text := strings.TrimSpace(*c.text)
		if text == "" {
			continue
		}
		days, err := strconv.Atoi(text)
		if err != nil || days < 1 || days > core.MaxTargetDays {
			problems.Addf(c.name, "Write a number of days from 1 to %d.", core.MaxTargetDays)
			continue
		}
		c.rule.Days = days
		rules = append(rules, c.rule)
	}
	return rules, problems.Err()
}

// dueDatesForm fills the table from rules. fits is false when a rule has no
// cell: the API can store such rules.
func dueDatesForm(rules []core.TargetRule) (f DueDatesForm, fits bool) {
	fits = true
	cells := f.cells()
	for _, rule := range rules {
		i := slices.IndexFunc(cells, func(c cell) bool {
			return c.rule.KnownExploited == rule.KnownExploited && slices.Equal(c.rule.Priorities, rule.Priorities) && slices.Equal(c.rule.Importance, rule.Importance) &&
				slices.Equal(c.rule.Reachable, rule.Reachable) && len(rule.Verdicts) == 0
		})
		if i < 0 {
			fits = false
			continue
		}
		*cells[i].text = strconv.Itoa(rule.Days)
	}
	return f, fits
}

// DueDatesPage sets the target dates. Current is the policy in force, nil
// before the first one: the form then has suggestions that nobody has saved.
type DueDatesPage struct {
	Current *core.TargetPolicy `json:"current"`
	// Custom is true when the policy has rules that the table cannot show.
	// Saving the table would drop them, and the page says so.
	Custom   bool                `json:"custom"`
	Form     DueDatesForm        `json:"form"`
	Preview  *core.TargetPreview `json:"preview,omitempty"`
	Versions []core.TargetPolicy `json:"versions"`
	Next     string              `json:"next,omitempty"`
	Problems Problems            `json:"problems"`
}

func (s *Server) dueDatesData(r *Request, f *DueDatesForm, p Problems) (data DueDatesPage, err error) {
	data.Problems = p
	policy, err := s.opts.Services.Targets.Current(r.Context(), r.Principal)
	switch e := core.AsError(err); {
	case e == nil:
		data.Current = &policy
	case e.Code != core.CodeNotFound:
		return data, err
	}
	rules := core.SuggestedTargets()
	if data.Current != nil && !data.Current.Off {
		rules = data.Current.Rules
	}
	form, fits := dueDatesForm(rules)
	data.Custom = !fits
	if data.Form = form; f != nil {
		data.Form = *f
	}
	list, err := s.opts.Services.Targets.History(r.Context(), r.Principal, r.Page())
	data.Versions, data.Next = list.Items, next(r, list.Next)
	return data, err
}

func (s *Server) dueDates(w http.ResponseWriter, r *Request) error {
	data, err := s.dueDatesData(r, nil, Problems{})
	if err != nil {
		return err
	}
	return s.Render(w, r, http.StatusOK, "settings-due-dates", "Due dates", data)
}

func (s *Server) setDueDates(w http.ResponseWriter, r *Request) error {
	var f DueDatesForm
	err := readForm(r, &f)
	changed := 0
	if err == nil {
		var rules []core.TargetRule
		if rules, err = f.rules(); err == nil {
			targets := s.opts.Services.Targets
			switch f.Do {
			case "preview":
				var preview core.TargetPreview
				if preview, err = targets.Preview(r.Context(), r.Principal, rules, false); err == nil {
					data, err := s.dueDatesData(r, &f, Problems{})
					if err != nil {
						return err
					}
					data.Preview = &preview
					return s.Render(w, r, http.StatusOK, "settings-due-dates", "Due dates", data)
				}
			case "save":
				_, changed, err = targets.Set(r.Context(), r.Principal, rules, false)
			case "off":
				_, changed, err = targets.Set(r.Context(), r.Principal, nil, true)
			default:
				err = core.Invalidf("do", "Look at the effect, save, or switch the due dates off.")
			}
		}
	}
	if err != nil {
		return s.again(w, r, err, "settings-due-dates", "Due dates", func(p Problems) (any, error) { return s.dueDatesData(r, &f, p) })
	}
	return done(w, r, "/settings/due-dates", "due_dates_saved", changed)
}

// ReportSettingsForm has one mail domain in each line.
type ReportSettingsForm struct {
	Domains string `form:"attachment_domains" json:"attachment_domains"`
}

// ReportSettingsPage says to which mail domains a report may go as a file.
type ReportSettingsPage struct {
	Form     ReportSettingsForm `json:"form"`
	MaxMB    int                `json:"max_mb"`
	Problems Problems           `json:"problems"`
}

func (s *Server) reportSettings(w http.ResponseWriter, r *Request) error {
	in, err := s.opts.Services.Reports.Settings(r.Context(), r.Principal)
	if err != nil {
		return err
	}
	return s.Render(w, r, http.StatusOK, "settings-reports", "Reports as files", ReportSettingsPage{Form: ReportSettingsForm{strings.Join(in.AttachmentDomains, "\n")}, MaxMB: core.MaxAttachment >> 20})
}

func (s *Server) saveReportSettings(w http.ResponseWriter, r *Request) error {
	var f ReportSettingsForm
	err := readForm(r, &f)
	if err == nil {
		err = s.opts.Services.Reports.SaveSettings(r.Context(), r.Principal, core.ReportSettings{AttachmentDomains: words(f.Domains)})
	}
	if err != nil {
		return s.again(w, r, err, "settings-reports", "Reports as files", func(p Problems) (any, error) { return ReportSettingsPage{f, core.MaxAttachment >> 20, p}, nil })
	}
	return done(w, r, "/settings/reports", "settings_saved", 1)
}

// NoticeChoice is one event that a destination can get.
type NoticeChoice struct {
	Kind  core.NoticeKind `json:"kind"`
	Label string          `json:"label"`
}

func noticeChoices() []NoticeChoice {
	out := []NoticeChoice{}
	for _, k := range core.NoticeKinds() {
		if k != core.NoticeDestinationTest {
			out = append(out, NoticeChoice{k, core.NoticeKindLabel(k)})
		}
	}
	return out
}

// NotificationsPage lists the destinations with their last message. On is
// false when the configuration names no network for messages.
type NotificationsPage struct {
	On           bool             `json:"on"`
	Destinations []DestinationRow `json:"destinations"`
	Next         string           `json:"next,omitempty"`
	Events       []NoticeChoice   `json:"events"`
}

// DestinationRow is a destination with its last message, nil without one.
type DestinationRow struct {
	core.Destination
	Last *core.Delivery `json:"last"`
}

func (s *Server) notifications(w http.ResponseWriter, r *Request) error {
	list, err := s.opts.Services.Destinations.List(r.Context(), r.Principal, r.Page())
	if err != nil {
		return err
	}
	data := NotificationsPage{On: s.opts.Notifications, Destinations: []DestinationRow{}, Next: next(r, list.Next), Events: noticeChoices()}
	for _, d := range list.Items {
		last, err := s.opts.Services.Destinations.Deliveries(r.Context(), r.Principal, d.ID, core.Page{Limit: 1})
		if err != nil {
			return err
		}
		row := DestinationRow{Destination: d}
		if len(last.Items) > 0 {
			row.Last = &last.Items[0]
		}
		data.Destinations = append(data.Destinations, row)
	}
	return s.Render(w, r, http.StatusOK, "settings-notifications", "Notifications", data)
}

// DestinationForm is a mail server or a webhook. URL is for a webhook, Host,
// Port and the fields after it for mail. TLS is "starttls" or "tls". Secret is
// the mail password or the shared key of the webhook: empty keeps the stored
// one. Events are sent at once, Daily once a day.
type DestinationForm struct {
	Kind       string   `form:"kind" json:"kind"`
	Name       string   `form:"name" json:"name"`
	URL        string   `form:"url" also:"address" json:"url"`
	Host       string   `form:"host" also:"address" json:"host"`
	Port       int      `form:"port" json:"port"`
	TLS        string   `form:"tls" json:"tls"`
	From       string   `form:"from" json:"from"`
	Recipients string   `form:"recipients" json:"recipients"`
	Username   string   `form:"username" json:"username"`
	Secret     Secret   `form:"secret" json:"-"`
	Events     []string `form:"events" json:"events"`
	Daily      []string `form:"daily" json:"daily"`
	DailyAt    string   `form:"daily_at" json:"daily_at"`
	Zone       string   `form:"zone" json:"zone"`
	Enabled    bool     `form:"enabled" json:"enabled"`
}

func (f DestinationForm) input(id string) (core.DestinationInput, error) {
	d := core.Destination{ID: id, Name: strings.TrimSpace(f.Name), Kind: core.DestinationKind(f.Kind), Events: typed[core.NoticeKind](f.Events), Daily: typed[core.NoticeKind](f.Daily), Zone: strings.TrimSpace(f.Zone), Enabled: f.Enabled}
	in := core.DestinationInput{}
	if f.Secret != "" {
		in.Secret = []byte(string(f.Secret))
	}
	at, err := clockOf("daily_at", f.DailyAt)
	if err != nil {
		return in, err
	}
	if at != nil {
		d.DailyAt = *at
	}
	switch d.Kind {
	case core.DestinationWebhook:
		d.Address = strings.TrimSpace(f.URL)
	case core.DestinationSMTP:
		d.Address = net.JoinHostPort(strings.TrimSpace(f.Host), strconv.Itoa(f.Port))
		d.From, d.Recipients, d.Username, d.ImplicitTLS = strings.TrimSpace(f.From), words(f.Recipients), strings.TrimSpace(f.Username), f.TLS == "tls"
	}
	in.Destination = d
	return in, nil
}

// DestinationPage makes or changes a destination. Destination is nil for a
// new one.
type DestinationPage struct {
	On          bool              `json:"on"`
	Destination *core.Destination `json:"destination"`
	Form        DestinationForm   `json:"form"`
	Events      []NoticeChoice    `json:"events"`
	Deliveries  []core.Delivery   `json:"deliveries"`
	Next        string            `json:"next,omitempty"`
	Problems    Problems          `json:"problems"`
}

func (s *Server) destinationData(r *Request, id string, f *DestinationForm, p Problems) (data DestinationPage, err error) {
	data = DestinationPage{On: s.opts.Notifications, Events: noticeChoices(), Deliveries: []core.Delivery{}, Problems: p}
	if id != "" {
		d, err := s.opts.Services.Destinations.Get(r.Context(), r.Principal, id)
		if err != nil {
			return data, err
		}
		data.Destination = &d
		if f == nil {
			f = &DestinationForm{Kind: string(d.Kind), Name: d.Name, From: d.From, Recipients: strings.Join(d.Recipients, "\n"), Username: d.Username, TLS: "starttls",
				Events: strs(d.Events), Daily: strs(d.Daily), DailyAt: fmt.Sprintf("%02d:%02d", d.DailyAt.Hour, d.DailyAt.Minute), Zone: d.Zone, Enabled: d.Enabled}
			if d.ImplicitTLS {
				f.TLS = "tls"
			}
			if d.Kind == core.DestinationWebhook {
				f.URL = d.Address
			} else if host, port, err := net.SplitHostPort(d.Address); err == nil {
				f.Host = host
				f.Port, _ = strconv.Atoi(port)
			}
		}
		list, err := s.opts.Services.Destinations.Deliveries(r.Context(), r.Principal, id, r.Page())
		if err != nil {
			return data, err
		}
		data.Deliveries, data.Next = list.Items, next(r, list.Next)
	}
	if f == nil {
		f = &DestinationForm{Kind: string(core.DestinationSMTP), Port: 587, TLS: "starttls", DailyAt: "07:00", Zone: "UTC", Enabled: true,
			Events: strs([]core.NoticeKind{core.NoticeNewKEV, core.NoticeHostKeyChanged, core.NoticeScanFailed}), Daily: []string{}}
	}
	data.Form = *f
	return data, nil
}

func (s *Server) destinationNew(w http.ResponseWriter, r *Request) error {
	kind, err := pick(queryOf(r, nil), "kind", string(core.DestinationSMTP), string(core.DestinationSMTP), string(core.DestinationWebhook))
	if err != nil {
		return err
	}
	data, err := s.destinationData(r, "", nil, Problems{})
	if err != nil {
		return err
	}
	data.Form.Kind = kind
	return s.Render(w, r, http.StatusOK, "settings-destination", "New destination", data)
}

func (s *Server) destination(w http.ResponseWriter, r *Request) error {
	id, err := r.PathID()
	if err != nil {
		return err
	}
	data, err := s.destinationData(r, id, nil, Problems{})
	if err != nil {
		return err
	}
	return s.Render(w, r, http.StatusOK, "settings-destination", core.Visible(data.Destination.Name, 100), data)
}

func (s *Server) saveDestination(w http.ResponseWriter, r *Request) error {
	id, err := optionalID(r)
	if err != nil {
		return err
	}
	var f DestinationForm
	var d core.Destination
	if err = readForm(r, &f); err == nil {
		var in core.DestinationInput
		if in, err = f.input(id); err == nil {
			d, err = s.opts.Services.Destinations.Save(r.Context(), r.Principal, in)
		}
	}
	if err != nil {
		return s.again(w, r, err, "settings-destination", "Destination", func(p Problems) (any, error) { return s.destinationData(r, id, &f, p) })
	}
	return done(w, r, "/settings/notifications/"+d.ID, "destination_saved", 1)
}

func (s *Server) testDestination(w http.ResponseWriter, r *Request) error {
	id, err := r.PathID()
	if err != nil {
		return err
	}
	if err := readForm(r, &struct{}{}); err != nil {
		return err
	}
	if _, err := s.opts.Services.Destinations.Test(r.Context(), r.Principal, id); err != nil {
		return s.again(w, r, err, "settings-destination", "Destination", func(p Problems) (any, error) { return s.destinationData(r, id, nil, p) })
	}
	return done(w, r, "/settings/notifications/"+id, "destination_tested", 1)
}

func (s *Server) deleteDestination(r *Request, id string) error {
	return s.opts.Services.Destinations.Delete(r.Context(), r.Principal, id)
}

func (s *Server) resendDelivery(w http.ResponseWriter, r *Request) error {
	id, err := r.PathID()
	if err != nil {
		return err
	}
	if err := readForm(r, &struct{}{}); err != nil {
		return err
	}
	d, err := s.opts.Services.Destinations.Resend(r.Context(), r.Principal, id)
	if err != nil {
		return err
	}
	return done(w, r, "/settings/notifications/"+d.DestinationID, "delivery_sent_again", 1)
}

// AuditPage is the audit log, the last entry first. The filter has q, area,
// actor (an id), address, outcome, from and to (days, both included).
type AuditPage struct {
	Filter  Query             `json:"filter"`
	Entries []AuditRow        `json:"entries"`
	Next    string            `json:"next,omitempty"`
	Total   int               `json:"total"`
	Areas   []AuditAreaChoice `json:"areas"`
}

// AuditRow is an entry with the name of its action for people.
type AuditRow struct {
	core.AuditEntry
	What string `json:"what"`
}

// AuditAreaChoice is an area of the filter.
type AuditAreaChoice struct {
	Area  core.AuditArea `json:"area"`
	Label string         `json:"label"`
}

func auditFilter(q Query) (f core.AuditFilter, err error) {
	if err := only(q, "q", "area", "actor", "object", "address", "outcome", "from", "to"); err != nil {
		return f, err
	}
	area, err := pick(q, "area", "", strs(core.AuditAreas())...)
	if err != nil {
		return f, err
	}
	outcome, err := pick(q, "outcome", "", string(core.OutcomeOK), string(core.OutcomeDenied), string(core.OutcomeFailed))
	if err != nil {
		return f, err
	}
	f = core.AuditFilter{Query: q.Get("q"), Area: core.AuditArea(area), ActorID: q.Get("actor"), ObjectID: q.Get("object"), Address: q.Get("address"), Outcome: core.Outcome(outcome)}
	for name, to := range map[string]*Date{"from": new(Date), "to": new(Date)} {
		if err := setField(reflect.ValueOf(to).Elem(), name, []string{q.Get(name)}); err != nil {
			return f, err
		}
		if name == "from" {
			f.From = to.Start()
		} else if *to != "" {
			f.To = to.Start().AddDate(0, 0, 1) // exclusive
		}
	}
	return f, nil
}

func (s *Server) audit(w http.ResponseWriter, r *Request) error {
	q := queryOf(r, nil)
	f, err := auditFilter(q)
	if err != nil {
		return err
	}
	list, err := s.opts.Services.Audit.List(r.Context(), r.Principal, f, r.Page())
	if err != nil {
		return err
	}
	data := AuditPage{Filter: q, Entries: []AuditRow{}, Next: next(r, list.Next), Areas: []AuditAreaChoice{}}
	for _, e := range list.Items {
		data.Entries = append(data.Entries, AuditRow{e, core.ActionLabel(e.Action)})
	}
	for _, a := range core.AuditAreas() {
		data.Areas = append(data.Areas, AuditAreaChoice{a, a.Label()})
	}
	if data.Total, err = s.opts.Services.Audit.Count(r.Context(), r.Principal, f); err != nil {
		return err
	}
	return s.Render(w, r, http.StatusOK, "settings-audit", "Audit log", data)
}

func (s *Server) exportAudit(w http.ResponseWriter, r *Request) error {
	f, err := auditFilter(queryOf(r, url.Values{}))
	if err != nil {
		return err
	}
	s.download(w, "audit-"+r.Now.UTC().Format("2006-01-02")+".csv", "text/csv; charset=utf-8")
	return s.opts.Services.Audit.Export(r.Context(), r.Principal, f, slow(w, r))
}
