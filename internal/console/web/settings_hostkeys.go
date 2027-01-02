package web

import (
	"cmp"
	"context"
	"errors"
	"net/http"
	"slices"
	"strings"
	"sync"
	"time"

	"provaset/internal/console/core"
)

// Settings, Logins and keys: host keys. Provaset does not log in to a machine before a person
// has confirmed the key that it shows, and it stops when a machine shows another one.

// keyRow is a host key in a list. Value names it together with the fingerprint that the page
// showed, so that nothing else is approved.
type keyRow struct {
	Name, Href, Shown, Value, Address, Since string
	Changed                                  bool
	// State is what a comparison has said, and Same is true when it was the same key.
	State    string
	Same     bool
	Pickable bool
}

func newKeyRow(now time.Time, k core.HostKey) keyRow {
	x := keyRow{Name: core.Visible(k.Machine.Name, core.MaxMachineName), Href: "/settings/logins/host-keys/" + k.Machine.ID, Shown: core.Visible(k.Fingerprint, 200), Value: k.ID + "/" + k.Fingerprint, Address: core.Visible(k.Address, 120), Since: dueDay(now, k.FirstSeenAt), Changed: k.Changed, State: "New", Pickable: !k.Changed}
	switch {
	case k.Compared != nil && k.Compared.Match:
		x.State, x.Same = "The same", true
	case k.Compared != nil:
		x.State, x.Pickable = "Another key", false
	case k.Changed:
		x.State = "Changed " + lowerDay(dueDay(now, k.FirstSeenAt))
	}
	return x
}

// lowerDay is a day behind a word: "changed today".
func lowerDay(s string) string {
	if s == "Today" {
		return "today"
	}
	return s
}

// waitingKeys are the first host keys that wait for a person, changed ones first, and how
// many there are.
func (s *Server) waitingKeys(ctx context.Context, r *Request, most int) (rows []keyRow, total int, err error) {
	list, err := s.opts.Services.HostKeys.Waiting(ctx, r.Principal, core.Page{Limit: core.MaxPageSize})
	if err != nil {
		return nil, 0, err
	}
	for _, k := range list.Items[:min(len(list.Items), most)] {
		rows = append(rows, newKeyRow(r.Now, k))
	}
	if total = len(list.Items); list.Next != "" {
		all, err := everything(ctx, func(ctx context.Context, page core.Page) (core.List[core.HostKey], error) {
			return s.opts.Services.HostKeys.Waiting(ctx, r.Principal, page)
		}, core.MaxImportMachines)
		if err != nil {
			return nil, 0, err
		}
		total = len(all)
	}
	return rows, total, nil
}

// keysPage is the data of settings-host-keys.html: all that wait.
type keysPage struct {
	Form             *Form
	Rows             []keyRow
	Total            int
	Foot             Pager
	Silent           []keyRow // machines without a key to compare: none was shown yet, or it was refused
	SilentMore       int
	List             Field
	Example          Command
	Operator         bool
	Same, Comparable int
}

func (keysPage) Place() string { return "/settings/logins" }
func (keysPage) Alone() bool   { return true }

func (s *Server) hostKeyList(w http.ResponseWriter, r *Request) error {
	return s.hostKeysForm(w, r, http.StatusOK, NewForm(nil))
}

// silentMachines are those without a host key that somebody could confirm: the ones that
// have refused, and the ones that have shown none yet.
func (s *Server) silentMachines(ctx context.Context, r *Request) (out []core.Machine, n int, err error) {
	const most = 20
	enabled := true
	for _, f := range []core.MachineFilter{{HostKey: core.HostKeyRefused}, {HostKey: core.HostKeyNone, Problem: core.ProblemNeverScanned}} {
		f.Kind, f.Enabled = core.AccessSSH, &enabled
		list, err := s.opts.Services.Machines.List(ctx, r.Principal, f, core.SortMachineName, core.Ascending, core.Page{Limit: most})
		if err != nil {
			return nil, 0, err
		}
		counts, err := s.opts.Services.Machines.Count(ctx, r.Principal, f, core.GroupNothing)
		if err != nil {
			return nil, 0, err
		}
		out, n = append(out, list.Items...), n+oneCount(counts).Machines
	}
	return out[:min(len(out), most)], n, nil
}

func (s *Server) hostKeysForm(w http.ResponseWriter, r *Request, status int, form *Form) error {
	ctx, p := r.Context(), r.Principal
	list, err := s.opts.Services.HostKeys.Waiting(ctx, p, core.Page{Cursor: r.URL.Query().Get("cursor"), Limit: 100})
	if err != nil {
		return err
	}
	page := keysPage{Form: form, Operator: p.Roles.Has(core.RoleOperator), Foot: newPager(r, len(list.Items), list.Next, "")}
	if _, page.Total, err = s.waitingKeys(ctx, r, 0); err != nil {
		return err
	}
	var names []string
	for _, k := range list.Items {
		row := newKeyRow(r.Now, k)
		page.Rows = append(page.Rows, row)
		page.Same += btoi(row.Same && row.Pickable)
		page.Comparable += btoi(!k.Changed)
		if len(names) < 3 && !k.Changed && hostNameForm(k.Machine.Name) {
			names = append(names, k.Machine.Name)
		}
	}
	silent, n, err := s.silentMachines(ctx, r)
	if err != nil {
		return err
	}
	for _, m := range silent {
		page.Silent = append(page.Silent, keyRow{Name: core.Visible(m.Name, core.MaxMachineName), Href: "/settings/logins/refused/" + m.ID, Value: m.ID, Address: core.Visible(m.Address(), 120), State: map[bool]string{true: "Refused", false: "No answer yet"}[m.HostKey == core.HostKeyRefused]})
	}
	page.SilentMore = n - len(page.Silent)
	if len(names) == 0 {
		names = []string{"web-01", "web-02"}
	}
	page.Example = newCommand("for m in " + strings.Join(names, " ") + "; do\n  ssh \"$m\" ssh-keygen -l -f /etc/ssh/ssh_host_ed25519_key.pub\ndone")
	form.Name("list", "text", "the list")
	page.List = form.Field(Field{ID: "list", Label: "What they print", Type: "area", Rows: 4, InputClass: "mono", Plain: true, Hint: "One line for each machine, or a known_hosts file"})
	return s.Render(w, r, status, "settings-host-keys", titleOf(form, "Host keys to confirm"), page)
}

// hostNameForm accepts what may stand in a command without quotes.
func hostNameForm(s string) bool {
	for i, c := range s {
		if !(c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || i > 0 && (c == '-' || c == '.')) {
			return false
		}
	}
	return s != "" && len(s) < 64
}

// hostKeysCompare compares every key that waits with a list that somebody pasted. The result is
// stored with the keys.
func (s *Server) hostKeysCompare(w http.ResponseWriter, r *Request) error {
	form, err := FormOf(r)
	if err != nil {
		return err
	}
	ctx, p, keys := r.Context(), r.Principal, s.opts.Services.HostKeys
	form.Lead = "Nothing was compared."
	if !form.Has("list") {
		form.Refuse(core.Invalidf("text", "Paste the lines that your machines print."))
		return s.hostKeysForm(w, r, http.StatusBadRequest, form)
	}
	compared, err := keys.Compare(ctx, p, "", form.Get("list"))
	if form.Refuse(err) {
		return s.hostKeysForm(w, r, http.StatusBadRequest, form)
	}
	if err != nil {
		return err
	}
	same := 0
	for _, k := range compared {
		same += btoi(k.Compared != nil && k.Compared.Match)
	}
	_, total, err := s.waitingKeys(ctx, r, 0)
	if err != nil {
		return err
	}
	f := Flash{Lead: num(same) + " of " + plural(total, "1 key is the same", "%s keys are the same")}
	var left []string
	if n := len(compared) - same; n > 0 {
		left = append(left, plural(n, "1 is another key", "%s are another key"))
	}
	if n := total - len(compared); n > 0 {
		left = append(left, plural(n, "1 machine is not in your list", "%s machines are not in your list"))
	}
	if len(left) > 0 {
		f.Text = sentence(joinWords(left)) + "."
	}
	return s.Done(w, r, "/settings/logins/host-keys", f)
}

// keysConfirmPage is the data of settings-host-keys-confirm.html.
type keysConfirmPage struct {
	Form   *Form
	Title  string
	Rows   []keyRow
	Reason Field
}

func (keysConfirmPage) Place() string { return "/settings/logins" }
func (keysConfirmPage) Alone() bool   { return true }

// hostKeysDecide is the end of the bar below the list: approve, refuse or ask again. A key
// that nobody has compared needs a reason.
func (s *Server) hostKeysDecide(w http.ResponseWriter, r *Request) error {
	form, err := FormOf(r)
	if err != nil {
		return err
	}
	const back = "/settings/logins/host-keys"
	ctx, p, services := r.Context(), r.Principal, s.opts.Services
	if id := form.Get("silent"); id != "" {
		if !core.ValidID(id) {
			return core.Invalidf("silent", "The machine cannot be read. Go back and choose again.")
		}
		return s.hostKeysFetch(w, r, []string{id}, nil)
	}
	waiting, err := everything(ctx, func(ctx context.Context, page core.Page) (core.List[core.HostKey], error) {
		return services.HostKeys.Waiting(ctx, p, page)
	}, core.MaxImportMachines)
	if err != nil {
		return err
	}
	var chosen []core.HostKey
	var seen []core.SeenKey
	for _, value := range form.Values["shown"] {
		id, fingerprint, _ := strings.Cut(value, "/")
		if !core.ValidID(id) {
			return core.Invalidf("shown", "The selection cannot be read. Go back and choose again.")
		}
		i := slices.IndexFunc(waiting, func(k core.HostKey) bool { return k.ID == id })
		if i < 0 {
			continue // somebody has decided about it in the meantime
		}
		chosen, seen = append(chosen, waiting[i]), append(seen, core.SeenKey{ID: id, Fingerprint: fingerprint})
	}
	if len(chosen) == 0 {
		return s.Done(w, r, back, Flash{Stop: true, Lead: "Choose a host key first"})
	}
	switch form.Get("do") {
	case "refuse":
		for _, k := range chosen {
			if err := services.HostKeys.Reject(ctx, p, k.ID); err != nil && !errors.Is(err, core.ErrConflict) {
				return err
			}
		}
		return s.Done(w, r, back, Flash{Lead: plural(len(chosen), "1 host key is refused", "%s host keys are refused"), Text: "Provaset never logs in to a machine that shows it."})
	case "fetch":
		var machines, before []string
		for _, k := range chosen {
			machines, before = append(machines, k.Machine.ID), append(before, k.Fingerprint)
		}
		return s.hostKeysFetch(w, r, machines, before)
	}
	compared := true
	for _, k := range chosen {
		compared = compared && k.Compared != nil && k.Compared.Match
	}
	reason := form.Get("why")
	if !compared && reason == "" {
		status := http.StatusOK
		if _, asked := form.Values["why"]; asked {
			form.Lead = "Nothing was approved."
			form.Refuse(core.Invalidf("reason", "Write a reason."))
			status = http.StatusBadRequest
		}
		return s.confirmKeys(w, r, status, form, chosen, seen)
	}
	n, err := services.HostKeys.ApproveFirst(ctx, p, core.FirstApproval{Keys: seen, Reason: reason})
	form.Lead = "Nothing was approved."
	if form.Refuse(err) {
		return s.confirmKeys(w, r, http.StatusBadRequest, form, chosen, seen)
	}
	if errors.Is(err, core.ErrConflict) {
		return s.Done(w, r, back, Flash{Stop: true, Lead: "Nothing was approved", Text: core.AsError(err).Message})
	}
	if err != nil {
		return err
	}
	var machines []string
	for _, k := range chosen {
		machines = append(machines, k.Machine.ID)
	}
	f, err := s.afterApproval(r, machines)
	if err != nil {
		return err
	}
	f.Lead = plural(n, "1 host key is approved", "%s host keys are approved")
	return s.Done(w, r, back, f)
}

func (s *Server) confirmKeys(w http.ResponseWriter, r *Request, status int, form *Form, chosen []core.HostKey, seen []core.SeenKey) error {
	form.Name("why", "reason", "the reason")
	page := keysConfirmPage{Form: form, Title: "Approve " + plural(len(chosen), "1 host key", "%s host keys") + " without a comparison?", Reason: form.Field(Field{ID: "why", Label: "Reason", Type: "area", Rows: 3, MaxLength: core.MaxReason, Required: true, Hint: "It stands in the audit log with your name"})}
	for i, k := range chosen {
		row := newKeyRow(r.Now, k)
		row.Value = seen[i].ID + "/" + seen[i].Fingerprint
		page.Rows = append(page.Rows, row)
	}
	return s.Render(w, r, status, "settings-host-keys-confirm", titleOf(form, "Approve host keys"), page)
}

// hostKeysFetch asks some machines for their keys again. before has the fingerprints that are
// known, in the same order, or nothing.
func (s *Server) hostKeysFetch(w http.ResponseWriter, r *Request, machines, before []string) error {
	const back, most, atOnce = "/settings/logins/host-keys", 50, 10
	if len(machines) > most {
		return s.Done(w, r, back, Flash{Stop: true, Lead: "At most " + itoa(most) + " machines can be asked at a time"})
	}
	ctx, cancel := context.WithTimeout(r.Context(), 25*time.Second)
	defer cancel()
	var mu sync.Mutex
	var wg sync.WaitGroup
	slots, same, other, refused, silent := make(chan struct{}, atOnce), 0, 0, 0, 0
	for i, id := range machines {
		wg.Go(func() {
			slots <- struct{}{}
			defer func() { <-slots }()
			now, err := s.opts.Services.HostKeys.Fetch(ctx, r.Principal, id)
			mu.Lock()
			defer mu.Unlock()
			switch {
			case err != nil:
				silent++
			case now.State == core.HostKeyRejected:
				refused++
			case i < len(before) && now.Fingerprint == before[i]:
				same++
			default:
				other++
			}
		})
	}
	wg.Wait()
	var words []string
	if same > 0 {
		words = append(words, plural(same, "1 machine shows the same key", "%s machines show the same key"))
	}
	if other > 0 {
		words = append(words, plural(other, "1 shows a new key", "%s show a new key"))
	}
	if refused > 0 {
		words = append(words, plural(refused, "1 still shows the key that was refused", "%s still show the key that was refused"))
	}
	if silent > 0 {
		words = append(words, plural(silent, "1 did not answer", "%s did not answer"))
	}
	f := Flash{Stop: silent+refused == len(machines), Lead: sentence(joinWords(words))}
	if refused > 0 {
		f.Text = "An administrator can still approve it."
	}
	return s.Done(w, r, back, f)
}

// afterApproval says what comes after the approval of host keys. A machine without a login
// has nothing to log in with.
func (s *Server) afterApproval(r *Request, machines []string) (Flash, error) {
	var without []core.Machine
	for _, id := range machines {
		m, err := s.opts.Services.Machines.Get(r.Context(), r.Principal, id)
		if err != nil && !errors.Is(err, core.ErrNotFound) {
			return Flash{}, err
		}
		if err == nil && m.CredentialID == "" {
			without = append(without, m)
		}
	}
	switch n := len(without); {
	case n == 0:
		return Flash{Text: "The next scan logs in there."}, nil
	case len(machines) == 1:
		return Flash{Text: "It has no login yet.", Href: machineHref(without[0].ID) + "/edit", Link: "Choose a login for it"}, nil
	case n == len(machines):
		return Flash{Text: "They have no login yet.", Href: "/machines", Link: "Choose one for them"}, nil
	default:
		return Flash{Text: plural(n, "1 of them has no login yet.", "%s of them have no login yet.")}, nil
	}
}

// ---------- one machine ----------

// hostKeyPage is the data of settings-host-key.html: the key that a machine shows, beside the
// one that somebody has approved before.
type hostKeyPage struct {
	Form        *Form
	ID, Name    string
	Title, Text string
	Rows        []Pair // the keys
	Value       string // of the key that waits
	Changed     bool
	Print       Command
	Line        Field
	// Compared is what a comparison has said.
	Compared *Result
	Same     bool
	Reason   Field
	Keep     Choice
	New      Choice
	// May is true for who can decide: an operator about a first key, an admin about a changed
	// one and about one that somebody has refused. Operator can compare.
	May, Operator bool
	// Refused is a key that somebody has refused before, Another what a comparison says: it is
	// not this one, so the way on is to refuse it.
	Refused, Another bool
}

func (*hostKeyPage) Place() string { return "/settings/logins" }
func (*hostKeyPage) Alone() bool   { return true }

func (s *Server) hostKeyShow(w http.ResponseWriter, r *Request) error {
	m, err := s.machineOfKey(r)
	if err != nil {
		return err
	}
	return s.hostKeyForm(w, r, http.StatusOK, m, NewForm(nil))
}

func (s *Server) machineOfKey(r *Request) (core.Machine, error) {
	id, err := r.PathID()
	if err != nil {
		return core.Machine{}, err
	}
	return s.opts.Services.Machines.Get(r.Context(), r.Principal, id)
}

// keysOf are the approved key of a machine and the one that waits, nil for none.
func (s *Server) keysOf(r *Request, machine string) (trusted, shown *core.HostKey, err error) {
	keys, err := s.opts.Services.HostKeys.List(r.Context(), r.Principal, machine)
	if err != nil {
		return nil, nil, err
	}
	for i := range keys {
		switch k := &keys[i]; {
		case k.State == core.HostKeyTrusted:
			trusted = k
		case k.State == core.HostKeyPending && (shown == nil || k.LastSeenAt.After(shown.LastSeenAt)):
			shown = k
		}
	}
	return trusted, shown, nil
}

// refusedKey is the last key of a machine that somebody has refused, nil without one.
func (s *Server) refusedKey(r *Request, machine string) (*core.HostKey, error) {
	keys, err := s.opts.Services.HostKeys.List(r.Context(), r.Principal, machine)
	if err != nil {
		return nil, err
	}
	var out *core.HostKey
	for i := range keys {
		if k := &keys[i]; k.State == core.HostKeyRejected && (out == nil || k.LastSeenAt.After(out.LastSeenAt)) {
			out = k
		}
	}
	return out, nil
}

func (s *Server) hostKeyForm(w http.ResponseWriter, r *Request, status int, m core.Machine, form *Form) error {
	p, now := r.Principal, r.Now
	trusted, shown, err := s.keysOf(r, m.ID)
	if err != nil {
		return err
	}
	refused := false
	if shown == nil && m.HostKey == core.HostKeyRefused && p.Roles.Has(core.RoleAdmin) { // an admin can take it back
		if shown, err = s.refusedKey(r, m.ID); err != nil {
			return err
		}
		refused = shown != nil
	}
	if shown == nil { // nothing waits: somebody has decided, or the machine has not answered yet
		SeeOther(w, r, "/settings/logins/refused/"+m.ID)
		return nil
	}
	name := core.Visible(m.Name, core.MaxMachineName)
	page := &hostKeyPage{Form: form, ID: m.ID, Name: name, Title: "Confirm the host key of " + name, Text: "Provaset logs in as soon as you have confirmed it.", Value: shown.ID + "/" + shown.Fingerprint, Changed: trusted != nil, Refused: refused, Print: printCommandOf(m, shown.Type), Operator: p.Roles.Has(core.RoleOperator)}
	if page.May = page.Operator; m.CredentialID == "" {
		page.Text = "It has no login yet. Choose one when the key is confirmed."
	}
	seen := Pair{Name: "It shows", Text: core.Visible(shown.Fingerprint, 200), Mono: true}
	if trusted != nil {
		page.May = p.Roles.Has(core.RoleAdmin)
		page.Title = name + " shows another host key"
		page.Text = "Either somebody has installed " + name + " again, or another machine answers at its address. Provaset does not log in until you decide."
		until := cmp.Or(m.LastGoodScanAt, trusted.LastSeenAt)
		page.Rows = append(page.Rows, Pair{Name: "Until " + lowerDay(sentence(dayAndMonth(now, until))), Text: core.Visible(trusted.Fingerprint, 200), Mono: true, Sub: "approved by " + core.Visible(cmp.Or(trusted.DecidedBy.Public(), "somebody"), 60)})
		seen.Name = "Since " + momentIn(now, shown.FirstSeenAt)
	}
	if refused {
		page.Title, page.Text = "The host key of "+name+" was refused", "Approve it only when "+name+" prints the same one."
		seen.Sub = "refused by " + core.Visible(cmp.Or(shown.DecidedBy.Public(), "somebody"), 60) + " " + momentIn(now, shown.DecidedAt)
	}
	page.Rows = append(page.Rows, seen)
	form.Name("line", "text", "the line")
	form.Name("why", "reason", "the reason")
	page.Line = form.Field(Field{ID: "line", Label: "What it prints", InputClass: "mono", Plain: true, Placeholder: "SHA256:", Autocomplete: "off"})
	if c := shown.Compared; c != nil && !refused {
		page.Another = !c.Match
		who := core.Visible(cmp.Or(c.By.Public(), "Somebody"), 60) + " compared it " + momentIn(now, c.At)
		switch page.Same = c.Match; {
		case c.Match:
			page.Compared = &Result{Icon: "check", Lead: "It is the same key", Text: who}
		case trusted != nil && c.Fingerprint == trusted.Fingerprint:
			page.Compared = &Result{Tone: "bad", Icon: "alert", Lead: name + " still has the old key", Text: "Something else answers at its address. " + who}
		default:
			page.Compared = &Result{Tone: "bad", Icon: "alert", Lead: "It is another key", Text: "Something else may answer at its address. " + who}
		}
	}
	if page.Changed {
		page.Keep = form.Choice("what", string(core.HistoryKeep), "It is the same machine", "Its history goes on", true)
		page.New = form.Choice("what", string(core.HistoryNew), "It is another machine", "A new one begins, and the old one is retired", false)
	}
	page.Reason = form.Field(Field{ID: "why", Label: "Reason", MaxLength: core.MaxReason, Autocomplete: "off", Hint: "It stands in the audit log with your name"})
	return s.Render(w, r, status, "settings-host-key", titleOf(form, page.Title), page)
}

// shownKey reads which key a form of one machine is about, and makes sure that it is the one
// that waits now. refused takes one that somebody has refused too, while the machine has no
// other one.
func (s *Server) shownKey(r *Request, form *Form, refused bool) (m core.Machine, k core.HostKey, seen core.SeenKey, err error) {
	if m, err = s.machineOfKey(r); err != nil {
		return
	}
	id, fingerprint, _ := strings.Cut(form.Get("shown"), "/")
	seen = core.SeenKey{ID: id, Fingerprint: fingerprint}
	if !core.ValidID(id) {
		return m, k, seen, core.Invalidf("shown", "The host key cannot be read. Open the page again.")
	}
	if k, err = s.opts.Services.HostKeys.Get(r.Context(), r.Principal, id); err != nil {
		return
	}
	back := refused && k.State == core.HostKeyRejected && m.HostKey == core.HostKeyRefused
	if k.Machine.ID != m.ID || k.State != core.HostKeyPending && !back {
		err = core.Conflictf("This host key does not wait any more. Somebody has decided about it.")
	}
	return
}

// hostKeyDecide compares the key of one machine, approves a first one, or refuses it. A
// changed key has hostKeyChange.
func (s *Server) hostKeyDecide(w http.ResponseWriter, r *Request) error {
	form, err := FormOf(r)
	if err != nil {
		return err
	}
	m, k, seen, err := s.shownKey(r, form, false)
	if err != nil {
		return err
	}
	ctx, p, keys := r.Context(), r.Principal, s.opts.Services.HostKeys
	back, name := "/settings/logins/host-keys/"+m.ID, core.Visible(m.Name, 100)
	switch form.Get("do") {
	case "compare":
		if form.Lead = "Nothing was compared."; form.Has("line") {
			_, err = keys.Compare(ctx, p, k.ID, form.Get("line"))
		} else {
			err = core.Invalidf("text", "Paste the line that the machine prints.")
		}
		if form.Refuse(err) {
			return s.hostKeyForm(w, r, http.StatusBadRequest, m, form)
		}
		if err != nil {
			return err
		}
		SeeOther(w, r, back)
		return nil
	case "refuse":
		if err := keys.Reject(ctx, p, k.ID); err != nil {
			return err
		}
		f := Flash{Lead: "The host key is refused", Text: "Provaset never logs in to a machine that shows it."}
		if k.Changed {
			f.Text = "The old one still counts. Scans work again as soon as " + name + " shows it."
		}
		return s.Done(w, r, "/settings/logins", f)
	case "approve":
	default:
		return core.Invalidf("do", "Choose what to do with the key.")
	}
	// Who presses this says that they have compared the key. The service refuses it when a
	// comparison says otherwise, and for a changed key.
	form.Lead = "Nothing was approved."
	_, err = keys.ApproveFirst(ctx, p, core.FirstApproval{Keys: []core.SeenKey{seen}, ByHand: true, Reason: form.Get("why")})
	if form.Refuse(err) {
		return s.hostKeyForm(w, r, http.StatusBadRequest, m, form)
	}
	if errors.Is(err, core.ErrConflict) { // a comparison says that it is another key, or it is a changed one
		return s.Done(w, r, back, Flash{Stop: true, Lead: "Nothing was approved", Text: core.AsError(err).Message})
	}
	if err != nil {
		return err
	}
	f, err := s.afterApproval(r, []string{m.ID})
	if err != nil {
		return err
	}
	f.Lead = "The host key of " + name + " is approved"
	return s.Done(w, r, "/settings/logins", f)
}

// hostKeyChange is the decision of an admin about a changed key.
func (s *Server) hostKeyChange(w http.ResponseWriter, r *Request) error {
	form, err := FormOf(r)
	if err != nil {
		return err
	}
	m, k, seen, err := s.shownKey(r, form, true)
	if err != nil {
		return err
	}
	ctx, p, services := r.Context(), r.Principal, s.opts.Services
	choice := core.HistoryChoice(form.Get("what"))
	form.Lead = "The new key does not count."
	id, err := services.HostKeys.ApproveChanged(ctx, p, k.ID, core.ChangedKey{Fingerprint: seen.Fingerprint, History: choice, Reason: form.Get("why")})
	if form.Refuse(err) {
		return s.hostKeyForm(w, r, http.StatusBadRequest, m, form)
	}
	if err != nil {
		return err
	}
	f := Flash{Lead: "The new host key counts now"}
	if k.State == core.HostKeyRejected {
		if f, err = s.afterApproval(r, []string{id}); err != nil {
			return err
		}
		f.Lead = "The host key of " + core.Visible(shortName(m.Name), 60) + " is approved"
	} else if choice == core.HistoryNew {
		f = Flash{Lead: "A new machine begins at this address", Text: "The old " + core.Visible(shortName(m.Name), 60) + " is retired."}
	}
	// A scan says what is true now. It is no fault of the decision when it cannot start.
	if f.Href != "" { // it has no login
	} else if scan, err := services.Scans.Start(ctx, p, core.NewScan{MachineIDs: []string{id}}); err == nil {
		f.Href, f.Link = "/scans/"+scan.ID, "It is scanned now"
	}
	return s.Done(w, r, "/settings/logins", f)
}

// ---------- in the steps of "Add a machine" ----------

// The steps of a new machine compare and approve a key in a page of their own, and refuse one
// here.

// oneKey is the host key that a route names, with its machine.
func (s *Server) oneKey(r *Request) (core.HostKey, core.Machine, error) {
	id, err := r.PathID()
	if err != nil {
		return core.HostKey{}, core.Machine{}, err
	}
	k, err := s.opts.Services.HostKeys.Get(r.Context(), r.Principal, id)
	if err != nil {
		return core.HostKey{}, core.Machine{}, err
	}
	if k.State != core.HostKeyPending {
		return core.HostKey{}, core.Machine{}, core.Conflictf("This host key does not wait for a decision any more. Somebody has decided about it.")
	}
	m, err := s.opts.Services.Machines.Get(r.Context(), r.Principal, k.Machine.ID)
	return k, m, err
}

func (s *Server) hostKeyReject(w http.ResponseWriter, r *Request) error {
	k, m, err := s.oneKey(r)
	if err != nil {
		return err
	}
	if err := s.opts.Services.HostKeys.Reject(r.Context(), r.Principal, k.ID); err != nil {
		return err
	}
	return s.Done(w, r, wizardHref(m.ID, stepIdentity), Flash{Lead: "The host key is refused.", Text: "Provaset never logs in to a machine that shows it."})
}
