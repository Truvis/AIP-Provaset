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
	"provaset/internal/model"
)

// hostKeyRow is a host key in a list. Value names it together with the
// fingerprint that the page showed, so that nothing else is approved.
type hostKeyRow struct {
	core.HostKey
	Host     Host
	Name     string
	Value    string
	Address  string
	Shown    Fingerprint
	Printed  *Fingerprint // the one in the list of a person, when it differs
	Seen     string
	State    Mark // of the comparison
	Checked  bool
	Pickable bool
}

// hostKeysPage is the data of pages/host-keys.html.
type hostKeysPage struct {
	Title, Lead string
	Form        *Form
	Changed     []hostKeyRow
	New         []hostKeyRow
	NNew        int
	NChanged    int
	None        bool // nothing waits for a decision
	Empty       Empty
	Silent      []core.Machine // no key was seen yet
	NSilent     int
	List        Field
	Example     Command
	Print       Command
	Operator    bool
	Admin       bool
	Pager       Pager
}

func (hostKeysPage) Place() string { return "/host-keys" }

func newHostKeyRow(now time.Time, k core.HostKey) hostKeyRow {
	row := hostKeyRow{HostKey: k, Host: newHost(k.Machine.Name, machineHref(k.Machine.ID)), Name: core.Visible(k.Machine.Name, 0), Value: k.ID + "/" + k.Fingerprint, Address: core.Visible(k.Address, 120),
		Shown: fingerprintBlocks(k.Fingerprint), Seen: sentence(moment(now, k.FirstSeenAt)), Pickable: true}
	switch c := k.Compared; {
	case c == nil:
	case c.Match:
		row.State, row.Checked = Mark{Text: "The same", Icon: "check"}, true
	default:
		row.State, row.Pickable = Mark{Text: "Differs", Icon: "no-read", Kind: "attend"}, false
		if c.Fingerprint != "" {
			f := fingerprintBlocks(c.Fingerprint)
			row.Printed = &f
		}
	}
	return row
}

// Both are the key that was shown and the one in the list of a person, block
// below block.
func (x hostKeyRow) Both() []Print {
	return []Print{{Name: "Shown to Provaset", Key: x.Shown, Tone: "u"}, {Name: "In your list", Key: *x.Printed, Tone: "u"}}
}

func (s *Server) hostKeyList(w http.ResponseWriter, r *Request) error {
	return s.hostKeysForm(w, r, http.StatusOK, NewForm(nil))
}

// silentMachines are those that wait for their first host key.
func (s *Server) silentMachines(ctx context.Context, r *Request) ([]core.Machine, int, error) {
	enabled := true
	f := core.MachineFilter{Kind: core.AccessSSH, HostKey: core.HostKeyNone, Enabled: &enabled, Problem: core.ProblemNeverScanned}
	list, err := s.opts.Services.Machines.List(ctx, r.Principal, f, core.SortMachineName, core.Ascending, core.Page{Limit: 20})
	if err != nil {
		return nil, 0, err
	}
	n, err := s.opts.Services.Machines.Count(ctx, r.Principal, f, core.GroupNothing)
	return list.Items, oneCount(n).Machines, err
}

func (s *Server) hostKeysForm(w http.ResponseWriter, r *Request, status int, form *Form) error {
	ctx, p, services := r.Context(), r.Principal, s.opts.Services
	enabled := true
	waiting, err := services.HostKeys.Waiting(ctx, p, core.Page{Cursor: r.URL.Query().Get("cursor"), Limit: 100})
	if err != nil {
		return err
	}
	counts, err := services.Machines.Count(ctx, p, core.MachineFilter{Enabled: &enabled}, core.GroupTrouble)
	if err != nil {
		return err
	}
	n := map[core.Trouble]int{}
	for _, c := range counts {
		n[core.Trouble(c.Key)] = c.Machines
	}
	// Machines that have shown a key. The others wait too, but not for a person.
	keys, err := services.Machines.Count(ctx, p, core.MachineFilter{Kind: core.AccessSSH, HostKey: core.HostKeyWaiting, Enabled: &enabled}, core.GroupNothing)
	if err != nil {
		return err
	}
	page := hostKeysPage{Title: "Host keys", Form: form, NNew: oneCount(keys).Machines, Operator: p.Roles.Has(core.RoleOperator), Admin: p.Roles.Has(core.RoleAdmin), Print: printCommand("")}
	for _, k := range waiting.Items {
		row := newHostKeyRow(r.Now, k)
		if k.Changed {
			row.Host.Href = machineHref(k.Machine.ID)
			page.Changed = append(page.Changed, row)
		} else {
			page.New = append(page.New, row)
		}
	}
	if page.Silent, page.NSilent, err = s.silentMachines(ctx, r); err != nil {
		return err
	}
	page.NNew = max(page.NNew, len(page.New))
	if waiting.Next == "" && r.URL.Query().Get("cursor") == "" { // all of them are here
		page.NNew = len(page.New)
		slices.SortStableFunc(page.New, func(a, b hostKeyRow) int { return strings.Compare(a.HostKey.Machine.Name, b.HostKey.Machine.Name) })
	}
	page.Pager = newPager(r, len(waiting.Items), waiting.Next, "")
	form.Name("list", "text", "the list")
	page.List = form.Field(Field{ID: "list", Label: "Fingerprints from your machines", Type: "area", Rows: 4, InputClass: "mono", Plain: true, Hint: "Lines of ssh-keygen -l, or a known_hosts file. One line for each machine"})
	var names []string
	for i, x := range page.New {
		if i < 3 && hostNameForm(x.HostKey.Machine.Name) {
			names = append(names, x.HostKey.Machine.Name)
		}
	}
	if len(names) == 0 {
		names = []string{"web-05", "web-06", "web-07"}
	}
	page.Example = newCommand("for m in " + strings.Join(names, " ") + "; do\n  ssh \"$m\" ssh-keygen -l -f /etc/ssh/ssh_host_ed25519_key.pub\ndone")
	changed := n[core.TroubleKeyChanged]
	page.NChanged = max(changed, len(page.Changed))
	if page.None = len(page.New) == 0 && len(page.Changed) == 0 && len(page.Silent) == 0; page.None {
		page.Empty = Empty{Icon: "key", Head: "No host key waits for a decision", Text: "A new machine appears here as soon as Provaset has fetched its key. A machine that shows another key than before appears here too."}
		if page.Operator {
			page.Empty.Actions = []Button{{Text: "Add a machine", Href: "/machines/new", Icon: "plus", Main: true}}
		}
	}
	switch {
	case len(page.New) == 0 && len(page.Changed) == 0:
	case changed > 0 && page.NNew > 0:
		page.Lead = plural(page.NNew, "1 new key", "%s new keys") + " and " + plural(changed, "1 changed key", "%s changed keys") + " wait for a decision."
	case changed > 0:
		page.Lead = plural(changed, "1 changed key waits for a decision.", "%s changed keys wait for a decision.")
	default:
		page.Title = plural(page.NNew, "1 host key waits for you", "%s host keys wait for you")
	}
	if page.Lead != "" || page.NNew > 0 {
		if page.Lead == "" {
			page.Lead = "Provaset does not log in to these machines before a person has compared their keys."
		} else {
			page.Lead += " Until then Provaset does not log in to these machines."
		}
	}
	title := "Host keys"
	if status != http.StatusOK {
		title = "Error: " + title
	}
	return s.Render(w, r, status, "host-keys", title, page)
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

// keysComparedPage is the data of pages/host-keys-compared.html.
type keysComparedPage struct {
	Title, Lead string
	Rows        []hostKeyRow
	Same        int
	Differs     []hostKeyRow
	Button      string
}

func (keysComparedPage) Place() string { return "/host-keys" }

// hostKeysCompare compares every key that waits with a list that somebody
// pasted. The result is stored with the keys and shown at once.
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
	in := map[string]bool{}
	for _, k := range compared {
		in[k.ID] = true
	}
	waiting, err := everything(ctx, func(ctx context.Context, page core.Page) (core.List[core.HostKey], error) {
		return keys.Waiting(ctx, p, page)
	}, core.MaxSelection)
	if err != nil {
		return err
	}
	var page keysComparedPage
	missing, changed := 0, 0
	for _, k := range waiting {
		row := newHostKeyRow(r.Now, k)
		switch {
		case !in[k.ID]:
			missing++
			row.State, row.Pickable, row.Checked = Mark{Text: "Not in your list", Icon: "no-read", Kind: "attend"}, false, false
			if k.Changed {
				continue
			}
		case k.Changed: // an admin decides about it, on its own page
			changed++
			row.Pickable, row.Checked = false, false
		case row.Checked:
			page.Same++
		default:
			page.Differs = append(page.Differs, row)
		}
		page.Rows = append(page.Rows, row)
	}
	slices.SortStableFunc(page.Rows, func(a, b hostKeyRow) int {
		rank := func(k hostKeyRow) int {
			switch {
			case k.State.Text == "Differs":
				return 0
			case !k.Pickable:
				return 1
			}
			return 2
		}
		return rank(a) - rank(b)
	})
	page.Title = num(page.Same) + " of " + plural(len(page.Rows), "1 host key is the same", "%s host keys are the same")
	var left []string
	if n := len(page.Differs); n > 0 {
		left = append(left, plural(n, "1 differs", "%s differ"))
	}
	if missing > 0 {
		left = append(left, plural(missing, "1 machine was not in your list", "%s machines were not in your list"))
	}
	if changed > 0 {
		left = append(left, plural(changed, "1 is a changed key, which an admin decides about", "%s are changed keys, which an admin decides about"))
	}
	if len(left) > 0 {
		page.Lead = sentence(strings.Join(left, ", and ")) + ". " + "Those " + inWords(len(page.Differs)+missing+changed) + " are left out."
		if len(page.Differs)+missing+changed == 1 {
			page.Lead = sentence(left[0]) + ". That one is left out."
		}
	}
	page.Button = plural(page.Same, "Approve the one that is the same", "Approve the %s that are the same")
	return s.Render(w, r, http.StatusOK, "host-keys-compared", "Host keys compared", page)
}

// keysConfirmPage is the data of pages/host-keys-confirm.html.
type keysConfirmPage struct {
	Form   *Form
	N      int
	Rows   []hostKeyRow
	Reason Field
	From   string
}

func (keysConfirmPage) Place() string { return "/host-keys" }

// keysApprovedPage is the data of pages/host-keys-approved.html.
type keysApprovedPage struct {
	N        int
	Machines []string // ids
	Open     []stillOpen
	More     bool // the list of the host keys has more of them
}

func (keysApprovedPage) Place() string { return "/host-keys" }

// openAfterApproval is how many machines without an approved key are named.
const openAfterApproval = 20

type stillOpen struct {
	Host Host
	Why  string
	Next Segment
}

// hostKeysApprove is the end of the bar below a list of keys: approve, refuse
// or ask again. A key that nobody has compared needs a reason, on a page that
// says what is at stake.
func (s *Server) hostKeysApprove(w http.ResponseWriter, r *Request) error {
	form, err := FormOf(r)
	if err != nil {
		return err
	}
	ctx, p, services := r.Context(), r.Principal, s.opts.Services
	waiting, err := everything(ctx, func(ctx context.Context, page core.Page) (core.List[core.HostKey], error) {
		return services.HostKeys.Waiting(ctx, p, page)
	}, core.MaxImportMachines)
	if err != nil {
		return err
	}
	var chosen []core.HostKey
	var seen []core.SeenKey
	for _, value := range form.Values["key"] {
		id, fingerprint, _ := strings.Cut(value, "/")
		if !core.ValidID(id) {
			return core.Invalidf("key", "The selection cannot be read. Go back and choose again.")
		}
		i := slices.IndexFunc(waiting, func(k core.HostKey) bool { return k.ID == id })
		if i < 0 {
			continue // somebody has decided about it in the meantime
		}
		chosen, seen = append(chosen, waiting[i]), append(seen, core.SeenKey{ID: id, Fingerprint: fingerprint})
	}
	for _, id := range form.Values["machine"] { // from the page "Access"
		for _, k := range waiting {
			if k.Machine.ID == id && !k.Changed {
				chosen, seen = append(chosen, k), append(seen, core.SeenKey{ID: k.ID, Fingerprint: k.Fingerprint})
			}
		}
	}
	if len(chosen) == 0 {
		return s.Done(w, r, "/host-keys", Flash{Stop: true, Lead: "Nothing is selected.", Text: "Tick the host keys that you mean. A key that somebody has decided about in the meantime is no longer in the list."})
	}
	switch form.Get("do") {
	case "refuse":
		for _, k := range chosen {
			if err := services.HostKeys.Reject(ctx, p, k.ID); err != nil && !errors.Is(err, core.ErrConflict) {
				return err
			}
		}
		return s.Done(w, r, "/host-keys", Flash{Lead: plural(len(chosen), "1 host key is refused.", "%s host keys are refused."), Text: "Provaset never logs in to a machine that shows it."})
	case "fetch":
		return s.hostKeysFetch(w, r, chosen)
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
			form.Refuse(core.Invalidf("reason", "Say why no comparison is needed. It stands in the audit log next to your name."))
			status = http.StatusBadRequest
		}
		return s.confirmKeys(w, r, status, form, chosen, seen)
	}
	n, err := services.HostKeys.ApproveFirst(ctx, p, core.FirstApproval{Keys: seen, Reason: reason})
	form.Lead = "Nothing was approved."
	if form.Refuse(err) {
		return s.confirmKeys(w, r, http.StatusBadRequest, form, chosen, seen)
	}
	if err != nil {
		return err
	}
	page := keysApprovedPage{N: n}
	for _, k := range chosen {
		page.Machines = append(page.Machines, k.Machine.ID)
	}
	if page.Open, err = s.stillOpen(ctx, r); err != nil {
		return err
	}
	if len(page.Open) > openAfterApproval {
		page.Open, page.More = page.Open[:openAfterApproval], true
	}
	return s.Render(w, r, http.StatusOK, "host-keys-approved", "Host keys approved", page)
}

func (s *Server) confirmKeys(w http.ResponseWriter, r *Request, status int, form *Form, chosen []core.HostKey, seen []core.SeenKey) error {
	form.Name("why", "reason", "the reason")
	page := keysConfirmPage{Form: form, N: len(chosen), Reason: form.Field(Field{ID: "why", Label: "Why is no comparison needed?", Type: "area", Rows: 3, MaxLength: core.MaxReason, Required: true, Hint: "It stands in the audit log next to your name"})}
	for i, k := range chosen {
		row := newHostKeyRow(r.Now, k)
		row.Value = seen[i].ID + "/" + seen[i].Fingerprint
		page.Rows = append(page.Rows, row)
	}
	title := "Approve host keys"
	if status != http.StatusOK {
		title = "Error: " + title
	}
	return s.Render(w, r, status, "host-keys-confirm", title, page)
}

// hostKeysFetch asks some machines for their keys again.
func (s *Server) hostKeysFetch(w http.ResponseWriter, r *Request, chosen []core.HostKey) error {
	const most, atOnce = 50, 10
	if len(chosen) > most {
		return s.Done(w, r, "/host-keys", Flash{Stop: true, Lead: "At most " + itoa(most) + " machines can be asked at a time.", Text: "Provaset asks machines without a key every hour by itself."})
	}
	ctx, cancel := context.WithTimeout(r.Context(), 25*time.Second)
	defer cancel()
	var mu sync.Mutex
	var wg sync.WaitGroup
	slots, same, other, silent := make(chan struct{}, atOnce), 0, 0, 0
	for _, k := range chosen {
		wg.Go(func() {
			slots <- struct{}{}
			defer func() { <-slots }()
			now, err := s.opts.Services.HostKeys.Fetch(ctx, r.Principal, k.Machine.ID)
			mu.Lock()
			defer mu.Unlock()
			switch {
			case err != nil:
				silent++
			case now.Fingerprint == k.Fingerprint:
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
		words = append(words, plural(other, "1 shows another one", "%s show another one"))
	}
	if silent > 0 {
		words = append(words, plural(silent, "1 did not answer", "%s did not answer"))
	}
	return s.Done(w, r, "/host-keys", Flash{Stop: silent == len(chosen), Lead: "Provaset asked again.", Text: sentence(joinWords(words)) + "."})
}

// stillOpen are the machines that still wait for their host key.
func (s *Server) stillOpen(ctx context.Context, r *Request) ([]stillOpen, error) {
	var out []stillOpen
	list, err := s.opts.Services.HostKeys.Waiting(ctx, r.Principal, core.Page{Limit: 20})
	if err != nil {
		return nil, err
	}
	for _, k := range list.Items {
		x := stillOpen{Host: newHost(k.Machine.Name, ""), Why: "Nobody has compared its key", Next: Segment{Text: "Compare its key", Href: wizardHref(k.Machine.ID, stepIdentity)}}
		switch {
		case k.Changed:
			x.Why, x.Next = "It shows another key than the approved one", Segment{Text: "Compare the two keys", Href: machineHref(k.Machine.ID) + "/host-key"}
		case k.Compared != nil && !k.Compared.Match:
			x.Why, x.Next.Text = "Its key differs from the one that was pasted", "Look at both keys"
		}
		out = append(out, x)
	}
	silent, _, err := s.silentMachines(ctx, r)
	if err != nil {
		return nil, err
	}
	for _, m := range silent {
		out = append(out, stillOpen{Host: newHost(m.Name, ""), Why: "It has not answered yet", Next: Segment{Text: "See what to look at", Href: wizardHref(m.ID, "")}})
	}
	return out, nil
}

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

// hostKeyCompare compares one key with the line that its machine printed.
func (s *Server) hostKeyCompare(w http.ResponseWriter, r *Request) error {
	form, err := FormOf(r)
	if err != nil {
		return err
	}
	k, m, err := s.oneKey(r)
	if err != nil {
		return err
	}
	form.Lead = "Nothing was compared."
	if form.Has("line") {
		_, err = s.opts.Services.HostKeys.Compare(r.Context(), r.Principal, k.ID, form.Get("line"))
	} else {
		err = core.Invalidf("text", "Paste the line that the machine printed.")
	}
	refused := form.Refuse(err)
	if err != nil && !refused {
		return err
	}
	if k.Changed {
		if refused {
			return s.changedKeyForm(w, r, http.StatusBadRequest, m, form)
		}
		SeeOther(w, r, machineHref(m.ID)+"/host-key?asked=1")
		return nil
	}
	if refused {
		return s.wizard(w, r, http.StatusBadRequest, m.ID, stepIdentity, form, nil)
	}
	SeeOther(w, r, wizardHref(m.ID, stepIdentity))
	return nil
}

// hostKeyApprove trusts the first key of a machine. In "Add a machine" the
// check of the access follows at once.
func (s *Server) hostKeyApprove(w http.ResponseWriter, r *Request) error {
	id, err := r.PathID()
	if err != nil {
		return err
	}
	form, err := FormOf(r)
	if err != nil {
		return err
	}
	ctx, p, services := r.Context(), r.Principal, s.opts.Services
	k, m, err := s.oneKey(r)
	if err != nil {
		return err
	}
	if _, err := services.HostKeys.ApproveFirst(ctx, p, core.FirstApproval{Keys: []core.SeenKey{{ID: id, Fingerprint: form.Get("fingerprint")}}, ByHand: form.Is("by", "hand"), Reason: form.Get("why")}); err != nil {
		return err
	}
	if form.Is("from", "new") {
		if m.CredentialID != "" {
			if _, err := services.Machines.CheckAccessMany(ctx, p, core.MachineSelection{IDs: []string{k.Machine.ID}}); err != nil && !errors.Is(err, core.ErrConflict) {
				return err
			}
		}
		SeeOther(w, r, wizardHref(k.Machine.ID, stepAccess))
		return nil
	}
	return s.Done(w, r, "/host-keys", Flash{Lead: "The host key of " + core.Visible(k.Machine.Name, 100) + " is approved.", Text: "Provaset may now log in to this machine."})
}

func (s *Server) hostKeyReject(w http.ResponseWriter, r *Request) error {
	form, err := FormOf(r)
	if err != nil {
		return err
	}
	k, m, err := s.oneKey(r)
	if err != nil {
		return err
	}
	if err := s.opts.Services.HostKeys.Reject(r.Context(), r.Principal, k.ID); err != nil {
		return err
	}
	f := Flash{Lead: "The host key is refused.", Text: "Provaset never logs in to a machine that shows it."}
	switch {
	case k.Changed:
		f.Lead, f.Text = "The new host key is refused.", "The old one is still trusted. Scans work again as soon as "+core.Visible(shortName(m.Name), 60)+" shows it."
		return s.Done(w, r, machineHref(m.ID), f)
	case form.Is("from", "new"):
		return s.Done(w, r, wizardHref(m.ID, stepIdentity), f)
	}
	return s.Done(w, r, "/host-keys", f)
}

// changedKeyPage is the data of pages/host-key-changed.html.
type changedKeyPage struct {
	Machine  core.Machine
	Host     Host
	Name     string
	Facts    string
	Key      core.HostKey
	Two      []Print
	Note     string
	Print    Command
	Form     *Form
	Line     Field
	Compared *Flash
	Admin    bool
	Operator bool
	Findings int
	Keep     Choice
	New      Choice
	Reason   *Field // needed when no comparison says that the key is the right one
	// Asked is the page after a comparison.
	Asked  bool
	Title  string
	Sub    string
	Result []Print
}

func (*changedKeyPage) Place() string { return "/host-keys" }

func (s *Server) hostKeyShow(w http.ResponseWriter, r *Request) error {
	id, err := r.PathID()
	if err != nil {
		return err
	}
	m, err := s.opts.Services.Machines.Get(r.Context(), r.Principal, id)
	if err != nil {
		return err
	}
	if m.HostKey != core.HostKeyChanged {
		to := machineHref(id) + "/access"
		if m.HostKey == core.HostKeyWaiting && r.Principal.Roles.Has(core.RoleOperator) {
			to = wizardHref(id, stepIdentity)
		}
		SeeOther(w, r, to)
		return nil
	}
	return s.changedKeyForm(w, r, http.StatusOK, m, NewForm(nil))
}

func (s *Server) changedKeyForm(w http.ResponseWriter, r *Request, status int, m core.Machine, form *Form) error {
	ctx, p, services, now := r.Context(), r.Principal, s.opts.Services, r.Now
	keys, err := services.HostKeys.List(ctx, p, m.ID)
	if err != nil {
		return err
	}
	var trusted, shown *core.HostKey
	for i := range keys {
		switch k := &keys[i]; {
		case k.State == core.HostKeyTrusted:
			trusted = k
		case k.State == core.HostKeyPending && (shown == nil || k.LastSeenAt.After(shown.LastSeenAt)):
			shown = k
		}
	}
	if shown == nil {
		SeeOther(w, r, machineHref(m.ID)+"/access")
		return nil
	}
	open, err := s.openOn(ctx, r, []core.Machine{m})
	if err != nil {
		return err
	}
	g := open[m.ID]
	page := &changedKeyPage{Machine: m, Host: newHost(m.Name, machineHref(m.ID)), Name: shortName(m.Name), Key: *shown, Form: form, Print: printCommandOf(m, shown.Type), Findings: g.Findings,
		Admin: p.Roles.Has(core.RoleAdmin), Operator: p.Roles.Has(core.RoleOperator)}
	page.Facts = strings.TrimPrefix(core.Visible(m.OS, 60)+" at ", " at ") + core.Visible(m.Address(), 120) + ", " + map[bool]string{true: "no owner", false: "owner " + core.Visible(m.Owner, 60)}[m.Owner == ""] + "."
	if trusted != nil {
		page.Two = append(page.Two, Print{Name: "Trusted key", Sub: "approved on " + sinceDay(now, trusted.DecidedAt) + " by " + core.Visible(trusted.DecidedBy.Public(), 60) + ", last seen on " + sinceDay(now, cmp.Or(m.LastGoodScanAt, trusted.LastSeenAt)), Key: fingerprintBlocks(trusted.Fingerprint)})
	}
	page.Two = append(page.Two, Print{Name: "Key shown now", Sub: "since " + sinceDay(now, shown.FirstSeenAt) + ", " + shown.FirstSeenAt.UTC().Format("15:04") + " UTC, on every scan", Key: fingerprintBlocks(shown.Fingerprint), Tone: "u"})
	page.Note = "Every scan since then has stopped before the login."
	page.Title, page.Sub = core.Visible(m.Name, 100)+" shows another host key", "Provaset did not log in. That happens after a new installation. It also happens when another machine answers in its place."
	if g.Findings > 0 && !m.LastGoodScanAt.IsZero() {
		page.Note += " " + plural(g.Findings, "The finding of ", "The %s findings of ") + sinceDay(now, m.LastGoodScanAt) + plural(g.Findings, " stays open", " stay open") + ", " + num(g.Verdicts[model.VerdictExposed]) + " of them exposed."
	}
	form.Name("line", "text", "the line")
	form.Name("why", "reason", "the reason")
	page.Line = form.Field(Field{ID: "line", Label: "The line that the machine printed", Type: "area", Rows: 2, InputClass: "mono", Plain: true, Hint: "The whole line or only the part after SHA256. Provaset compares it with both keys"})
	if c := shown.Compared; c != nil {
		who := core.Visible(c.By.Public(), 60) + " compared the keys " + moment(now, c.At) + " UTC."
		said, tone := "", "u"
		if c.Match {
			tone = "d"
		}
		old := trusted != nil && c.Fingerprint == trusted.Fingerprint
		switch {
		case c.Match:
			page.Compared, said = &Flash{Lead: who, Text: "The machine itself printed the new key."}, "The machine shows the new key too"
		case old:
			page.Compared, said = &Flash{Stop: true, Lead: who, Text: "The machine itself printed the old key. Something else answers at its address."}, "The machine still has the old key"
		default:
			page.Compared, said = &Flash{Stop: true, Lead: who, Text: "The machine itself printed a third key, which is neither of the two."}, "The machine printed a third key"
		}
		page.Result = []Print{{Name: "Printed by the machine", Sub: "pasted by " + map[bool]string{true: "you", false: core.Visible(c.By.Public(), 60)}[c.By.ID == p.UserID] + ", " + moment(now, c.At) + " UTC", Key: fingerprintBlocks(cmp.Or(c.Fingerprint, "SHA256:")), Tone: tone},
			{Name: "Shown to Provaset", Sub: map[bool]string{true: "the same", false: "another one"}[c.Match], Key: fingerprintBlocks(shown.Fingerprint), Tone: tone}}
		switch page.Asked = r.URL.Query().Get("asked") != "" && !page.Admin; {
		case page.Asked && c.Match:
			page.Title, page.Sub = said, "Your comparison is stored. An admin now decides whether Provaset trusts it."
		case page.Asked:
			page.Title, page.Sub = said, "Your comparison is stored. Do not trust the new key before somebody knows what answers there."
		case c.Match && page.Admin:
			page.Title, page.Sub = "Trust the new host key of "+core.Visible(m.Name, 100)+"?", who+" "+page.Compared.Text
		case c.Match:
			page.Sub = who + " " + page.Compared.Text + " An admin decides what follows."
		}
	}
	if page.Admin {
		page.Keep = form.Choice("what", "keep", "It is the same machine, installed again or with a new key", "Keep its history", true)
		page.New = form.Choice("what", "new", "It is another machine at the same address", "Start a new one and retire the old one", false)
		if shown.Compared == nil || !shown.Compared.Match {
			hint := "Nobody has compared the keys. Compare them above, or say why you trust this one. It stands in the audit log."
			if shown.Compared != nil {
				hint = "The comparison says that this is not the key of the machine. Say why you trust it all the same. It stands in the audit log."
			}
			f := form.Field(Field{ID: "why", Label: "Why do you trust it?", Type: "area", Rows: 2, MaxLength: core.MaxReason, Hint: hint})
			page.Reason = &f
		}
	}
	title := "Changed host key"
	if page.Asked {
		title = "Compared"
	}
	if status != http.StatusOK {
		title = "Error: " + title
	}
	return s.Render(w, r, status, "host-key-changed", title, page)
}

// hostKeyApproveChanged is the decision of an admin about a changed key.
func (s *Server) hostKeyApproveChanged(w http.ResponseWriter, r *Request) error {
	form, err := FormOf(r)
	if err != nil {
		return err
	}
	ctx, p, services := r.Context(), r.Principal, s.opts.Services
	k, m, err := s.oneKey(r)
	if err != nil {
		return err
	}
	open, err := s.openOn(ctx, r, []core.Machine{m})
	if err != nil {
		return err
	}
	choice := core.HistoryChoice(form.Get("what"))
	id, err := services.HostKeys.ApproveChanged(ctx, p, k.ID, core.ChangedKey{Fingerprint: form.Get("fingerprint"), History: choice, Reason: form.Get("why")})
	form.Lead = "The new key is not trusted."
	if form.Refuse(err) {
		return s.changedKeyForm(w, r, http.StatusBadRequest, m, form)
	}
	if err != nil {
		return err
	}
	f := Flash{Lead: "The new host key is trusted.", Text: "The history was kept."}
	if choice == core.HistoryNew {
		f.Lead, f.Text = "A new machine was started at this address.", "The old "+core.Visible(shortName(m.Name), 60)+" is retired."
		if n := open[m.ID].Findings; n > 0 {
			f.Text += " " + plural(n, "Its open finding ended", "Its %s open findings ended") + " with the reason \"machine removed\"."
		}
	}
	// A scan says what is true now. It is no fault of the decision when it
	// cannot start.
	if scan, err := services.Scans.Start(ctx, p, core.NewScan{MachineIDs: []string{id}}); err == nil {
		f.Text += " A scan with the new key is waiting to start."
		f.Href, f.Link = "/scans/"+scan.ID, "Open the scan"
	}
	return s.Done(w, r, machineHref(id), f)
}
