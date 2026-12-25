package web

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/url"
	"time"

	"provaset/internal/console/core"
)

// The JSON API of machines, their access, SSH keys, scans and schedules. It
// calls the same services as the pages.

// machines reads what a call names: ids or the query of a list.
func (x apiSelection) machines() (core.MachineSelection, error) {
	sel := core.MachineSelection{IDs: x.IDs}
	if x.Filter != nil {
		q, err := url.ParseQuery(*x.Filter)
		if err != nil {
			return sel, core.Invalidf("filter", "The filter is no query, for example tag=web&access=reduced.")
		}
		f, err := core.ParseMachineFilter(q)
		if err != nil {
			return sel, err
		}
		sel.Filter = &f
	}
	return sel, sel.Check()
}

func (s *Server) apiMachines(w http.ResponseWriter, r *Request) error {
	q := r.URL.Query()
	f, err := core.ParseMachineFilter(q, core.PageParameters()...)
	if err != nil {
		return err
	}
	list, err := s.opts.Services.Machines.List(r.Context(), r.Principal, f, core.MachineSort(q.Get("sort")), core.Order(q.Get("order") == "desc"), r.Page())
	if err != nil {
		return err
	}
	return WriteJSON(w, http.StatusOK, list)
}

func (s *Server) apiMachine(w http.ResponseWriter, r *Request) error {
	id, err := r.PathID()
	if err != nil {
		return err
	}
	m, err := s.opts.Services.Machines.Get(r.Context(), r.Principal, id)
	if err != nil {
		return err
	}
	return WriteJSON(w, http.StatusOK, m)
}

func (s *Server) apiMachineCreate(w http.ResponseWriter, r *Request) error {
	var in core.NewMachine
	if err := ReadJSON(r, &in); err != nil {
		return err
	}
	m, err := s.opts.Services.Machines.Create(r.Context(), r.Principal, in)
	if err != nil {
		return err
	}
	w.Header().Set("Location", "/api/v1/machines/"+m.ID)
	return WriteJSON(w, http.StatusCreated, m)
}

func (s *Server) apiMachineChange(w http.ResponseWriter, r *Request) error {
	id, err := r.PathID()
	if err != nil {
		return err
	}
	var in core.MachineChange
	if err := ReadJSON(r, &in); err != nil {
		return err
	}
	m, err := s.opts.Services.Machines.Update(r.Context(), r.Principal, id, in)
	if err != nil {
		return err
	}
	return WriteJSON(w, http.StatusOK, m)
}

// apiMachinesChange changes many machines. A field that is left out stays as
// it is.
func (s *Server) apiMachinesChange(w http.ResponseWriter, r *Request) error {
	var in struct {
		apiSelection
		AddTags      []string         `json:"add_tags"`
		RemoveTags   []string         `json:"remove_tags"`
		CredentialID *string          `json:"credential_id"`
		Enabled      *bool            `json:"enabled"`
		Importance   *core.Importance `json:"importance"`
		Internet     *core.Reach      `json:"internet"`
		Owner        *string          `json:"owner"`
	}
	if err := ReadJSON(r, &in); err != nil {
		return err
	}
	sel, err := in.machines()
	if err != nil {
		return err
	}
	change := core.MachineBulkChange{AddTags: in.AddTags, RemoveTags: in.RemoveTags, CredentialID: in.CredentialID, Enabled: in.Enabled, Importance: in.Importance, Internet: in.Internet, Owner: in.Owner}
	if change.Empty() {
		return core.Invalidf("", "The call changes nothing. Name at least one of add_tags, remove_tags, credential_id, enabled, importance, internet and owner.")
	}
	n, err := s.opts.Services.Machines.ChangeMany(r.Context(), r.Principal, sel, change)
	if err != nil {
		return err
	}
	return WriteJSON(w, http.StatusOK, map[string]int{"changed": n})
}

// apiMachineDelete takes a reason for the audit log in the query.
func (s *Server) apiMachineDelete(w http.ResponseWriter, r *Request) error {
	id, err := r.PathID()
	if err != nil {
		return err
	}
	ctx, machines := r.Context(), s.opts.Services.Machines
	// A machine that is not there is "not found", and not "0 deleted".
	if _, err := machines.Get(ctx, r.Principal, id); err != nil {
		return err
	}
	if _, err := machines.Delete(ctx, r.Principal, core.MachineSelection{IDs: []string{id}}, r.URL.Query().Get("reason")); err != nil {
		return err
	}
	w.WriteHeader(http.StatusNoContent)
	return nil
}

func (s *Server) apiAccess(w http.ResponseWriter, r *Request) error {
	overview, err := s.opts.Services.Machines.Access(r.Context(), r.Principal)
	if err != nil {
		return err
	}
	return WriteJSON(w, http.StatusOK, overview)
}

func (s *Server) apiAccessCheck(w http.ResponseWriter, r *Request) error {
	var in apiSelection
	if err := ReadJSON(r, &in); err != nil {
		return err
	}
	sel, err := in.machines()
	if err != nil {
		return err
	}
	scan, err := s.opts.Services.Machines.CheckAccessMany(r.Context(), r.Principal, sel)
	if err != nil {
		return err
	}
	return scanStarted(w, scan)
}

func (s *Server) apiAccessAcknowledge(w http.ResponseWriter, r *Request) error {
	var in apiSelection
	if err := ReadJSON(r, &in); err != nil {
		return err
	}
	sel, err := in.machines()
	if err != nil {
		return err
	}
	n, err := s.opts.Services.Machines.AcknowledgeAccess(r.Context(), r.Principal, sel)
	if err != nil {
		return err
	}
	return WriteJSON(w, http.StatusOK, map[string]int{"acknowledged": n})
}

// apiCredentials lists the public halves of the stored keys.
func (s *Server) apiCredentials(w http.ResponseWriter, r *Request) error {
	list, err := s.opts.Services.Credentials.List(r.Context(), r.Principal, r.Page())
	if err != nil {
		return err
	}
	return WriteJSON(w, http.StatusOK, list)
}

// ---------- scans ----------

func (s *Server) apiScans(w http.ResponseWriter, r *Request) error {
	f, err := core.ParseScanFilter(r.URL.Query(), core.PageParameters()...)
	if err != nil {
		return err
	}
	list, err := s.opts.Services.Scans.List(r.Context(), r.Principal, f, r.Page())
	if err != nil {
		return err
	}
	return WriteJSON(w, http.StatusOK, list)
}

// scanStarted answers with a scan that has been queued, and says where it is.
func scanStarted(w http.ResponseWriter, scan core.Scan) error {
	w.Header().Set("Location", "/api/v1/scans/"+scan.ID)
	return WriteJSON(w, http.StatusAccepted, scan)
}

func (s *Server) apiScanStart(w http.ResponseWriter, r *Request) error {
	var in struct {
		All          bool     `json:"all"`
		MachineIDs   []string `json:"machine_ids"`
		Tags         []string `json:"tags"`
		NotCheckedBy string   `json:"not_checked_by"`
		Strict       bool     `json:"strict"`
	}
	if err := ReadJSON(r, &in); err != nil {
		return err
	}
	scan, err := s.opts.Services.Scans.Start(r.Context(), r.Principal, core.NewScan{All: in.All, MachineIDs: in.MachineIDs, Tags: in.Tags, NotCheckedBy: in.NotCheckedBy, Strict: in.Strict, Trigger: core.TriggerAPI})
	if err != nil {
		return err
	}
	return scanStarted(w, scan)
}

func (s *Server) apiScan(w http.ResponseWriter, r *Request) error {
	id, err := r.PathID()
	if err != nil {
		return err
	}
	scan, err := s.opts.Services.Scans.Get(r.Context(), r.Principal, id)
	if err != nil {
		return err
	}
	return WriteJSON(w, http.StatusOK, scan)
}

// apiScanTargets lists the machines of a scan. "state" can be there several
// times.
func (s *Server) apiScanTargets(w http.ResponseWriter, r *Request) error {
	id, err := r.PathID()
	if err != nil {
		return err
	}
	known := []core.TargetState{core.TargetQueued, core.TargetRunning, core.TargetCompleted, core.TargetFailed, core.TargetCancelled, core.TargetInterrupted, core.TargetSkipped}
	var states []core.TargetState
	for _, v := range r.URL.Query()["state"] {
		state := core.TargetState(v)
		found := false
		for _, k := range known {
			found = found || k == state
		}
		if !found {
			return core.Invalidf("state", "A machine in a scan has no state %q.", core.Visible(v, 40))
		}
		states = append(states, state)
	}
	list, err := s.opts.Services.Scans.Targets(r.Context(), r.Principal, id, states, r.Page())
	if err != nil {
		return err
	}
	return WriteJSON(w, http.StatusOK, list)
}

// apiScanProgress is what the page of a running scan asks for.
func (s *Server) apiScanProgress(w http.ResponseWriter, r *Request) error {
	id, err := r.PathID()
	if err != nil {
		return err
	}
	progress, err := s.opts.Services.Scans.Progress(r.Context(), r.Principal, id)
	if err != nil {
		return err
	}
	return WriteJSON(w, http.StatusOK, progress)
}

func (s *Server) apiScanCancel(w http.ResponseWriter, r *Request) error {
	id, err := r.PathID()
	if err != nil {
		return err
	}
	if err := s.opts.Services.Scans.Cancel(r.Context(), r.Principal, id); err != nil {
		return err
	}
	return s.apiScan(w, r)
}

// ---------- schedules ----------

func (s *Server) apiSchedules(w http.ResponseWriter, r *Request) error {
	list, err := s.opts.Services.Schedules.List(r.Context(), r.Principal, r.Page())
	if err != nil {
		return err
	}
	return WriteJSON(w, http.StatusOK, list)
}

func (s *Server) apiSchedule(w http.ResponseWriter, r *Request) error {
	id, err := r.PathID()
	if err != nil {
		return err
	}
	x, err := s.opts.Services.Schedules.Get(r.Context(), r.Principal, id)
	if err != nil {
		return err
	}
	return WriteJSON(w, http.StatusOK, x)
}

func (s *Server) apiScheduleCreate(w http.ResponseWriter, r *Request) error {
	// A schedule that does not say so is on.
	in := core.ScheduleInput{Enabled: true}
	if err := ReadJSON(r, &in); err != nil {
		return err
	}
	x, err := s.opts.Services.Schedules.Create(r.Context(), r.Principal, in)
	if err != nil {
		return err
	}
	w.Header().Set("Location", "/api/v1/schedules/"+x.ID)
	return WriteJSON(w, http.StatusCreated, x)
}

// apiScheduleChange changes the fields that the call names. A cadence is
// replaced as a whole. "" as latest_start takes the limit off.
func (s *Server) apiScheduleChange(w http.ResponseWriter, r *Request) error {
	id, err := r.PathID()
	if err != nil {
		return err
	}
	var in struct {
		Name        *string       `json:"name"`
		All         *bool         `json:"all"`
		MachineIDs  *[]string     `json:"machine_ids"`
		Tags        *[]string     `json:"tags"`
		Cadence     *core.Cadence `json:"cadence"`
		LatestStart *apiClock     `json:"latest_start"`
		Strict      *bool         `json:"strict"`
		Enabled     *bool         `json:"enabled"`
	}
	if err := ReadJSON(r, &in); err != nil {
		return err
	}
	x, err := s.opts.Services.Schedules.Get(r.Context(), r.Principal, id)
	if err != nil {
		return err
	}
	to := core.ScheduleInput{Name: x.Name, All: x.All, Tags: x.Tags, Cadence: x.Cadence, LatestStart: x.LatestStart, Strict: x.Strict, Enabled: x.Enabled}
	for _, m := range x.Machines {
		to.MachineIDs = append(to.MachineIDs, m.ID)
	}
	set(&to.Name, in.Name)
	set(&to.All, in.All)
	if in.All != nil && *in.All {
		to.MachineIDs, to.Tags = nil, nil
	}
	if set(&to.MachineIDs, in.MachineIDs); set(&to.Tags, in.Tags) || in.MachineIDs != nil {
		to.All = in.All != nil && *in.All
	}
	set(&to.Cadence, in.Cadence)
	set(&to.Strict, in.Strict)
	set(&to.Enabled, in.Enabled)
	if in.LatestStart != nil {
		to.LatestStart = in.LatestStart.at
	}
	if x, err = s.opts.Services.Schedules.Update(r.Context(), r.Principal, id, to); err != nil {
		return err
	}
	return WriteJSON(w, http.StatusOK, x)
}

// set takes over a value that a call has named.
func set[T any](to *T, from *T) bool {
	if from != nil {
		*to = *from
	}
	return from != nil
}

// apiClock is a time of day in a change: {"hour": 6, "minute": 30}, or "" for
// none.
type apiClock struct{ at *core.TimeOfDay }

func (c *apiClock) UnmarshalJSON(data []byte) error {
	if string(data) == `""` {
		return nil
	}
	var t struct {
		Hour   int `json:"hour"`
		Minute int `json:"minute"`
	}
	if err := strictJSON(data, &t); err != nil {
		return err
	}
	c.at = &core.TimeOfDay{Hour: t.Hour, Minute: t.Minute}
	return nil
}

// strictJSON decodes a part of a body with the rules of ReadJSON.
func strictJSON(data []byte, v any) error {
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	return dec.Decode(v)
}

func (s *Server) apiScheduleDelete(w http.ResponseWriter, r *Request) error {
	id, err := r.PathID()
	if err != nil {
		return err
	}
	if err := s.opts.Services.Schedules.Delete(r.Context(), r.Principal, id); err != nil {
		return err
	}
	w.WriteHeader(http.StatusNoContent)
	return nil
}

// longAnswer gives an answer that is written row by row the time it needs.
func (s *Server) longAnswer(w http.ResponseWriter) {
	if err := http.NewResponseController(w).SetWriteDeadline(time.Now().Add(exportTime)); err != nil {
		s.log.Debug("the time of an answer could not be extended", "error", err) // a test has no connection
	}
}
