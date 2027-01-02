package core

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"slices"
	"strings"
	"time"
	"unicode/utf8"
)

// A wall screen (CONSOLE_NEXT.md N15) is a page without navigation for a
// monitor on a wall. Its key opens that page and nothing else: it is no
// principal, has no role, and no other service takes it.

// WallSettings say what a screen shows.
type WallSettings struct {
	Group GroupBy `json:"group"`
	// Tag or Owner limit the machines.
	Tag   string `json:"tag,omitempty"`
	Owner string `json:"owner,omitempty"`
	// Names lets the screen show names of machines, people and packages: on the
	// marks, in the last events and in the list of updates. Without it the
	// screen has numbers and groups only. Anybody who walks past can read it.
	Names bool `json:"names"`
	// Palette and Mode are "" for those of the organisation.
	Palette Palette `json:"palette,omitempty"`
	Mode    Mode    `json:"mode,omitempty"`
}

// Wall is a screen with its key, which nobody can read again.
type Wall struct {
	ID        string       `json:"id"`
	Name      string       `json:"name"`
	Settings  WallSettings `json:"settings"`
	Prefix    string       `json:"prefix"` // the first characters of the key
	CreatedBy Actor        `json:"created_by"`
	CreatedAt time.Time    `json:"created_at"`
	ExpiresAt time.Time    `json:"expires_at"`
	RevokedAt time.Time    `json:"revoked_at,omitzero"`
	// LastUsedAt and LastUsedFrom say where it was opened last.
	LastUsedAt   time.Time `json:"last_used_at,omitzero"`
	LastUsedFrom string    `json:"last_used_from,omitempty"`
}

// Works reports whether the key of the screen is good at now.
func (w Wall) Works(now time.Time) bool { return w.RevokedAt.IsZero() && now.Before(w.ExpiresAt) }

// WallInput is the form of a screen.
type WallInput struct {
	Name     string
	Settings WallSettings
	// Days is how long the key works, 1 to MaxWallDays.
	Days int
}

// Limits of screens.
const (
	MaxWalls    = 50
	MaxWallDays = 365
	wallBytes   = 32
	wallPrefix  = "wall_"
	// wallUse is how often the time of the last use is written.
	wallUse = time.Minute
)

// WallScreen is what a screen shows.
type WallScreen struct {
	Name     string          `json:"name"`
	At       time.Time       `json:"at"`
	Settings WallSettings    `json:"settings"`
	Look     AppearanceState `json:"look"`
	State    DataState       `json:"state"`
	Figures  *FiguresBlock   `json:"figures"`
	Board    *Board          `json:"board"`
	Trend    *TrendBlock     `json:"trend"`
	// Install and Events are there only when the screen shows names.
	Install *InstallBlock  `json:"install,omitempty"`
	Events  *ActivityBlock `json:"events,omitempty"`
	// ToFix is what the page shows: the numbers of the dashboard, nil while nobody has
	// scanned anything.
	ToFix *WallToFix `json:"to_fix,omitempty"`
}

// WallToFix are the numbers of things to fix on a screen. For a tag or an owner they count
// the machines of these, and there are no weeks.
type WallToFix struct {
	VulnNumbers
	Weeks []VulnWeek `json:"weeks"`
	// Missing says that the lists about attacks are missing, so Attacked says nothing.
	Missing string `json:"attacks_missing,omitempty"`
	// First are what to fix first, there only when the screen shows names.
	First []Vulnerability `json:"first,omitempty"`
}

// sinceTheFirstScan leaves out the days on which nobody had looked yet. A line that goes
// from 29 zeros to 1 would say that everything got worse.
func (t *TrendBlock) sinceTheFirstScan() *TrendBlock {
	if t == nil {
		return nil
	}
	out := *t
	for len(out.Days) > 0 && out.Days[0].Checked == 0 {
		out.Days = out.Days[1:]
	}
	return &out
}

// Walls manages the screens. All methods but Screen need admin, and Create a
// fresh proof of identity, like a token. internal/console/core implements it.
//
//console:service
type Walls interface {
	List(ctx context.Context, p Principal) ([]Wall, error)
	// Create returns the key once.
	Create(ctx context.Context, p Principal, in WallInput) (Wall, string, error)
	Revoke(ctx context.Context, p Principal, id string) error
	// Screen is the one thing that a key opens. A key that is wrong, revoked or
	// over is an error of code unauthenticated.
	Screen(ctx context.Context, key string, c Client) (WallScreen, error)
}

// WallReader reads screens.
type WallReader interface {
	Walls(ctx context.Context) ([]Wall, error)
	// WallByHash finds a screen by the SHA-256 of its key.
	WallByHash(ctx context.Context, hash [32]byte) (Wall, error)
}

// WallWriter changes them.
type WallWriter interface {
	InsertWall(ctx context.Context, w Wall, hash [32]byte) error
	RevokeWall(ctx context.Context, id string, at time.Time) error
	TouchWall(ctx context.Context, id, address string, at time.Time) error
}

// Actions of screens in the audit log.
const (
	ActionWallCreate Action = "wall.create"
	ActionWallRevoke Action = "wall.revoke"
)

// WallService implements Walls.
type WallService struct {
	UnimplementedWalls
	store Store
	start Start
	looks Appearances
	vulns Vulnerabilities
	now   func() time.Time
}

// NewWallService makes the service. now may be nil.
func NewWallService(store Store, start Start, looks Appearances, now func() time.Time) *WallService {
	return &WallService{store: store, start: start, looks: looks, now: clock(now)}
}

// Counting gives the screens the numbers of the dashboard.
func (s *WallService) Counting(v Vulnerabilities) *WallService {
	s.vulns = v
	return s
}

// toFix reads what has to be fixed on the machines of a screen.
func (s *WallService) toFix(ctx context.Context, reader Principal, x WallSettings) (*WallToFix, error) {
	if s.vulns == nil {
		return nil, nil
	}
	const first = 5
	out := &WallToFix{Weeks: []VulnWeek{}}
	var rows []Vulnerability
	if x.Tag == "" && x.Owner == "" {
		home, err := s.vulns.Home(ctx, reader)
		if err != nil {
			return nil, err
		}
		out.VulnNumbers, out.Missing, out.Weeks, rows = home.Numbers, home.AttacksMissing, home.Trend, home.First
	} else {
		f := VulnFilter{Tag: x.Tag, Owner: x.Owner}
		list, err := s.vulns.List(ctx, reader, f, 1)
		if err != nil {
			return nil, err
		}
		out.Missing, rows = list.AttacksMissing, list.Items
		if out.ToFix, out.Severities, out.Waiting = list.Total, list.Severities, list.WaitsTotal; list.WaitsOnly {
			out.ToFix, out.Severities, out.Waiting, rows = 0, SeverityCounts{}, list.Total, nil
		}
		f.Attacked = true
		used, err := s.vulns.List(ctx, reader, f, 1)
		if err != nil {
			return nil, err
		}
		if !used.WaitsOnly {
			out.Attacked = used.Total
		}
	}
	if x.Names && out.ToFix > 0 {
		out.First = rows[:min(len(rows), first)]
	}
	return out, nil
}

func (s *WallService) List(ctx context.Context, p Principal) ([]Wall, error) {
	if err := p.Require(RoleAdmin); err != nil {
		return nil, err
	}
	return query(ctx, s.store, func(ctx context.Context, r Reader) ([]Wall, error) { return r.Walls(ctx) })
}

func (s *WallService) Create(ctx context.Context, p Principal, in WallInput) (Wall, string, error) {
	now := s.now()
	if err := p.Require(RoleAdmin); err != nil {
		return Wall{}, "", err
	}
	if err := p.RequireProof(now); err != nil {
		return Wall{}, "", err
	}
	var problems Problems
	if in.Name = strings.TrimSpace(in.Name); in.Name == "" || utf8.RuneCountInString(in.Name) > MaxTeamName || Visible(in.Name, 0) != in.Name {
		problems.Addf("name", "The name of a screen is one line of 1 to %d visible characters.", MaxTeamName)
	}
	if in.Days < 1 || in.Days > MaxWallDays {
		problems.Addf("days", "The key works for 1 to %d days.", MaxWallDays)
	}
	x := &in.Settings
	if x.Group == "" {
		x.Group = ByOwner
	}
	if !slices.Contains([]GroupBy{ByOwner, ByUnit, BySystem, ByTag}, x.Group) {
		problems.Addf("group", "Machines are grouped by owner, unit, system or tag.")
	}
	if x.Palette != "" && !slices.Contains(Palettes(), x.Palette) {
		problems.Addf("palette", "There is no such theme.")
	}
	if x.Mode != "" && !slices.Contains(Modes(), x.Mode) {
		problems.Addf("mode", "The mode is system, light or dark.")
	}
	if x.Tag = strings.TrimSpace(x.Tag); x.Tag != "" {
		_, err := cleanTags([]string{x.Tag})
		problems.Add(err)
	}
	problems.Add(checkOwner(&x.Owner))
	if err := problems.Err(); err != nil {
		return Wall{}, "", err
	}
	secret := make([]byte, wallBytes)
	rand.Read(secret)
	key := wallPrefix + base64.RawURLEncoding.EncodeToString(secret)
	w := Wall{ID: NewID(), Name: in.Name, Settings: in.Settings, Prefix: key[:len(wallPrefix)+4], CreatedBy: p.Actor(), CreatedAt: now, ExpiresAt: now.AddDate(0, 0, in.Days)}
	return w, key, s.store.Update(ctx, func(tx Tx) error {
		all, err := tx.Walls(ctx)
		if err != nil {
			return err
		}
		if len(all) >= MaxWalls {
			return Conflictf("There are %d screens, which is the most there can be.", MaxWalls)
		}
		if err := tx.InsertWall(ctx, w, sha256.Sum256([]byte(key))); err != nil {
			return err
		}
		e := p.Entry(now, ActionWallCreate, Object{Kind: "wall", ID: w.ID, Name: w.Name})
		e.Details = map[string]string{"expires": w.ExpiresAt.UTC().Format(time.RFC3339), "names": yesNo(w.Settings.Names)}
		return tx.AddAudit(ctx, e)
	})
}

func (s *WallService) Revoke(ctx context.Context, p Principal, id string) error {
	if err := p.Require(RoleAdmin); err != nil {
		return err
	}
	if err := checkID(id, "screen"); err != nil {
		return err
	}
	now := s.now()
	return s.store.Update(ctx, func(tx Tx) error {
		all, err := tx.Walls(ctx)
		if err != nil {
			return err
		}
		i := slices.IndexFunc(all, func(w Wall) bool { return w.ID == id })
		if i < 0 {
			return NotFoundf("This screen does not exist, or no longer.")
		}
		if !all[i].RevokedAt.IsZero() {
			return Conflictf("The key of this screen was revoked already.")
		}
		if err := tx.RevokeWall(ctx, id, now); err != nil {
			return err
		}
		return tx.AddAudit(ctx, p.Entry(now, ActionWallRevoke, Object{Kind: "wall", ID: id, Name: all[i].Name}))
	})
}

func (s *WallService) Screen(ctx context.Context, key string, c Client) (WallScreen, error) {
	refused := &Error{Code: CodeUnauthenticated, Message: "This screen has no key, or one that no longer works. An admin makes a new one under Settings, API and screens."}
	if !strings.HasPrefix(key, wallPrefix) || len(key) != len(wallPrefix)+base64.RawURLEncoding.EncodedLen(wallBytes) {
		return WallScreen{}, refused
	}
	now := s.now()
	w, err := query(ctx, s.store, func(ctx context.Context, r Reader) (Wall, error) {
		return r.WallByHash(ctx, sha256.Sum256([]byte(key)))
	})
	if err != nil && AsError(err).Code != CodeNotFound {
		return WallScreen{}, err
	}
	if err != nil || !w.Works(now) {
		return WallScreen{}, refused
	}
	if now.Sub(w.LastUsedAt) >= wallUse || w.LastUsedFrom != c.Address || InFuture(w.LastUsedAt, now) {
		if err := s.store.Update(ctx, func(tx Tx) error { return tx.TouchWall(ctx, w.ID, c.Address, now) }); err != nil && !NotStored(err) {
			return WallScreen{}, err
		}
	}
	// The console reads for the screen. What it shows is decided here, and the
	// key itself is never turned into somebody who may ask for more.
	reader := Principal{Kind: KindSystem, ID: "wall screen", Name: "wall screen", Roles: Roles{RoleViewer}}
	blocks := []BlockID{BlockFigures, BlockBoard, BlockTrend}
	if w.Settings.Names {
		blocks = append(blocks, BlockInstall, BlockActivity)
	}
	page, err := s.start.Page(ctx, reader, StartQuery{View: StartSecurity, Tag: w.Settings.Tag, Owner: w.Settings.Owner, Group: w.Settings.Group, Blocks: blocks})
	if err != nil {
		return WallScreen{}, err
	}
	out := WallScreen{Name: w.Name, At: now, Settings: w.Settings, State: page.State}
	limited := w.Settings.Tag != "" || w.Settings.Owner != ""
	for _, b := range page.Blocks {
		switch b.ID {
		case BlockFigures:
			if out.Figures = b.Figures; limited { // a scan of others is no scan of these
				out.State.LastScanAt = b.Figures.LastReadAt
			}
		case BlockBoard:
			out.Board = b.Board
		case BlockTrend:
			out.Trend = b.Trend.sinceTheFirstScan()
		case BlockInstall:
			out.Install = b.Install
		case BlockActivity:
			out.Events = b.Activity
		}
	}
	if out.ToFix, err = s.toFix(ctx, reader, w.Settings); err != nil {
		return WallScreen{}, err
	}
	if !w.Settings.Names && out.Board != nil {
		for i := range out.Board.Groups {
			for k := range out.Board.Groups[i].Marks {
				m := &out.Board.Groups[i].Marks[k]
				m.ID, m.Name = "", ""
			}
		}
	}
	if out.Look, err = s.looks.State(ctx, Principal{}); err != nil {
		return WallScreen{}, err
	}
	if x := w.Settings; x.Palette != "" && (x.Palette != PaletteOrganisation || out.Look.Stylesheet != "") {
		out.Look.Shown.Palette = x.Palette
	}
	if w.Settings.Mode != "" {
		out.Look.Shown.Mode = w.Settings.Mode
	}
	return out, nil
}
