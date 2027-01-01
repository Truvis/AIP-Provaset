package core

import (
	"context"
	"regexp"
	"slices"
	"strings"
	"time"
	"unicode/utf8"
)

// PersonRef names a user in the console. Name is the login name, by which a
// comment mentions somebody. A report shows DisplayName and nothing else.
type PersonRef struct {
	ID          string `json:"id"`
	Name        string `json:"name"`
	DisplayName string `json:"display_name,omitempty"`
}

// TeamRef names a team.
type TeamRef struct {
	ID   string `json:"id"`
	Name string `json:"name"`
}

// Team is a group of people who repair machines (audiences.md 4.4).
type Team struct {
	ID   string `json:"id"`
	Name string `json:"name"`
	// Handle is the word after "@" that means the team in a comment. It is made
	// from the name.
	Handle string `json:"handle"`
	// Members are the people in it, by name.
	Members []PersonRef `json:"members"`
	// Owners are the texts in the field "owner" that mean this team. The name
	// is always one of them. Tags are the tags whose machines belong to it. An
	// owner counts before a tag.
	Owners []string `json:"owners"`
	Tags   []string `json:"tags,omitempty"`
	// Destination gets the messages for the team, "" for nobody. Only an admin
	// sees it.
	Destination string `json:"destination,omitempty"`
	// Machines is how many machines the team has now.
	Machines  int       `json:"machines"`
	CreatedBy Actor     `json:"created_by"`
	CreatedAt time.Time `json:"created_at"`
}

// Ref names the team.
func (t Team) Ref() TeamRef { return TeamRef{t.ID, t.Name} }

// Limits of a team.
const (
	MaxTeams       = 500
	MaxTeamName    = 60
	MaxTeamMembers = 200
	MaxTeamOwners  = 50
)

// TeamInput is the form of a team. Members are ids of users.
type TeamInput struct {
	Name        string   `json:"name"`
	Members     []string `json:"members,omitempty"`
	Owners      []string `json:"owners,omitempty"`
	Tags        []string `json:"tags,omitempty"`
	Destination string   `json:"destination,omitempty"`
}

var notHandle = regexp.MustCompile(`[^a-z0-9]+`)

// TeamHandle makes the word for a mention: "Data platform" is "data-platform".
// It is "" for a name without a letter from a to z and without a digit.
func TeamHandle(name string) string {
	return strings.Trim(notHandle.ReplaceAllString(strings.ToLower(name), "-"), "-")
}

// Check trims the input and reports every problem.
func (in *TeamInput) Check() error {
	var p Problems
	in.Name = strings.TrimSpace(in.Name)
	switch {
	case in.Name == "" || utf8.RuneCountInString(in.Name) > MaxTeamName || Visible(in.Name, 0) != in.Name:
		p.Addf("name", "The name of a team is one line of 1 to %d visible characters.", MaxTeamName)
	case TeamHandle(in.Name) == "":
		p.Addf("name", "The name needs a letter from a to z or a digit, so that a comment can mention the team.")
	}
	if len(in.Members) > MaxTeamMembers {
		p.Addf("members", "A team has at most %d members.", MaxTeamMembers)
	}
	in.Owners = trimList(in.Owners)
	if !slices.ContainsFunc(in.Owners, func(o string) bool { return strings.EqualFold(o, in.Name) }) && in.Name != "" {
		in.Owners = append([]string{in.Name}, in.Owners...)
	}
	if len(in.Owners) > MaxTeamOwners || slices.ContainsFunc(in.Owners, func(o string) bool { return checkOwner(&o) != nil }) {
		p.Addf("owners", "A team stands for at most %d owners, each one line of at most %d visible characters.", MaxTeamOwners, MaxOwner)
	}
	in.Tags = trimList(in.Tags)
	if len(in.Tags) > MaxTeamOwners || slices.ContainsFunc(in.Tags, func(t string) bool { _, err := cleanTags([]string{t}); return err != nil }) {
		p.Addf("tags", "A team has at most %d tags, each with at most %d visible characters and no comma or semicolon.", MaxTeamOwners, MaxTagLength)
	}
	return p.Err()
}

// trimList trims a list of words and drops empty ones and repeats, whatever their
// case.
func trimList(list []string) []string {
	out := []string{}
	for _, s := range list {
		if s = strings.TrimSpace(s); s != "" && !slices.ContainsFunc(out, func(o string) bool { return strings.EqualFold(o, s) }) {
			out = append(out, s)
		}
	}
	return out
}

// Assignee is a user or a team. Both nil means nobody.
type Assignee struct {
	User *PersonRef `json:"user,omitempty"`
	Team *TeamRef   `json:"team,omitempty"`
}

// Nobody reports whether nobody is named.
func (a Assignee) Nobody() bool { return a.User == nil && a.Team == nil }

// Label names the assignee for people, "" for nobody.
func (a Assignee) Label() string {
	switch {
	case a.User != nil && a.User.DisplayName != "":
		return a.User.DisplayName
	case a.User != nil:
		return a.User.Name
	case a.Team != nil:
		return a.Team.Name
	}
	return ""
}

// Assignable are the people and teams that work can be given to.
type Assignable struct {
	People []PersonRef `json:"people"`
	Teams  []TeamRef   `json:"teams"`
}

// Teams manages the teams. Reading needs viewer, changing needs admin.
// internal/console/core implements it.
//
//console:service
type Teams interface {
	// List returns every team by name. There are at most MaxTeams.
	List(ctx context.Context, p Principal) ([]Team, error)
	Get(ctx context.Context, p Principal, id string) (Team, error)
	// Mine are the teams of the principal.
	Mine(ctx context.Context, p Principal) ([]Team, error)
	// Assignable lists who can get work: users that can sign in and may work on
	// findings or tasks, and every team.
	Assignable(ctx context.Context, p Principal) (Assignable, error)
	Create(ctx context.Context, p Principal, in TeamInput) (Team, error)
	Update(ctx context.Context, p Principal, id string, in TeamInput) (Team, error)
	// Delete removes a team. Its tasks stay and have no team then.
	Delete(ctx context.Context, p Principal, id string) error
}

// TeamReader reads teams.
type TeamReader interface {
	Team(ctx context.Context, id string) (Team, error)
	Teams(ctx context.Context) ([]Team, error)
	// TeamsOf are the ids of the teams of a user.
	TeamsOf(ctx context.Context, userID string) ([]string, error)
	// OwnsMachines reports whether a team of the user has a machine.
	OwnsMachines(ctx context.Context, userID string) (bool, error)
	// TeamsOfMachines names the team of each machine, by the id of the machine.
	// A machine without a team is not in the map.
	TeamsOfMachines(ctx context.Context, machineIDs []string) (map[string]TeamRef, error)
	// MachinesOfTeam are the ids of the machines of a team, also of the paused ones: what
	// was open there is open until a scan has looked again.
	MachinesOfTeam(ctx context.Context, teamID string) ([]string, error)
}

// TeamWriter changes teams.
type TeamWriter interface {
	// SaveTeam inserts or replaces by id. members are ids of users. A taken
	// name, owner or tag is a conflict.
	SaveTeam(ctx context.Context, t Team, members []string) error
	DeleteTeam(ctx context.Context, id string) error
}
