package core

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"
)

// maxAsked is how many machines a question names.
const maxAsked = 8

func (s *RequestService) AskAboutAccess(ctx context.Context, p Principal) (AccessAsked, error) {
	var out AccessAsked
	if err := p.Require(RoleOperator); err != nil {
		return out, err
	}
	yes, no := true, false
	lists := map[string][]string{} // by the folded name of the owner: the name, and the machines
	var order []string
	err := s.store.View(ctx, func(r Reader) error {
		for _, f := range []MachineFilter{{Checked: &no}, {Enabled: &yes, ReadLess: true}} {
			page := Page{Limit: MaxPageSize}
			for {
				list, err := r.Machines(ctx, f, SortMachineName, Ascending, page)
				if err != nil {
					return err
				}
				for _, m := range list.Items {
					what := "less of it can be read than before"
					if t := TroubleOf(m); t != TroubleNone {
						what = strings.ToLower(TroubleLabel(t)[:1]) + TroubleLabel(t)[1:]
					} else if !f.ReadLess {
						continue
					}
					line := Visible(m.Name, 80) + " (" + what + ")"
					if m.Owner == "" {
						out.WithoutOwner++
						continue
					}
					key := strings.ToLower(m.Owner)
					if lists[key] == nil {
						lists[key], order = []string{m.Owner}, append(order, key)
					}
					if !slices.Contains(lists[key], line) {
						lists[key] = append(lists[key], line)
					}
				}
				if page.Cursor = list.Next; page.Cursor == "" {
					break
				}
			}
		}
		return nil
	})
	if err != nil {
		return out, err
	}
	for _, key := range order {
		owner, machines := lists[key][0], lists[key][1:]
		text := Plural(len(machines), "machine", "machines") + " of " + Visible(owner, 100) + " cannot be read in full: " + strings.Join(machines[:min(len(machines), maxAsked)], ", ")
		if n := len(machines) - maxAsked; n > 0 {
			text += fmt.Sprintf(" and %d more", n)
		}
		text += ". Settings, Logins and keys has the way to repair each one."
		if r := []rune(text); len(r) > MaxRequestText {
			text = string(r[:MaxRequestText-4]) + " ..."
		}
		switch _, err := s.Ask(ctx, p, NewRequest{Kind: RequestDate, Owner: owner, Text: text}); {
		case errors.Is(err, ErrConflict):
			out.Before++
		case err != nil:
			return out, err
		default:
			out.Owners++
			out.Machines += len(machines)
		}
	}
	return out, nil
}
