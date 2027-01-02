package web

import (
	"context"
	"io"
	"net/http"
	"net/url"
	"slices"

	"provaset/internal/console/core"
)

// What comes after a list: the same file runs on each new machine, and only then somebody
// compares the keys. The page follows from what is stored. It names the machines that have a
// login and that have never let anybody in, so it can be opened again at any time.

// manyLoginPage is the data of areas/machines/machine-many-login.html.
type manyLoginPage struct {
	// Groups are machines with the same user and the same login: each has a file.
	Groups []manyLogin
	// Without is how many machines have no login yet, and Windows how many need another script.
	Without, Windows int
}

func (manyLoginPage) Place() string { return "/machines" }

type manyLogin struct {
	N        int
	Names    []string
	More     int
	User     string
	Name     string // of the file
	File     string // its address
	Run      Command
	Login    string
	Problem  string
	key, who string
}

// loginScript is the name of the file. With several of them each has its number.
func loginScript(n int) string {
	if n == 0 {
		return "provaset-login.sh"
	}
	return "provaset-login-" + itoa(n) + ".sh"
}

func (s *Server) importLogin(w http.ResponseWriter, r *Request) error {
	ctx, p, no := r.Context(), r.Principal, false
	list, err := everything(ctx, func(ctx context.Context, page core.Page) (core.List[core.Machine], error) {
		return s.opts.Services.Machines.List(ctx, p, core.MachineFilter{Kind: core.AccessSSH, Checked: &no}, core.SortMachineName, core.Ascending, page)
	}, core.MaxImportMachines)
	if err != nil {
		return err
	}
	page := manyLoginPage{}
	for _, m := range list {
		switch {
		case m.LetIn():
			continue
		case m.Windows(): // it has a script of its own, with the address of the console in it
			page.Windows++
			continue
		case m.CredentialID == "":
			page.Without++
			continue
		}
		i := slices.IndexFunc(page.Groups, func(g manyLogin) bool { return g.key == m.CredentialID && g.who == m.Account() })
		if i < 0 {
			i = len(page.Groups)
			page.Groups = append(page.Groups, manyLogin{key: m.CredentialID, who: m.Account(), User: core.Visible(m.Account(), 60), Login: core.Visible(m.CredentialName, 60)})
			if _, err := s.loginSetup(ctx, r, m.CredentialID, m.Account()); err != nil {
				e := core.AsError(err)
				if e == nil {
					return err
				}
				page.Groups[i].Problem = core.Visible(e.Message, 300)
			}
		}
		if g := &page.Groups[i]; len(g.Names) < machineNamed {
			g.N, g.Names = g.N+1, append(g.Names, core.Visible(m.Name, 60))
		} else {
			g.N, g.More = g.N+1, g.More+1
		}
	}
	if len(page.Groups)+page.Without+page.Windows == 0 { // all of them let somebody in already
		SeeOther(w, r, "/settings/logins/host-keys")
		return nil
	}
	for i := range page.Groups {
		g, n := &page.Groups[i], i+1
		if len(page.Groups) == 1 {
			n = 0
		}
		g.Name, g.Run = loginScript(n), newCommand("sudo sh "+loginScript(n))
		g.File = address("/machines/import/login/file", url.Values{"key": {g.key}, "user": {g.who}, "n": {itoa(n)}})
	}
	return s.Render(w, r, http.StatusOK, "machine-many-login", "Let Provaset in", page)
}

func (s *Server) loginSetup(ctx context.Context, r *Request, key, account string) (core.AccountSetup, error) {
	c, err := s.opts.Services.Credentials.Get(ctx, r.Principal, key)
	if err != nil {
		return core.AccountSetup{}, err
	}
	return core.SetupFor(account, c)
}

// importLoginFile is the set-up for one login as a file. It has the public half of the key.
func (s *Server) importLoginFile(w http.ResponseWriter, r *Request) error {
	q := r.URL.Query()
	if !core.ValidID(q.Get("key")) {
		return core.NotFoundf("There is no such login, or no longer.")
	}
	setup, err := s.loginSetup(r.Context(), r, q.Get("key"), q.Get("user"))
	if err != nil {
		return err
	}
	out := &lazyFile{w: w, contentType: "text/x-shellscript; charset=utf-8", name: loginScript(number(q.Get("n"), 0, 999))}
	_, err = io.WriteString(out, setup.Script())
	return ignoreWrite(err)
}
