package web

import (
	"net/http"
	"strconv"

	"provaset/internal/console/core"
)

// Windows machines in the pages. The steps, the lists and the pages of a machine are those of
// the others. Here is what a person does on the machine itself: one script in the place of the
// Linux commands.

// scriptHref is where the console offers the set-up script.
const scriptHref = "/downloads/Prepare-ProvasetTarget.ps1"

// WindowsTasks are the lines for a Windows machine.
type WindowsTasks struct {
	core.WindowsSetup
	Href    string
	Folder  string
	Tasks   []Task
	Sources []string // the addresses of the console that it knows itself
	Check   Command
	Undo    Command
}

// keySetupOf makes the commands that let the console into a machine: those of Linux, or the
// script of Windows. sources are the addresses of the console.
func keySetupOf(m core.Machine, c core.Credential, sources []string) (*KeySetup, error) {
	if !m.Windows() {
		return newKeySetup(m.Account(), c)
	}
	s, err := core.WindowsSetupFor(c, core.WindowsFrom(sources))
	if err != nil {
		return nil, err
	}
	w := &WindowsTasks{WindowsSetup: s, Href: scriptHref, Folder: core.WindowsFolder, Tasks: tasksOf(s.Commands), Sources: sources, Check: newCommand(s.Check.Text), Undo: newCommand(s.Undo.Text)}
	return &KeySetup{AccountSetup: core.AccountSetup{Account: m.Account()}, Again: newCommand(s.Commands[len(s.Commands)-1].Text), Windows: w}, nil
}

// printCommandOf prints the host key on a machine.
func printCommandOf(m core.Machine, keyType string) Command {
	if m.Windows() {
		return newCommand(core.WindowsHostKeyCommand(keyType))
	}
	return printCommand(keyType)
}

// windowsScript offers the set-up script. The page beside it shows the hash.
func (s *Server) windowsScript(w http.ResponseWriter, _ *Request) error {
	script, _ := core.WindowsScript()
	h := w.Header()
	h.Set("Content-Type", "application/octet-stream")
	h.Set("Content-Disposition", `attachment; filename="Prepare-ProvasetTarget.ps1"`)
	h.Set("Content-Length", strconv.Itoa(len(script)))
	_, err := w.Write(script)
	return ignoreWrite(err)
}
