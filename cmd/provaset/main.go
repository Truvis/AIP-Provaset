// Command provaset is the scanner CLI (docs/SPEC.md section 8).
//
//	provaset version
//	provaset content pull | status
//	provaset lint | test | eval          work on detection files
//	provaset facts | scan                look at targets
//	provaset run                         the long-running service
//	provaset logins                      the devices that refused their login
//	provaset console                     the web console and its subcommands
//
// Exit codes are model.ExitOK, ExitFindings, ExitError and ExitContent.
//
// No flag takes a secret. The content token, an SSH key passphrase and the
// SSH agent come from the environment, keys come from files.
package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"os/signal"
	"syscall"
	"time"

	"provaset/internal/content"
	"provaset/internal/model"
	"provaset/internal/scan"
)

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	// The first signal ends the work in progress. With the default handling
	// restored, a second one ends the process at once.
	go func() {
		<-ctx.Done()
		stop()
	}()
	a := &app{stdout: os.Stdout, stderr: os.Stderr, now: time.Now}
	os.Exit(a.main(ctx, os.Args[1:]))
}

// app is the process seen from a command. Tests replace the parts.
type app struct {
	stdout io.Writer
	stderr io.Writer
	now    func() time.Time
}

// usageError is a mistake on the command line.
type usageError struct{ msg string }

func (e usageError) Error() string { return e.msg }

func usagef(format string, args ...any) error { return usageError{fmt.Sprintf(format, args...)} }

// command is one entry of the command table. run returns the exit code of a
// command that did its work, or an error that main maps to one.
type command struct {
	usage string
	run   func(a *app, ctx context.Context, args []string) (int, error)
}

var commands map[string]command

func init() {
	commands = map[string]command{
		"version":   {versionUsage, (*app).version},
		"content":   {contentUsage, (*app).content},
		"lint":      {lintUsage, (*app).lint},
		"test":      {testUsage, (*app).test},
		"lint-test": {lintTestUsage, (*app).lintTest},
		"try":       {tryUsage, (*app).try},
		"eval":      {evalUsage, (*app).eval},
		"facts":     {factsUsage, (*app).facts},
		"scan":      {scanUsage, (*app).scan},
		"why":       {whyUsage, (*app).why},
		"run":       {runUsage, (*app).service},
		"logins":    {loginsUsage, (*app).logins},
		"console":   {consoleUsage, (*app).console},
	}
}

const mainUsage = `usage: provaset <command> [arguments]

  version          print the scanner version
  content pull     fetch, verify and activate signed content
  content status   show the active content set
  lint             check detection files: schema, expressions, rules, embedded tests
  test             run the embedded tests of detection files
  lint-test        check the files of real tests: schema, safety, rules, examples
  try              make one real test against one target, and print what came back
  eval             evaluate one detection against one facts file
  facts            collect facts from a target and print them
  scan             scan targets and write a report
  why              say why a machine has a CVE or not, from its facts
  run              pull content and scan on a schedule
  logins           list the devices that refused their login, and forget them
  console          run the web console, or prepare and maintain it

"provaset help <command>" explains one command.

exit codes:
  0  no exposed or potential finding, or nothing wrong
  1  exposed or potential findings, or a detection file that fails lint or test
  2  usage or runtime error
  3  content verification failure
`

const versionUsage = `usage: provaset version

Prints the scanner version.
`

// main runs one command line and returns the exit code.
func (a *app) main(ctx context.Context, args []string) int {
	if len(args) == 0 {
		fmt.Fprint(a.stderr, mainUsage)
		return model.ExitError
	}
	name, rest := args[0], args[1:]
	switch name {
	case "help", "-h", "-help", "--help":
		if len(rest) == 0 {
			fmt.Fprint(a.stdout, mainUsage)
			return model.ExitOK
		}
		cmd, ok := commands[rest[0]]
		if !ok {
			fmt.Fprintf(a.stderr, "provaset help: unknown command %q\n", rest[0])
			return model.ExitError
		}
		fmt.Fprint(a.stdout, cmd.usage)
		return model.ExitOK
	}
	cmd, ok := commands[name]
	if !ok {
		fmt.Fprintf(a.stderr, "provaset: unknown command %q\n\n%s", name, mainUsage)
		return model.ExitError
	}
	code, err := cmd.run(a, ctx, rest)
	if errors.Is(err, errHelp) {
		fmt.Fprint(a.stdout, cmd.usage)
		return model.ExitOK
	}
	if err == nil {
		return code
	}
	fmt.Fprintf(a.stderr, "provaset %s: %s\n", name, oneLine(err.Error()))
	var ue usageError
	switch {
	case errors.As(err, &ue):
		fmt.Fprintf(a.stderr, "\"provaset help %s\" shows the usage.\n", name)
	case errors.Is(err, content.ErrVerification):
		return model.ExitContent
	}
	return model.ExitError
}

func (a *app) version(_ context.Context, args []string) (int, error) {
	fs := newFlags("version")
	rest, err := fs.parse(args)
	if err != nil {
		return 0, err
	}
	if len(rest) > 0 {
		return 0, usagef("unexpected argument %q", rest[0])
	}
	fmt.Fprintf(a.stdout, "provaset %s\n", scan.Version())
	return model.ExitOK, nil
}

func (a *app) warnf(format string, args ...any) {
	fmt.Fprintf(a.stderr, "warning: %s\n", oneLine(fmt.Sprintf(format, args...)))
}
