package main

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"strings"
	"time"

	"provaset/internal/collect"
	"provaset/internal/content"
	"provaset/internal/device"
	"provaset/internal/document"
	"provaset/internal/model"
	"provaset/internal/policy"
	"provaset/internal/report"
	"provaset/internal/scan"
)

const targetUsage = `targets:
  local:                    the machine or container the scanner runs in
  rootfs:/path              a mounted filesystem, offline facts only
  ssh://user@host[:port]    a live Linux host
  ssh+windows://user@host[:port]
                            a Windows machine that Prepare-ProvasetTarget.ps1 has set up
  docker:<container>        a local container, needs the docker CLI (lab use)
  facts:<name>              the file <name>.json in --facts-dir, recorded on the machine itself
` + deviceTargets

const devicesUsage = `
devices:
  --devices <file>          which identity a person has approved for each device, and where its
                            secrets lie. examples/devices.yaml explains it. Without an approval
                            nothing that needs a login is asked
`

// deviceTargets are the forms of package device. Each one is a way of asking a system for
// its version, and nothing else.
const deviceTargets = `  api+vsphere://host[:port] a vCenter Server or an ESXi host, without a login
  snmp://user@host[:port]   a firewall, a gateway, a switch or a storage system, over SNMPv3
                            with a checksum and with encryption
  api+epmm://user@host[:port], api+fmc://user@host[:port]
                            Ivanti EPMM and Cisco Firewall Management Center, with a password
  ssh+<kind>://user@host[:port]
                            the command line of a device, with a key. <kind> is fortinet, panos,
                            junos, cisco, ise, sdwan-manager, sdwan-controller, gaia, netscaler
                            or vyos
  upnp://host[:port], upnp://host:port/<page>
                            the model that a router, a camera or a storage box announces: does
                            its maker still care for it?
`

const sshUsage = `ssh and ssh+windows targets:
  --ssh-key <file>          private key. Without it the agent at SSH_AUTH_SOCK is used
  --known-hosts <file>      host keys to accept. A host that is not listed is not scanned
  --ssh-insecure-host-key   accept any host key. For labs only, prints a warning
  The passphrase of an encrypted key is read from ` + collect.PassphraseEnv + `.
`

const factsUsage = `usage: provaset facts --target <target> [--for <detection.json>...]

Collects facts from one target and prints them as JSON: the distribution, the
installed packages and whatever the given detections ask for. Facts that could
not be collected are listed under "unknown" with a reason.

  --target <target>         one target
  --for <detection.json>... collect what these detections require
  --facts-dir <dir>         directory of the recorded files of facts: targets
  --without-values          leave out the values of settings, for facts that others will
                            read. Any setting can hold a secret under a name of its own

` + targetUsage + devicesUsage + "\n" + sshUsage

const scanUsage = `usage: provaset scan --target <target>... (--content <dir> | --state <dir>) [options]

Scans the targets with every loaded detection and writes one report. Exits 1
when there is an exposed or potential finding, also when another target could
not be scanned. Otherwise a target that could not be scanned gives 2.

  --target <target>...      one or more targets. May be repeated
  --state <dir>             use the set that "provaset content pull" activated
  --content <dir>           use a content directory. Its signature is checked against the
                            keys in the directory itself, or in --trust
  --trust <dir>             with --content: directory of trusted public keys
  --allow-unsigned          with --content: accept a directory without a signed index. For
                            development only, prints a warning and marks the report
  --max-content-age <duration>
                            refuse content that is past its expiry and was generated longer
                            ago than this
  --facts-dir <dir>         directory of the recorded files of facts: targets
  --facts-max-age <duration>
                            how old a recorded file may be, default 168h, and the facts of
                            an ssh+windows target, default 26h. Older ones are not checked
  --strict                  never lower the priority of a finding
  --no-threat-reports       leave out the links to published threat reports, and what they
                            say about the order of the findings
  --no-tests                make no real test: read versions and settings only
  --rules <file>            where real tests run and where not. examples/rules.yaml explains it.
                            Without it, tests that only ask run, and those that touch the
                            program with the flaw do not
  --format json|table       report format, default json
  --all                     with --format table: list every CVE of the version rows and
                            not only one line per update
  --output <file>           write the report to a file instead of standard output

` + targetUsage + `  http://host[:port]        probes only, also https://
` + devicesUsage + "\n" + sshUsage + `
https targets:
  --probe-insecure-tls      do not verify certificates. For labs only, prints a warning
`

// sshFlags adds the flags that configure ssh:// targets.
func sshFlags(fs flags, o *collect.OpenOptions) {
	fs.StringVar(&o.SSHKeyFile, "ssh-key", "", "")
	fs.StringVar(&o.SSHKnownHostsFile, "known-hosts", "", "")
	fs.BoolVar(&o.SSHInsecureHostKey, "ssh-insecure-host-key", false, "")
}

// checkTargets refuses targets that cannot work before anything is scanned,
// and drops repeated ones. check knows the forms the command accepts.
func (a *app) checkTargets(targets []string, check func(string) error, o collect.OpenOptions) ([]string, error) {
	seen := map[string]bool{}
	var out []string
	for _, t := range targets {
		if err := check(t); err != nil {
			return nil, usageError{err.Error()}
		}
		if scan.NeedsHostKey(t) && o.SSHKnownHostsFile == "" && !o.SSHInsecureHostKey {
			form, _, _ := strings.Cut(t, "://")
			return nil, usagef("an %s:// target needs --known-hosts", form)
		}
		if seen[t] {
			a.warnf("target %s was given more than once and is scanned once", t)
			continue
		}
		seen[t] = true
		out = append(out, t)
	}
	return out, nil
}

func (a *app) facts(ctx context.Context, args []string) (int, error) {
	fs := newFlags("facts")
	var targets, dets stringList
	var opts scan.Options
	fs.Var(&targets, "target", "")
	fs.StringVar(&opts.FactsDir, "facts-dir", "", "")
	fs.Var(&dets, "for", "")
	devices := fs.String("devices", "", "")
	share := fs.Bool("without-values", false, "")
	sshFlags(fs, &opts.Open)
	rest, err := fs.parse(args)
	if err != nil {
		return 0, err
	}
	// "--for a.json b.json" names two detections.
	if len(rest) > 0 && len(dets) == 0 {
		return 0, usagef("unexpected argument %q", rest[0])
	}
	dets = append(dets, rest...)
	if len(targets) != 1 {
		return 0, usagef("exactly one --target is required")
	}
	if strings.HasPrefix(targets[0], "http://") || strings.HasPrefix(targets[0], "https://") {
		return 0, usagef("no facts can be collected from an http or https target, it is for probes only")
	}
	check := collect.CheckTarget
	if document.Understands(targets[0]) || device.Understands(targets[0]) || scan.IsWindowsTarget(targets[0]) {
		check = scan.CheckTarget
	}
	if _, err := a.checkTargets(targets, check, opts.Open); err != nil {
		return 0, err
	}
	var loaded []*model.Detection
	for _, file := range dets {
		det, err := a.loadDetection(file)
		if err != nil {
			return 0, err
		}
		loaded = append(loaded, det)
	}
	opts.Warn, opts.Now = a.stderr, a.now
	if opts.Devices, err = a.devices(*devices); err != nil {
		return 0, err
	}
	facts, err := scan.Facts(ctx, targets[0], loaded, opts)
	if err != nil {
		return 0, err
	}
	if *share {
		facts.LeaveOutValues()
	}
	return model.ExitOK, writeJSON(a.stdout, facts)
}

func (a *app) scan(ctx context.Context, args []string) (int, error) {
	fs := newFlags("scan")
	var targets stringList
	var maxAge, factsAge age
	var opts scan.Options
	fs.Var(&targets, "target", "")
	fs.StringVar(&opts.FactsDir, "facts-dir", "", "")
	fs.Var(&factsAge, "facts-max-age", "")
	devices := fs.String("devices", "", "")
	contentDir := fs.String("content", "", "")
	stateDir := fs.String("state", "", "")
	trustDir := fs.String("trust", "", "")
	allowUnsigned := fs.Bool("allow-unsigned", false, "")
	fs.Var(&maxAge, "max-content-age", "")
	fs.BoolVar(&opts.Strict, "strict", false, "")
	fs.BoolVar(&opts.NoThreatReports, "no-threat-reports", false, "")
	format := fs.String("format", formatJSON, "")
	all := fs.Bool("all", false, "")
	output := fs.String("output", "", "")
	fs.BoolVar(&opts.ProbeInsecureTLS, "probe-insecure-tls", false, "")
	fs.BoolVar(&opts.NoTests, "no-tests", false, "")
	rulesFile := fs.String("rules", "", "")
	sshFlags(fs, &opts.Open)
	rest, err := fs.parse(args)
	if err != nil {
		return 0, err
	}
	// "--target a b" names two targets.
	if len(rest) > 0 && len(targets) == 0 {
		return 0, usagef("unexpected argument %q", rest[0])
	}
	targets = append(targets, rest...)
	switch {
	case len(targets) == 0:
		return 0, usagef("at least one --target is required")
	case (*contentDir == "") == (*stateDir == ""):
		return 0, usagef("exactly one of --content and --state is required")
	case *contentDir == "" && (*trustDir != "" || *allowUnsigned):
		return 0, usagef("--trust and --allow-unsigned go with --content")
	case *trustDir != "" && *allowUnsigned:
		return 0, usagef("--trust and --allow-unsigned exclude each other")
	case *format != formatJSON && *format != formatTable:
		return 0, usagef("--format must be json or table")
	case *all && *format != formatTable:
		return 0, usagef("--all goes with --format table. The json report always has every finding")
	case fs.given("output") && *output == "":
		return 0, usagef("--output needs a file name")
	}
	list, err := a.checkTargets(targets, scan.CheckTarget, opts.Open)
	if err != nil {
		return 0, err
	}
	if *output != "" {
		if err := checkOutput(*output); err != nil {
			return 0, fmt.Errorf("--output: %w", err)
		}
	}

	if opts.Devices, err = a.devices(*devices); err != nil {
		return 0, err
	}
	if opts.Rules, err = readRules(*rulesFile); err != nil {
		return 0, fmt.Errorf("--rules: %w", err)
	}
	set, err := a.loadSet(*contentDir, *stateDir, *trustDir, *allowUnsigned)
	if err != nil {
		return 0, err
	}
	if err := set.CheckAge(a.now(), time.Duration(maxAge)); err != nil {
		return 0, err
	}

	opts.Warn, opts.Now, opts.FactsMaxAge = a.stderr, a.now, time.Duration(factsAge)
	rep, err := scan.Run(ctx, set, list, opts)
	if err != nil {
		return 0, err
	}
	data, err := render(rep, *format, *all)
	if err != nil {
		return 0, err
	}
	if *output != "" {
		if err := writeFile(*output, data, 0o644); err != nil {
			// The path was fine when the scan started. Do not lose the work.
			if _, perr := a.stdout.Write(data); perr != nil {
				return 0, fmt.Errorf("cannot write the report: %w", err)
			}
			return 0, fmt.Errorf("cannot write the report, it is on standard output instead: %w", err)
		}
	} else if _, err := a.stdout.Write(data); err != nil {
		return 0, fmt.Errorf("cannot write the report: %w", err)
	}
	// The table on standard output says all of this itself.
	if *format != formatTable || *output != "" {
		a.reportWarnings(rep)
	}
	if set.Empty() {
		return 0, errors.New("the content has no usable detection and no version rows, so nothing was checked")
	}
	return report.ExitCode(rep), nil
}

// devices reads the file of --devices. Without one nobody has approved any device.
func (a *app) devices(file string) (func(target string) (device.Access, error), error) {
	if file == "" {
		return nil, nil
	}
	return device.ReadAccess(file, a.stderr)
}

// readRules reads the file of --rules. Without one the built-in values hold.
func readRules(file string) (*policy.Rules, error) {
	if file == "" {
		return nil, nil
	}
	return policy.Read(file)
}

// loadSet loads the detections of a scan and lints them. A state directory
// remembers which ones passed before.
func (a *app) loadSet(contentDir, stateDir, trustDir string, allowUnsigned bool) (*content.Set, error) {
	var set *content.Set
	var err error
	switch {
	case stateDir != "":
		set, err = content.LoadActiveChecked(stateDir, trustDir, scan.Validate, scan.Checks())
	case trustDir != "":
		set, err = content.LoadDirTrusted(contentDir, trustDir)
	default:
		set, err = content.LoadDir(contentDir, allowUnsigned)
	}
	if err != nil {
		return nil, err
	}
	switch {
	case !set.Verified:
		a.warnf("the content in %s is not signed. Use it for development only.", contentDir)
	case set.LastKnownGood:
		a.warnf("the active content set could not be loaded. The previous one, version %d, is used.", set.Index.ContentVersion)
	case contentDir != "" && trustDir == "":
		fmt.Fprintf(a.stderr, "note: the content signature was checked against the keys inside %s. That shows that the directory is intact, not who made it. --trust or --state checks it against your own keys.\n", oneLine(contentDir))
	}
	if stateDir != "" {
		return set, nil // LoadActiveChecked has linted it
	}
	if err := set.Revalidate(scan.Validate); err != nil {
		return nil, err
	}
	return set, nil
}

// reportWarnings repeats on standard error what a reader of the report must
// not miss.
func (a *app) reportWarnings(rep *model.Report) {
	if rep.Content.Stale {
		a.warnf("the content is past its expiry. Strict mode was forced.")
	}
	if n := len(rep.Content.DetectionsSkipped); n > 0 {
		a.warnf("%d detection(s) were skipped when the content was loaded. The report says which and why.", n)
	}
	for _, b := range rep.Content.Bundles {
		if b.Status != model.BundleCurrent {
			a.warnf("%s: %s", b.Path, bundleTrouble(b))
		}
	}
	if x := rep.Content.Added; x != nil && x.Status != model.BundleCurrent {
		a.warnf("the automatic detections are not those of today: %s", x.Reason)
	}
	if x := rep.Content.Added; x != nil && x.Stale {
		a.warnf("the automatic detections were good until %s. What they find is old, and a wrong one that was taken out since still counts.", x.ExpiresAt.UTC().Format(time.DateOnly))
	}
	for _, tr := range rep.Targets {
		if tr.Error != "" {
			a.warnf("target %s was not scanned: %s", tr.Target, tr.Error)
		}
		for _, s := range tr.Incomplete {
			a.warnf("target %s, incomplete: %s", tr.Target, s)
		}
	}
}

// Report formats.
const (
	formatJSON  = "json"
	formatTable = "table"
)

// render writes a report in one of the formats. all makes the table list
// every CVE.
func render(rep *model.Report, format string, all bool) ([]byte, error) {
	var buf bytes.Buffer
	var err error
	if format == formatTable {
		err = report.WriteTableWith(&buf, rep, report.TableOptions{All: all})
	} else {
		err = report.WriteJSON(&buf, rep)
	}
	if err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}
