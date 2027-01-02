package console

import (
	"context"
	"fmt"
	"net"
	"net/netip"
	"reflect"
	"strings"

	"provaset/internal/brand"
	"provaset/internal/console/auth"
	"provaset/internal/console/core"
	"provaset/internal/console/discover"
	"provaset/internal/console/engine"
	"provaset/internal/console/logs"
	"provaset/internal/console/notify"
	"provaset/internal/console/report"
	"provaset/internal/console/vault"
	"provaset/internal/eval"
	"provaset/internal/model"
	"provaset/internal/scan"
	"provaset/internal/vercmp"
)

// explainedContent is the content together with the answers from the facts of the
// machines: core.AttackContent and core.AttackExplainer.
type explainedContent struct {
	*engine.Content
	core.AttackExplainer
}

var _ interface {
	core.Content
	core.AttackContent
	core.AttackExplainer
} = explainedContent{}

// parts is everything that is built between the store and the web server.
type parts struct {
	services core.Services
	vault    core.Vault
	// dialer opens connections to machines, noticeDialer those to mail servers
	// and webhooks. They have the same rules and different networks.
	dialer       core.Dialer
	noticeDialer core.Dialer
	engine       core.Engine
	notifier     core.Notifier
	// workers run for the life of the console. They are stopped in reverse
	// order, one after the other.
	workers []core.Worker
}

// wire builds the parts, each from the ones before it. This is the only
// function that knows all of them. A part that is not built yet keeps its
// Unimplemented type and answers with a clear error.
//
// Each step below belongs to one package, so that work on two packages does
// not touch the same lines. docs/CONSOLE_API.md section 5 says what each one
// gets.
func (c *Console) wire(ctx context.Context) (parts, error) {
	p := parts{
		services:     core.NewUnimplementedServices(),
		vault:        core.UnimplementedVault{},
		dialer:       core.UnimplementedDialer{},
		noticeDialer: core.UnimplementedDialer{},
		engine:       core.UnimplementedEngine{},
		notifier:     core.UnimplementedNotifier{},
	}

	// 1. vault: Vault, from cfg.MasterKeyFile. It refuses a master key that is
	// not the one of this database.
	secrets, err := vault.Open(ctx, c.cfg.MasterKeyFile, c.store, vault.Options{Now: c.opts.Now})
	if err != nil {
		return p, err
	}
	p.vault = secrets

	// 2. core: both Dialers. They have the same rules and different networks.
	// A stop of the time before the start holds: it closes the dialer for
	// machines before anything can use it.
	quiet := discover.ListsOnly(c.cfg.Network.Discovery) // nothing of the console ever connects there
	dialer := core.NewDialer(core.NetworkPolicy{Allowed: c.cfg.Network.Allowed, Denied: c.cfg.Network.Denied, ListsOnly: quiet, FromEnv: c.cfg.Deployed()})
	p.dialer = dialer
	if err := c.store.View(ctx, func(r core.Reader) error {
		stop, err := core.StoredStop(ctx, r)
		if stop != nil {
			dialer.Gate().Close(*stop)
			c.log.Warn("everything is stopped, and nothing is scanned until a person lifts that", "since", stop.Since, "by", stop.By.Name)
		}
		return err
	}); err != nil {
		return p, fmt.Errorf("the stop of everything could not be read: %w", err)
	}
	p.noticeDialer = core.NewDialer(core.NetworkPolicy{Allowed: c.cfg.Network.Notification, Denied: c.cfg.Network.Denied, ListsOnly: quiet, Setting: "network.notification_networks", FromEnv: c.cfg.Deployed()})

	// 3. notify: Notifier, Destinations and the worker that sends, from the
	// store, the vault and noticeDialer. The worker is the first in the list, so
	// it is the last one that stops.
	notices := notify.New(notify.Options{
		Store: c.store, Vault: p.vault, Dialer: p.noticeDialer, On: len(c.cfg.Network.Notification) > 0, PublicURL: c.cfg.Server.PublicURL, Now: c.opts.Now, Log: c.log,
	})
	p.notifier, p.services.Destinations = notices, notices
	p.workers = append(p.workers, notices.Worker())

	// 4. auth: Setup, Auth, Users and Tokens, from the store, the vault and
	// cfg.Auth.
	people, err := auth.New(ctx, auth.Options{
		Store: c.store, Vault: p.vault, IdleLimit: c.cfg.Auth.IdleLimit, AbsoluteLimit: c.cfg.Auth.AbsoluteLimit, RequireTOTP: c.cfg.Auth.RequireTOTP,
		Host: c.cfg.Server.PublicURL.Hostname(), Log: c.log, Now: c.opts.Now,
	})
	if err != nil {
		return p, err
	}
	p.services.Setup, p.services.Auth, p.services.Users, p.services.Tokens = people.Setup, people.Auth, people.Users, people.Tokens

	// 5. core: Audit, Credentials and HostKeys, from the store, the vault and
	// the notifier. HostKeys needs the engine too: see step 7.
	p.services.Audit = core.NewAuditService(c.store, c.opts.Now)
	p.services.Credentials = core.NewCredentialService(c.store, p.vault, c.opts.Now)
	hostKeys := core.NewHostKeyService(c.store, p.notifier, c.opts.Now)
	hostKeys.SetGate(dialer.Gate())
	p.services.HostKeys = hostKeys

	// 6. engine: Engine, Content, Schedules and their workers, from the
	// store, the dialer, Credentials, HostKeys, the notifier, cfg.Content and
	// cfg.Scan. Nothing of it touches the database before the workers start.
	set := engine.NewContent(engine.ContentOptions{
		Store: c.store, Notifier: p.notifier, Log: c.log, Now: c.opts.Now, Source: c.cfg.Content.Source, AddedSource: c.cfg.Content.AddedSource, StatusFile: c.cfg.Content.StatusFile, TrustDir: c.cfg.Content.TrustDir, StateDir: c.cfg.Content.StateDir,
		PullInterval: c.cfg.Content.PullInterval, PullJitter: c.cfg.Content.PullJitter, MaxAge: c.cfg.Content.MaxContentAge,
	})
	var paths []string
	for _, m := range c.cfg.Mounts {
		paths = append(paths, m.Path)
	}
	scanner := engine.New(engine.Options{
		Store: c.store, Content: set, Dialer: p.dialer, Gate: dialer.Gate(), Credentials: p.services.Credentials, HostKeys: hostKeys, Notifier: p.notifier, Log: c.log, Now: c.opts.Now,
		MachinesAtOnce: c.cfg.Scan.MachinesAtOnce, MachineTimeout: c.cfg.Scan.MachineTimeout, Strict: c.cfg.Scan.Strict, Mounts: paths,
	})
	schedules := engine.NewSchedules(engine.ScheduleOptions{Store: c.store, Engine: scanner, Content: set, Notifier: p.notifier, Log: c.log, Now: c.opts.Now})
	p.engine, p.services.Content, p.services.Schedules = scanner, set, schedules
	p.workers = append(p.workers, scanner, set, schedules)

	// 7. core: Machines, Scans, Findings, Exceptions, Targets, SavedFilters,
	// Reviews and Dashboard, from the store, the engine and Content. The worker
	// fetches the host keys of imported machines.
	hostKeys.SetEngine(p.engine)
	fetcher := core.NewHostKeyWorker(hostKeys, c.log)
	p.workers = append(p.workers, fetcher)
	mounts := make([]core.MachineMount, len(c.cfg.Mounts))
	for i, m := range c.cfg.Mounts {
		mounts[i] = core.MachineMount{Name: m.Name, Path: m.Path}
	}
	p.services.Machines = core.NewMachineService(core.MachineOptions{
		Store: c.store, Engine: p.engine, Network: dialer, Mounts: mounts, Imported: fetcher.Wake, Content: set, Now: c.opts.Now,
		Limits: core.MachineLimits{Networks: prefixes(c.cfg.Network.Allowed), Sources: ownAddresses(), AtOnce: c.cfg.Scan.MachinesAtOnce},
	})
	scans := core.NewScanService(c.store, p.engine, c.opts.Now)
	p.services.Scans = scans
	p.services.Findings = core.NewFindingService(c.store, p.engine, set, c.opts.Now)
	p.services.InUse = core.NewInUseService(c.store, c.opts.Now)
	p.services.Targets = core.NewTargetService(c.store, c.opts.Now)
	p.services.SavedFilters = core.NewFilterService(c.store, c.opts.Now)
	p.services.Exceptions = core.NewExceptionService(c.store, p.notifier, c.opts.Now)
	reviews := core.NewReviewService(c.store, p.engine, core.ReviewOptions{Dir: c.cfg.ReviewDir, Lint: scan.Validate, Test: eval.RunTests, Gate: dialer.Gate(), Now: c.opts.Now,
		Evaluate: func(ctx context.Context, det *model.Detection, facts *model.Facts) (*model.Finding, error) {
			return eval.EvaluateContext(ctx, det, facts, eval.Options{Strict: c.cfg.Scan.Strict})
		}})
	p.services.Reviews = reviews
	board := core.NewDashboardService(c.store, set, reviews, c.opts.Now)
	board.SetHost(hostOf(c.cfg, c.opts.Now))
	p.services.Dashboard = board
	tasks := core.NewTaskService(c.store, p.engine, p.notifier, brand.Name, c.cfg.Server.PublicURL.String(), c.opts.Now)
	p.services.Tasks = tasks
	vulnerabilities := core.NewVulnService(c.store, p.engine, set, tasks, scans, p.notifier, c.opts.Now)
	p.services.Vulnerabilities = vulnerabilities
	p.services.Teams = core.NewTeamService(c.store, c.opts.Now)
	p.services.Comments = core.NewCommentService(c.store, p.notifier, c.opts.Now)
	p.services.Inbox = core.NewInboxService(c.store, c.opts.Now)
	p.services.Requests = core.NewRequestService(c.store, tasks, p.services.Machines, p.notifier, c.opts.Now)
	p.services.Groups = core.NewGroupService(c.store, c.opts.Now)
	activity := core.NewActivityService(c.store, c.opts.Now)
	p.services.Activity = activity
	p.services.Appearances = core.NewAppearanceService(c.store, c.opts.Now)
	p.services.Start = core.NewStartService(c.store, set, p.services.Dashboard, activity, p.services.Appearances, c.opts.Now)
	p.services.Walls = core.NewWallService(c.store, p.services.Start, p.services.Appearances, c.opts.Now).Counting(vulnerabilities)
	p.services.OwnReports = core.NewOwnReportService(c.store, c.opts.Now)
	p.workers = append(p.workers, engine.NewKeeper(engine.KeeperOptions{Store: c.store, Exceptions: p.services.Exceptions, Tasks: tasks, Log: c.log, Now: c.opts.Now,
		ScanReports: c.cfg.Retention.ScanReports, Audit: c.cfg.Retention.Audit, Warm: vulnerabilities.Warm}))

	runs := logs.New(logs.Options{Store: c.store, Engine: p.engine, Sets: set, Lines: c.lines, Steps: c.cfg.Retention.ScanReports, Now: c.opts.Now})
	p.services.Logs = runs
	// The page of a CVE and the threat brief ask the facts where the store knows too
	// little.
	explained := explainedContent{set, runs}
	p.services.Attacks = core.NewAttackService(c.store, explained, vercmp.Compare, c.opts.Now)

	// 8. report: Reports and its worker, from the store, Content and the
	// notifier.
	reports := report.New(report.Options{Store: c.store, Content: explained, Notifier: p.notifier, Vulnerabilities: vulnerabilities, Retention: c.cfg.Retention.Reports, Now: c.opts.Now, Log: c.log})
	p.services.Reports = reports
	p.workers = append(p.workers, reports.Worker())

	// 9. discover: Discoveries and its worker, from the store, the dialer,
	// cfg.Network.Discovery and the recognition rules of the content. Then the scans
	// know everything that a stop ends.
	search := discover.New(discover.Options{Store: c.store, Dialer: p.dialer, Gate: dialer.Gate(), Networks: c.cfg.Network.Discovery, Rules: set.DeviceRules, Keep: c.cfg.Retention.Audit, Now: c.opts.Now, Log: c.log})
	p.services.Discoveries = search
	p.workers = append(p.workers, search.Worker())
	scans.SetStop(core.StopOptions{Gate: dialer.Gate(), EndSearch: search.End, Log: c.log})

	return p, nil
}

func prefixes(list []netip.Prefix) []string {
	out := make([]string, len(list))
	for i, n := range list {
		out[i] = n.String()
	}
	return out
}

// ownAddresses are the addresses of this machine that a connection can come
// from, for the person who opens a firewall. In a container they are those of
// the container, and what is in front of it may use others.
func ownAddresses() []string {
	out := []string{}
	list, err := net.InterfaceAddrs()
	if err != nil {
		return out // the page then says nothing about it
	}
	for _, a := range list {
		if n, ok := a.(*net.IPNet); ok && n.IP.IsGlobalUnicast() {
			out = append(out, n.IP.String())
		}
	}
	return out
}

// notBuilt names the parts that still have their Unimplemented type.
func (p parts) notBuilt() []string {
	var out []string
	add := func(name string, part any) {
		if t := reflect.TypeOf(part); t == nil || strings.HasPrefix(t.Name(), "Unimplemented") {
			out = append(out, name)
		}
	}
	add("Vault", p.vault)
	add("Dialer", p.dialer)
	add("Dialer for notices", p.noticeDialer)
	add("Engine", p.engine)
	add("Notifier", p.notifier)
	services := reflect.ValueOf(p.services)
	for i := range services.NumField() {
		add(services.Type().Field(i).Name, services.Field(i).Interface())
	}
	return out
}
