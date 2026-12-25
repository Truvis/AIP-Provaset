package console

import (
	"reflect"
	"strings"

	"provaset/internal/console/core"
)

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
func (c *Console) wire() (parts, error) {
	p := parts{
		services:     core.NewUnimplementedServices(),
		vault:        core.UnimplementedVault{},
		dialer:       core.UnimplementedDialer{},
		noticeDialer: core.UnimplementedDialer{},
		engine:       core.UnimplementedEngine{},
		notifier:     core.UnimplementedNotifier{},
	}

	// 1. vault: Vault, from cfg.MasterKeyFile.

	// 2. engine: both Dialers. dialer from cfg.Network.Allowed and Denied,
	// noticeDialer from cfg.Network.Notification and Denied.

	// 3. notify: Notifier, Destinations and the worker that sends, from the
	// store, the vault and noticeDialer.

	// 4. auth: Setup, Auth, Users and Tokens, from the store, the vault and
	// cfg.Auth.

	// 5. core: Audit, Credentials and HostKeys, from the store, the vault and
	// the notifier. HostKeys needs the engine too: see step 7.

	// 6. engine: Engine, Content, Schedules and their workers, from the
	// store, the dialer, Credentials, HostKeys, the notifier, cfg.Content and
	// cfg.Scan.

	// 7. core: Machines, Scans, Findings, Exceptions, Targets, SavedFilters,
	// Reviews and Dashboard, from the store, the engine and Content.

	// 8. report: Reports and its worker, from the store, Content and the
	// notifier.

	// 9. discover: Discoveries and its worker, from the store, the dialer and
	// cfg.Network.Discovery.

	return p, nil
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
