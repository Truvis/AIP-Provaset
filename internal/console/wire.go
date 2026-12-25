package console

import (
	"reflect"
	"strings"

	"vscan/internal/console/core"
)

// parts is everything that is built between the store and the web server.
type parts struct {
	services core.Services
	vault    core.Vault
	dialer   core.Dialer
	engine   core.Engine
	notifier core.Notifier
	// workers run for the life of the console. They are stopped in reverse
	// order, one after the other.
	workers []core.Worker
}

// wire builds the parts, each from the ones before it. This is the only
// function that knows all of them. A part that is not built yet keeps its
// Unimplemented type and answers with a clear error.
//
// The order, which docs/CONSOLE_API.md section 5 explains:
//
//  1. vault     from c.cfg.MasterKeyFile
//  2. dialer    from c.cfg.Network
//  3. notifier  from the store, the vault and the dialer
//  4. auth      Setup, Auth, Users, Tokens: from the store and the vault
//  5. core      Credentials, HostKeys: from the store, the vault and the notifier
//  6. engine    Engine, Content, Schedules: from the store, the dialer, the
//     credentials, the host keys and the notifier
//  7. core      Machines, Scans, Findings, Exceptions, Reviews, Audit,
//     Dashboard: from the store and the engine
//  8. reports, discoveries, destinations
func (c *Console) wire() (parts, error) {
	p := parts{
		services: core.NewUnimplementedServices(),
		vault:    core.UnimplementedVault{},
		dialer:   core.UnimplementedDialer{},
		engine:   core.UnimplementedEngine{},
		notifier: core.UnimplementedNotifier{},
	}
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
	add("Engine", p.engine)
	add("Notifier", p.notifier)
	services := reflect.ValueOf(p.services)
	for i := range services.NumField() {
		add(services.Type().Field(i).Name, services.Field(i).Interface())
	}
	return out
}
