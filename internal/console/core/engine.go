package core

import (
	"context"
	"net"
	"net/netip"

	"provaset/internal/model"
)

// Engine is what services ask of the scan engine. internal/console/engine
// implements it. The queue itself is in the store: a service inserts the
// rows, commits, and calls Wake.
//
//console:service
type Engine interface {
	// Wake makes the engine look at the queue. It never blocks.
	Wake()
	// CancelScan stops the running machines of a scan. The caller has
	// cancelled the queued ones in the store.
	CancelScan(scanID string)
	// CancelTarget ends the work on one machine of a scan. why is what its place in the scan
	// says then. A machine that is just about to start ends before its first connection.
	CancelTarget(scanID string, position int, why string)
	// Phases says what is being done on the machines of a scan that run now,
	// by position.
	Phases(ctx context.Context, scanID string) (map[int]ScanPhase, error)
	// Log returns the log of a machine that is being scanned, with the lines after a
	// number. It is nil when the machine does not run in this process.
	Log(ctx context.Context, scanID string, position, after int) (*LiveLog, error)
	// FetchHostKey connects, reads the host key and hangs up before any
	// authentication. The result has no id and no state.
	FetchHostKey(ctx context.Context, m Machine) (HostKey, error)
	// CheckAccess runs the collectors once for an access check.
	CheckAccess(ctx context.Context, m Machine) (AccessResult, error)
	// CollectFacts reads what one detection needs, for the review workspace.
	CollectFacts(ctx context.Context, m Machine, det *model.Detection) (*model.Facts, error)
}

// Dialer opens every connection that leaves the console, except those to the
// content source. It resolves the name, checks each address with
// NetworkPolicy and dials the address it has checked, so that a second lookup
// cannot lead elsewhere. NewDialer makes it. Scans, host
// key fetches, discovery and notifications use it, and an HTTP client gets it
// as Transport.DialContext, so redirects pass the same check.
//
//console:service
type Dialer interface {
	// DialContext has the form of net.Dialer.DialContext. network is "tcp",
	// address is "host:port". A refused address is an error of code forbidden
	// that names the rule.
	DialContext(ctx context.Context, network, address string) (net.Conn, error)
	// Allowed checks one address without connecting. IPv4-mapped IPv6
	// addresses are unmapped first.
	Allowed(addr netip.Addr) error
}

// Worker is a part that runs for the life of the console: the engine, the
// scheduler, the sender of notices, the maker of reports. Run returns nil
// soon after ctx ends. A return before that ends the console, because a part
// that is silently missing is worse than a restart.
type Worker interface {
	// Name is for the log.
	Name() string
	Run(ctx context.Context) error
}

// Preparer is a Worker that has something to do before anybody can use the
// console: before the web server takes a request and before any other worker
// runs. An error of it stops the start.
type Preparer interface {
	Prepare(ctx context.Context) error
}
