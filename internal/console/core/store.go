package core

import "context"

// Store is the storage behind the services (decision C2). The implementation
// is internal/console/store. Services take this interface, so another
// database can follow, and a test can use a fake for one area.
type Store interface {
	// View runs f on one consistent snapshot. Nothing f does can change the
	// database.
	View(ctx context.Context, f func(Reader) error) error
	// Update runs f in the one write transaction. It commits when f returns
	// nil and rolls everything back otherwise, also after a panic. Updates
	// wait for each other, so f must not do anything slow: no network, no
	// password hash, no scan. f must not call Update again.
	Update(ctx context.Context, f func(Tx) error) error
}

// Reader has every query. A row that does not exist is an error of code
// not_found, a cursor or a filter that makes no sense one of code invalid.
type Reader interface {
	UserReader
	SessionReader
	TokenReader
	CredentialReader
	MachineReader
	HostKeyReader
	ScanReader
	ScheduleReader
	FindingReader
	SpanReader
	ExceptionReader
	TargetReader
	AccessReader
	SearchReader
	SavedFilterReader
	ContentReader
	ReviewReader
	ReportReader
	DiscoveryReader
	DestinationReader
	AuditReader
	SettingReader
	PersonReader
	TeamReader
	TaskReader
	CommentReader
	InboxReader
	RequestReader
	GroupReader
	ActivityReader
	StartReader
	WallReader
	OwnReportReader
	AttackReader
	LogReader
	RunningReader
	MeasuredReader
	VulnerabilityReader
	InUseReader
}

// Tx has every query and every change. Queries see the changes made before
// them in the same transaction. A change to a row that does not exist is an
// error of code not_found, a broken uniqueness rule one of code conflict.
type Tx interface {
	Reader
	UserWriter
	SessionWriter
	TokenWriter
	CredentialWriter
	MachineWriter
	HostKeyWriter
	ScanWriter
	ScheduleWriter
	FindingWriter
	SpanWriter
	ExceptionWriter
	TargetWriter
	AccessWriter
	SavedFilterWriter
	ContentWriter
	ReviewWriter
	ReportWriter
	DiscoveryWriter
	DestinationWriter
	AuditWriter
	SettingWriter
	SecretWriter
	PersonWriter
	TeamWriter
	TaskWriter
	CommentWriter
	InboxWriter
	RequestWriter
	WallWriter
	OwnReportWriter
	AttackWriter
	LogWriter
	MeasuredWriter
	StartWriter
	InUseWriter
}
