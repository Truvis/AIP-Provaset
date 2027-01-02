package core

import (
	"context"
	"time"
)

// NoticeKind is an event that a destination can subscribe to.
type NoticeKind string

const (
	NoticeNewExposed NoticeKind = "finding.exposed"
	NoticeNewKEV     NoticeKind = "finding.known_exploited"
	// NoticeRansomware: ransomware use of a flaw became known. The list of CISA
	// changes that mark without a word about it.
	NoticeRansomware     NoticeKind = "finding.ransomware"
	NoticeScanFailed     NoticeKind = "scan.failed"
	NoticeMachineUnheard NoticeKind = "machine.unreachable"
	NoticeLoginFailed    NoticeKind = "machine.login_failed"
	NoticeAccessReduced  NoticeKind = "machine.access_reduced"
	NoticeHostKeyChanged NoticeKind = "host_key.changed"
	NoticeExceptionEnds  NoticeKind = "exception.ends_soon"
	NoticeScheduleCut    NoticeKind = "schedule.cut_short" // the window was over before all machines were done
	NoticeContentStale   NoticeKind = "content.stale"
	NoticeReportReady    NoticeKind = "report.ready"
	// NoticeReportFailed: a report that was asked for could not be made. A
	// monthly report that is missing must not go unnoticed.
	NoticeReportFailed NoticeKind = "report.failed"
	// The notices about work go to who subscribed and to the destination of the
	// team that they are about.
	NoticeTask            NoticeKind = "task.assigned"
	NoticeTaskBack        NoticeKind = "task.not_fixed"
	NoticeTaskDone        NoticeKind = "task.done"
	NoticeMention         NoticeKind = "comment.mention"
	NoticeAsked           NoticeKind = "request.asked"
	NoticeDestinationTest NoticeKind = "destination.test"
)

// NoticeKinds returns the events a user can pick.
func NoticeKinds() []NoticeKind {
	return []NoticeKind{NoticeNewExposed, NoticeNewKEV, NoticeRansomware, NoticeScanFailed, NoticeMachineUnheard, NoticeLoginFailed, NoticeAccessReduced,
		NoticeHostKeyChanged, NoticeExceptionEnds, NoticeScheduleCut, NoticeContentStale, NoticeReportReady, NoticeReportFailed,
		NoticeTask, NoticeTaskBack, NoticeTaskDone, NoticeMention, NoticeAsked}
}

// NoticeKindLabel is the name of an event for people.
func NoticeKindLabel(k NoticeKind) string {
	switch k {
	case NoticeNewExposed:
		return "New exposed finding"
	case NoticeNewKEV:
		return "New known exploited finding"
	case NoticeRansomware:
		return "Ransomware use became known"
	case NoticeScanFailed:
		return "Scan failed"
	case NoticeMachineUnheard:
		return "Machine not reachable"
	case NoticeLoginFailed:
		return "Login failed"
	case NoticeAccessReduced:
		return "Machine read less well than before"
	case NoticeHostKeyChanged:
		return "Host key changed"
	case NoticeExceptionEnds:
		return "Exception ends soon"
	case NoticeScheduleCut:
		return "Schedule ended before all machines were done"
	case NoticeContentStale:
		return "Detection content is stale"
	case NoticeReportReady:
		return "Report ready"
	case NoticeReportFailed:
		return "Report could not be made"
	case NoticeTask:
		return "Task given to a team"
	case NoticeTaskBack:
		return "Repair did not work"
	case NoticeTaskDone:
		return "Task ended"
	case NoticeMention:
		return "Team named in a comment"
	case NoticeAsked:
		return "Question about a date or an owner"
	case NoticeDestinationTest:
		return "Test message"
	}
	return "Unknown event"
}

// Notice is one message to the outside. It carries names, counts and links
// and no value that was read from a machine.
type Notice struct {
	Kind NoticeKind `json:"kind"`
	At   time.Time  `json:"at"`
	// Subject is one line, for example "3 new exposed findings on web-01".
	Subject string `json:"subject"`
	// Lines are short facts, one per line.
	Lines []string `json:"lines"`
	// Path is the page of the console it is about, for example
	// "/scans/abc". The sender puts public_url in front.
	Path string `json:"path,omitempty"`
	// ReportID is the report that Path links to. Attach asks for its files as
	// an attachment. The sender attaches them only when an admin has allowed
	// the domain of every recipient (ReportSettings), and at most
	// MaxAttachment bytes. Otherwise the mail has the link alone.
	ReportID string         `json:"report_id,omitempty"`
	Attach   []ReportFormat `json:"attach,omitempty"`
	// Destinations are the ids of destinations that get the notice whatever
	// they have subscribed to: those that a planned report names. The files go
	// to these alone. Whoever subscribed to the event gets the notice too,
	// without a file.
	Destinations []string `json:"destinations,omitempty"`
}

// DestinationKind is a way to deliver a notice.
type DestinationKind string

const (
	DestinationSMTP    DestinationKind = "smtp"
	DestinationWebhook DestinationKind = "webhook"
)

// Destination is a mail server with recipients, or a webhook.
type Destination struct {
	ID   string          `json:"id"`
	Name string          `json:"name"`
	Kind DestinationKind `json:"kind"`
	// Address is "host:port" of the mail server or the https URL.
	Address string `json:"address"`
	// The fields below are for mail.
	From       string   `json:"from,omitempty"`
	Recipients []string `json:"recipients,omitempty"`
	Username   string   `json:"username,omitempty"`
	// ImplicitTLS starts TLS with the first byte. Otherwise STARTTLS is
	// required. There is no way to send without TLS.
	ImplicitTLS bool `json:"implicit_tls,omitempty"`
	// Events are the kinds it gets at once, Daily those it gets in one
	// summary a day at DailyAt in Zone. A kind is in one of the lists.
	Events  []NoticeKind `json:"events"`
	Daily   []NoticeKind `json:"daily"`
	DailyAt TimeOfDay    `json:"daily_at"`
	Zone    string       `json:"zone,omitempty"`
	// HasSecret is true when a mail password or a webhook key is stored.
	HasSecret bool      `json:"has_secret"`
	Enabled   bool      `json:"enabled"`
	CreatedBy Actor     `json:"created_by"`
	CreatedAt time.Time `json:"created_at"`
}

// DestinationRef names a destination without its address, for the form of a
// planned report.
type DestinationRef struct {
	ID      string          `json:"id"`
	Name    string          `json:"name"`
	Kind    DestinationKind `json:"kind"`
	Enabled bool            `json:"enabled"`
	// Files is true for mail whose recipients are all in domains that an admin
	// allowed for attachments.
	Files bool `json:"files"`
}

// DestinationInput is the form of a destination. Secret is nil to keep the
// stored one.
type DestinationInput struct {
	Destination Destination
	Secret      []byte
}

// DeliveryState is the state of one delivery.
type DeliveryState string

const (
	DeliveryPending   DeliveryState = "pending"
	DeliveryDelivered DeliveryState = "delivered"
	// DeliveryFailed: given up after the last attempt.
	DeliveryFailed DeliveryState = "failed"
)

// Delivery is one notice on its way to one destination.
type Delivery struct {
	ID              string `json:"id"`
	DestinationID   string `json:"destination_id"`
	DestinationName string `json:"destination_name"`
	Notice          Notice `json:"notice"`
	// Digest marks a notice that waits for the daily summary. NextAttemptAt is
	// then the time of the summary, and all that are due go into one message.
	Digest        bool          `json:"digest"`
	State         DeliveryState `json:"state"`
	Attempts      int           `json:"attempts"`
	NextAttemptAt time.Time     `json:"next_attempt_at,omitzero"`
	// LastError is the last problem. A mail that arrived keeps it when the
	// server refused some of the addresses.
	LastError string `json:"last_error,omitempty"`
	// Answer is what the other side said to a test. It is not stored.
	Answer      string    `json:"answer,omitempty"`
	CreatedAt   time.Time `json:"created_at"`
	DeliveredAt time.Time `json:"delivered_at,omitzero"`
}

// DestinationHealth says how the messages to a destination went, over all of them: trouble does
// not end because it gets old.
type DestinationHealth struct {
	// Any is false when there was no message yet. LastDelivered is when the last one arrived.
	Any           bool      `json:"any"`
	LastDelivered time.Time `json:"last_delivered,omitzero"`
	// FailingSince is the time of the first message that did not get through since then, zero
	// while nothing is wrong. Error is what the other side said last.
	FailingSince time.Time `json:"failing_since,omitzero"`
	Error        string    `json:"error,omitempty"`
	// Waiting is how many messages wait for another try, NextTry when the next one is.
	Waiting int       `json:"waiting"`
	NextTry time.Time `json:"next_try,omitzero"`
}

// Destinations manages where notices go. All methods need admin.
// internal/console/notify implements it.
//
//console:service
type Destinations interface {
	List(ctx context.Context, p Principal, page Page) (List[Destination], error)
	Get(ctx context.Context, p Principal, id string) (Destination, error)
	// Save makes a destination when its ID is empty and changes it otherwise.
	Save(ctx context.Context, p Principal, in DestinationInput) (Destination, error)
	Delete(ctx context.Context, p Principal, id string) error
	// Test sends one test notice now and returns the outcome. When it arrives,
	// what waits for the destination is sent too.
	Test(ctx context.Context, p Principal, id string) (Delivery, error)
	// Resend tries one delivery again that waits or was given up.
	Resend(ctx context.Context, p Principal, deliveryID string) (Delivery, error)
	Deliveries(ctx context.Context, p Principal, destinationID string, page Page) (List[Delivery], error)
	// Health sums the messages to a destination up.
	Health(ctx context.Context, p Principal, id string) (DestinationHealth, error)
}

// Notifier queues notices. internal/console/notify implements it, the engine,
// the host key service and the reports call it.
//
//console:service
type Notifier interface {
	// Notify writes one delivery per subscribed destination into the
	// transaction of the caller, so a notice exists exactly when the change
	// it tells of was stored. Sending happens later in a worker and never
	// blocks the caller.
	Notify(ctx context.Context, tx Tx, n Notice) error
}

// DestinationReader reads destinations and deliveries.
type DestinationReader interface {
	Destination(ctx context.Context, id string) (Destination, error)
	Destinations(ctx context.Context, page Page) (List[Destination], error)
	DestinationSecret(ctx context.Context, id string) (Sealed, error)
	// SubscribedDestinations returns enabled destinations for a kind, those
	// that want it in the daily summary too.
	SubscribedDestinations(ctx context.Context, kind NoticeKind) ([]Destination, error)
	Delivery(ctx context.Context, id string) (Delivery, error)
	// Deliveries lists the newest first. An empty id means all destinations.
	Deliveries(ctx context.Context, destinationID string, page Page) (List[Delivery], error)
	// DestinationHealth reads all messages to a destination that are kept.
	DestinationHealth(ctx context.Context, id string) (DestinationHealth, error)
	// DueDeliveries returns pending deliveries whose next attempt is due, those
	// of one destination together, the oldest first. It returns at most limit
	// of each destination, so that none hides the others.
	DueDeliveries(ctx context.Context, now time.Time, limit int) ([]Delivery, error)
}

// DestinationWriter changes destinations and deliveries.
type DestinationWriter interface {
	// SaveDestination inserts or replaces by id. A nil secret keeps the
	// stored one.
	SaveDestination(ctx context.Context, d Destination, secret Sealed) error
	DeleteDestination(ctx context.Context, id string) error
	InsertDelivery(ctx context.Context, d Delivery) error
	// UpdateDelivery stores State, Attempts, NextAttemptAt, LastError and
	// DeliveredAt.
	UpdateDelivery(ctx context.Context, d Delivery) error
	// DeleteOldDeliveries removes ended deliveries made before t. The last one that arrived at a
	// destination stays, and the first one that did not since then: DestinationHealth rests on
	// them.
	DeleteOldDeliveries(ctx context.Context, before time.Time) (int, error)
}
