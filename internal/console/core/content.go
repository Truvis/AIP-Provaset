package core

import (
	"context"
	"strings"
	"time"

	"provaset/internal/model"
)

// ContentStatus is the state of the detection content.
type ContentStatus struct {
	// Active is false until content was pulled once. The fields below are then
	// empty.
	Active  bool              `json:"active"`
	Info    model.ContentInfo `json:"info"`
	Revoked []string          `json:"revoked"`
	// PulledAt is when the active set was activated.
	PulledAt time.Time `json:"pulled_at,omitzero"`
	// LastAttemptAt and LastError describe the last pull, good or bad.
	LastAttemptAt time.Time `json:"last_attempt_at,omitzero"`
	LastError     string    `json:"last_error,omitempty"`
	NextPullAt    time.Time `json:"next_pull_at,omitzero"`
	// Reviewed is how many of the loaded detections a person has reviewed.
	Reviewed int `json:"reviewed"`
	// Rows describes the version data of the feeds, nil without any. Feeds
	// has it by feed. Info.Bundles has every single file with what was
	// skipped in it.
	Rows  *RowsStatus  `json:"rows,omitempty"`
	Feeds []FeedStatus `json:"feeds"`
	// Kinds says for each of the four kinds of version data what the content holds, also
	// for one that it lacks. Listed is how many flaws CISA's list of attacked flaws has.
	Kinds  []model.DataKindState `json:"kinds"`
	Listed int                   `json:"listed"`
	// Catalogue is true when the content brought the lists that detections are
	// sorted by. Without it nothing can be filtered by product group, and the
	// products of version data are not known.
	Catalogue bool `json:"catalogue"`
	// Refused is true when the content is older than content.max_content_age,
	// so that no scan starts.
	Refused bool `json:"refused"`
	// Loading is true for the moments after the start of the console in which
	// the stored content is checked. Info.ContentVersion is its version then, 0
	// when it is not known.
	Loading bool `json:"loading"`
	// Source, PullInterval and MaxAge are what the configuration says. MaxAge
	// is zero when content of any age is used. Keys are the trusted keys.
	Source       string        `json:"source"`
	PullInterval time.Duration `json:"-"`
	MaxAge       time.Duration `json:"-"`
	Keys         []TrustedKey  `json:"keys"`
	// Helper is what the containers say that fetch and sign the version data. Nil
	// for a console that compose.yaml has not started.
	Helper *HelperStatus `json:"helper,omitempty"`
}

// SetContent fills in what every page says about the content.
func (x *DataState) SetContent(s ContentStatus) {
	x.ContentVersion, x.ContentAt, x.ContentStale, x.ContentBadFiles = 0, time.Time{}, false, 0
	if s.Active {
		x.ContentVersion, x.ContentAt, x.ContentStale, x.ContentBadFiles = s.Info.ContentVersion, s.Info.GeneratedAt, s.Info.Stale, s.BadFiles()
	}
	x.ContentLoading = s.Loading && !s.Active
	x.ContentFailed, x.ContentRefused = s.LastError != "", strings.HasPrefix(s.LastError, ContentRefused)
}

// TrustedKey is a key in the trust directory. Only content that one of them
// signed is used.
type TrustedKey struct {
	ID string `json:"id"`
	// Fingerprint is the SHA-256 of the 32 bytes of the key, in the form of
	// ssh-keygen: "SHA256:" and base64.
	Fingerprint string `json:"fingerprint"`
}

// ContentVersion is a set of content that was in use, for the question why
// the number of findings moved.
type ContentVersion struct {
	Version     int64     `json:"version"`
	ActivatedAt time.Time `json:"activated_at"`
	GeneratedAt time.Time `json:"generated_at"`
	ExpiresAt   time.Time `json:"expires_at"`
	KeyID       string    `json:"key_id"`
	// Detections is how many were loaded, Skipped how many failed a check.
	Detections int `json:"detections"`
	Skipped    int `json:"skipped"`
	// Compared is false for the first version, and when the one before is not
	// known. The next fields are then empty.
	Compared bool `json:"compared"`
	// Added, Changed and Removed name detections, at most MaxVersionNames of
	// each. The numbers are exact.
	Added    []string `json:"added"`
	Changed  []string `json:"changed"`
	Removed  []string `json:"removed"`
	AddedN   int      `json:"added_n"`
	ChangedN int      `json:"changed_n"`
	RemovedN int      `json:"removed_n"`
	// Files is the number of files with version data, FilesChanged how many of
	// them are new or different. FilesRemoved names those that were taken out,
	// at most MaxVersionNames: findings that rested on them are retired.
	Files        int      `json:"files"`
	FilesChanged int      `json:"files_changed"`
	FilesRemoved []string `json:"files_removed"`
	// Opened counts findings on machines that had been checked before and that
	// only this content found, Retired those whose detection it took away.
	Opened  int `json:"opened"`
	Retired int `json:"retired"`
	// Proven counts findings that were open before, by their version or undecided, and that
	// this content has proven to be exposed. "No new finding" is not "nothing changed".
	Proven int `json:"proven"`
}

// MaxVersionNames bounds the names in a ContentVersion.
const MaxVersionNames = 50

// RowsStatus is the version data in the content.
type RowsStatus struct {
	// Platforms is the number of distribution releases with data.
	Platforms int `json:"platforms"`
	// ApprovedBy is who approved the batch. That is not a review of single
	// rows. The bundles do not say on which day it was.
	ApprovedBy string `json:"approved_by,omitempty"`
	// ReadAt is when the feeds were read.
	ReadAt time.Time `json:"read_at,omitzero"`
}

// FeedStatus is what the content has of one feed.
type FeedStatus struct {
	Feed string `json:"feed"`
	// Kinds are those of its files. Only one with rows says in which version a flaw is fixed.
	Kinds   []model.BundleKind `json:"kinds"`
	URL     string             `json:"url"`
	Licence string             `json:"licence"`
	// Oldest and Newest are when its files were read from the publisher.
	Oldest time.Time `json:"oldest"`
	Newest time.Time `json:"newest"`
	// ApprovedBy names who approved the batches. Unapproved counts the files
	// with version data that nobody approved.
	ApprovedBy []string `json:"approved_by"`
	Unapproved int      `json:"unapproved"`
	// Files is their number, Old how many of them are older copies because the
	// newer file was bad, and Missing how many cannot be used at all.
	Files   int `json:"files"`
	Old     int `json:"old"`
	Missing int `json:"missing"`
	// Platforms are the releases with rows, written as Fix.Platform.
	Platforms []string `json:"platforms"`
	// Rows counts statements about one flaw in one package, Skipped the lines
	// that could not be used.
	Rows    int `json:"rows"`
	Skipped int `json:"skipped"`
	// Problems says in sentences what is wrong with a file, at most
	// MaxFeedProblems.
	Problems []string `json:"problems"`
}

// Beginnings of ContentStatus.LastError. In both cases content came, and no repair of the
// network helps.
const (
	// ContentTooNew: the source has content that asks for a newer version of Provaset.
	ContentTooNew = "This content is for a newer version of Provaset."
	// ContentRefused: what came is not what somebody has signed, or not what it says it is.
	ContentRefused = "The new content was refused."
	// ContentUnsigned: its signature does not fit. Somebody may have changed it.
	ContentUnsigned = ContentRefused + " Its signature does not fit."
)

// BadFiles is how many files of the content are not in use as they were signed: they cannot be
// used, or an older copy is in use, or a detection was left out. Every page says this number.
func (s ContentStatus) BadFiles() int {
	n := len(s.Info.DetectionsSkipped)
	for _, f := range s.Feeds {
		n += f.Missing + f.Old
	}
	return n
}

// MaxFeedProblems bounds FeedStatus.Problems.
const MaxFeedProblems = 20

// DetectionRow is one detection of the active content in a list, or one flaw
// of its version data.
type DetectionRow struct {
	ID       string      `json:"id"`
	Title    string      `json:"title"`
	Severity model.Level `json:"severity"`
	// KEV is true when CISA lists the flaw, Attacks one of the four answers to "do
	// attackers use it?".
	KEV      bool       `json:"kev"`
	Attacks  Attack     `json:"attacks,omitempty"`
	Tier     model.Tier `json:"tier"`
	Reviewed bool       `json:"reviewed"`
	// Automatic is true for a detection that a program has made and that no person has
	// read. It can only add.
	Automatic bool `json:"automatic,omitempty"`
	// SaysExploited is true when it says that the flaw is used in attacks, and nobody else does.
	SaysExploited bool `json:"says_exploited,omitempty"`
	// Origin is OriginFeed for a flaw that only the version data has. No person
	// read such a row on its own. ReviewedBy are the names in a detection,
	// ApprovedBy is who approved the batch of rows.
	Origin     Origin   `json:"origin"`
	ReviewedBy []string `json:"reviewed_by,omitempty"`
	ApprovedBy string   `json:"approved_by,omitempty"`
	// Platforms are the distributions and products of the version rows, for
	// example "debian 12" or "nginx".
	Platforms []string `json:"platforms"`
	// Packages are those of the version rows.
	Packages []string `json:"packages"`
	// Conditions is true when it looks at the configuration and not only at
	// versions. Probe is true when it can check a web address.
	Conditions bool `json:"conditions"`
	Probe      bool `json:"probe"`
	// Mitigations is the number of settings that prevent an exposure.
	Mitigations int `json:"mitigations"`
	// Type, Products and Tags are the words of docs/CONTENT_LAYOUT.md section
	// 3, Groups the shelves on which the products stand. Words has their
	// labels. Type is "" for a detection that nobody has sorted, and a flaw of
	// the version data has the products of its packages and no tags.
	Type     string   `json:"type,omitempty"`
	Products []string `json:"products"`
	Groups   []string `json:"groups"`
	Tags     []string `json:"tags"`
	// OpenFindings is the number of machines it hits now.
	OpenFindings int `json:"open_findings"`
	// AnsweredBy is the detection that has this CVE among its aliases. It
	// answers for the CVE in the packages that it has rows for, so the machines
	// are among its findings, and OpenFindings has only those with the flaw in
	// another package. "" for every CVE with one answer of its own.
	AnsweredBy string `json:"answered_by,omitempty"`
}

// DetectionFilter selects detections. A zero field selects everything.
type DetectionFilter struct {
	Query    string // a part of the id, the title or a package name
	Severity model.Level
	Tier     model.Tier
	KEV      *bool
	Attacks  Attack
	Reviewed *bool
	// Automatic selects the detections of the part that may only add, or the others.
	Automatic *bool
	Probe     *bool
	// Conditions selects detections that look at settings, or those that only
	// compare a version. Platform is one of DetectionRow.Platforms. Found
	// selects those with an open finding here, or without one.
	Conditions *bool
	Platform   string
	Found      *bool
	// Origin selects detections that were studied one by one, or flaws that
	// only the version data has.
	Origin Origin
	// Group, Product, Type and Tag are words from Words.
	Group   string
	Product string
	Type    string
	Tag     string
}

// DetectionWords are the closed lists that detections are sorted by, each in
// the order of a page. All of them are empty when the content has no
// catalogue, except those that the detections themselves name.
type DetectionWords struct {
	Groups    []DetectionWord `json:"groups"`
	Products  []DetectionWord `json:"products"`
	Types     []DetectionWord `json:"types"`
	Tags      []DetectionWord `json:"tags"`
	Platforms []DetectionWord `json:"platforms"`
}

// DetectionWord is one word with its label.
type DetectionWord struct {
	Word  string `json:"word"`
	Label string `json:"label"`
	// Group is the product group of a product, Meaning explains a type.
	Group   string `json:"group,omitempty"`
	Meaning string `json:"meaning,omitempty"`
	// Detections is how many entries of the list have it.
	Detections int `json:"detections"`
}

// DetectionCounts are the numbers of the detections that a filter leaves.
type DetectionCounts struct {
	All        int `json:"all"`
	KEV        int `json:"known_exploited"`
	Reviewed   int `json:"reviewed"`
	Conditions int `json:"conditions"`
	Probe      int `json:"probe"`
	Found      int `json:"found"`
	// Platforms counts them by platform.
	Platforms map[string]int `json:"platforms"`
	// Groups, Products, Types and Tags do the same for the words.
	Groups   map[string]int `json:"groups"`
	Products map[string]int `json:"products"`
	Types    map[string]int `json:"types"`
	Tags     map[string]int `json:"tags"`
	// Studied is how many are detections of their own. The others are found by
	// version alone. Packages is the number of different packages, Machines the
	// number of machines with an open finding of one of them.
	Studied  int `json:"studied"`
	Packages int `json:"packages"`
	Machines int `json:"machines"`
}

// Coverage says what the active content can check on which system.
type Coverage struct {
	// Platforms are the releases with version data, the one with the most
	// machines first.
	Platforms []PlatformCoverage `json:"platforms"`
	// Products are the packages and products that detections were written for.
	Products []ProductCoverage `json:"products"`
	// Covered is the number of machines on one of Platforms, Without are the
	// systems of the others. Only detections with a file of their own look at
	// these machines, so an empty list there says little.
	Covered int              `json:"covered"`
	Without []SystemMachines `json:"without"`
}

// PlatformCoverage is what is known about one release.
type PlatformCoverage struct {
	// Platform is written as Fix.Platform.
	Platform string `json:"platform"`
	Distro   string `json:"distro"`
	Release  string `json:"release"`
	// Machines is how many enabled machines run it.
	Machines int `json:"machines"`
	// FixKnown is the number of flaws with a fixed version, Exploited how many
	// of them are known to be used, Packages how many packages they are in.
	FixKnown  int `json:"fix_known"`
	Exploited int `json:"exploited"`
	Packages  int `json:"packages"`
	// NoFix is the number of flaws without a fixed version. It is nil when the
	// source does not list them.
	NoFix *int `json:"no_fix"`
	// Source is the feed, ReadAt when it was read.
	Source model.RowSource `json:"source"`
	ReadAt time.Time       `json:"read_at,omitzero"`
}

// ProductCoverage is what is known about one package or product.
type ProductCoverage struct {
	Name string `json:"name"`
	// Studied is the number of detections of their own, Conditions how many of
	// them look at settings, ByVersion the number of flaws that only the
	// version data has. Probe is true when a web address can be checked.
	Studied    int  `json:"studied"`
	Conditions int  `json:"conditions"`
	ByVersion  int  `json:"by_version"`
	Probe      bool `json:"probe"`
	// Machines is the number of machines with an open finding of it.
	Machines int `json:"machines"`
}

// SystemMachines is a system with the number of its machines.
type SystemMachines struct {
	System   string `json:"system"`
	Machines int    `json:"machines"`
	// Studied is the number of detections of their own with a row for it.
	Studied int `json:"studied"`
}

// DetectionDetail is one detection with the result of its embedded tests.
type DetectionDetail struct {
	Row       DetectionRow       `json:"row"`
	Detection *model.Detection   `json:"detection"`
	Tests     []model.TestResult `json:"tests"`
	// Detection is nil for a flaw of the version data. The fields below then
	// say what the data has about it.
	Severity   model.Severity    `json:"severity"`
	Summary    string            `json:"summary,omitempty"`
	References []model.Reference `json:"references"`
	// SHA256 is the digest of the file. "" for version data.
	SHA256 string `json:"sha256,omitempty"`
	// Platforms has one entry for each release that a row names, with the
	// number of machines that run it.
	Platforms []DetectionPlatform `json:"platforms"`
	// First is the content with which the detection came into use here, Changed
	// the later one with its last change or its return. Nil when nobody knows,
	// when it never changed, and for a flaw of the version data.
	First   *ContentMark `json:"first,omitempty"`
	Changed *ContentMark `json:"changed,omitempty"`
}

// ContentMark is a version of the content that was in use.
type ContentMark struct {
	Version int64     `json:"version"`
	At      time.Time `json:"at"`
}

// DetectionPlatform is what a detection says about one release or product.
type DetectionPlatform struct {
	Row model.Row `json:"row"`
	// ReadAt is when the feed was read, for version data.
	ReadAt time.Time `json:"read_at,omitzero"`
	// Subscription names the service that publishes the fixed version, ""
	// when everybody gets it. Undetermined is true when the feed names the
	// package and has no answer yet.
	Subscription string `json:"subscription,omitempty"`
	Undetermined bool   `json:"undetermined,omitempty"`
	// Listed is false for a release with version data that does not name the
	// flaw. Only Row.Distro, Row.Release and Row.Source are then set.
	Listed bool `json:"listed"`
	// Machines is how many enabled machines run the release, Open how many of
	// them have an open finding.
	Machines int `json:"machines"`
	Open     int `json:"open"`
}

// Content shows and pulls the detection content. Reading needs viewer, Pull
// needs operator. internal/console/engine implements it, because it owns the
// active set. The set comes from internal/content only.
//
//console:service
type Content interface {
	Status(ctx context.Context, p Principal) (ContentStatus, error)
	// Pull fetches and verifies the content now. An error leaves the active
	// set in use.
	Pull(ctx context.Context, p Principal) (ContentStatus, error)
	// Versions lists the content that was in use, the newest first.
	Versions(ctx context.Context, p Principal, page Page) (List[ContentVersion], error)
	// Detections lists those with the most open findings here first, then the
	// newest id. Counts has the numbers for the same filter.
	Detections(ctx context.Context, p Principal, f DetectionFilter, page Page) (List[DetectionRow], error)
	Counts(ctx context.Context, p Principal, f DetectionFilter) (DetectionCounts, error)
	// Words lists the words that detections can be filtered by.
	Words(ctx context.Context, p Principal) (DetectionWords, error)
	// Coverage compares the version data with the systems of the machines.
	Coverage(ctx context.Context, p Principal) (Coverage, error)
	Detection(ctx context.Context, p Principal, id string) (DetectionDetail, error)
}

// ContentReader reads which content was in use.
type ContentReader interface {
	ContentVersions(ctx context.Context, page Page) (List[ContentVersion], error)
	// DetectionVersions returns DetectionDetail.First and Changed.
	DetectionVersions(ctx context.Context, detectionID string) (first, changed *ContentMark, err error)
	// Systems counts the enabled machines by system, written as Fix.Platform
	// when a scan has read it.
	Systems(ctx context.Context) ([]SystemMachines, error)
	// OpenDetections counts the open findings of every detection that has
	// any, also those under an exception.
	OpenDetections(ctx context.Context) (map[string]int, error)
	// MachinesWith counts the machines with an open finding that f accepts.
	// Nil accepts every detection.
	MachinesWith(ctx context.Context, f func(detectionID string) bool) (int, error)
	// MachinesWithEach does it for several groups of detections at once: of gives the groups of each
	// detection, by their place, and n is how many there are.
	MachinesWithEach(ctx context.Context, of map[string][]int, n int) ([]int, error)
	// OpenBySystem counts the open findings of one detection by system.
	OpenBySystem(ctx context.Context, detectionID string) (map[string]int, error)
}

// ContentWriter records it.
type ContentWriter interface {
	// AddContentVersion records that a version came into use. A version that
	// is in the list already stays as it is.
	AddContentVersion(ctx context.Context, v ContentVersion) error
	// MarkDetections records which detections a version has, and which of them
	// are new, back or different in it.
	MarkDetections(ctx context.Context, version int64, all, changed []string) error
	// CountContentEffect adds to Opened and Retired of a version.
	CountContentEffect(ctx context.Context, version int64, opened, retired int) error
}
