package eval

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"slices"
	"strings"

	"provaset/internal/model"
	"provaset/internal/vercmp"
	"provaset/schema"
)

// Lint checks one detection document given as raw bytes and returns the
// parsed detection, or nil when the bytes cannot be parsed, with every issue
// found. A detection is usable only when model.HasErrors(issues) is false.
//
// Errors, with their issue code (SPEC section 5):
//
//	parse               not JSON, or not decodable into a detection
//	schema              a violation of schema/detection.schema.json, or a
//	                    document over the size cap
//	cel_compile         an expression that does not parse or type-check
//	                    against the fact catalogue, or is not a bool
//	cel_cost            an expression whose worst-case cost exceeds
//	                    CostLimit, or whose comprehensions nest deeper than
//	                    MaxComprehensionNesting
//	requires_catalogue  a requires entry outside the catalogue or the path
//	                    allowlist, or two requests for one path with
//	                    different formats
//	requires_missing    an expression reads a fact with no matching requires
//	                    entry, or a setting that the entry does not list, or reads a keyed fact without a literal key;
//	                    a product row without the matching product request
//	tests_missing       no test expects exposed, or not_affected, or (with
//	                    exposure or mitigations) affected_not_exposed and
//	                    affected_exposure_unknown. A condition of the form
//	                    {true: true}[...] without mitigations can never say
//	                    affected_not_exposed and needs no test for it
//	test_failed         an embedded test fails
//	may_lower           may_lower without tier T1 and an approver
//	evidence_missing    an exposure or mitigation without an evidence quote
//	                    that has a URL
//	duplicate_id        two rows or two mitigations share an id
//	kv_unfit            a kv request for a file that has sections or
//	                    repeatable keys, or is not made of lines with keys,
//	                    while another fact reads it as its program does
//	short_text          a text for people (met, not_met, setting, file,
//	                    side_effect) that is too long, is not one line, or
//	                    does not end as a sentence. A warning when only one of
//	                    met and not_met is there
//	row_bounds          introduced or fixed does not parse as a version of
//	                    the row's ecosystem, or introduced is not below fixed
//	row_release         an Ubuntu or Alpine row whose release is not the
//	                    two-part VERSION_ID (24.04, 3.19)
//
// Warnings:
//
//	row_unreachable     an earlier row for the same package covers every
//	                    release of this row, or the row's fixed version is a
//	                    module build and the row has no module
//	redacted_value      an expression reads the value of a kv key that names a
//	                    secret. Collectors replace the value unless it is a
//	                    plain setting, and a comparison is then false whatever
//	                    the file says
//	runtime_only        the exposure expression reads only runtime facts
//	                    (unit[].active, listeners, proc, kernel,
//	                    kmod[].loaded), so it is always unknown on an offline
//	                    target
//
// The rules that the schema also enforces are reported under their own code
// as well, so a caller that looks for one code finds it.
//
// The embedded tests are not run when an expression does not compile: every
// one of them would fail for that one reason.
//
// Lint has the type content.Validator. It does not run the probe
// safe-check: callers that load probes add probe.Lint.
func Lint(raw []byte) (*model.Detection, []Issue) { return LintWithin(context.Background(), raw) }

// LintWithin is Lint with an end for the embedded tests. When it comes, those that are left
// have failed.
func LintWithin(ctx context.Context, raw []byte) (*model.Detection, []Issue) {
	var issues []Issue
	add := func(sev model.IssueSeverity, code, path, format string, args ...any) {
		issues = append(issues, Issue{Severity: sev, Code: code, Path: path, Message: fmt.Sprintf(format, args...)})
	}
	if len(raw) > model.MaxDetectionBytes {
		add(model.SeverityError, model.IssueSchema, "", "the document has %d bytes, the limit is %d", len(raw), model.MaxDetectionBytes)
		return nil, issues
	}
	if !json.Valid(raw) {
		add(model.SeverityError, model.IssueParse, "", "the document is not valid JSON")
		return nil, issues
	}
	if err := schema.Validate(schema.DetectionID, raw); err != nil {
		var se *schema.Error
		if errors.As(err, &se) {
			for _, v := range se.Violations {
				add(model.SeverityError, model.IssueSchema, v.Path, "%s", v.Message)
			}
		} else {
			add(model.SeverityError, model.IssueSchema, "", "%v", err)
		}
	}
	det, err := model.ParseDetection(raw)
	if err != nil {
		add(model.SeverityError, model.IssueParse, "", "%v", err)
		return nil, issues
	}
	issues = append(issues, lintWithin(ctx, det)...)
	return det, issues
}

func lintDetection(det *model.Detection) []Issue { return lintWithin(context.Background(), det) }

// lintWithin applies the rules that need more than the schema.
func lintWithin(ctx context.Context, det *model.Detection) []Issue {
	var issues []Issue
	errorf := func(code, path, format string, args ...any) {
		issues = append(issues, Issue{Severity: model.SeverityError, Code: code, Path: path, Message: fmt.Sprintf(format, args...)})
	}

	// Unique ids.
	rowIDs := map[string]int{}
	for i, row := range det.Applicability.Rows {
		if first, dup := rowIDs[row.ID]; dup {
			errorf(model.IssueDuplicateID, fmt.Sprintf("/applicability/rows/%d/id", i), "row id %q is already used by row %d", row.ID, first)
		} else {
			rowIDs[row.ID] = i
		}
	}
	mitigationIDs := map[string]int{}
	for i, m := range det.Mitigations {
		if first, dup := mitigationIDs[m.ID]; dup {
			errorf(model.IssueDuplicateID, fmt.Sprintf("/mitigations/%d/id", i), "mitigation id %q is already used by mitigation %d", m.ID, first)
		} else {
			mitigationIDs[m.ID] = i
		}
	}

	issues = append(issues, lintRows(det.Applicability.Rows)...)
	issues = append(issues, lintShortTexts(det)...)

	// The requires list against the catalogue.
	requested := map[string]bool{}
	keys := map[string]model.KeyList{} // by request ID, for facts with keys
	formats := map[string]string{}     // by request ID
	for i, req := range det.Requires {
		path := fmt.Sprintf("/requires/%d", i)
		if err := req.Validate(); err != nil {
			errorf(model.IssueRequiresCatalogue, path, "%v", err)
			continue
		}
		requested[req.ID()] = true
		keys[req.ID()] = keys[req.ID()].Merge(req.Keys)
		if req.Format != "" {
			if format, seen := formats[req.ID()]; seen && format != req.Format {
				errorf(model.IssueRequiresCatalogue, path,
					"%s %s is requested with formats %q and %q: one path has one format", req.Fact, req.Path, format, req.Format)
			}
			formats[req.ID()] = req.Format
		}
		if req.Fact == model.FactKV {
			if why := kvUnfit(req.Path); why != "" {
				errorf(model.IssueKVUnfit, path, "kv cannot read %s correctly: %s", req.Path, why)
			}
		}
	}

	// A product row is decided from the product fact, which is only
	// collected on request.
	for i, row := range det.Applicability.Rows {
		if row.Ecosystem == model.EcosystemProduct && !requested[model.FactProduct+":"+row.Package] {
			errorf(model.IssueRequiresMissing, fmt.Sprintf("/applicability/rows/%d/package", i),
				"product row %q needs {\"fact\":\"product\",\"name\":%q} in requires", row.ID, row.Package)
		}
	}

	// may_lower and evidence. The schema has the same rules.
	v := det.Validation
	if v.MayLower && (v.Tier != model.TierT1 || len(v.ApprovedBy) == 0) {
		errorf(model.IssueMayLower, "/validation/may_lower",
			"may_lower needs tier T1 and at least one approver (tier is %q, %d approvers)", v.Tier, len(v.ApprovedBy))
	}
	checkEvidence := func(path string, quotes []model.Quote) {
		if len(quotes) == 0 {
			errorf(model.IssueEvidenceMissing, path, "at least one evidence quote with its URL is required")
			return
		}
		for i, q := range quotes {
			if strings.TrimSpace(q.Quote) == "" || strings.TrimSpace(q.URL) == "" {
				errorf(model.IssueEvidenceMissing, fmt.Sprintf("%s/%d", path, i), "an evidence item needs a quote and a URL")
			}
		}
	}

	// Expressions.
	compileFailed := false
	checkExpr := func(path, expr string) *compiled {
		c, err := compile(expr)
		if err != nil {
			compileFailed = true
			errorf(err.code, path, "%s", err.msg)
			return nil
		}
		for _, id := range requestIDs(c.refs) {
			if !requested[id] {
				errorf(model.IssueRequiresMissing, path, "the expression reads %s and requires has no %s",
					describeRequest(id), requestJSON(id))
			}
		}
		seenKey := map[string]bool{}
		for _, r := range c.refs {
			key, id := r.settingKey(), r.requestID()
			if key != "" && requested[id] && !keys[id].Has(key) && !seenKey[id+key] {
				seenKey[id+key] = true
				errorf(model.IssueRequiresMissing, path, "the expression reads %q of %s and its requires entry does not list that key",
					key, describeRequest(id))
			}
		}
		for _, key := range c.secretReads {
			issues = append(issues, Issue{
				Severity: model.SeverityWarning, Code: model.IssueRedactedValue, Path: path,
				Message: fmt.Sprintf("%q names a secret, whose value is never collected: the condition is unknown whenever the key is set. Test only whether it is set, with \"in\"", key),
			})
		}
		for _, r := range c.refs {
			if r.fact == model.FactKV && len(r.quals) >= 2 && !r.membership && model.SecretKey(r.quals[1]) {
				issues = append(issues, Issue{
					Severity: model.SeverityWarning, Code: model.IssueRedactedValue, Path: path,
					Message: fmt.Sprintf("the collector may replace the value of %q, because the key names a secret, and a comparison with it is then false: test only whether the key is set, or the size of its value", r.quals[1]),
				})
				break
			}
		}
		return c
	}
	conditionNeverFalse := false
	if det.Exposure != nil {
		checkEvidence("/exposure/evidence", det.Exposure.Evidence)
		c := checkExpr("/exposure/expr", det.Exposure.Expr)
		conditionNeverFalse = c != nil && neverFalse(c.ast.NativeRep().Expr())
		if c != nil && runtimeOnly(c.refs) {
			issues = append(issues, Issue{
				Severity: model.SeverityWarning, Code: model.IssueRuntimeOnly, Path: "/exposure/expr",
				Message: "the exposure expression reads only runtime facts (unit[].active, listeners, proc, kernel, kmod[].loaded): " +
					"it is always unknown on an offline target. Add a persisted fact such as unit[].enabled or a configuration key",
			})
		}
	}
	for i, m := range det.Mitigations {
		checkEvidence(fmt.Sprintf("/mitigations/%d/evidence", i), m.Evidence)
		checkExpr(fmt.Sprintf("/mitigations/%d/expr", i), m.Expr)
	}

	// Mandatory test coverage.
	expected := map[model.Verdict]bool{}
	for _, tc := range det.Tests {
		expected[tc.Expect.Verdict] = true
	}
	mandatory := []model.Verdict{model.VerdictExposed}
	if canBeNotAffected(det) {
		mandatory = append(mandatory, model.VerdictNotAffected)
	}
	if det.HasExposureLogic() {
		mandatory = append(mandatory, model.VerdictAffectedExposureUnknown)
		if len(det.Mitigations) > 0 || !conditionNeverFalse {
			mandatory = append(mandatory, model.VerdictAffectedNotExposed)
		}
	}
	for _, verdict := range mandatory {
		if !expected[verdict] {
			errorf(model.IssueTestsMissing, "/tests", "no test expects %s", verdict)
		}
	}

	// The embedded tests.
	if !compileFailed {
		for i, result := range RunTestsWithin(ctx, det) {
			if !result.Passed {
				errorf(model.IssueTestFailed, fmt.Sprintf("/tests/%d", i), "test %q failed: %s", result.Name, result.Message)
			}
		}
	}
	return issues
}

// exactReleaseRE is the VERSION_ID of Ubuntu and the branch of Alpine. "24"
// would match 24.10 as well as 24.04, and each of them has its own fixed
// version.
var exactReleaseRE = regexp.MustCompile(`^[0-9]{1,2}\.[0-9]{1,2}$`)

// lintRows checks what the schema cannot: that the version bounds mean
// something to the comparator, and that every row can be reached. Without it
// a mistake in a row shows only on a target that the row is for.
func lintRows(rows []model.Row) []Issue {
	var issues []Issue
	add := func(sev model.IssueSeverity, code string, i int, field, format string, args ...any) {
		issues = append(issues, Issue{Severity: sev, Code: code,
			Path: fmt.Sprintf("/applicability/rows/%d/%s", i, field), Message: fmt.Sprintf(format, args...)})
	}
	for i := range rows {
		row := &rows[i]
		scheme := row.Ecosystem.Scheme()
		if scheme == "" {
			continue // the schema reports it
		}
		parses := true
		for _, bound := range []struct{ field, version string }{{"introduced", row.Introduced}, {"fixed", row.Fixed}} {
			if bound.version == "" {
				continue
			}
			if _, err := vercmp.Compare(scheme, bound.version, bound.version); err != nil {
				parses = false
				add(model.SeverityError, model.IssueRowBounds, i, bound.field, "row %q: %v", row.ID, err)
			}
		}
		if parses && row.Introduced != "" && row.Fixed != "" {
			if c, err := vercmp.Compare(scheme, row.Introduced, row.Fixed); err == nil && c >= 0 {
				add(model.SeverityError, model.IssueRowBounds, i, "introduced",
					"row %q: introduced %q is not below fixed %q, so no version is affected", row.ID, row.Introduced, row.Fixed)
			}
		}
		if (row.Distro == "ubuntu" || row.Distro == "alpine") && !exactReleaseRE.MatchString(row.Release) {
			add(model.SeverityError, model.IssueRowRelease, i, "release",
				"row %q: %s rows need the exact release, such as 24.04 or 3.19, not %q", row.ID, row.Distro, row.Release)
		}
		if row.Ecosystem == model.EcosystemRPM && row.Module == "" && moduleBuildRE.MatchString(row.Fixed) {
			add(model.SeverityWarning, model.IssueRowUnreachable, i, "fixed",
				"row %q: the fixed version is a module build. A row without a module is never compared with one, so the row decides nothing", row.ID)
		}
		if row.Ecosystem == model.EcosystemProduct {
			continue // several product rows are several ranges
		}
		for j := range rows[:i] {
			if separate(&rows[j], row) {
				continue
			}
			if hides(&rows[j], row) {
				add(model.SeverityWarning, model.IssueRowUnreachable, i, "release",
					"row %q is never used: row %q comes first and covers %s %s for the same package. Put the more specific release first. Several ranges for one release must not overlap",
					row.ID, rows[j].ID, row.Distro, row.Release)
				break
			}
		}
	}
	return issues
}

// separate reports whether two rows are two ranges of versions of one package in
// one release: the later one begins where the earlier one has ended, or the other
// way round.
func separate(a, b *model.Row) bool {
	if a.Release != b.Release || !samePackage(a, b) || !slices.Equal(a.Binaries, b.Binaries) || a.Status == model.StatusNotAffected || b.Status == model.StatusNotAffected {
		return false
	}
	behind := func(x, y *model.Row) bool {
		if x.Fixed == "" || y.Introduced == "" {
			return false
		}
		c, err := vercmp.Compare(x.Ecosystem.Scheme(), x.Fixed, y.Introduced)
		return err == nil && c <= 0
	}
	return behind(a, b) || behind(b, a)
}

// hides reports whether an earlier row decides every target that a later one
// is for.
func hides(earlier, later *model.Row) bool {
	if earlier.Ecosystem != later.Ecosystem || earlier.PackageKind != later.PackageKind ||
		earlier.Package != later.Package || earlier.Module != later.Module || earlier.Distro != later.Distro ||
		!model.ReleaseMatches(earlier.Release, later.Release) {
		return false
	}
	if len(earlier.Binaries) == 0 {
		return true
	}
	for _, b := range later.Binaries {
		if !slices.Contains(earlier.Binaries, b) {
			return false
		}
	}
	return len(later.Binaries) > 0
}

// canBeNotAffected reports whether any row can yield not_affected: a row
// with status fixed or not_affected, or an unfixed row with an introduced
// bound. A detection whose rows are all "unfixed from the beginning" has no
// facts that make it not_affected, so it cannot carry such a test.
func canBeNotAffected(det *model.Detection) bool {
	for _, row := range det.Applicability.Rows {
		if row.Status != model.StatusUnfixed || row.Introduced != "" {
			return true
		}
	}
	return false
}

// runtimeOnly reports whether an expression reads at least one fact and
// every fact it reads is runtime state.
func runtimeOnly(refs []factRef) bool {
	if len(refs) == 0 {
		return false
	}
	for _, r := range refs {
		if !r.runtimeOnly() {
			return false
		}
	}
	return true
}

// describeRequest renders a request ID the way an expression writes the
// fact: unit["x.service"], listeners.
func describeRequest(id string) string {
	fact, param, keyed := strings.Cut(id, ":")
	if !keyed {
		return fact
	}
	return fmt.Sprintf("%s[%q]", fact, param)
}

// requestJSON renders a request ID as the requires entry that satisfies it.
func requestJSON(id string) string {
	fact, param, _ := strings.Cut(id, ":")
	switch fact {
	case model.FactUnit, model.FactProc, model.FactProduct, model.FactKmod:
		return fmt.Sprintf(`{"fact":%q,"name":%q}`, fact, param)
	case model.FactInstances:
		return fmt.Sprintf(`{"fact":%q,"name":%q}, with "keys" for the settings it reads`, fact, param)
	case model.FactIni, model.FactDirectives, model.FactXMLConf, model.FactJSONConf, model.FactYAMLConf:
		return fmt.Sprintf(`{"fact":%q,"path":%q,"format":one of %v,"keys":[...]}`, fact, param, model.FormatsOf(fact))
	case model.FactHTTPD, model.FactPHP:
		return fmt.Sprintf(`{"fact":%q,"keys":[...]}`, fact)
	case model.FactKV:
		return fmt.Sprintf(`{"fact":"kv","path":%q,"format":"space" or "equals"}`, param)
	case model.FactFile:
		return fmt.Sprintf(`{"fact":"file","path":%q}`, param)
	case model.FactSysctl:
		return fmt.Sprintf(`{"fact":"sysctl","key":%q}`, param)
	}
	return fmt.Sprintf(`{"fact":%q}`, fact)
}

// kvUnfitFiles are the configuration files that kv must not be used for, with
// the fact that reads them. kv keeps one value per key and knows a section
// only as a part of a longer key, so it loses the first of two LoadModule
// lines and every value on a continuation line.
var kvUnfitFiles = []struct {
	path *regexp.Regexp
	why  string
}{
	{regexp.MustCompile(`/(smb|smb4)[^/]*\.conf$|^/etc/samba/`), "it has sections and includes, use the ini fact with format samba"},
	{regexp.MustCompile(`/my[^/]*\.cnf$|\.cnf$|^/etc/(mysql|my\.cnf\.d)/`), "it has sections and includes, and no fact reads this file yet"},
	{regexp.MustCompile(`/grafana[^/]*\.ini$`), "it has sections, use the ini fact with format grafana"},
	{regexp.MustCompile(`/airflow\.cfg$`), "it has sections, use the ini fact with format airflow"},
	{regexp.MustCompile(`/php[^/]*\.ini(-[a-z]+)?$|^(/usr/local)?/etc/php[^/]*/|/php-fpm\.conf$`), "other files add to it, use the php fact"},
	{regexp.MustCompile(`/(redis|valkey|sentinel)[^/]*\.conf$`), "keys repeat and it can include files, use the directives fact with format redis"},
	{regexp.MustCompile(`/postfix/(main|master)\.cf$`), "values continue on the next line, use the directives fact with format postfix for main.cf"},
	{regexp.MustCompile(`/squid[^/]*\.conf$|/squid/`), "keys repeat and it can include files, use the directives fact with format squid"},
	{regexp.MustCompile(`/proftpd[^/]*\.conf$|/proftpd/`), "it has blocks and repeated keys, and no fact reads this file yet"},
	{regexp.MustCompile(`^/etc/(apache2|httpd)/`), "it has blocks and repeated directives, use the httpd fact"},
	{regexp.MustCompile(`/nginx/`), "it has blocks and repeated directives, use the nginx fact"},
	{regexp.MustCompile(`^/etc/ssh/sshd_config`), "the first value wins and it has blocks, use the sshd fact"},
	{regexp.MustCompile(`/mongod[^/]*\.conf$`), "it is a YAML file, use the yamlconf fact"},
	{regexp.MustCompile(`/daemon\.json$`), "it is a JSON file, use the jsonconf fact"},
	{regexp.MustCompile(`\.xml$`), "it is an XML file, use the xmlconf fact"},
	{regexp.MustCompile(`\.(json|ya?ml|toml)$`), "it is not a file of lines with keys"},
	{regexp.MustCompile(`/(dnsmasq|haproxy|chrony|ntp|rsyslog|syslog-ng|named|sudo|memcached|stunnel|openvpn|krb5|slapd|exim4?|zabbix_[a-z]+)[^/]*\.(conf|cfg)[^/]*$|/(dnsmasq|haproxy|chrony|rsyslog|openvpn|named|sudoers|stunnel|exim4)(\.conf)?(\.d)?/|^/etc/sudoers$|/exim4?\.conf`),
		"keys repeat in it, and no fact reads this file yet"},
	{regexp.MustCompile(`\.(service|socket|timer|mount|path|slice|target)(\.d/.*)?$`), "keys repeat in a unit file and other files add to it, use the unit fact"},
}

// kvUnfit says why kv cannot read a file, or returns "".
func kvUnfit(path string) string {
	for _, f := range kvUnfitFiles {
		if f.path.MatchString(path) {
			return f.why
		}
	}
	return ""
}
