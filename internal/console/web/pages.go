package web

import (
	"encoding/base64"
	"mime"
	"net/http"
	"reflect"
	"strconv"
	"strings"
)

// pageTypes has every page: the name of its file in templates/pages and the
// type of its data. Render refuses data of another type, so a template can
// rely on it. testdata/pages has an example of the data of every page.
var pageTypes = map[string]reflect.Type{
	"error": reflect.TypeFor[ErrorPage](),

	"setup":                  reflect.TypeFor[SetupPage](),
	"login":                  reflect.TypeFor[LoginPage](),
	"login-code":             reflect.TypeFor[LoginCodePage](),
	"reauth":                 reflect.TypeFor[ReauthPage](),
	"account":                reflect.TypeFor[AccountPage](),
	"account-code":           reflect.TypeFor[AccountCodePage](),
	"account-recovery":       reflect.TypeFor[RecoveryCodesPage](),
	"overview":               reflect.TypeFor[OverviewPage](),
	"search":                 reflect.TypeFor[SearchPage](),
	"fixes":                  reflect.TypeFor[FixesPage](),
	"fix":                    reflect.TypeFor[FixPage](),
	"findings":               reflect.TypeFor[FindingsPage](),
	"findings-confirm":       reflect.TypeFor[FindingsConfirmPage](),
	"closed":                 reflect.TypeFor[ClosedPage](),
	"finding":                reflect.TypeFor[FindingPage](),
	"filter-save":            reflect.TypeFor[FilterSavePage](),
	"exceptions":             reflect.TypeFor[ExceptionsPage](),
	"exception":              reflect.TypeFor[ExceptionPage](),
	"exception-new":          reflect.TypeFor[ExceptionNewPage](),
	"machines":               reflect.TypeFor[MachinesPage](),
	"machines-confirm":       reflect.TypeFor[MachinesConfirmPage](),
	"machines-import":        reflect.TypeFor[ImportPage](),
	"machine":                reflect.TypeFor[MachinePage](),
	"machine-access":         reflect.TypeFor[MachineAccessPage](),
	"machine-scans":          reflect.TypeFor[MachineScansPage](),
	"machine-settings":       reflect.TypeFor[MachineSettingsPage](),
	"machine-new":            reflect.TypeFor[MachineNewPage](),
	"machine-setup":          reflect.TypeFor[MachineSetupPage](),
	"access":                 reflect.TypeFor[AccessPage](),
	"host-keys":              reflect.TypeFor[HostKeysPage](),
	"host-keys-confirm":      reflect.TypeFor[HostKeysConfirmPage](),
	"host-key":               reflect.TypeFor[HostKeyPage](),
	"credentials":            reflect.TypeFor[CredentialsPage](),
	"credential":             reflect.TypeFor[CredentialPage](),
	"credential-new":         reflect.TypeFor[CredentialNewPage](),
	"scans":                  reflect.TypeFor[ScansPage](),
	"scan-new":               reflect.TypeFor[ScanNewPage](),
	"scan":                   reflect.TypeFor[ScanPage](),
	"schedules":              reflect.TypeFor[SchedulesPage](),
	"schedule":               reflect.TypeFor[SchedulePage](),
	"discovery":              reflect.TypeFor[DiscoveryPage](),
	"discovery-run":          reflect.TypeFor[DiscoveryRunPage](),
	"reports":                reflect.TypeFor[ReportsPage](),
	"report-new":             reflect.TypeFor[ReportNewPage](),
	"report":                 reflect.TypeFor[ReportPage](),
	"report-builder":         reflect.TypeFor[ReportBuilderPage](),
	"report-basket":          reflect.TypeFor[ReportBasketPage](),
	"report-templates":       reflect.TypeFor[ReportTemplatesPage](),
	"report-template":        reflect.TypeFor[ReportTemplatePage](),
	"report-brands":          reflect.TypeFor[BrandsPage](),
	"report-brand":           reflect.TypeFor[BrandPage](),
	"report-plans":           reflect.TypeFor[ReportPlansPage](),
	"report-plan":            reflect.TypeFor[ReportPlanPage](),
	"detections":             reflect.TypeFor[DetectionsPage](),
	"detection":              reflect.TypeFor[DetectionPage](),
	"review":                 reflect.TypeFor[ReviewPage](),
	"review-item":            reflect.TypeFor[ReviewItemPage](),
	"settings-users":         reflect.TypeFor[UsersPage](),
	"settings-user":          reflect.TypeFor[UserPage](),
	"settings-user-new":      reflect.TypeFor[UserNewPage](),
	"settings-password":      reflect.TypeFor[OneTimePasswordPage](),
	"settings-tokens":        reflect.TypeFor[TokensPage](),
	"settings-token":         reflect.TypeFor[TokenMadePage](),
	"settings-content":       reflect.TypeFor[ContentPage](),
	"settings-due-dates":     reflect.TypeFor[DueDatesPage](),
	"settings-reports":       reflect.TypeFor[ReportSettingsPage](),
	"settings-notifications": reflect.TypeFor[NotificationsPage](),
	"settings-destination":   reflect.TypeFor[DestinationPage](),
	"settings-audit":         reflect.TypeFor[AuditPage](),
}

// PageDataType is the media type with which a client asks for the data of a
// page and not for its HTML.
//
// It is for tests and for people who build pages. It passes the same checks
// and shows what the page shows to the same user. It is no API: a page can
// change with every version. The API is under /api/v1.
const PageDataType = "application/vnd.provaset.page+json"

// PageData is the answer to PageDataType.
type PageData struct {
	Page   string `json:"page"`
	Title  string `json:"title"`
	Notice string `json:"notice,omitempty"`
	Data   any    `json:"data"`
}

func wantsData(r *Request) bool {
	kind, _, _ := mime.ParseMediaType(r.Header.Get("Accept"))
	return kind == PageDataType
}

// noticeCookie carries what a form did to the page that follows it. The
// value is one of the codes of notices with a number, never a text, so that
// nobody can put words into the console.
const noticeCookie = "__Host-notice"

// notices are the sentences for codes. The first is for one, the second for
// all other numbers, where %d stands for the number.
var notices = map[string][2]string{
	"signed_out":          {"You are signed out.", ""},
	"password_changed":    {"The password is changed. Every other session has ended.", ""},
	"codes_off":           {"One-time codes are switched off.", ""},
	"session_ended":       {"The session has ended.", ""},
	"findings_changed":    {"1 finding is changed.", "%d findings are changed."},
	"scan_queued":         {"The machine is waiting to be checked.", "%d machines are waiting to be checked."},
	"scan_cancelled":      {"The scan is cancelled. No finding has changed because of it.", ""},
	"exception_made":      {"The exception holds for 1 finding.", "The exception holds for %d findings."},
	"exceptions_extended": {"The exception is extended.", "%d exceptions are extended."},
	"exceptions_ended":    {"The exception has ended.", "%d exceptions have ended."},
	"filter_saved":        {"The filter is saved.", ""},
	"filter_deleted":      {"The filter is deleted.", ""},
	"machine_saved":       {"The machine is saved.", ""},
	"machines_changed":    {"1 machine is changed.", "%d machines are changed."},
	"machines_removed":    {"1 machine is removed.", "%d machines are removed."},
	"machines_imported":   {"1 machine is added. Its host key is being fetched.", "%d machines are added. Their host keys are being fetched."},
	"access_acknowledged": {"What is not read any more is accepted for 1 machine.", "What is not read any more is accepted for %d machines."},
	"host_key_fetched":    {"The host key is fetched.", ""},
	"host_keys_approved":  {"1 host key is approved.", "%d host keys are approved."},
	"host_keys_compared":  {"1 host key is compared.", "%d host keys are compared."},
	"host_key_rejected":   {"The host key is refused.", ""},
	"credential_made":     {"The key is stored. Copy its public half to the machines.", ""},
	"credential_deleted":  {"The key is deleted.", ""},
	"schedule_saved":      {"The schedule is saved.", ""},
	"schedule_deleted":    {"The schedule is deleted.", ""},
	"discovery_cancelled": {"The search is stopped.", ""},
	"report_queued":       {"The report is being made.", "%d reports are being made."},
	"report_kept":         {"The report is kept until somebody deletes it.", "%d reports are kept until somebody deletes them."},
	"report_released":     {"The report is deleted when its time is over.", "%d reports are deleted when their time is over."},
	"report_deleted":      {"The report is deleted.", "%d reports are deleted."},
	"template_saved":      {"The template is saved.", ""},
	"template_deleted":    {"The template is deleted.", ""},
	"template_copied":     {"The template is copied.", ""},
	"basket_added":        {"1 entry is new in the report basket.", "%d entries are new in the report basket."},
	"basket_removed":      {"1 entry is out of the report basket.", "%d entries are out of the report basket."},
	"brand_saved":         {"The brand is saved.", ""},
	"brand_deleted":       {"The brand is deleted.", ""},
	"plan_saved":          {"The plan is saved.", ""},
	"plan_deleted":        {"The plan is deleted.", ""},
	"review_recorded":     {"The decision is stored.", ""},
	"user_saved":          {"The user is saved.", ""},
	"user_deleted":        {"The user is deleted.", ""},
	"user_codes_off":      {"The one-time codes of the user are switched off.", ""},
	"user_sessions_ended": {"The sessions of the user have ended.", ""},
	"token_revoked":       {"The token is revoked.", ""},
	"content_pulled":      {"The content is up to date.", ""},
	"due_dates_saved":     {"The due dates are set. The date of 1 finding has changed.", "The due dates are set. The dates of %d findings have changed."},
	"settings_saved":      {"The settings are saved.", ""},
	"destination_saved":   {"The destination is saved.", ""},
	"destination_deleted": {"The destination is deleted.", ""},
	"destination_tested":  {"A test message is on its way. The list shows whether it arrived.", ""},
	"delivery_sent_again": {"The message is on its way again.", ""},
}

// done ends a form that worked: the browser goes to another page, which says
// once what happened. n is the number in the sentence.
func done(w http.ResponseWriter, r *Request, path, notice string, n int) error {
	setNotice(w, notice, n)
	SeeOther(w, r, path)
	return nil
}

func setNotice(w http.ResponseWriter, notice string, n int) {
	http.SetCookie(w, &http.Cookie{
		Name: noticeCookie, Value: base64.RawURLEncoding.EncodeToString([]byte(notice + " " + strconv.Itoa(n))), Path: "/", MaxAge: 60,
		Secure: true, HttpOnly: true, SameSite: http.SameSiteStrictMode,
	})
}

// takeNotice returns the sentence of the cookie and removes it.
func takeNotice(w http.ResponseWriter, r *Request) string {
	c, err := r.Cookie(noticeCookie)
	if err != nil {
		return ""
	}
	http.SetCookie(w, &http.Cookie{Name: noticeCookie, Path: "/", MaxAge: -1, Secure: true, HttpOnly: true, SameSite: http.SameSiteStrictMode})
	data, _ := base64.RawURLEncoding.DecodeString(c.Value)
	code, number, _ := strings.Cut(string(data), " ")
	n, err := strconv.Atoi(number)
	text, ok := notices[code]
	if err != nil || !ok || n < 0 {
		return ""
	}
	if n == 1 || text[1] == "" {
		return text[0]
	}
	return strings.Replace(text[1], "%d", strconv.Itoa(n), 1)
}

// back is the page that a form names to return to, or another one when it
// names none.
func back(next, otherwise string) string {
	if to := SafeNext(next); next != "" && to != "/" {
		return to
	}
	return otherwise
}
