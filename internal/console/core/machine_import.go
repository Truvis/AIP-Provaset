package core

import (
	"bytes"
	"context"
	"encoding/csv"
	"errors"
	"fmt"
	"io"
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"
	"unicode/utf8"
)

// The columns of an import (decision U7). The order does not matter. Tags are
// separated by a semicolon, or by a comma inside of quotation marks.
const (
	columnName       = "name"
	columnAddress    = "address"
	columnPort       = "port"
	columnUser       = "user"
	columnCredential = "credential"
	columnTags       = "tags"
	columnOwner      = "owner"
	columnImportance = "importance"
	columnInternet   = "internet"
	columnSystem     = "system" // linux or windows, empty is linux
)

// ImportColumns returns the columns in the order of the template.
func ImportColumns() []string {
	return []string{columnName, columnAddress, columnPort, columnUser, columnCredential, columnTags, columnOwner, columnImportance, columnInternet, columnSystem}
}

const (
	// maxImportBytes is the limit of CONSOLE.md section 5.
	maxImportBytes = 5 << 20
	// importLookups and importLookupTime bound the names that a preview looks
	// up. A name that is not answered in time is checked at the connection.
	importLookups    = 32
	importLookupTime = 5 * time.Second
)

// otherNames are what people call the columns in their own lists. The first one that a list has
// counts: with "Host" and "IP" the IP is the address, and with "Host" alone the host is.
var otherNames = []struct {
	column string
	names  []string
}{
	{columnAddress, []string{columnAddress, "ip", "ip address", "ip-address", "ip_address", "ipv4", "fqdn", "host", "hostname", "host name", "server", "dns name"}},
	{columnName, []string{columnName, "machine", "computer", "device", "host", "hostname", "host name", "server"}},
	{columnOwner, []string{columnOwner, "team", "responsible"}}, {columnTags, []string{columnTags, "tag"}}, {columnUser, []string{columnUser, "account", "username"}}, {columnCredential, []string{columnCredential, "key"}},
	{columnPort, []string{columnPort}}, {columnImportance, []string{columnImportance}}, {columnInternet, []string{columnInternet}}, {columnSystem, []string{columnSystem}},
}

// plainColumns are the columns of a list whose first line names none.
var plainColumns = []string{columnName, columnAddress, columnOwner, columnTags}

// columnsOf finds the columns in the first line of a list. named is false for a line that is
// a machine already: no cell of it is the name of a column, or one is an address.
func columnsOf(head []string) (at map[string]int, ignored []string, named bool, err error) {
	at = map[string]int{}
	cells := make([]string, len(head))
	for i, c := range head {
		cells[i] = strings.ToLower(strings.TrimSpace(c))
		if _, err := netip.ParseAddr(cells[i]); err == nil {
			return plainOrder(head), nil, false, nil
		}
	}
	taken := map[int]bool{}
	for _, x := range otherNames {
		for _, name := range x.names {
			i := slices.Index(cells, name)
			if i < 0 || taken[i] {
				continue
			}
			if name == x.column && slices.Contains(cells[i+1:], name) {
				return nil, nil, true, Invalidf("csv", "The column %s is in the first line twice.", name)
			}
			at[x.column], taken[i], named = i, true, true
			break
		}
	}
	if !named {
		return plainOrder(head), nil, false, nil
	}
	for i, c := range cells {
		if !taken[i] && c != "" {
			ignored = append(ignored, Visible(c, 40))
		}
	}
	return at, ignored, true, nil
}

// plainOrder is the order of a list without names: name, address, owner, tags. One value alone
// is the address, and a list that begins with an IP address has it in front of the name.
func plainOrder(first []string) map[string]int {
	at := map[string]int{}
	for i, c := range plainColumns {
		at[c] = i
	}
	if len(first) == 1 {
		return map[string]int{columnAddress: 0}
	}
	_, one := netip.ParseAddr(strings.TrimSpace(first[0]))
	_, two := netip.ParseAddr(strings.TrimSpace(first[1]))
	if one == nil && two != nil {
		at[columnAddress], at[columnName] = 0, 1
	}
	return at
}

// separatorOf is what stands between the columns: a tab in what comes out of a spreadsheet, a
// semicolon where the comma is part of a number, and else a comma.
func separatorOf(first string) rune {
	switch {
	case strings.Contains(first, "\t"):
		return '\t'
	case strings.Contains(first, ";") && !strings.Contains(first, ","):
		return ';'
	}
	return ','
}

// ReadImport reads a list of machines: a file, or lines that somebody pasted. Problems of the
// list as a whole are errors, those of one line belong to the line. The number of a line is that
// of the list as it came.
func ReadImport(in io.Reader) (lines []ImportLine, ignored []string, err error) {
	bad := func(format string, args ...any) ([]ImportLine, []string, error) {
		return nil, nil, Invalidf("csv", format, args...)
	}
	data, err := io.ReadAll(io.LimitReader(in, maxImportBytes+1))
	if err != nil {
		return nil, nil, err
	}
	data = bytes.TrimPrefix(data, []byte("\xef\xbb\xbf"))
	switch {
	case len(data) > maxImportBytes:
		return nil, nil, &Error{Code: CodeTooLarge, Field: "csv", Message: fmt.Sprintf("The file is larger than %d MB.", maxImportBytes>>20)}
	case len(bytes.TrimSpace(data)) == 0:
		return bad("The list is empty.")
	case !utf8.Valid(data) || bytes.IndexByte(data, 0) >= 0:
		return bad("The file is not written in UTF-8. Save it again as \"CSV UTF-8\".")
	}
	first, _, _ := strings.Cut(strings.TrimSpace(string(data)), "\n")
	r := csv.NewReader(bytes.NewReader(data))
	r.Comma = separatorOf(first)
	r.FieldsPerRecord = -1 // a line with another number of columns is the problem of that line
	r.TrimLeadingSpace = r.Comma != '\t'
	var head []string
	var at map[string]int
	named := false
	for {
		record, err := r.Read()
		if errors.Is(err, io.EOF) {
			break
		}
		var syntax *csv.ParseError
		if errors.As(err, &syntax) {
			return bad("Line %d cannot be read. A quotation mark is missing or stands in the wrong place. Nothing after it can be trusted, so correct the list and try again.", syntax.StartLine)
		}
		if err != nil {
			return nil, nil, err
		}
		if head == nil {
			head = record
			if at, ignored, named, err = columnsOf(record); err != nil {
				return nil, nil, err
			}
			if _, ok := at[columnAddress]; !ok {
				return bad("No column has the address. The first line is %s. Call the column with the addresses address.", Visible(strings.TrimSpace(first), 100))
			}
			if named {
				continue
			}
		}
		if len(lines) == MaxImportMachines {
			return bad("The list has more than %d machines. Split it.", MaxImportMachines)
		}
		number, _ := r.FieldPos(0)
		line := ImportLine{Line: number, Input: NewMachine{Kind: AccessSSH}}
		get := func(column string) string {
			i, ok := at[column]
			if !named && len(record) == 1 { // one value alone is the address
				i, ok = 0, column == columnAddress
			}
			if ok && i < len(record) {
				return strings.TrimSpace(record[i])
			}
			return ""
		}
		in := &line.Input
		in.Name, in.Address, in.User, in.Owner = get(columnName), get(columnAddress), get(columnUser), get(columnOwner)
		in.Importance, in.Internet = Importance(strings.ToLower(get(columnImportance))), Reach(strings.ToLower(get(columnInternet)))
		tags := []string{get(columnTags)}
		if n := len(plainColumns); !named && len(record) > n { // "shop-03,10.20.0.73,Web,shop,internet"
			tags = append(tags, record[n:]...)
		} else if named && len(record) > len(head) {
			line.Problems = append(line.Problems, FieldError{Message: fmt.Sprintf("The line has %d columns and the first line %d. Put a value with a comma into quotation marks.", len(record), len(head))})
		}
		in.Tags = []string{}
		for _, cell := range tags {
			in.Tags = append(in.Tags, strings.FieldsFunc(cell, func(r rune) bool { return r == ';' || r == ',' })...)
		}
		in.System = MachineSystem(strings.ToLower(get(columnSystem)))
		line.CredentialName = get(columnCredential)
		if port := get(columnPort); port != "" {
			if in.Port, err = strconv.Atoi(port); err != nil || in.Port < 1 || in.Port > 65535 {
				in.Port = 0
				line.Problems = append(line.Problems, FieldError{columnPort, "The port is a number from 1 to 65535."})
			}
		}
		lines = append(lines, line)
	}
	if len(lines) == 0 {
		return bad("The list names the columns and no machine.")
	}
	return lines, ignored, nil
}

// importer checks the lines of a file against the console and against each
// other.
type importer struct {
	s        *MachineService
	p        Principal
	opts     ImportOptions
	now      time.Time
	lines    []ImportLine
	ignored  []string
	machines []Machine // for each line, valid when it has no problem
	refused  map[string]string
}

func (s *MachineService) newImporter(ctx context.Context, p Principal, in io.Reader, opts ImportOptions) (*importer, error) {
	lines, ignored, err := ReadImport(in)
	if err != nil {
		return nil, err
	}
	if opts.Tag != "" {
		tags, err := cleanTags([]string{opts.Tag})
		if err != nil {
			return nil, Invalidf("tag", "%s", AsError(err).Message)
		}
		opts.Tag = strings.Join(tags, "")
	}
	im := s.importLines(ctx, p, lines, opts)
	im.ignored = ignored
	return im, nil
}

// importLines checks each line by itself.
func (s *MachineService) importLines(ctx context.Context, p Principal, lines []ImportLine, opts ImportOptions) *importer {
	im := &importer{s: s, p: p, opts: opts, now: s.now(), lines: lines, machines: make([]Machine, len(lines))}
	hosts := map[string]bool{}
	for i := range im.lines {
		line := &im.lines[i]
		if opts.Tag != "" {
			line.Input.Tags = append(line.Input.Tags, opts.Tag)
		}
		d, err := s.prepare(p, line.Input, im.now)
		if err != nil {
			line.Problems = append(line.Problems, AsError(err).FieldErrors()...)
		}
		line.Input, line.Target, im.machines[i] = d.in, d.machine.Target, d.machine
		if host := targetHost(line.Target); host != "" {
			hosts[host] = true
		}
	}
	im.lookUp(ctx, hosts)
	return im
}

// lookUp asks for every address whether the console may connect to it.
func (im *importer) lookUp(ctx context.Context, hosts map[string]bool) {
	im.refused = map[string]string{}
	if im.s.Network == nil {
		return
	}
	ctx, cancel := context.WithTimeout(ctx, importLookupTime)
	defer cancel()
	var mu sync.Mutex
	var wg sync.WaitGroup
	slots := make(chan struct{}, importLookups)
	for host := range hosts {
		slots <- struct{}{}
		wg.Go(func() {
			defer func() { <-slots }()
			if _, err := im.s.Network.Addresses(ctx, host); errors.Is(err, ErrForbidden) {
				mu.Lock()
				im.refused[host] = AsError(err).Message
				mu.Unlock()
			}
		})
	}
	wg.Wait()
}

// check compares the lines with what is stored. It runs in the transaction of
// the import too, so nothing can change between the check and the change.
func (im *importer) check(ctx context.Context, r Reader) (ImportPreview, error) {
	keys, byName, err := keyNames(ctx, r)
	if err != nil {
		return ImportPreview{}, err
	}
	filled := ""
	if im.opts.CredentialID != "" {
		if filled = keys[im.opts.CredentialID]; filled == "" {
			return ImportPreview{}, Invalidf("credential_id", "The key for lines without one does not exist, or no longer.")
		}
	}
	machines, err := r.SelectedMachines(ctx, MachineSelection{Filter: &MachineFilter{Kind: AccessSSH}})
	if err != nil {
		return ImportPreview{}, err
	}
	there := make(map[string]string, len(machines)) // place to name
	for _, m := range machines {
		there[place(m.Target)] = m.Name
	}
	out := ImportPreview{Lines: slices.Clone(im.lines), Ignored: im.ignored}
	first := map[string]int{} // place to line
	for i := range out.Lines {
		line := &out.Lines[i]
		line.Problems = slices.Clone(line.Problems)
		problem := func(field, format string, args ...any) {
			line.Problems = append(line.Problems, FieldError{field, fmt.Sprintf(format, args...)})
		}
		switch id, ok := byName[strings.ToLower(line.CredentialName)]; {
		case line.CredentialName == "":
			line.CredentialName, line.Input.CredentialID = filled, im.opts.CredentialID
		case !ok:
			problem(columnCredential, "There is no stored key named %s.", Visible(line.CredentialName, MaxMachineName))
		default:
			line.CredentialName, line.Input.CredentialID = keys[id], id
		}
		im.machines[i].CredentialID = line.Input.CredentialID
		if line.Target != "" {
			if why := im.refused[targetHost(line.Target)]; why != "" {
				problem(columnAddress, "%s", why)
			}
			at := place(line.Target)
			if name, ok := there[at]; ok {
				problem(columnAddress, "%s", alreadyThere(AccessSSH, name).Message)
			}
			if n, ok := first[at]; ok {
				problem(columnAddress, "Line %d has the same address.", n)
			} else if len(line.Problems) == 0 { // a line that is left out takes the address from nobody
				first[at] = line.Line
			}
		}
		if len(line.Problems) == 0 {
			out.Good++
		} else {
			out.Bad++
		}
	}
	return out, nil
}

// keyNames returns the names of the stored keys by id, and the ids by name in
// lower case.
func keyNames(ctx context.Context, r Reader) (names, ids map[string]string, err error) {
	names, ids = map[string]string{}, map[string]string{}
	for page := (Page{Limit: MaxPageSize}); ; {
		list, err := r.Credentials(ctx, page)
		if err != nil {
			return nil, nil, err
		}
		for _, c := range list.Items {
			names[c.ID], ids[strings.ToLower(c.Name)] = c.Name, c.ID
		}
		if page.Cursor = list.Next; list.Next == "" {
			return names, ids, nil
		}
	}
}

func (s *MachineService) PreviewImport(ctx context.Context, p Principal, csv io.Reader, opts ImportOptions) (ImportPreview, error) {
	if err := p.Require(RoleOperator); err != nil {
		return ImportPreview{}, err
	}
	im, err := s.newImporter(ctx, p, csv, opts)
	if err != nil {
		return ImportPreview{}, err
	}
	var out ImportPreview
	err = s.Store.View(ctx, func(r Reader) (err error) { out, err = im.check(ctx, r); return err })
	return out, err
}

func (s *MachineService) Import(ctx context.Context, p Principal, csv io.Reader, opts ImportOptions) (int, error) {
	if err := p.Require(RoleOperator); err != nil {
		return 0, err
	}
	im, err := s.newImporter(ctx, p, csv, opts)
	if err != nil {
		return 0, err
	}
	stored := 0
	err = s.Store.Update(ctx, func(tx Tx) error {
		preview, err := im.check(ctx, tx)
		if err != nil {
			return err
		}
		switch {
		case opts.Expect > 0 && opts.Expect != preview.Good:
			return Conflictf("Something has changed since you saw the list: %s ready now, and you have seen %d. Look at it again. Nothing was stored.", Plural(preview.Good, "line is", "lines are"), opts.Expect)
		case preview.Bad > 0 && !opts.SkipBad:
			return Invalidf("csv", "%s. Correct the file, or leave these lines out. Nothing was stored.", Plural(preview.Bad, "line has a problem", "lines have a problem"))
		case preview.Good == 0:
			return Invalidf("csv", "No line can be stored. Every one has a problem.")
		}
		if err := im.insert(ctx, tx, preview, "import_line"); err != nil {
			return err
		}
		stored = preview.Good
		e := p.Entry(im.now, ActionMachineImport, Object{})
		e.Details = map[string]string{"machines": strconv.Itoa(preview.Good), "left_out": strconv.Itoa(preview.Bad)}
		return tx.AddAudit(ctx, e)
	})
	if err != nil {
		return 0, err
	}
	if s.Imported != nil {
		s.Imported()
	}
	return stored, nil
}

// insert stores the lines without a problem.
func (im *importer) insert(ctx context.Context, tx Tx, preview ImportPreview, number string) error {
	for i, line := range preview.Lines {
		if len(line.Problems) > 0 {
			continue
		}
		m := im.machines[i]
		if err := mayChangeTags(ctx, tx, im.p, im.now, nil, m.Tags); err != nil {
			return err
		}
		if err := tx.InsertMachine(ctx, m); err != nil {
			return err
		}
		e := im.p.Entry(im.now, ActionMachineCreate, machineObject(m))
		e.Details = map[string]string{"target": m.Target}
		if err := keepHostKey(ctx, tx, m, e.Details); err != nil {
			return err
		}
		if number != "" {
			e.Details[number] = strconv.Itoa(line.Line)
		}
		if err := tx.AddAudit(ctx, e); err != nil {
			return err
		}
	}
	return nil
}

// CreateMany adds machines that are reached over SSH, all of them or none. It
// follows the rules of an import: the host keys are fetched in the background.
func (s *MachineService) CreateMany(ctx context.Context, p Principal, in []NewMachine) (int, error) {
	if err := p.Require(RoleOperator); err != nil {
		return 0, err
	}
	switch {
	case len(in) == 0:
		return 0, Invalidf("machines", "Nothing is selected.")
	case len(in) > MaxSelection:
		return 0, Invalidf("machines", "At most %d machines can be added in one call. Import a file for more.", MaxSelection)
	}
	lines := make([]ImportLine, len(in))
	for i, m := range in {
		if m.Kind != AccessSSH {
			return 0, Invalidf("machines", "Only machines that are reached over SSH can be added together.")
		}
		lines[i] = ImportLine{Line: i + 1, Input: m}
	}
	im := s.importLines(ctx, p, lines, ImportOptions{})
	err := s.Store.Update(ctx, func(tx Tx) error {
		keys, _, err := keyNames(ctx, tx)
		if err != nil {
			return err
		}
		for i := range im.lines {
			// check finds a key by its name, as in a file.
			if id := in[i].CredentialID; id != "" {
				if im.lines[i].CredentialName = keys[id]; keys[id] == "" {
					return Invalidf("credential_id", "The chosen key does not exist, or no longer.")
				}
			}
		}
		preview, err := im.check(ctx, tx)
		if err != nil {
			return err
		}
		var problems Problems
		for i, line := range preview.Lines {
			for _, f := range line.Problems {
				problems.Addf("", "%s: %s", Visible(in[i].Address, 100), f.Message)
			}
		}
		if err := problems.Err(); err != nil {
			return err
		}
		return im.insert(ctx, tx, preview, "")
	})
	if err != nil {
		return 0, err
	}
	if s.Imported != nil {
		s.Imported()
	}
	return len(in), nil
}
