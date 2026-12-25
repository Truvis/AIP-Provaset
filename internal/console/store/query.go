package store

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"slices"
	"strconv"
	"strings"
	"unicode/utf8"

	"provaset/internal/console/core"
)

// scanner is a row to read from.
type scanner interface{ Scan(dest ...any) error }

// conds collects the parts of a WHERE clause. Values only ever go in as
// arguments.
type conds struct {
	parts []string
	args  []any
}

// join adds the conditions of another list.
func (c *conds) join(other conds) {
	c.parts = append(c.parts, other.parts...)
	c.args = append(c.args, other.args...)
}

func (c *conds) add(sql string, args ...any) {
	c.parts = append(c.parts, sql)
	c.args = append(c.args, args...)
}

// in adds "col IN (?, ?)". An empty list adds nothing.
func in[T ~string](c *conds, col string, values []T) {
	if len(values) == 0 {
		return
	}
	args := make([]any, len(values))
	for i, v := range values {
		args[i] = string(v)
	}
	c.add(col+" IN ("+marks(len(values))+")", args...)
}

func (c *conds) where() string {
	if len(c.parts) == 0 {
		return ""
	}
	return " WHERE " + strings.Join(c.parts, " AND ")
}

func marks(n int) string { return strings.TrimSuffix(strings.Repeat("?, ", n), ", ") }

// contains is the argument for LIKE ? ESCAPE '\' that finds s anywhere.
func contains(s string) string {
	return "%" + strings.NewReplacer(`\`, `\\`, `%`, `\%`, `_`, `\_`).Replace(s) + "%"
}

// startsWith is the argument for LIKE ? ESCAPE '\' that finds s at the start.
func startsWith(s string) string { return contains(s)[1:] }

// paged describes a list that is read page by page. A page ends at the sort
// key of its last row, and the next one starts behind it (keyset paging), so
// the cost of a page does not grow with its number and rows that come or go
// meanwhile are neither repeated nor hidden.
type paged[T any] struct {
	// columns and from are the query without its conditions.
	columns, from string
	// fromArgs are the values that from needs.
	fromArgs []any
	where    conds
	group    string // GROUP BY, optional. keys are then compared in HAVING
	// name identifies the order. A cursor of another order is refused.
	name string
	// keys are the sort expressions. Together they are unique. All go in one
	// direction.
	keys []string
	desc bool
	scan func(scanner) (T, error)
}

type cursor struct {
	Order string `json:"o"`
	Keys  []any  `json:"k"`
}

func encodeCursor(c cursor) string {
	data, _ := json.Marshal(c)
	return base64.RawURLEncoding.EncodeToString(data)
}

// decodeCursor checks everything about a cursor, because it comes from a URL.
func decodeCursor(s, order string, keys int) ([]any, error) {
	bad := core.Invalidf("cursor", "The position in the list is not valid. Open the list again.")
	if len(s) > 4096 {
		return nil, bad
	}
	data, err := base64.RawURLEncoding.DecodeString(s)
	if err != nil {
		return nil, bad
	}
	dec := json.NewDecoder(strings.NewReader(string(data)))
	dec.UseNumber()
	var c cursor
	if dec.Decode(&c) != nil || c.Order != order || len(c.Keys) != keys {
		return nil, bad
	}
	for i, k := range c.Keys {
		switch v := k.(type) {
		case string:
		case json.Number:
			n, err := v.Int64()
			if err != nil {
				return nil, bad
			}
			c.Keys[i] = n
		default:
			return nil, bad
		}
	}
	return c.Keys, nil
}

// keyed reads the sort keys next to the columns of a row.
type keyed struct {
	rows *sql.Rows
	keys []any
}

func (k *keyed) Scan(dest ...any) error {
	for i := range k.keys {
		dest = append(dest, &k.keys[i])
	}
	return k.rows.Scan(dest...)
}

func (p paged[T]) page(ctx context.Context, t *tx, page core.Page) (core.List[T], error) {
	out := core.List[T]{Items: []T{}}
	size := page.Size()
	order, compare, direction := p.name, ">", " ASC"
	if p.desc {
		order, compare, direction = order+"-", "<", " DESC"
	}
	where, having := p.where, conds{}
	if page.Cursor != "" {
		keys, err := decodeCursor(page.Cursor, order, len(p.keys))
		if err != nil {
			return out, err
		}
		after := "(" + strings.Join(p.keys, ", ") + ") " + compare + " (" + marks(len(keys)) + ")"
		if p.group != "" {
			having.add(after, keys...)
		} else {
			where.parts = append(append([]string(nil), where.parts...), after)
			where.args = append(append([]any(nil), where.args...), keys...)
		}
	}
	query := "SELECT " + p.columns + ", " + strings.Join(p.keys, ", ") + " FROM " + p.from + where.where()
	args := append(append([]any(nil), p.fromArgs...), where.args...)
	if p.group != "" {
		query += " GROUP BY " + p.group
		if len(having.parts) > 0 {
			query += " HAVING " + having.parts[0]
			args = append(append([]any(nil), args...), having.args...)
		}
	}
	query += " ORDER BY " + strings.Join(p.keys, direction+", ") + direction + " LIMIT ?"
	args = append(append([]any(nil), args...), size+1)

	rows, err := t.db.QueryContext(ctx, query, args...)
	if err != nil {
		return out, err
	}
	defer rows.Close()
	row := &keyed{rows: rows, keys: make([]any, len(p.keys))}
	var last []any
	for rows.Next() {
		if len(out.Items) == size {
			out.Next = encodeCursor(cursor{order, last})
			break
		}
		item, err := p.scan(row)
		if err != nil {
			return out, err
		}
		out.Items = append(out.Items, item)
		last = append(last[:0:0], row.keys...)
	}
	return out, rows.Err()
}

// neighbours finds the rows before and after one, by the column with the id.
// It reads the ids of the whole list, so it is for lists of thousands of rows.
func (p paged[T]) neighbours(ctx context.Context, t *tx, column, id string) (core.Neighbours, error) {
	direction := " ASC"
	if p.desc {
		direction = " DESC"
	}
	ids, err := all(ctx, t, func(row scanner) (id string, err error) { return id, row.Scan(&id) },
		"SELECT "+column+" FROM "+p.from+p.where.where()+" ORDER BY "+strings.Join(p.keys, direction+", ")+direction, append(append([]any(nil), p.fromArgs...), p.where.args...)...)
	out := core.Neighbours{Total: core.FindingTotal{N: len(ids)}}
	i := slices.Index(ids, id)
	if err != nil || i < 0 {
		return out, err
	}
	if out.Position = i + 1; i > 0 {
		out.Previous = ids[i-1]
	}
	if i+1 < len(ids) {
		out.Next = ids[i+1]
	}
	return out, nil
}

// all reads every row of a query without paging. It is for lists that have a
// small bound of their own.
func all[T any](ctx context.Context, t *tx, scan func(scanner) (T, error), query string, args ...any) ([]T, error) {
	rows, err := t.db.QueryContext(ctx, query, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []T{}
	for rows.Next() {
		item, err := scan(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, item)
	}
	return out, rows.Err()
}

// exec runs a statement that may touch any number of rows and returns it.
func (t *tx) exec(ctx context.Context, query string, args ...any) (int, error) {
	res, err := t.db.ExecContext(ctx, query, args...)
	if err != nil {
		return 0, err
	}
	n, err := res.RowsAffected()
	return int(n), err
}

// change runs a statement that must touch a row. what names the object for
// the message.
func (t *tx) change(ctx context.Context, what, query string, args ...any) error {
	n, err := t.exec(ctx, query, args...)
	if err == nil && n == 0 {
		return core.NotFoundf("This %s does not exist, or no longer.", what)
	}
	return err
}

// rows collects the values of many rows of one table. The driver parses a
// statement each time it runs, which costs more than the insert itself, so
// rows go in together.
type rows struct {
	insert string // up to VALUES
	then   string // behind the values
	width  int
	args   []any
}

// valuesAtOnce bounds the values of one statement. The driver looks through
// all of them for each one, so a long statement costs more than two short
// ones.
const valuesAtOnce = 250

func (r *rows) add(values ...any) { r.args = append(r.args, values...) }

func (t *tx) insertRows(ctx context.Context, r *rows) error {
	one := "(" + marks(r.width) + ")"
	for args := r.args; len(args) > 0; {
		n := min(len(args)/r.width, max(valuesAtOnce/r.width, 1))
		if _, err := t.db.ExecContext(ctx, r.insert+" VALUES "+strings.TrimSuffix(strings.Repeat(one+", ", n), ", ")+r.then, args[:n*r.width]...); err != nil {
			return err
		}
		args = args[n*r.width:]
	}
	r.args = nil
	return nil
}

// jsonRows collects rows for one statement that reads them from a JSON list.
// Hundreds of rows with forty values each go in with one argument, while rows
// needs an argument for each value, and the driver looks through all of them
// for each one.
type jsonRows struct {
	buf bytes.Buffer
	n   int
}

// jsonAtOnce bounds the text of one statement.
const jsonAtOnce = 1 << 20

// add takes strings, numbers, booleans, asJSON and nil.
func (r *jsonRows) add(values ...any) {
	r.buf.WriteByte('[')
	for i, v := range values {
		if i > 0 {
			r.buf.WriteByte(',')
		}
		switch x := v.(type) {
		case nil:
			r.buf.WriteString("null")
		case string:
			writeText(&r.buf, x)
		case int64:
			r.buf.Write(strconv.AppendInt(r.buf.AvailableBuffer(), x, 10))
		case int:
			r.buf.Write(strconv.AppendInt(r.buf.AvailableBuffer(), int64(x), 10))
		case facet:
			r.buf.Write(strconv.AppendInt(r.buf.AvailableBuffer(), int64(x), 10))
		case bool:
			if x {
				r.buf.WriteByte('1')
			} else {
				r.buf.WriteByte('0')
			}
		case asJSON:
			text, err := x.Value()
			if err != nil {
				panic(fmt.Sprintf("store: %T cannot be stored: %v", x.v, err)) // only types of this program come here
			}
			writeText(&r.buf, text.(string))
		default:
			panic(fmt.Sprintf("store: a row holds a %T", v))
		}
	}
	r.buf.WriteString("]\n")
	r.n++
}

// writeText writes a JSON string. Bytes that are no text and the zero byte,
// at which SQLite would end the text, are replaced.
func writeText(b *bytes.Buffer, s string) {
	const hex = "0123456789abcdef"
	b.WriteByte('"')
	from := 0
	for i := 0; i < len(s); {
		c := s[i]
		if c < utf8.RuneSelf {
			if c >= ' ' && c != '"' && c != '\\' {
				i++
				continue
			}
			b.WriteString(s[from:i])
			switch c {
			case '"', '\\':
				b.Write([]byte{'\\', c})
			case 0:
				b.WriteString("\uFFFD")
			default:
				b.Write([]byte{'\\', 'u', '0', '0', hex[c>>4], hex[c&15]})
			}
			i++
			from = i
			continue
		}
		if r, size := utf8.DecodeRuneInString(s[i:]); r == utf8.RuneError && size == 1 {
			b.WriteString(s[from:i])
			b.WriteString("\uFFFD")
			i++
			from = i
		} else {
			i += size
		}
	}
	b.WriteString(s[from:])
	b.WriteByte('"')
}

// each calls f with JSON lists of the rows, none of them much longer than
// jsonAtOnce, and empties r.
func (r *jsonRows) each(f func(list string) error) error {
	text := r.buf.Bytes()
	for len(text) > 0 {
		end := len(text)
		if end > jsonAtOnce {
			end = jsonAtOnce + bytes.IndexByte(text[jsonAtOnce:], '\n') + 1
		}
		part := make([]byte, 0, end+1)
		part = append(part, '[')
		part = append(part, bytes.ReplaceAll(text[:end-1], []byte("]\n["), []byte("],["))...)
		part = append(part, ']')
		if err := f(string(part)); err != nil {
			return err
		}
		text = text[end:]
	}
	r.buf.Reset()
	r.n = 0
	return nil
}

// columnsOf are the values of a row of a jsonRows from the first one on:
// "v.value ->> 0, v.value ->> 1".
func columnsOf(first, n int) string {
	var b strings.Builder
	for i := range n {
		if i > 0 {
			b.WriteString(", ")
		}
		fmt.Fprintf(&b, "v.value ->> %d", first+i)
	}
	return b.String()
}

// eachRow is a table v with the rows of a jsonRows, one binary value for each.
// json_each itself would write the text of the row again for every column that
// is read from it.
const eachRow = "WITH v(value) AS MATERIALIZED (SELECT jsonb(value) FROM json_each(?)) "

// insertJSON inserts the rows. into is the table with its columns, then stands
// behind the values.
func (t *tx) insertJSON(ctx context.Context, into string, width int, r *jsonRows, then string) error {
	return r.each(func(list string) error {
		// WHERE 1 keeps an ON CONFLICT from being read as a part of the join.
		_, err := t.db.ExecContext(ctx, eachRow+"INSERT INTO "+into+" SELECT "+columnsOf(0, width)+" FROM v WHERE 1 "+then, list)
		return err
	})
}

// updateJSON sets columns of the rows of a table whose seq is the first value.
func (t *tx) updateJSON(ctx context.Context, table, columns string, width int, r *jsonRows, and string) error {
	return r.each(func(list string) error {
		_, err := t.db.ExecContext(ctx, eachRow+"UPDATE "+table+" SET ("+columns+") = ("+columnsOf(1, width)+") FROM v WHERE "+table+".seq = v.value ->> 0"+and, list)
		return err
	})
}
