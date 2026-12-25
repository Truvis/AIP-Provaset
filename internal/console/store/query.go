package store

import (
	"context"
	"database/sql"
	"encoding/base64"
	"encoding/json"
	"strings"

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

// paged describes a list that is read page by page. A page ends at the sort
// key of its last row, and the next one starts behind it (keyset paging), so
// the cost of a page does not grow with its number and rows that come or go
// meanwhile are neither repeated nor hidden.
type paged[T any] struct {
	// columns and from are the query without its conditions.
	columns, from string
	where         conds
	group         string // GROUP BY, optional. keys are then compared in HAVING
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
	args := where.args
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
