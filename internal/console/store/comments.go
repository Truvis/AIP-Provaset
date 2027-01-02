package store

import (
	"context"
	"time"

	"provaset/internal/console/core"
)

// onColumns are the columns of comments that say what a comment is about.
var onColumns = map[core.ObjectKind]struct{ column, table string }{
	core.OnFinding: {"finding", "findings"}, core.OnTask: {"task", "tasks"}, core.OnException: {"exception_id", "exceptions"}, core.OnMachine: {"machine", "machines"},
}

// nameOfComment names what a comment c is about, for lists of many.
const nameOfComment = `coalesce((SELECT d.id || ' on ' || m.name FROM findings f JOIN detections d ON d.seq = f.detection JOIN machines m ON m.seq = f.machine WHERE f.seq = c.finding),
	(SELECT title FROM tasks WHERE seq = c.task), (SELECT 'Exception for ' || detection_id FROM exceptions WHERE id = c.exception_id), (SELECT name FROM machines WHERE seq = c.machine), '')`

const commentColumns = `c.id, CASE WHEN c.finding IS NOT NULL THEN 'finding' WHEN c.task IS NOT NULL THEN 'task' WHEN c.machine IS NOT NULL THEN 'machine' ELSE 'exception' END,
	coalesce((SELECT id FROM findings WHERE seq = c.finding), (SELECT id FROM tasks WHERE seq = c.task), (SELECT id FROM machines WHERE seq = c.machine), c.exception_id),
	c.at, c.by_actor, c.user_id, c.text, c.edited_at, c.removed_at, c.removed_by, ` + nameOfComment

func scanComment(row scanner) (core.Comment, error) {
	var c core.Comment
	return c, row.Scan(&c.ID, &c.On.Kind, &c.On.ID, at{&c.At}, fromJSON{&c.By}, orEmpty{&c.UserID}, &c.Text, at{&c.EditedAt}, at{&c.RemovedAt}, fromJSON{&c.RemovedBy}, &c.Name)
}

func (t *tx) Comment(ctx context.Context, id string) (core.Comment, error) {
	c, err := scanComment(t.db.QueryRowContext(ctx, "SELECT "+commentColumns+" FROM comments c WHERE c.id = ?", id))
	return c, missing(err, "comment")
}

// onNumber is what a comment stores for a thing: its number, or the id of an
// exception, which has none.
func (t *tx) onNumber(ctx context.Context, on core.On) (column string, value any, err error) {
	x := onColumns[on.Kind]
	if on.Kind == core.OnException {
		_, err := t.Exception(ctx, on.ID)
		return x.column, on.ID, err
	}
	if x.table == "" {
		return "", nil, core.Invalidf("on", "There are no comments on this.")
	}
	n, err := t.number(ctx, x.table, on.ID, string(on.Kind))
	return x.column, n, err
}

func (t *tx) Comments(ctx context.Context, on core.On, page core.Page) (core.List[core.Comment], error) {
	column, value, err := t.onNumber(ctx, on)
	if err != nil {
		return core.List[core.Comment]{Items: []core.Comment{}}, err
	}
	p := paged[core.Comment]{columns: commentColumns, from: "comments c", name: "comment", keys: []string{"c.seq"}, scan: scanComment}
	p.where.add("c."+column+" = ?", value)
	return p.page(ctx, t, page)
}

func (t *tx) NameOf(ctx context.Context, on core.On) (name string, err error) {
	switch on.Kind {
	case core.OnFinding:
		err = t.db.QueryRowContext(ctx, "SELECT d.id || ' on ' || m.name FROM findings f JOIN detections d ON d.seq = f.detection JOIN machines m ON m.seq = f.machine WHERE f.id = ? AND m.removed_at = 0", on.ID).Scan(&name)
	case core.OnTask:
		err = t.db.QueryRowContext(ctx, "SELECT title FROM tasks WHERE id = ?", on.ID).Scan(&name)
	case core.OnException:
		err = t.db.QueryRowContext(ctx, "SELECT 'Exception for ' || detection_id FROM exceptions WHERE id = ?", on.ID).Scan(&name)
	case core.OnMachine:
		err = t.db.QueryRowContext(ctx, "SELECT name FROM machines WHERE id = ? AND removed_at = 0", on.ID).Scan(&name)
	case core.OnView:
		err = t.db.QueryRowContext(ctx, "SELECT name FROM saved_filters WHERE id = ?", on.ID).Scan(&name)
	default:
		return on.ID, nil
	}
	return name, missing(err, string(on.Kind))
}

func (t *tx) InsertComment(ctx context.Context, c core.Comment) error {
	column, value, err := t.onNumber(ctx, c.On)
	if err != nil {
		return err
	}
	_, err = t.exec(ctx, "INSERT INTO comments (id, "+column+", at, by_actor, user_id, text) VALUES (?, ?, ?, ?, ?, ?)", c.ID, value, ms(c.At), actor(c.By), null(c.UserID), c.Text)
	return err
}

func (t *tx) UpdateComment(ctx context.Context, c core.Comment) error {
	return t.change(ctx, "comment", "UPDATE comments SET text = ?, edited_at = ?, removed_at = ?, removed_by = ? WHERE id = ?", c.Text, ms(c.EditedAt), ms(c.RemovedAt), actor(c.RemovedBy), c.ID)
}

const requestColumns = `q.id, q.kind, g.id, g.name, q.owner, t.id, q.fix_key, q.about, q.text, q.by_actor, q.user_id, q.at, q.answered_at, q.answered_by, q.answer_date, q.answer, q.until`
const requestFrom = "requests q LEFT JOIN teams g ON g.seq = q.team LEFT JOIN tasks t ON t.seq = q.task"

func scanRequest(row scanner) (core.Request, error) {
	var q core.Request
	var team core.TeamRef
	err := row.Scan(&q.ID, &q.Kind, orEmpty{&team.ID}, orEmpty{&team.Name}, &q.Owner, orEmpty{&q.TaskID}, &q.FixKey, &q.About, &q.Text, fromJSON{&q.By}, orEmpty{&q.UserID}, at{&q.At}, at{&q.AnsweredAt}, fromJSON{&q.AnsweredBy}, at{&q.Date}, &q.Answer, at{&q.Until})
	if team.ID != "" {
		q.Team = &team
	}
	return q, err
}

func (t *tx) Request(ctx context.Context, id string) (core.Request, error) {
	q, err := scanRequest(t.db.QueryRowContext(ctx, "SELECT "+requestColumns+" FROM "+requestFrom+" WHERE q.id = ?", id))
	return q, missing(err, "question")
}

func (t *tx) Requests(ctx context.Context, answeredSince time.Time) ([]core.Request, error) {
	where, args := "q.answered_at = 0", []any{}
	if !answeredSince.IsZero() {
		where, args = where+" OR q.answered_at >= ?", append(args, ms(answeredSince))
	}
	return all(ctx, t, scanRequest, "SELECT "+requestColumns+" FROM "+requestFrom+" WHERE "+where+" ORDER BY q.at DESC, q.id LIMIT 200", args...)
}

func (t *tx) InsertRequest(ctx context.Context, q core.Request) error {
	var team any
	if q.Team != nil {
		team = q.Team.ID
	}
	_, err := t.exec(ctx, `INSERT INTO requests (id, kind, team, owner, task, fix_key, about, text, by_actor, user_id, at, until)
		VALUES (?, ?, (SELECT seq FROM teams WHERE id = ?), ?, (SELECT seq FROM tasks WHERE id = ?), ?, ?, ?, ?, ?, ?, ?)`,
		q.ID, string(q.Kind), team, q.Owner, null(q.TaskID), q.FixKey, q.About, q.Text, actor(q.By), null(q.UserID), ms(q.At), ms(q.Until))
	return err
}

func (t *tx) UpdateRequest(ctx context.Context, q core.Request) error {
	return t.change(ctx, "question", "UPDATE requests SET answered_at = ?, answered_by = ?, answer_date = ?, answer = ? WHERE id = ?", ms(q.AnsweredAt), actor(q.AnsweredBy), ms(q.Date), q.Answer, q.ID)
}
