package core

import (
	"bufio"
	"fmt"
	"io"
	"strings"
	"time"
	"unicode/utf8"
)

// calendar writes an iCalendar file (RFC 5545): lines end in CRLF and have at
// most 75 bytes, and no text can begin a line of its own.
type calendar struct{ w *bufio.Writer }

// text writes a property with free text.
func (c calendar) text(name, value string) {
	var b strings.Builder
	for i, line := range strings.Split(value, "\n") {
		if i > 0 {
			b.WriteString(`\n`)
		}
		b.WriteString(strings.NewReplacer(`\`, `\\`, ";", `\;`, ",", `\,`).Replace(Visible(line, 0)))
	}
	c.line(name + ":" + b.String())
}

// line writes a line and folds it. A character is never cut in half.
func (c calendar) line(s string) {
	room := 75
	for len(s) > room {
		n := room
		for !utf8.RuneStart(s[n]) {
			n--
		}
		c.w.WriteString(s[:n] + "\r\n ")
		s, room = s[n:], 74
	}
	c.w.WriteString(s + "\r\n")
}

// maxCalendarNames is the most machines that one entry names.
const maxCalendarNames = 20

// writeCalendar writes one day for each task, or one window with all of them.
// product is the name of the console.
func writeCalendar(w io.Writer, tasks []Task, product, address string, from time.Time, minutes int, now time.Time) error {
	c := calendar{bufio.NewWriter(w)}
	const stamp = "20060102T150405Z"
	link := func(t Task) string { return address + t.Page() }
	about := func(t Task) string {
		names := make([]string, 0, len(t.Names))
		for _, m := range t.Names[:min(len(t.Names), maxCalendarNames)] {
			names = append(names, Visible(m.Name, MaxMachineName))
		}
		text := strings.Join(names, ", ")
		if more := t.Machines - len(names); more > 0 && len(names) > 0 {
			text += fmt.Sprintf(" and %d more", more)
		}
		if t.Version != "" {
			text += "\nVersion " + Visible(t.Version, 100)
		}
		return strings.TrimPrefix(text, "\n")
	}
	c.line("BEGIN:VCALENDAR")
	c.line("VERSION:2.0")
	c.text("PRODID", "-//"+product+"//Tasks//EN")
	event := func(uid, title, text, url string, when func()) {
		c.line("BEGIN:VEVENT")
		c.line("UID:" + uid)
		c.line("DTSTAMP:" + now.UTC().Format(stamp))
		when()
		c.text("SUMMARY", title)
		if text != "" {
			c.text("DESCRIPTION", text)
		}
		c.line("URL:" + url)
		c.line("END:VEVENT")
	}
	if !from.IsZero() {
		var lines []string
		id := "window-" + from.UTC().Format(stamp)
		for _, t := range tasks {
			lines = append(lines, t.Title, link(t))
			if len(tasks) == 1 {
				id += "-" + t.ID
			}
		}
		event(id+"@"+strings.ToLower(product), "Maintenance: "+Plural(len(tasks), "update", "updates"), strings.Join(lines, "\n"), address+"/vulnerabilities", func() {
			c.line("DTSTART:" + from.UTC().Format(stamp))
			c.line("DTEND:" + from.Add(time.Duration(minutes)*time.Minute).UTC().Format(stamp))
		})
	} else {
		for _, t := range tasks {
			if t.DueAt.IsZero() {
				continue
			}
			event(t.ID+"@"+strings.ToLower(product), t.Title, about(t), link(t), func() {
				c.line("DTSTART;VALUE=DATE:" + t.DueAt.UTC().Format("20060102"))
				c.line("DTEND;VALUE=DATE:" + t.DueAt.UTC().AddDate(0, 0, 1).Format("20060102"))
				c.line("TRANSP:TRANSPARENT")
			})
		}
	}
	c.line("END:VCALENDAR")
	return c.w.Flush()
}
