package web

import (
	"net/http"
	"regexp"
	"strings"
	"time"
)

// Times for the reader. A browser says in a cookie in which time zone it is, and from then on
// r.Now is in that zone: every function that takes the time of the page writes the clock of
// the reader. Before that, and without a script, times are UTC and the pages say so behind
// each of them. All pages of design A do it with the functions of this file and with atTime:
// two clocks for one scan are worse than one that is strange, and TestOneClock looks for more.
//
// A day that somebody has set, such as a due date or the end of an exception, is a day and
// no time. It is the same everywhere: see dueDay and longDay.

// ZoneCookie has the time zone of the browser as an IANA name. script/50_scans.js writes it. It
// decides nothing but how a time is written.
const ZoneCookie = "__Host-zone"

var zoneName = regexp.MustCompile(`^[A-Za-z][A-Za-z0-9_+-]{1,31}(/[A-Za-z0-9_+-]{1,31}){0,2}$`)

// readerNow is the time of a page, in the zone of who reads it.
func readerNow(now time.Time, r *http.Request) time.Time {
	c, err := r.Cookie(ZoneCookie)
	if err != nil || !zoneName.MatchString(c.Value) || c.Value == "Local" {
		return now.UTC()
	}
	zone, err := time.LoadLocation(c.Value)
	if err != nil {
		return now.UTC()
	}
	return now.In(zone)
}

// zoneOfReader is its name for a form, "UTC" before it is known.
func zoneOfReader(now time.Time) string { return now.Location().String() }

// zoneWord stands behind a time that is not in a zone of the reader.
func zoneWord(now time.Time) string {
	if now.Location() == time.UTC {
		return " UTC"
	}
	return ""
}

// askZone says that the browser can ask for a page again, once it has said its zone. The
// answer to a form that was sent does not come a second time.
func askZone(r *Request) bool { return zoneWord(r.Now) != "" && r.Method == http.MethodGet }

// daysFrom is how many days of the calendar of the reader lie between now and t.
func daysFrom(now, t time.Time) int {
	day := func(t time.Time) time.Time {
		y, m, d := t.In(now.Location()).Date()
		return time.Date(y, m, d, 0, 0, 0, 0, time.UTC)
	}
	return int(day(t).Sub(day(now)) / (24 * time.Hour))
}

// dayOf is the day of a time in words: "Today", "Tuesday, 12 January", "24 December".
func dayOf(now, t time.Time) string {
	local := t.In(now.Location())
	switch n := daysFrom(now, t); {
	case n == 0:
		return "Today"
	case n == -1:
		return "Yesterday"
	case n == 1:
		return "Tomorrow"
	case n > 200 || n < -200 && local.Year() != now.Year():
		return local.Format("2 January 2006")
	case n > 0:
		return local.Format("Monday, 2 January")
	}
	return local.Format("2 January")
}

func clockOf(now, t time.Time, layout string) string {
	return t.In(now.Location()).Format(layout) + zoneWord(now)
}

// dayIn is the day of a time in a table: "Today", "24 Dec". The year stands there only when it
// is far away.
func dayIn(now, t time.Time) string {
	local := t.In(now.Location())
	switch n := daysFrom(now, t); {
	case t.IsZero():
		return ""
	case n == 0:
		return "Today"
	case n > -200 && n < 200:
		return local.Format("2 Jan")
	}
	return local.Format("2 Jan 2006")
}

// whenAt is a time in a list: "Today, 05:00".
func whenAt(now, t time.Time) string {
	if t.IsZero() {
		return ""
	}
	return dayOf(now, t) + ", " + clockOf(now, t, "15:04")
}

// whenIn is the same in a sentence: "today, 05:00".
func whenIn(now, t time.Time) string {
	s := whenAt(now, t)
	for _, word := range []string{"Today", "Yesterday", "Tomorrow"} {
		if strings.HasPrefix(s, word) {
			return lowerFirst(s)
		}
	}
	return s
}

// whenSpan is from when until when: "Today, 05:00 to 05:12". Over midnight both have their
// day, and over a change of the clocks both have the name of their time.
func whenSpan(now, from, to time.Time) string {
	a, b := from.In(now.Location()), to.In(now.Location())
	_, x := a.Zone()
	_, y := b.Zone()
	layout := "15:04"
	if x != y {
		layout = "15:04 MST"
	}
	word := zoneWord(now)
	begin := dayOf(now, a) + ", " + a.Format(layout)
	if daysFrom(a, b) == 0 {
		if a.Format(layout) == b.Format(layout) {
			return begin + word
		}
		return begin + " to " + b.Format(layout) + word
	}
	end := dayOf(now, b)
	if n := daysFrom(now, b); n == 0 || n == -1 {
		end = lowerFirst(end)
	}
	return begin + ", to " + end + ", " + b.Format(layout) + word
}

// tookWords is how long something took: "15 s", "4 min 13 s", "12 min", "1 h 5 min".
func tookWords(d time.Duration) string {
	d = d.Round(time.Second)
	h, m, s := int(d/time.Hour), int(d/time.Minute)%60, int(d/time.Second)%60
	switch {
	case d < 0:
		return ""
	case d < time.Second:
		return "1 s"
	case d < time.Minute:
		return itoa(s) + " s"
	case d < 10*time.Minute && s > 0:
		return itoa(m) + " min " + itoa(s) + " s"
	case d < time.Hour:
		return itoa(int((d+30*time.Second)/time.Minute)) + " min"
	case m == 0:
		return itoa(h) + " h"
	}
	return itoa(h) + " h " + itoa(m) + " min"
}

// tookAbout is a time that is left: "About 3 minutes left".
func tookAbout(d time.Duration) string {
	switch m := int((d + 30*time.Second) / time.Minute); {
	case d < 45*time.Second:
		return "Less than a minute left"
	case m < 90:
		return "About " + count(max(m, 1), "minute", "minutes") + " left"
	default:
		return "About " + count((m+30)/60, "hour", "hours") + " left"
	}
}
