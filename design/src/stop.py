"""The stop of everything: the page that asks for the reason, the same page while everything is stopped, and any other page
with the bar. docs/SCAN_CONTROL.md 5.6 and 10.4, docs/CONSOLE_UI.md U19. The button "Stop" in the head is part of page()."""
from kit import *
SINCE = ("07:02 UTC", "J. Hale", "storage alarm")
KEEPS = [("check", "d", "All findings", "What was not read closes nothing"), ("check", "d", "Pages, reports, messages", "And new detection content"), ("check", "d", "The stop itself", "Also when the console starts again"),
         ("alert", "u", "A scan outside of this console", "For example from the command line. End it where it was started")]
def ask(bad=False):
    f = form("stop-on.html", field("reason", "Why", "", "One word is enough. Everybody sees it, and it stands in the audit log.", "Write a reason, one word is enough." if bad else "", maxlength="200", autocomplete="off", autofocus=True), send("Stop everything", icon="stop") + btn("Cancel", "start-security.html", "text"))
    return f'<section class="p">{f}</section>'
def build(w):
    if w.key != "500": return
    ends = panel("This ends", "close", rows([("scans", "u", "The scan of all machines", "214 of 500 are done. The other 286 keep their findings", ""), ("key", "u", "2 access checks", "Nothing is stored about them", ""), ("aim", "u", "1 search for machines", "What it found stays", "")]))
    keeps = panel("This stays", "check", rows([(i, t, a, b, "") for i, t, a, b in KEEPS]))
    side = f'<aside class="aside" aria-label="What happens">{ends}{keeps}</aside>'
    h = head("Stop everything", "Every contact with your machines ends within a second. Nothing starts again before an operator lifts the stop.")
    page(w, "stop.html", "Stop everything", h + f'<div class="with-side right"><div class="fmain">{ask()}</div>{side}</div>', "scans")
    page(w, "stop-error.html", "Error: stop everything", flash("<b>Nothing was stopped.</b> 1 field needs a look: <a href=\"#reason\">the reason</a>.", True) + h + f'<div class="with-side right"><div class="fmain">{ask(True)}</div>{side}</div>', "scans")
    go_on = f'<section class="p"><header class="p-h">{ic("again")}<h2>Go on</h2></header><p>Nothing starts at that moment. Plans run at their next time. The next one is the nightly scan, tomorrow at 05:00 UTC.</p><div class="p-f">{act("Go on", "go-on", "main")}</div></section>'
    left = panel("286 machines were not checked", "no-read", "<p>The scan of all machines was cut off after 214 of 500. After the end of the stop its page has the button for the rest.</p>", foot='<a href="scan-cancelled.html">Show this scan</a>')
    page(w, "stop-on.html", "Everything is stopped", head("Everything is stopped", "No scan, no access check and no search contacts a machine. That holds until an operator lifts it here, also when the console starts again.") + f'<div class="fmain">{go_on}{left}</div>', "scans", stopped=SINCE, lift=False)
    t = table([("What was scanned", ""), ("Started (UTC)", "nw"), ("Result", ""), ("Checked", "r nw"), ("Took", "r nw")], [('<a class="host" href="scan-cancelled.html">All machines</a><small>Started by J. Hale</small>', "Today, 06:57", f'<span class="v v-unknown">{ic("stop")}Stopped by J. Hale</span>', "214 of 500", "5 min"), ('<a class="host" href="scan-done.html">All machines</a><small>Nightly scan</small>', "Today, 05:00", f'<span class="v v-unknown">{ic("no-read")}38 not checked</span>', "462 of 500", "12 min")])
    page(w, "stop-bar.html", "A page while everything is stopped", head("Scans", "The last scan was stopped today at 07:02 UTC. No scan starts before an operator lifts the stop.") + f'<section class="p">{t}</section>', "scans", "All scans", stopped=SINCE)
