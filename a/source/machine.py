"""One machine: what it is, what is wrong, what to do, how well it could be read, and its last 90 days."""
from ui import *
import start
def spans(rows, days=90):
    """One line for each finding, from the day it was seen to the day it ended."""
    X = lambda ago: 100 * (days - ago) / days; o = ""
    for nm, sub, a, b, t in rows:
        x0 = max(0, X(a)); x1 = X(b); o += f'<li><span class="nm">{nm}<small>{sub}</small></span><svg height="22" width="100%" role="img" aria-label="from {d(TODAY - dt.timedelta(days=a))} to {"today" if b == 0 else d(TODAY - dt.timedelta(days=b))}"><line class="gl" x1="0" x2="100%" y1="11" y2="11"/><rect class="s-{t}" x="{x0:.1f}%" width="{x1-x0:.1f}%" y="5" height="12" rx="3"/>{f'<circle class="fin" cx="{x1:.1f}%" cy="11" r="7"/>' if b else ""}</svg></li>'
    nights = "".join(f'<rect class="{"tk-n" if i in (41, 42) else "tk"}" x="{100*i/days:.2f}%" width=".62%" y="{4 if i not in (41, 42) else 0}" height="{10 if i not in (41, 42) else 18}"/>' for i in range(days) if i >= 12)
    ax = "".join(f"<span>{d(TODAY - dt.timedelta(days=k))}</span>" for k in (90, 60, 30)) + "<span>today</span>"
    return f'<ul class="spans">{o}<li><span class="nm">Checked<small>each night, 2 times not</small></span><svg height="18" width="100%" role="img" aria-label="Checked in 76 of 78 nights">{nights}</svg></li><li class="ax" aria-hidden="true"><span></span><span>{ax}</span></li></ul>'
def page(w=W41, **kw):
    m = next(m for m in w.ms if m["name"] == LONG); fs = sorted(m["fx"], key=lambda x: (exof(x) != "used", x["verdict"] != "exposed", x["due"] or TODAY))
    tabs = [("Overview", "overview", "", True), ("Findings", "findings", "3", False), ("Installed", "box", "412", False), ("Access", "key", "", False), ("Scans", "scans", "", False), ("Log", "log", "", False), ("Activity", "activity", "9", False), ("Settings", "settings", "", False)]
    tb = "".join(f'<a href="{"log.html" if t == "Log" else "#"}"{" aria-current=" + chr(34) + "page" + chr(34) if c else ""}>{icon(i)}{t}{f" <span class={chr(34)}n{chr(34)}>{n}</span>" if n else ""}</a>' for t, i, n, c in tabs)
    ok = lambda i, t, s, tn="", hit=False: f'<li class="{"hit" if hit else ""}"><span class="is-{tn}">{icon(i)}</span><span>{t}<span class="sub">{s}</span></span></li>'
    anat = f'''<ol class="anat"><li><h3>{icon("globe")}Who can reach it</h3><ul>{ok("lock", "Inside only", "10.40.12.183, no public address", "g")}{ok("team", "Payments network", "the tag payments says so")}</ul></li>
<li class="hot"><h3>{icon("route")}What listens</h3><ul>{ok("v-exposed", "ssh, port 22", "sshd, on all addresses", "x", True)}{ok("v-resolved", "Nothing else", "1 open port was read", "g")}</ul></li>
<li class="hot"><h3>{icon("box")}What is old</h3><ul>{ok("v-exposed", "openssh", "3 packages, deb12u2", "x", True)}{ok("v-exposed", "glibc", "1 package, deb12u1", "x", True)}{ok("v-resolved", "408 more", "compared, nothing open", "g")}</ul></li>
<li class="hot"><h3>{icon("user")}What an attacker gets</h3><ul>{ok("flag-on", "Any user becomes root", "through glibc, used in attacks", "x", True)}{ok("code", "The machine, from the network", "through sshd, code is public", "x", True)}</ul></li></ol>'''
    todo = f'''<ol class="steps-n"><li><div><b>Install glibc {ver("2.36-9+deb12u3")}</b> <span class="quiet">due 2 January, closes 1 finding, needs a restart</span></div></li><li><div><b>Install openssh {ver("1:9.2p1-2+deb12u5")}</b> <span class="quiet">due 1 January, closes 2 findings</span></div></li></ol>{cmd("sudo apt-get update && sudo apt-get install --only-upgrade libc6 libc-bin openssh-client openssh-server openssh-sftp-server")}'''
    sp = spans([("glibc", "CVE-2023-4911", 6, 0, "x"), ("openssh", "CVE-2024-6387", 23, 0, "x"), ("openssh client", "CVE-2025-26465", 23, 0, "u"), ("sudo", "CVE-2021-3156, closed", 78, 51, "xl")])
    read = [("System and release", "Debian 12"), ("Installed packages", "412"), ("Services and programs", "11 and 63"), ("Open ports", "1"), ("Settings of the ssh server", "4"), ("Settings of the ssh client", "3")]
    rd = "".join(f'<li><span>{st("check", a, "g")}</span><span class="quiet">{b}</span></li>' for a, b in read) + f'<li><span>{st("ask", "Settings of single users", "u")}</span><span class="quiet">home directories are never read</span></li>'
    facts = f'''<dl class="kv2"><div><dt>System</dt><dd>Debian 12, amd64</dd></div><div><dt>Owner</dt><dd><span class="who-a">{ava("Payments", True)}<span class="ava-n">Payments</span></span></dd></div><div><dt>Works on it</dt><dd><span class="who-a">{ava("p.novak")}<span class="ava-n">p.novak</span></span></dd></div><div><dt>Tags</dt><dd><span class="tag">payments</span> <span class="tag">env:prod</span> <span class="tag">unit:finance</span></dd></div><div><dt>Importance</dt><dd>High<span class="sub">holds the ledger of the day</span></dd></div><div><dt>In the scan</dt><dd>since 8 October 2026<span class="sub">key provaset-prod, checked 78 times</span></dd></div></dl>'''
    act = [("05:12", "scans", "k1", "Checked, 3 findings stay", "0.6 seconds, everything was read"), ("24 Dec", "user", "k2", "p.novak works on 2 findings", ""), ("19 Dec", "v-exposed", "x", "glibc is exposed", "The machine was started from an old image"), ("4 Nov", "v-resolved", "g", "sudo is proven repaired", "")]
    body = f'''<div class="f-top mtop"><div class="row1"><nav class="crumb" aria-label="Position"><a href="#">Machines</a>{icon("next")}<a href="#">Payments</a>{icon("next")}<span>1 of 3</span></nav><div class="actions">{btn("Report", "reports")}{btn("Check access", "key")}{btn("Check again", "again", "btn-main")}</div></div></div>
<div class="mhead">{tile("machine", "x")}<div><h1>{hn(m["name"])}</h1><div class="on"><span class="v v-exposed is-x">{icon("v-exposed")}<span>Exposed</span></span><span class="m-i">Debian 12</span><code>10.40.12.183</code><span class="m-i">{icon("team")}Payments</span><span class="m-i">{icon("clock")}Checked today, 05:12 UTC</span></div></div></div>
<nav class="tabs" aria-label="Parts of this machine">{tb}</nav>
<div class="cols c-21 gap-t"><div>{pane("The machine at a glance", anat, "aim", "x", "From the outside to the inside. Only what was read is shown")}
{pane("Do this", todo, "fixes", "", "2 updates close all 3 findings", more("The task", "board.html"), foot=f'<span class="facts-r"><span>{icon("restart")}glibc needs a restart of the machine</span><span>{icon("clock")}Checked again tonight at 02:00 UTC</span></span>')}
{pane("Findings", start.ftable(fs, ["c", "v", "x", "p", "d"]), "findings", "x", "3 open, 1 closed since October", more("All of this machine", "findings-machine.html"), cls="flush grpbox")}
{pane("The last 90 days", sp, "trend", "", "A bar is the time a flaw was open. A green end says that a scan has proven the repair")}</div>
<div>{pane("About it", facts, "machine", "")}
{pane("What could be read", f'<ul class="rows2">{rd}</ul>', "eye", "g", "What detections ask for, and what stays unread", more("Log", "log.html"))}
{pane("Lately", start.tightfeed(act), "activity", "", "", more("All", "activity.html"))}</div></div>'''
    return shell(LONG.split(".")[0], "Machines", body, "All machines", w=w, **kw)
def build(): write("machine.html", page())
if __name__ == "__main__": build()
