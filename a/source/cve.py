"""One CVE over all machines: has it, does not have it, not known, each with the reason. Never two answers."""
from ui import *
from answers import *
import start, finding
A = {"exposed": ("v-exposed", "x", "It is there, and exposed", "The version is old, the ssh server runs, nothing prevents it"), "held": ("v-stopped", "s", "It is there, and held back", "LoginGraceTime is 0, so the unsafe code is not reached"),
     "fixed": ("v-resolved", "g", "Repaired", "The fixed version was read last night"), "vendor": ("v-resolved", "g", "The vendor says not affected", "The version of this release never had the flaw"),
     "nostate": ("ask", "u", "No statement for this release", "The data has other releases of the same system, not this one"), "web": ("ask", "u", "No check for a web address", "Add the machine with SSH access for an answer"), "unread": ("no-read", "u", "Not read last night", "The scanner did not get in. Older answers do not count")}
def page(w=W41, id="CVE-2024-6387", **kw):
    o = answers(w, id); h, n, u = three(o); xs = [x for x in w.fs if x["id"] == id]; det = DET[id]
    li = lambda ks: "".join(f'<li><span>{A[k][2]}</span><b>{len(o[k])}</b></li>' for k in ks if k in o)
    top = f'''<section class="pane"><div class="pane-b sp"><div class="bar-l"><span>All {len(w.ms)} machines</span><span class="quiet">Content 42, read last night at 05:12 UTC</span></div>{bar([("x", len(o["exposed"]), "Exposed"), ("s", len(o["held"]), "Held back"), ("g", n, "Does not have it"), ("u", u, "Not known")], cls="fat", h=24)}
<div class="three"><div class="a-has tint-x"><h2>{icon("v-exposed")}Has it</h2><p class="big">{h} <small>machines</small></p><ul>{li(HAS)}</ul></div><div class="a-not tint-g"><h2>{icon("v-resolved")}Does not have it</h2><p class="big">{n} <small>machines</small></p><ul>{li(NOT)}</ul></div><div class="a-unk tint-u"><h2>{icon("ask")}Not known</h2><p class="big">{u} <small>machines</small></p><ul>{li(UNK)}</ul></div></div></div></section>'''
    acc = ""
    for title, ks in (("Has it", HAS), ("Not known. This is not good news", UNK), ("Does not have it", NOT)):
        acc += f"<h2>{title}</h2>"
        for k in ks:
            if k not in o: continue
            i, t, a, q = A[k]; ms = o[k]; body = f'<div class="flush-t">{start.ftable(sorted([x for x in xs if x["machine"] in ms], key=lambda x: x["due"] or TODAY), ["h", "ver", "o", "a", "d"])}</div>' if k == "exposed" else f'<div class="in-a"><div class="mchips">{"".join(f"<a href={chr(34)}log.html#why{chr(34)}>{icon(chr(110)+chr(101)+chr(120)+chr(116))}{e(short(m[chr(110)+chr(97)+chr(109)+chr(101)]))}</a>" for m in ms)}</div></div>'
            acc += f'<details{" open" if k == "exposed" else ""}><summary><span class="is-{t}">{icon(i)}</span><b>{a}</b><span class="q">{q}</span><span class="r">{len(ms)}</span>{icon("chevron")}</summary>{body}</details>'
    ans = f'<section class="ans" aria-label="Every machine with its answer">{acc}</section>'
    on = Counter(m["os"] for m in w.ms); R = [("Debian 12", "debian-12"), ("Debian 13", "debian-13"), ("Debian 11", "debian-11"), ("Ubuntu 22.04", "ubuntu-22.04"), ("Ubuntu 24.04", "ubuntu-24.04"), ("RHEL 9.4", "rhel-9"), ("RHEL 8.10", "rhel-8"), ("Alpine 3.19", "alpine-3.19"), ("Debian 10", ""), ("Rocky Linux 9.4", "")]
    rows = {r["id"]: r for r in det["applicability"]["rows"]}; ex = Counter(m["os"] for m in o["exposed"])
    fx = "".join(f'<tr><td class="name">{a}</td><td data-l="Fixed in">{ver(e(rows[b]["fixed"])) if b and rows[b]["fixed"] else "never affected" if b else "<span class=" + chr(34) + "is-u-t" + chr(34) + ">no vendor data</span>"}</td><td class="r" data-l="Exposed">{f"<span class={chr(34)}nx{chr(34)}>{ex[a]}</span>" if ex[a] else 0} of {on[a]}</td></tr>' for a, b in R if on[a])
    side = pane("Attacks", f'''<p><b>Exploit code is public.</b> No report of attacks was found in 3 lists, last read today.</p><ul class="rows2"><li><span><b>CISA list</b><span class="sub">read 23 December</span></span><span>not on it</span></li><li><span><b>EU list</b><span class="sub">read today</span></span><span>not on it</span></li><li><span><b>CISA assessment</b><span class="sub">2 July 2024, never changed</span></span><span>proof of concept</span></li><li><span><b>Trend Micro</b><span class="sub">17 July 2024</span></span><span>looked, saw nothing</span></li><li><span><b>Exploit-DB</b><span class="sub">22 April 2025, entry 52269</span></span><span>public code</span></li></ul>''', "code", "x", "", exploit("code"), foot=f'<span class="tid">T1190</span> Exploit Public-Facing Application')
    side += finding.reports(finding.REP[id][:1] + [("reports", "", "Threat brief CVE-2024-6387", "report-executive.html", "This console, 20 December 2026", "")], acts=False).replace("What your own team and this console wrote about this flaw", "In 5 reports of this console")
    side += pane("Fixed in", f'<table class="tbl air stack"><thead><tr><th>System</th><th>First fixed version</th><th class="r">Exposed</th></tr></thead><tbody>{fx}</tbody></table>', "box", "g", "From the data of each vendor")
    body = f'''<div class="f-top"><div class="row1"><nav class="crumb" aria-label="Position"><a href="findings.html">Findings</a>{icon("next")}<a href="#">By CVE</a>{icon("next")}<span>{id}</span></nav><div class="actions">{btn("Watch", "eye")}{btn("Make a threat brief", "reports", "btn-soft")}{btn("Check all again", "again", "btn-main")}</div></div>
<h1>{id}. OpenSSH: the ssh server can be taken over from the network</h1><div class="on"><span class="m-i">{exploit("code")}</span><span class="m-i">{prio("high")}<span class="quiet">severity 8.1</span></span><span class="m-i">{icon("route")}Over the network, no account needed</span><span class="m-i">{icon("fixes")}<a href="#">4 updates close it</a></span><span class="m-i">{icon("calendar")}{sum(1 for x in xs if x['verdict'] == 'exposed' and x['due'] < TODAY)} of {len(o['exposed'])} late</span></div></div>
{top}<div class="cols c-21 gap-t"><div>{ans}</div><div>{side}</div></div>'''
    return shell(id, "Findings", body, "By CVE", w=w, **kw)
def build(): write("cve.html", page())
if __name__ == "__main__": build()
