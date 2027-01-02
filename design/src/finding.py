"""One finding: verdict with the fix first, the chain of checks, attacks, reports, details, and the work at the side.
The same function makes every state of it, because every part comes from the data."""
from parts import *
from findings import fhref, chref, lhref, slug
from intel import INTEL, READ, TICKETS
FAMILY = {"debian": "the dpkg status file", "ubuntu": "the dpkg status file", "rhel": "the rpm database", "alpine": "the apk database", "rocky": "the rpm database"}
SOURCE = {"debian-security-tracker": "Debian security tracker", "ubuntu-osv": "Ubuntu security notices", "ubuntu-cve-tracker": "Ubuntu CVE tracker", "redhat-security-data-api": "Red Hat security data", "alpine-secdb": "Alpine secdb", "nginx.org": "nginx.org"}
TRACKER = {"debian": ("Debian security tracker", "https://security-tracker.debian.org/tracker/"), "ubuntu": ("Ubuntu security notices", "https://ubuntu.com/security/"), "rhel": ("Red Hat security data", "https://access.redhat.com/security/cve/"), "rocky": ("Red Hat security data", "https://access.redhat.com/security/cve/"), "alpine": ("Alpine secdb", "https://security.alpinelinux.org/vuln/")}
SITE = {"www.cve.org": "CVE record", "www.cisa.gov": "CISA list", "security-tracker.debian.org": "Debian tracker", "ubuntu.com": "Ubuntu", "access.redhat.com": "Red Hat", "www.openssh.com": "OpenSSH release notes", "sourceware.org": "glibc advisory", "www.sudo.ws": "sudo advisory", "mailman.nginx.org": "nginx advisory", "nvd.nist.gov": "NVD"}
once_ = lambda w, n: n if w.key == "500" else f"../500/{n}"   # drawn once, with 500 machines
def machine(w, m, tab=""):
    """The page of a machine, or one of its parts."""
    from machines import mhref
    return mhref(w, m, tab)
where = lambda u: re.sub(r"^https://([^/]+).*", r"\1", u)
fam = lambda m: (m["osk"] or "").split("-")[0]
RESTART = {"glibc": ("restart", "Programs use the new library after they start again, so plan a restart"), "openssh": ("again", "The ssh server starts again. Open sessions stay"), "systemd": ("restart", "Restart in your next window"), "git": ("check", "No restart"), "sudo": ("check", "No restart"), "openssl": ("again", "Restart the services that use TLS"), "gnutls28": ("again", "Restart the services that use TLS"), "expat": ("again", "Restart the services that read XML"), "nginx": ("again", "nginx starts again, a short break")}
BINARY = {"glibc": "libc6 libc-bin", "openssh": "openssh-client openssh-server openssh-sftp-server", "git": "git", "expat": "libexpat1", "systemd": "systemd libsystemd0 udev", "gnutls28": "libgnutls30", "openssl": "openssl libssl3", "curl": "curl libcurl4", "krb5": "libkrb5-3 libgssapi-krb5-2", "libxml2": "libxml2", "sudo": "sudo", "nginx": "nginx", "cups-filters": "cups-browsed cups-filters", "libarchive": "libarchive13", "python3.11": "python3.11", "sqlite3": "libsqlite3-0", "tar": "tar", "vim": "vim", "perl": "perl"}
def command(f):
    p, s = f["pkg"], fam(f["m"])
    if s in ("debian", "ubuntu"): return f"sudo apt-get update && sudo apt-get install --only-upgrade {BINARY.get(p, p)}"
    if s == "alpine": return f"sudo apk update && sudo apk upgrade {p}"
    return f"sudo {'yum' if f['m']['osk'] == 'rhel-7' else 'dnf'} upgrade {p}"
def came_from(p, f):
    if p.startswith("os."): return "/etc/os-release"
    if p.startswith("pkg."): return FAMILY[fam(f["m"])]
    m = re.match(r"unit\.(.+)\.(enabled|active)$", p)
    if m: return f"systemctl is-{m[2]} {m[1]}"
    for a, b in (("sshd", "sshd -T"), ("proc.", "process list"), ("listening", "ss -H -lntu"), ("nginx", "nginx configuration, includes followed"), ("kv.", "the file named in the path"), ("http.", "answer to GET /"), ("product.", "nginx -v")):
        if p.startswith(a): return b
    return ""
val = lambda v: "true" if v is True else "false" if v is False else " ".join(map(str, v)) if isinstance(v, list) else str(v)
def reads(items, f):
    """Values that were read from this machine. What was read and is off comes last, in one line."""
    on = [r for r in items if r[1] is not False][:4]; off = [r for r in items if r[1] is False]
    if not on: on, off = off[:2], off[2:]
    name = lambda p: re.sub(r"^kv\.(/\S+?(?:\.conf|ssh_config))\.(\w+)$", r"\2 in \1", p) if re.search(r"(conf|ssh_config)\.\w+$", p) else p.replace("kv.", "", 1) if p.startswith("kv.") else p
    o = "".join(f'<div><dt>{e(name(p))}</dt><dd>{e(val(v)) if v is not None else "<span class=" + Q + "miss" + Q + ">not read</span>"}</dd><dd class="src">{e(c or came_from(p, f))}</dd></div>' for p, v, c in on)
    return f'<dl class="reads">{o}</dl>' + (f'<p class="also">Also read, and off: {", ".join(e(re.sub(r"^unit.|.enabled$|.active$", "", p)) for p, _, _ in off)}</p>' if off else "")
def versions(f, a="Installed", b="Fixed in"): return f'<dl class="reads words"><div><dt>{a}</dt><dd>{ver(f["have"], f["fix"])}</dd></div><div><dt>{b}</dt><dd>{ver(f["fix"], f["have"])}</dd></div></dl>'
def said(q, extra=""): return f'<blockquote class="said"><p>{e(q["quote"])}</p><footer>{ext(SITE.get(where(q["url"]), where(q["url"])), q["url"])}{". " + extra if extra else ""}</footer></blockquote>'
COND = {"CVE-2024-6387": "The ssh server runs and is set to start.", "CVE-2021-23017": "A resolver is set in nginx.", "CVE-2022-41741": "The nginx configuration uses the mp4 directive.", "CVE-2024-47176": "cups-browsed takes the old CUPS protocol from the network.", "CVE-2025-26465": "The ssh client asks DNS for host keys."}
NOT = {"CVE-2022-41741": "No mp4 directive is in the nginx configuration.", "CVE-2021-23017": "No resolver is set in nginx.", "CVE-2024-47176": "The service does not take the old CUPS protocol from the network."}
STEP = {"live": "v-exposed", "half": "v-byver", "gap1": "v-unknown", "stop1": "v-stopped", "": "v-banner", "off": "v-noversion", "ok1": "v-resolved"}
def chain(f):
    """The checks, each with: name, result, sentence, tone, what was read, what it rests on, and the word for the short chain."""
    m, v, out = f["m"], f["v"], []; d = DET.get(f["id"]) if f["own"] else None; T = "half" if v == "byver" else "live" if v == "exposed" else ""
    if v == "resolved": return [("Version", "Has the fix.", "The installed package was repaired.", "ok1", f'<dl class="reads words"><div><dt>Before</dt><dd>{ver(f["have"], f["fix"])}</dd></div><div><dt>Read on {date(f["end"])}</dt><dd>{ver(f["fix"], f["have"])}</dd></div></dl><p class="also">From {FAMILY[fam(m)]}</p>', f'<p>{TRACKER[fam(m)][0]} names this version as the first one that is fixed.</p><p class="also">{ext(SITE.get(where(TRACKER[fam(m)][1]), ""), TRACKER[fam(m)][1] + f["id"])}</p>', "Has the fix"), ("Condition", "Not needed any more.", "", "off", '<p class="q">The version decides alone.</p>', "", "Not needed"), ("Mitigation", "Not needed any more.", "", "off", '<p class="q">The version decides alone.</p>', "", "Not needed")]
    if v == "noversion": return [("Version", "Cannot be compared.", "No vendor data covers this release.", "gap1", reads([(p, x, "") for p, x in f["ev"] if p.startswith(("os.", "pkg."))], f), f'<p>The detection has data for {len(d["rows"])} releases. {e(m["os"])} is not one of them, so nobody can say from it whether the installed version has the fix.</p>', "No vendor data"), ("Condition", "Not looked at.", "The version comes first.", "off", '<p class="q">Nothing was read.</p>', "", "Not looked at"), ("Mitigation", "Not looked at.", "", "off", '<p class="q">Nothing was read.</p>', "", "Not looked at")]
    if v == "banner": return [("Version", "Older than the fix, by its banner.", "The server says nginx/1.18.0.", "gap1", versions(f, "Announced", "Fixed upstream in"), "<p>Distributions repair old versions without changing the number in the banner. A banner raises a question and never answers it.</p>", "Only a banner"), ("Condition", "Not known.", "It cannot be seen from outside.", "off", '<p class="q">Whether a resolver is set was not read.</p>', said(d["exposure"]["ev"][0]), "Not visible"), ("Mitigation", "None known.", "", "off", '<p class="q">Nothing to read.</p>', "", "None known")]
    name, base = TRACKER[fam(m)]; row = (d["rows"].get(f.get("row")) if d else None) or {}; src = SOURCE.get(row.get("by"), name)
    out.append(("Version", "Older than the fix.", "The installed package has the flaw.", T, versions(f) + f'<p class="also">Package {e(f.get("binary") or f["pkg"])}, from {FAMILY[fam(m)]}</p>', f'<p>{src} names {ver(f["fix"])} as the first fixed version of {e(f["source"])} for {e(m["os"])}.</p><p class="also">{ext(SITE.get(where(base), where(base)), base + f["id"])}</p>', "Older than the fix"))
    if v == "byver":
        out.append(("Condition", "Not looked at.", "This finding rests on version data alone.", "off", '<p class="q">No setting was read for it. Nobody has written a detection for this flaw yet.</p>', "<p>Vendors list fixed versions. Whether a setting keeps the flaw from being reached is not in that data.</p>", "Not looked at"))
        return out + [("Mitigation", "Not looked at.", "", "off", '<p class="q">Nothing was read.</p>', "", "Not looked at")]
    ev = [q for q in f["ev"] if not q[0].startswith(("os.", "pkg.", "product."))]; mit_ev = [q for q in ev if q[0].startswith("sshd.")] if f["id"] == "CVE-2024-6387" else []; cond = [(p, x, "") for p, x in ev if [p, x] not in mit_ev]; ex, mit = d["exposure"], d["mitigations"]; gap = stop = False
    if not ex: out.append(("Condition", "Always met.", "Programs with the setuid bit are part of every installation." if f["pkg"] == "glibc" else "The version decides alone.", T, '<p class="q">Nothing else had to be read.</p>', "<p>The vendor names no setting on which the flaw depends.</p>", "Always met"))
    elif v == "unknown":
        gap = True; rest = said(ex["ev"][0])
        if f["id"] == "CVE-2024-47176": items, t = [r for r in cond if "kv." not in r[0]] + [("kv./etc/cups/cups-browsed.conf", None, "permission denied")], "The service listens. The file that says who may send to it could not be read."
        else: items, t = [r for r in cond if "verifyhostkeydns" not in r[0]] + [("verifyhostkeydns in /etc/ssh/ssh_config", None, "the file does not set it")], "The option can also be set for one user. Provaset does not read home directories."
        out.append(("Condition", "Not known.", t, "gap1", reads(items, f), rest, "One value not read"))
    elif v == "stopped" and f["basis"] != "mitigation_applied": stop = True; out.append(("Condition", "Not met.", NOT.get(f["id"], ""), "stop1", reads(cond, f), said(ex["ev"][0]), "Not met"))
    else: out.append(("Condition", "Met.", COND[f["id"]], T, reads(cond, f), said(ex["ev"][0], "" if ex["origin"] == "quoted" else "Provaset worded the condition"), "The part is in use"))
    after = "off" if gap or stop else T
    if not mit: out.append(("Mitigation", "None known.", "Only the update helps.", after, '<p class="q">Nothing to read.</p>', "<p>The vendor documents no setting that prevents it.</p>", "Nothing prevents it"))
    elif f["id"] == "CVE-2024-6387":
        r = [(p, x, "") for p, x in mit_ev] or [("sshd.logingracetime", None, "sshd -T: permission denied")]
        if f["basis"] == "mitigation_applied": out.append(("Mitigation", "In place.", "LoginGraceTime is 0, so the unsafe code is not reached.", "stop1", reads(r, f) + '<p class="also">It has a price: connection slots can be used up.</p>', said(mit[0]["ev"][0]), "In place"))
        elif not mit_ev: out.append(("Mitigation", "Not known.", "LoginGraceTime could not be read. That does not lower the verdict.", after, reads(r, f), said(mit[0]["ev"][0]), "Not read"))
        else: out.append(("Mitigation", "Not in place.", "Only LoginGraceTime 0 would prevent the flaw.", after, reads(r, f), said(mit[0]["ev"][0]), "Nothing prevents it"))
    else:
        st, t, s = ("Not known.", "It stands in the same file.", "Not read") if gap else ("In place.", "The setting of the vendor is there.", "In place") if stop else ("Not in place.", "The setting that would prevent it is not there.", "Nothing prevents it")
        out.append(("Mitigation", st, t, after, reads([(p, x, "") for p, x in ev if "browseremoteprotocols" in p], f) if any("browseremoteprotocols" in p for p, _ in ev) else '<p class="q">Not read, see above.</p>', said(mit[0]["ev"][0]), s))
    return out
END = {"resolved": ("ok1", "A scan has read the fixed version. Only a scan can close a finding."), "exposed": ("live", "Every link holds."), "byver": ("half", "The version is old. Whether the flaw can be reached here was not looked at."), "unknown": ("gap1", "One link could not be read. Unknown counts as open."), "stopped": ("stop1", "The flaw is there and cannot be reached today. The update is still needed."), "noversion": ("gap1", "The package is installed. Whether it has the flaw is not known."), "banner": ("gap1", "Add this machine with access over SSH to get a firm answer.")}
HEADLINE = {"resolved": ("d", "Repaired and checked", "A scan has read the fixed version on this machine."), "exposed": ("x", "Exposed", "This machine has the flaw, the affected part is in use, and nothing on it prevents the attack."), "byver": ("", "Exposed by version", "The installed version has the flaw. Nobody has looked whether it can be reached on this machine."), "unknown": ("u", "Affected, exposure unknown", "The flaw is here. One value that decides about exposure was not read."), "stopped": ("s1", "Affected, not exposed", "The flaw is here, and the settings of this machine keep it from being reached."), "noversion": ("u", "Version unknown", "The package is installed, and there is no vendor data for this release to compare it with."), "banner": ("u", "Potential, by banner only", "The version in the banner is affected. A banner is not proof.")}
SETFACL = "sudo setfacl -m u:provaset:r /etc/cups/cups-browsed.conf"
def verdict_box(w, f, cid=""):
    tone, t, s = HEADLINE[f["v"]]; acc = f.get("exception"); cs = chain(f); end = END[f["v"]]
    if f["used"]: t += ", and attackers use this flaw" if f["v"] == "exposed" else ". Attackers use this flaw"
    if acc: tone, t, s = "a", f'Risk accepted until {longdate(acc["until"])}', f'{acc["who"]} accepted it on {longdate(acc["since"])}: {acc["why"]} The machine is still exposed.'
    mini = "".join(f'<li class="{c[3]}">{ic(STEP[c[3]])}<b>{c[0]}</b><small>{c[6]}</small></li>' for c in cs) + f'<li class="{end[0]}">{ic("v-" + f["v"])}<b>{VERD[f["v"]].partition(",")[0]}</b><small>{ {"exposed": "Every link holds", "byver": "Version alone", "unknown": "One link not read", "stopped": "One link stops it", "resolved": "Proven by a scan"}.get(f["v"], "No firm answer")}</small></li>'
    u = w.updates_.get((f["os"], f["pkg"]), dict(ver=f["fix"], on={f["m"]["name"]})) if f["fix"] and f["v"] != "resolved" else None
    if f["v"] == "resolved": fix = f'<h3>Nothing to do</h3><p>Closed by the scan of {longdate(f["end"])}, 05:12 UTC, {pl((f["end"] - f["first"]).days, "day")} after it was first seen{", in time" if f["end"] <= f["due"] else ", later than its date"}. If the old version comes back, this finding opens again.</p>'
    elif u:
        others = len(u["on"] - {f["m"]["name"]}); higher = f'<p>Version {ver(u["ver"])} also closes the other findings of this package here.</p>' if u["ver"] != f["fix"] else ""
        rs = RESTART.get(f["pkg"], ("again", "Restart the programs that use it"))
        fix = f'<h3>Install {f["source"]} {ver(f["fix"])} or later</h3>{higher}{cmd(command(f))}<p class="facts"><span>{ic(rs[0])}{rs[1]}</span>{f"<span>{ic('machines')}<a href='findings-product.html#p-{slug(f['pkg'])}'>{pl(others, 'other machine needs', 'other machines need')} the same update</a></span>".replace("'", Q) if others > 0 else ""}</p>'
        if f["id"] == "CVE-2024-47176" and f["v"] == "unknown": fix = f'<h3>For a clear answer first, make one file readable</h3>{cmd(SETFACL)}<p class="facts"><span>It gives the account <code>provaset</code> read access to this one file. Then check again.</span></p>' + fix
    elif f["v"] == "banner": fix = f'<h3>Add this machine with access over SSH</h3><p>Then Provaset reads the installed package and gives a firm answer. <a href="{once_(w, "machine-new.html")}">Add it</a></p>'
    else: fix = '<h3>No fixed version is known for this release</h3><p>Ask the vendor, or accept the risk with a reason and an end.</p>'
    old = note(f'This machine was not checked since {longdate(f["m"]["last"].date())}. The finding is as old as that, and it stays open.') if f["m"]["fail"] else ""
    return f'<section class="verdict {tone}" id="verdict" data-part><header>{ic("v-accepted" if acc else "v-" + f["v"])}<h2>{t}</h2><p>{s}</p></header>{old}<ol class="mini" aria-label="The checks in short">{mini}</ol><div class="do">{fix}</div></section>'
def chain_panel(w, f):
    end = END[f["v"]]; d = DET.get(f["id"]) if f["own"] else None
    li = "".join(f'<li class="{c[3]}"><div class="c1"><h3>{c[0]}</h3><p class="res">{c[1]}</p><p class="q">{c[2]}</p></div><div class="w">{ic(STEP[c[3]])}</div><div class="c2">{c[4]}</div><div class="c3">{c[5]}</div></li>' for c in chain(f))
    who = f'Detection reviewed by {d["reviewed"]}' if d and d["reviewed"] else "Detection not reviewed by a person" if d else "Version data, no detection"
    lab = ", tested in the lab on vulnerable, fixed and switched-off machines" if d and d["tier"] == "T1" else ""
    li += f'<li class="end {end[0]}"><div class="c1"><h3>Verdict</h3></div><div class="w">{ic("v-" + f["v"])}</div><div class="c2"><p class="res">{VERD[f["v"]] if f["v"] in ("exposed", "byver", "resolved") else HEADLINE[f["v"]][1]}</p><p>{end[1]}</p><p class="also">{who}{lab}. {"Content 42" if f["v"] != "resolved" else "The content of that day"}.</p></div></li>'
    return panel("How this verdict was reached", "detections", f'<div class="chain-h" aria-hidden="true"><span>Check</span><span>Read on this machine</span><span>What it rests on</span></div><ol class="chain">{li}</ol>', id="checks", end=f'<a href="{machine(w, f["m"], "log")}">The lines of the log</a>')
def steps_of_time(line): return "" if len(line) < 2 else '<ol class="tl">' + "".join(f'<li class="{c}"><time>{t}</time><b>{a}</b>{b}</li>' for c, t, a, b in line) + "</ol>"
link_in = lambda t: re.sub(r"\{([^|{}]+)\|([^}]+)\}", lambda m: "From " + ext(m[1], m[2]), t)
def attacks_panel(f_id, att, more=(), h="h2"):
    x = INTEL.get(f_id); foot = "This says what attackers do elsewhere. It does not say that you were attacked."
    if not x:
        a = ASSESSED.get(f_id); t = {"code": f"<b>Exploit code is public. No report of attacks was found</b> in 4 sources, last read today.", "none": f"<b>No report of attacks was found</b> in 4 sources, last read today.", "unknown": "<b>Not known.</b> Nobody has assessed this flaw, and no list names it."}[att]
        d = f' CISA assessed it on {longdate(day(a[1]))} and saw {"code, no attacks" if att == "code" else "none"}.' if a else ""
        return panel("Attacks", "flag", f'<p class="lede">{t}{d}</p>{steps_of_time(more) if more else ""}<p class="q sm">Read for this answer: {READ}.</p>', id="attacks", foot=foot)
    says = table([("Source", ""), ("What it says", "full"), ("Day", "nw")], [(f'<b>{a}</b><small>{b}</small>', f'{t} {ext(l, u)}', d) for a, b, t, u, l, d in x["says"]])
    how = f'<div><h3>{ic("route")}{"How they get in" if x.get("since") else "How they would get in"}</h3>' + (f'<p>{ext(x["how"][0], "https://attack.mitre.org/techniques/" + x["how"][0] + "/", "chip id")} <b>{x["how"][1]}</b></p><p>{x["how"][2]}<small>{x["how"][3]}</small></p>' if x["how"] else '<p class="q">No technique has been reviewed for this flaw yet.</p>') + "</div>"
    look = f'<div><h3>{ic("eye")}Where to look for traces</h3><ul>{"".join(f"<li>{link_in(l)}</li>" for l in x["look"])}<li class="late">Whether a machine keeps such logs is not read</li></ul></div>'
    named = f'<div><h3>{ic("user")}Named by sources</h3><p>{x["named"]}<small>No person has read it yet</small></p></div>' if x.get("named") else ""
    return panel("Attacks", "flag", f'<p class="lede">{x["lede"]}</p>{steps_of_time(x["line"] + list(more))}{says}<p class="q sm">{x["repeat"]}</p><div class="quad">{how}{look}{named}<div><h3>{ic("clock")}Read for this answer</h3><p class="q">{READ}. ATT&amp;CK is a registered trademark of The MITRE Corporation.</p></div></div>', id="attacks", foot=foot)
def tlp(l): return f'<span class="tlp {l}">TLP:{l.upper()}</span>' if l else ""
def reports_panel(cve, ticket=""):
    x = INTEL.get(cve, {}).get("reports", [])
    li = "".join(f'<li><span class="ic {c}">{ic(i)}</span><div><span class="t">{ext(t, u) if u.startswith("http") else f"<a href={Q}{u}{Q}>{t}</a>"}</span><small>{s}</small></div><span class="e">{tlp(l)}{" " + ic("external", label="On another site") if u.startswith("http") else ""}</span></li>' for i, c, t, u, s, l in x) + ticket
    body = f'<ul class="reps">{li}</ul>' if li else '<p class="q">Nobody has linked a report yet. TRUV.IS has none with proof of active use for this flaw.</p>'
    return panel("Reports and tickets", "book", body, id="reports", end=btn("Add a link", "../500/own-report-new.html", "s", "plus") + act("Make a threat brief", "brief", "s", "reports"))
def details_panel(f):
    d = DET.get(f["id"]); x = INTEL.get(f["id"], {}).get("vec"); s = d["severity"] if d else {}
    items = [("Reach", x and x[0]), ("Effort", x and x[1]), ("What it gives", x and x[2]), ("Weakness", x and x[3]), ("Score", f'{f["cvss"]}' + (f'<small class="mono">{s["vector"].replace("CVSS:3.1/", "").replace("/", "/<wbr>")}</small>' if s else "") if f["cvss"] else "Not scored in the feed"), ("CISA assessment", x and x[4])]
    refs = "".join(ext(SITE.get(where(r["url"]), where(r["url"])), r["url"]) for r in d["refs"]) if d else ext("CVE record", "https://www.cve.org/CVERecord?id=" + f["id"]) + ext(*TRACKER[fam(f["m"])][:1], TRACKER[fam(f["m"])][1] + f["id"])
    return panel("Details of the flaw", "file", f'{f"<p>{e(d["summary"])}</p><div class={Q}gap2{Q}></div>" if d else ""}{kv(items, "even")}<div class="gap2"></div><div class="facts refs">{refs}</div>', id="details", foot=f'<div class="acts">{act("Evidence as a file", "evidence", "s", "download")}{act("Show as data", "data", "s", "code")}{btn("The detection" if d else "The version data", f"detection-{f['id'].lower()}.html" if d else "../500/detection-version.html", "s", "detections")}</div>')
def rule(f):
    if f["v"] in ("unknown", "noversion", "banner"): return "An undecided finding has no date"
    if f["v"] == "stopped": return "Not exposed has no date"
    return f"{USED_DAYS} days, because attackers use it" if f["kev"] else f"{DAYS[f['prio']]} days, because the priority is {f['prio']}"
def talk(w, f):
    """Comments and changes in one stream, the newest first."""
    n = f["m"]["name"]; t = f["task"]; who = (t or {}).get("who"); c = lambda p, d, x: f'<li class="say1">{avatar(p)}<div><p class="by"><b>{p}</b> {d}</p><p>{x}</p></div></li>'; ev = lambda i, tone, d, x: f'<li class="ev"><span class="ic {tone}">{ic(i)}</span><div><p class="by">{d}</p><p>{x}</p></div></li>'; o = []
    last = f["m"]["last"]; o.append(ev("scans", "", f"{f"{date(f['end'])}, 05:12" if f['v'] == 'resolved' else 'Today, 05:12' if not f['m']['fail'] else date(last.date()) + f', {last:%H:%M}'}, by a scan", "Closed. The fixed version was read" if f["v"] == "resolved" else f"Checked, still {VERD[f['v']].lower().partition(',')[0]}"))
    if f["id"] == "CVE-2023-4911" and n.startswith("payments-ledger"): o = [c("S. Brandt", "today, 07:12", "db-replica-01 has it too and is late. I take it into the window on Sunday.")] + o + [c("T. Nakamura", "yesterday, 18:20", "The image build is fixed. I replace the worker on Monday at 20:00, no need to patch it by hand."), ev("user", "", "24 Dec, 15:02, by T. Nakamura", "To do is now In progress"), c("J. Hale", "20 Dec, 09:12", "It comes from the image and not from the machine. <b>@Platform</b>, can you look at the base image?"), ev("link", "", "20 Dec, 09:10, by J. Hale", "Linked OPS-2291 and the report of the team")]
    elif t and t["state"] == "wait": o.append(ev("check", "", f"{t['reported'].capitalize()}, by {t['who']}", "Reported as installed. A scan has to prove it"))
    elif who: o.append(ev("user", "", f"{date(max(f['first'], dt.date(2026, 12, 20)))}, by {who}", "To do is now In progress"))
    if f.get("exception"): x = f["exception"]; o.append(ev("v-accepted", "", f"{date(x['since'])}, by {x['who']}", f"Risk accepted until {longdate(x['until'])}"))
    if f["due"]: o.append(ev("calendar", "", f"{date(f['first'])}, by the rule", f"Due on {date(f['due'])}: {rule(f).partition(',')[0]}"))
    was = "exposed" if f["v"] == "resolved" else f["v"]; o.append(ev("v-" + was, "x" if was == "exposed" else "", f"{date(f['first'])}, by a scan", f"First seen, {VERD[was].lower().partition(',')[0]}")); return o
def change(f, who):
    """Owner, date and ticket by hand. The fields lie in their labels, because the drawer takes the ids away."""
    sel = lambda n, l, os_, cur: f'<label class="lf">{l}<select name="{n}">{"".join(f"<option{' selected' if o == cur else ''}>{o}</option>" for o in os_)}</select></label>'
    return f'<details class="more"><summary>Change</summary><form class="form" action="actions.html#save-task">{sel("who", "Works on it", ["Nobody"] + list(PEOPLE), who or "Nobody")}<label class="lf">Owner<input class="in" name="owner" value="{own(f["owner"])}"></label><label class="lf">Due<input class="in" type="date" name="due" value="{f["due"].isoformat() if f["due"] else ""}"></label><label class="lf">Ticket<input class="in" type="url" name="ticket" placeholder="https://"></label><button class="btn s" type="submit">Save</button></form></details>'
def work_side(w, f):
    t = f["task"]; st = "done" if f["v"] == "resolved" else t["state"] if t else "todo"; order = ["todo", "doing", "wait", "done"]; k = order.index(st); who = t["who"] if t else ""; acc = f.get("exception")
    steps = "".join(f'<li class="{"was" if i < k else "is" if i == k else ""}"{" aria-current=" + Q + "step" + Q if i == k else ""}>{x}</li>' for i, x in enumerate(("To do", "In progress", "Waiting for a check", "Done, only by a scan")))
    other = f'<details class="menu"><summary class="btn s">Move to{ic("chevron")}</summary><div class="pop">{"".join(act(x, "move", "item") .replace("btn item", "item") for i, x in enumerate(("To do", "In progress", "Waiting for a check")) if i != k)}<p>Done is set by a scan. Nobody can set it by hand.</p></div></details>'
    first = "" if st == "done" else act("Check again", "check-again", "main s", "again") if st == "wait" else act("I installed it", "installed", "main s", "check") if who else act("Take it", "take", "main s", "user") + act("I installed it", "installed", "s", "check")
    team = own(f["owner"]); link = f'<a href="task-{t["id"][2:]}.html">Install {t["pkg"]} on {pl(t["n"], "machine")}</a><small>{t["proven"]} of {t["n"]} proven</small>' if t else btn("Make a task", "task-new.html", "s", "plus") if f["fix"] and not acc and st != "done" else ""
    tick = f'{ext("OPS-2291", TICKETS + "OPS-2291")}<small>A link. Its state is not read</small>' if f["m"]["tag"] == "payments" and f["own"] else ""
    body = (f'<ol class="steps4" aria-label="State">{steps}</ol>{f'<div class="acts">{first}{other}</div>' if first else ""}<div class="gap2"></div>' if not acc else f'<div class="acts">{btn("Extend or end it", "exception.html", "s")}</div><div class="gap2"></div>') + kv([("Closed", f"{longdate(f['end'])}<small>by the scan of 05:12 UTC</small>" if st == "done" else ""), ("Works on it", person(who) if st != "done" else ""), ("Team", f'<span class="who">{avatar(f["owner"] or None)}{team}</span>'), ("Due", f"Not counted until {longdate(acc['until'])}" if acc else f"{date(f['due'], True)}<small>Closed {'in time' if f['end'] <= f['due'] else 'later than its date'}</small>" if st == "done" else (due(f["due"]) if f["due"] else "No date") + f"<small>{rule(f)}</small>"), ("Task", link), ("Ticket", tick)]) + (change(f, who) if st != "done" and not acc else "")
    s = talk(w, f); nc = sum("say1" in x[:20] for x in s); pick = "".join(f'<label><input type="radio" name="show" value="{v}"{" checked" if not i else ""}>{x}</label>' for i, (v, x) in enumerate((("all", "All"), ("comments", f"Comments {nc}"), ("changes", f"Changes {len(s) - nc}"))))
    stream = f'<div class="stream-box" tabindex="0" role="region" aria-label="Comments and changes"><ul class="stream">{"".join(s)}</ul></div><form class="write" action="actions.html#comment"><label class="sr" for="say">Write a comment</label><textarea id="say" name="text" placeholder="Write a comment. @ calls a person or a team"></textarea><div class="row"><span>Everybody here can read it. In no report</span><button class="btn s" type="submit">Comment</button></div></form>'
    return f'<aside class="aside follow" aria-label="Work">{panel("Work", "work", body, id="work-side").replace("<section ", "<section data-part ", 1)}{panel("Discussion", "comment", stream, "stream-p", f"<div class={Q}seg s{Q}>{pick}</div>")}</aside>'
def crumbs(w, f):
    """Where this finding stands: its list, its place in it, and the way to the ones before and after."""
    n = lambda *items: f'<nav class="crumb" aria-label="Position"><a href="findings.html">Findings</a>{"".join(ic("next") + x for x in items)}</nav>'
    if f.get("exception"): return n('<a href="exceptions.html">Exceptions</a>')
    if f["v"] == "resolved": return n('<a href="closed.html">Closed</a>')
    used = f["att"] == "used"; ls = [x for x in w.f if (x["att"] == "used" if used else x["v"] == f["v"])]; i = ls.index(f)
    where_ = lhref(w, "used" if used else {"banner": "noversion"}.get(f["v"], f["v"])); known = lambda j: 0 <= j < min(8, len(ls))   # the samples have pages for the first ones of each list
    pn = lambda j, r, t: f'<a rel="{r}" href="{fhref(w, ls[j])}" aria-label="{t}">{ic(r)}</a>' if known(j) else f"<span>{ic(r)}</span>"
    return n(f'<a href="{where_}">{ATT["used"][1] if used else VERD[f["v"]]}</a>', f'<span>{i + 1} of {num(len(ls))}</span>') .replace("</nav>", f'<span class="pn">{pn(i - 1, "prev", "Previous finding")}{pn(i + 1, "next", "Next finding")}</span></nav>')
def build(w, name, f):
    m = f["m"]; t = f["task"]; seen = f'<span class="late">{ic("no-read")}Not checked since {date(m["last"].date())}</span>' if m["fail"] else f'<span>{ic("clock")}Checked today, 05:12 UTC</span>'
    facts = f'<p class="facts"><span>{chip("Used in attacks", "flag-on", "used") if f["att"] == "used" else attacks(f["att"])}</span><span>{level(f["prio"])}{f" severity {f['cvss']}" if f["cvss"] else ""}</span><a class="cve" href="{chref(w, f["id"])}">{f["id"]}</a><span>{ic("machines")}{host(m, machine(w, m), True)}</span><span>{e(m["os"]) or "Web address"}</span><span>{ic("globe" if m["net"] else "lock")}{"Reachable from the internet" if m["net"] else "Inside only"}</span>{seen}</p>'
    h = f'<header class="ph" data-part><div>{crumbs(w, f)}<h1>{e(f["title"])}</h1>{facts}</div></header>'
    acc = f.get("exception"); now = f"Until {date(acc['until'], True)}" if acc else "Closed" if f["v"] == "resolved" else {"todo": "To do", "doing": "In progress", "wait": "Waiting for a check"}[t["state"] if t else "todo"] + (", " + due(f["due"], True) if f["due"] else "")
    stay = f'<div class="stay"><span class="v v-{"accepted" if f.get("exception") else f["v"]}">{ic("v-accepted" if f.get("exception") else "v-" + f["v"])}{VERD["accepted" if f.get("exception") else f["v"]]}</span><span class="of">{f["id"]} on {short(m)}</span><nav aria-label="Parts of this page">{"".join(f"<a href={Q}#{i}{Q}{' class=' + Q + 'to-work' + Q if i == 'work-side' else ''}>{x}</a>" for i, x in (("verdict", "Fix"), ("work-side", "Work"), ("checks", "Checks"), ("attacks", "Attacks"), ("reports", "Reports"), ("details", "Details")))}</nav><span class="st q">{now}</span><div class="acts">{"" if acc or f["v"] == "resolved" else btn("Accept or false alarm", once_(w, "exception-new.html"), "s hide-n")}{act("<span>Check again</span>", "check-again", "s", "again")}</div></div>'
    more = [("a", date(f["first"], True), "First seen here", f"{pl((TODAY - f['first']).days, 'day')} ago")] + ([("a", date(f["due"], True), "Due here", rule(f).partition(",")[0])] if f["due"] else []) + ([("d", date(f["end"], True), "Closed here", "By a scan")] if f["v"] == "resolved" else []); more.sort(key=lambda x: dt.datetime.strptime(x[1], "%d %b %Y"))
    ticket = f'<li><span class="ic">{ic("ticket")}</span><div><span class="t">{ext("OPS-2291, new image for the ledger workers", TICKETS + "OPS-2291")}</span><small>Payments, opened on 20 December 2026. Its state is not read</small></div><span class="e">{ic("external", label="On another site")}</span></li>' if m["name"].startswith("payments-ledger") and f["id"] == "CVE-2023-4911" else ""
    body = f'{h}{stay}<div class="fpage"><div class="fmain">{verdict_box(w, f)}{chain_panel(w, f)}{attacks_panel(f["id"], f["att"], more)}{reports_panel(f["id"], ticket)}{details_panel(f)}</div>{work_side(w, f)}</div>'
    page(w, name, f'{f["id"]} on {m["name"].partition(".")[0]}', body, "findings")
