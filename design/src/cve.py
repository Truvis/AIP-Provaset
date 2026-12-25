"""One CVE on all machines: who has it, who does not and why, and where nobody can tell."""
from parts import *
from findings import fhref, lhref, slug
from finding import attacks_panel, reports_panel, where, SITE, TRACKER
from intel import INTEL
ANSWERS = [  # key, mark, tone, good news?, title, sentence. The order and the words of audiences.md section 3.6
 ("exposed", "v-exposed", "x", "has", "Have it, exposed", "The version is older than the fix, the part is in use, and nothing prevents the attack"),
 ("byver", "v-byver", "", "has", "Have it, by version", "The version is older than the fix. No setting was looked at"),
 ("undecided", "v-unknown", "u", "has", "Have it, exposure unknown", "The flaw is there. A value that decides was not read"),
 ("stopped", "v-stopped", "", "has", "Have it, not exposed", "The flaw is there, and a setting keeps it from being reached"),
 ("old", "no-read", "u", "open", "Not known: not read today", "Login, network or host key. The last good scan is older"),
 ("never", "no-read", "u", "open", "Not known: never read", "The host key waits for approval"),
 ("nostatement", "question", "u", "open", "Not known: no statement for this system", "The vendor says nothing about this CVE for the release"),
 ("web", "globe", "u", "open", "Not known: a web address", "A web check cannot see this package"),
 ("repaired", "v-resolved", "d", "not", "Repaired", "The fixed version or a later one was read today at 05:12 UTC"),
 ("notaffected", "v-stopped", "", "not", "Not affected", "The vendor says so, or the code on this release is older than the flaw"),
 ("notinstalled", "box", "", "not", "Not installed", "The package is not on the machine")]
def build(w, name, cve):
    a = w.answers(cve); d, c, x = DET.get(cve), CVES.get(cve), INTEL.get(cve, {}); n = lambda k: sum(len(a[i]) for i, _, _, g, _, _ in ANSWERS if g == k); has = {f["m"]["name"]: f for f in w.f if f["id"] == cve}
    title = d["title"] if d else c["title"] if c else x.get("title", ""); att = attack(cve, bool(x.get("listed")) or bool(c and c["kev"])); fs = list(has.values()); late = sum(f["late"] for f in fs); pr = (fs or [None])[0]
    chips = chip(ATT[att][1], ATT[att][0], "used" if att == "used" else "") + (chip(f'{(d["severity"]["label"] if d else c["prio"]).capitalize()}{", CVSS " + str(d["severity"]["cvss_v3"] if d else c["cvss"]) if d or c and c["cvss"] else ""}') if d or c else "") + (chip("Needs an account on the machine") if d and "AV:L" in d["severity"]["vector"] else "") + (chip(x["how"][0], "", "id") if x.get("how") else "")
    parts_ = [("x", len(a["exposed"]), "Have it, exposed"), ("v", len(a["byver"]), "By version"), ("u", len(a["undecided"]), "Exposure unknown"), ("s", len(a["stopped"]), "Not exposed"), ("n", n("open"), "Not known"), ("r", len(a["repaired"]), "Repaired"), ("o", len(a["notaffected"]) + len(a["notinstalled"]), "Not affected or not installed")]
    proof = [f"{num(len(a[k]))} {t}" for k, t in (("exposed", "exposed"), ("byver", "by version"), ("undecided", "undecided"), ("stopped", "not exposed")) if a[k]]
    big = lambda k, t, s: f'<div><span class="big">{num(k)}</span><div><b>{t}</b><small>{s}</small></div></div>'
    unread = len(a["old"]) + len(a["never"])
    head_ = f'''<section class="field cve-h"><div class="hd"><div><nav class="crumb" aria-label="Position"><a href="detections.html">CVEs</a>{ic("next")}<span>{", ".join(sorted({f["source"] for f in fs})) or x.get("short", "").partition(",")[0]}</span></nav><h1>{cve}</h1><p class="ttl">{e(title)}</p><div class="names">{chips}</div></div><div class="acts">{act("Watch", "watch", "", "eye")}{act(f"Check these {num(n('has'))} again", "check-again", "", "again") if n("has") else ""}{act("Make a threat brief", "brief", "main", "reports")}</div></div>
<div class="three">{big(n("has"), "machine has it" if n("has") == 1 else "machines have it", ", ".join(proof) + (f". {late} late" if late else "") if proof else "None of those that were read")}{big(n("open"), "not known", f"{unread} could not be read" if unread else "")}{big(n("not"), "do not have it", "Each with its reason")}</div>
{bar(parts_, "t", "Machines")}{key([(k, t, None, "") for k, m, t in parts_ if m])}</section>'''
    def inside(k, ms):
        if k in ("exposed", "byver", "undecided", "stopped"):
            r = [has[m["name"]] for m in ms if m["name"] in has]; r.sort(key=w.urgent); shown = r[:4 if d else 2]; k4 = len(shown)
            state = lambda f: {"todo": "To do", "doing": "In progress", "wait": "Waiting for a check"}[f["task"]["state"]] + (f", {f['task']['who']}" if f["task"]["who"] else "") if f["task"] else "To do"
            body = table([("Machine", ""), ("Installed", ""), ("Due", "nw"), ("Work", "")], [(host(f["m"], fhref(w, f), True) + f'<small>{e(f["os"])}, {own(f["owner"])}</small>', ver(f["have"], f["fix"]), due(f["due"], True) if f["due"] else '<span class="q">No date</span>', f'<span class="late">Not checked since {date(f["m"]["last"].date())}</span>' if f["m"]["fail"] else state(f)) for f in shown])
            rest = r[k4:]; return body + (f'<div class="in-f"><span class="q">{k4} of {len(r)} shown</span><a href="findings-product.html#p-{slug(r[0]["pkg"])}">All findings of {e(r[0]["pkg"])}</a></div>' if rest else "")
        why = Counter({"login": "The machine did not accept the key", "unreachable": "No answer on port 22", "hostkey": "The host key changed", "approval": "The host key waits for approval"}[m["fail"]["cause"]] if m["fail"] else m["os"] or "Web address" for m in ms)
        return rows([("", "", t, "", num(z)) for t, z in why.most_common(5)]) + f'<div class="names">{"".join(f"<span class={Q}tag{Q}>{short(m)}</span>" for m in ms[:6])}{f"<span class={Q}q sm{Q}>and {num(len(ms) - 6)} more</span>" if len(ms) > 6 else ""}</div>' + (f'<div class="in-f"><a href="start-security.html#unchecked">What to do about it</a></div>' if k in ("old", "never") else "")
    o = "".join(f'<details class="ans"{" open" if first else ""}><summary><span class="ic {tone}">{ic(i)}</span><span class="mid">{num(len(a[k]))}</span><span><b>{t}</b><small>{s}</small></span>{ic("next")}</summary><div class="in">{inside(k, a[k])}</div></details>' for (k, i, tone, _, t, s), first in ((y, z == 0 and y[3] == "has") for z, y in enumerate([q for q in ANSWERS if a[q[0]]])))
    if not n("has"): o = note(f'No machine that was read today has it. For {num(n("open"))} machines nobody can say. That is not the same as “nobody has it”.', "question", "fact") + '<div class="gap2"></div>' + o
    if d: fixed = [(SYS.get(k, ""), r["fixed"] if r["status"] == "fixed" else "Not affected", sum(1 for f in fs if f["m"]["osk"] == k)) for k, r in d["rows"].items() if k in SYS]
    elif c: fixed = [(SYS[k], v[1], sum(1 for f in fs if f["m"]["osk"] == k)) for k, v in c["fixed"].items()]
    else: fixed = []
    fixed.sort(key=lambda r: (-r[2], r[0])); more = [("a", date(min(f["first"] for f in fs), True), "First seen here", f'On {short(min(fs, key=lambda f: f["first"])["m"])}')] if fs else []
    fx = panel("Fixed in", "fixes", table([("System", ""), ("Version", ""), ("Need it", "r")], [(t, ver(v) if v != "Not affected" else '<span class="q">Not affected</span>', zero(m)) for t, v, m in fixed], "keep") if fixed else '<p class="q">The version data of content 42 has no row for this CVE. An update of the content can bring it.</p>', foot="The number is the machines that still need it." if fixed else "")
    ev = [(ATT["used"][0], "x", b, t_, "") for c_, t_, b, _ in x.get("line", []) if c_ == "x"] + [("code", "", b, t_, "") for c_, t_, b, _ in x.get("line", []) if "Code" in b] + ([("v-" + min(fs, key=lambda f: f["first"])["v"], "", f'First seen here on {short(min(fs, key=lambda f: f["first"])["m"])}', date(min(f["first"] for f in fs), True), "")] if fs else [])
    det = kv([("Reviewed", "By " + d["reviewed"] if d["reviewed"] else "By no person yet"), ("Lab test", "Yes, on vulnerable, fixed and switched-off machines" if d["tier"] == "T1" else "No"), ("Reads", "Package, version and settings" if d["exposure"] else "Package and version")]) if d else kv([("Origin", "Version data alone"), ("Reads", "Package and version"), ("Reviewed", "The batch, not each flaw")]) if c else '<p class="q">Content 42 has no detection and no version data for this CVE. The answers above come from the lists of installed packages.</p>'
    side = f'<div class="aside">{fx}{panel("What changed", "clock", rows(ev)) if ev else ""}{panel("The detection" if d else "The data", "detections", det, end=f'<a href="detection-{cve.lower()}.html">Open it</a>' if d else "")}</div>'
    body = f'{head_}<div class="with-side right"><div class="fmain">{panel("The answer for each machine", "machines", o, count=f"{num(w.n)} machines, content 42", end=act("Export", "export", "s", "download"))}{attacks_panel(cve, att, more)}{reports_panel(cve)}</div>{side}</div>'
    page(w, name, cve, body, "detections")
