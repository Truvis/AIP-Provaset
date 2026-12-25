"""The sample estates, 41 and 500 machines. Every number of every page is
counted here from ../data, once, so that it is the same wherever it stands.
Verdicts and version data are real results of the engine and real rows of the
feeds. Machines, people, dates, tasks, comments and reports are invented."""
import datetime as dt, json, os
from collections import Counter, defaultdict
DATA = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "data")
load = lambda n: json.load(open(os.path.join(DATA, n), encoding="utf-8"))
day = lambda s: dt.date.fromisoformat(s[:10]) if s else None
when = lambda s: dt.datetime.fromisoformat(s) if s else None
TODAY = dt.date(2026, 12, 25); FAR = dt.date(2099, 1, 1)
D = load("detections.json"); DET, CVES, ASSESSED = D["detections"], D["cves"], D["assessed"]
# The orders that hold in every list, chart and legend.
VERDICTS = ["exposed", "byver", "unknown", "noversion", "banner", "stopped"]
ATTACKS = ["used", "code", "none", "unknown"]
LEVELS = ["critical", "high", "medium", "low"]
STATES = ["xa", "x", "va", "v", "u", "s", "o", "nx", "n"]   # of a machine, the worst first
DAYS = {"critical": 15, "high": 30, "medium": 90, "low": 180}; USED_DAYS = 14   # the due dates of the sample policy
UNIT = {"payments": "Finance", "stores": "Shop", "web": "Shop", "database": "Infrastructure", "k8s": "Infrastructure", "edge": "Infrastructure", "build": "Engineering", "platform": "Infrastructure", "office": "Office"}   # unit:... tags
SYS = {"debian-12": "Debian 12", "debian-13": "Debian 13", "ubuntu-22.04": "Ubuntu 22.04", "ubuntu-24.04": "Ubuntu 24.04", "rhel-9": "RHEL 9", "rhel-8": "RHEL 8", "rhel-7": "RHEL 7", "debian-11": "Debian 11", "debian-10": "Debian 10", "ubuntu-20.04": "Ubuntu 20.04", "alpine-3.19": "Alpine 3.19"}

def attack(cve, kev):
    """One of four answers. There is no word for "not exploited"."""
    if kev: return "used"
    a = ASSESSED.get(cve)
    if cve == "CVE-2024-6387" or (a and a[0] == "poc"): return "code"
    return "none" if a else "unknown"

class Estate:
    def __init__(w, n):
        r = load(f"estate-{n}.json"); w.key, w.n = n, len(r["machines"]); w.days, w.weeks, w.moved, w.population = r["days"], r["weeks"], r["moved"], r["population"]
        w.scan = when(r["scan"]); w.ms = r["machines"]; w.m = {m["name"]: m for m in w.ms}
        for m in w.ms: m["last"] = when(m["last"]); m["fail"] = m.get("fail"); m["less"] = m.get("less"); m["unit"] = UNIT.get(m["tag"], ""); m["fs"] = []
        w.f = []; w.accepted = []
        for x in r["findings"]:
            d = DET[x["id"]]; f = dict(x, title=d["title"], cvss=d["severity"]["cvss_v3"], kev=d["kev"], own=True)
            (w.accepted if x.get("state") == "accepted" else w.f).append(f)
        for g in r["feed"]:
            for i, fixed in g["cves"]:
                c = CVES[i]; first = day(g["first"]); due = first + dt.timedelta(days=USED_DAYS if c["kev"] else DAYS[c["prio"]])
                for m in g["machines"]: w.f.append(dict(id=i, m=m, v="byver", prio=c["prio"], pkg=g["pkg"], source=g["pkg"], have=g["have"], fix=fixed, due=due.isoformat(), first=g["first"], title=c["title"], cvss=c["cvss"], kev=c["kev"], own=False, row=g["osk"]))
        for f in w.f + w.accepted:
            m = f["m"] = w.m[f["m"]]; f["due"], f["first"] = day(f["due"]), day(f["first"]); f["os"], f["owner"] = m["os"], m["owner"]; f["att"] = attack(f["id"], f["kev"])
            f["late"] = bool(f["due"] and f["due"] < TODAY and f["v"] in ("exposed", "byver")); f["used"] = f["att"] == "used" and f["v"] in ("exposed", "byver")
        w.f.sort(key=w.urgent)
        for f in w.f: f["m"]["fs"].append(f)
        w.exposed = [f for f in w.f if f["v"] == "exposed"]; w.exposed_on = {f["m"]["name"] for f in w.exposed}
        w.used = [f for f in w.f if f["used"]]; w.used_on = {f["m"]["name"] for f in w.used}; w.used_proven = {f["m"]["name"] for f in w.used if f["v"] == "exposed"}
        w.used_maybe = {f["m"]["name"] for f in w.f if f["att"] == "used"} - w.used_on
        w.late = [f for f in w.f if f["late"]]; w.late_exposed = [f for f in w.exposed if f["late"]]
        w.no = [m for m in w.ms if m["fail"]]; w.less = [m for m in w.ms if m["less"] and not m["fail"]]; w.read = w.n - len(w.no)
        w.verdicts = Counter(f["v"] for f in w.f); w.attacks = Counter(f["att"] for f in w.f); w.on = {f["m"]["name"] for f in w.f}
        for m in w.ms: m["state"] = w.state(m)
        w.states = Counter(m["state"] for m in w.ms)
        w.owners = w.group(lambda m: m["owner"]); w.units = w.group(lambda m: m["unit"])
        w.updates(r["fixes"])
    @staticmethod
    def urgent(f): return f["att"] != "used" or f["v"] not in ("exposed", "byver"), VERDICTS.index(f["v"]), f["due"] or FAR, LEVELS.index(f["prio"]), f["m"]["name"] if isinstance(f["m"], dict) else f["m"], f["id"]
    @staticmethod
    def state(m):
        """The worst that is known about a machine. "Not checked" comes first, because all else is then old."""
        vs = {f["v"] for f in m["fs"]}
        if m["fail"]: return "nx" if "exposed" in vs else "n"
        if any(f["used"] and f["v"] == "exposed" for f in m["fs"]): return "xa"
        if "exposed" in vs: return "x"
        if any(f["used"] for f in m["fs"]): return "va"
        if "byver" in vs: return "v"
        if vs & {"unknown", "noversion", "banner"}: return "u"
        return "s" if vs else "o"
    def group(w, by):
        """The same numbers for each group of machines, in the same order everywhere."""
        d = defaultdict(list)
        for m in w.ms: d[by(m)].append(m)
        out = {}
        for k, ms in d.items():
            fs = sorted((f for m in ms for f in m["fs"]), key=w.urgent); ms.sort(key=lambda m: (STATES.index(m["state"]), m["name"]))
            out[k] = dict(w.count(fs), n=len(ms), ms=ms, unchecked=sum(bool(m["fail"]) for m in ms), states=Counter(m["state"] for m in ms))
        return dict(sorted(out.items(), key=lambda kv: w.pressure(kv[1])))
    @staticmethod
    def count(fs):
        return dict(fs=fs, all=len(fs), exposed=sum(f["v"] == "exposed" for f in fs), used=sum(f["used"] for f in fs), late=sum(f["late"] for f in fs), late_exposed=sum(f["late"] and f["v"] == "exposed" for f in fs), verdicts=Counter(f["v"] for f in fs), on={f["m"]["name"] for f in fs}, exposed_on={f["m"]["name"] for f in fs if f["v"] == "exposed"}, used_on={f["m"]["name"] for f in fs if f["used"]}, used_proven=sum(f["used"] and f["v"] == "exposed" for f in fs))
    @staticmethod
    def pressure(g): return -g["used_proven"], -g["used"], -g["late_exposed"], -g["exposed"], -g["late"], -g["all"]   # urgency, never size alone
    def updates(w, fixes):
        have = defaultdict(list); best = {(x["os"], x["pkg"]): x["ver"] for x in fixes}
        for f in w.f:
            if f["fix"] and f["v"] != "banner" and (f["os"], f["pkg"]) in best: have[f["os"], f["pkg"]].append(f)
        w.updates_ = {}
        for (o, p), fs in have.items():
            c = w.count(fs); act = [f["due"] for f in fs if f["due"] and f["v"] in ("exposed", "byver")]
            w.updates_[o, p] = dict(c, os=o, pkg=p, ver=best[o, p], due=min(act, default=None), owners=Counter(w.m[m]["owner"] for m in sorted(c["on"])))
        w.fixes = sorted(w.updates_.values(), key=lambda u: (w.pressure(u)[0:2], u["due"] or FAR, -u["exposed"], -u["all"]))
        w.nofix = [f for f in w.f if not f["fix"] or (f["os"], f["pkg"]) not in best]
    def finding(w, cve, machine): return next(f for f in w.f + w.accepted if f["id"] == cve and f["m"]["name"].startswith(machine))
    def answers(w, cve):
        """For one CVE: every machine with its answer, by the ten answers of docs/research/audiences.md section 3.6."""
        has = {f["m"]["name"]: f for f in w.f + w.accepted if f["id"] == cve}; d = DET.get(cve); c = CVES.get(cve); out = defaultdict(list)
        pkg = {r["pkg"] for r in d["rows"].values()} if d else {v[0] for v in c["fixed"].values()} if c else set()
        for m in w.ms:
            f = has.get(m["name"])
            if not m["last"]: a = "never"
            elif m["fail"] and not (f and f["v"] == "exposed"): a = "old"
            elif f: a = {"exposed": "exposed", "byver": "byver", "unknown": "undecided", "noversion": "nostatement", "banner": "undecided", "stopped": "stopped"}[f["v"]]
            elif not m["osk"]: a = "web"
            elif d is None and c is None: a = "notinstalled"
            else:
                osk = m["osk"]; fixed = (d["rows"].get(osk) if d else c["fixed"].get(osk))
                if d and pkg == {"glibc"} and osk.startswith("alpine"): a = "notinstalled"
                elif d and fixed and fixed["status"] == "not_affected": a = "notaffected"
                elif fixed and w.installed(m, pkg, osk): a = "repaired"
                elif fixed: a = "notinstalled"
                elif d: a = "notaffected"
                else: a = "nostatement"
            out[a].append(m)
        return out
    def installed(w, m, pkg, osk):
        if pkg & {"glibc", "openssh", "openssl", "systemd", "curl", "krb5", "expat", "libxml2", "gnutls28", "sqlite3", "sudo", "tar", "perl", "openssh-portable"}: return True
        return bool(pkg & {"nginx"}) and m["tag"] in ("web", "edge") or bool(pkg & {"git"}) and m["tag"] in ("build", "k8s", "payments") or bool(pkg & {"cups-filters", "cups"}) and m["tag"] == "office"
if __name__ == "__main__":
    for n in ("41", "500"):
        w = Estate(n); print("==", n, "machines", w.n, "read", w.read, "open findings", len(w.f), "on", len(w.on), dict(w.verdicts), dict(w.attacks))
        print("exposed", len(w.exposed), "on", len(w.exposed_on), "| used", len(w.used), "on", len(w.used_on), "proven on", len(w.used_proven), "maybe", len(w.used_maybe), "| late", len(w.late), "exposed", len(w.late_exposed), "| no", len(w.no), "less", len(w.less), dict(w.states))
        for k, g in w.owners.items(): print("  ", k or "No owner", {x: g[x] for x in ("n", "all", "exposed", "used", "used_proven", "late", "late_exposed", "unchecked")})
        for u in w.fixes[:9]: print("   ", u["os"], u["pkg"], u["ver"], u["all"], len(u["on"]), u["exposed"], u["used"], u["due"])
        for c in ("CVE-2023-4911", "CVE-2024-6387", "CVE-2025-48384", "CVE-2026-109618"): print("  ", c, {a: len(v) for a, v in w.answers(c).items()})
        print("   units", {k or "No unit": g["n"] for k, g in w.units.items()}, "cves", len({f["id"] for f in w.f}), "nofix", len(w.nofix), "updates", len(w.fixes))
