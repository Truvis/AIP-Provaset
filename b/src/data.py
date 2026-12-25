"""The sample estate of 500 machines, flattened: one list of findings, one state
for each machine, the answers for one CVE. Verdicts and version data come from
worlds.py, attack data from CISA KEV and CISA SSVC. Machines, people, dates,
comments, tasks and reports are invented."""
import sys, os, json, pickle, datetime as dt, re, subprocess
from collections import Counter, defaultdict
sys.setrecursionlimit(20000)
from sample41 import TODAY, NOW, LONG, DET, REVIEWED
PKL = "/tmp/claude-0/s/972188543131/scratchpad/ui-frame/w.pkl"
FACTS = "/tmp/claude-0/s/972188543131/scratchpad/console-design-2/research/work/cve_facts.jsonl"
W = pickle.load(open(PKL, "rb"))[2]
D = dt.date
MS = W.ms; M = {m["name"]: m for m in MS}
OWNERS = ["Containers", "Platform", "Stores", "Web", "Data", "Payments", "Workplace", ""]
own = lambda o: o or "No owner"
TITLE = {"CVE-2025-48384": "git follows a link while cloning, because it reads carriage returns in two ways",
         "CVE-2023-4911": "glibc dynamic loader buffer overflow in GLIBC_TUNABLES processing",
         "CVE-2021-3156": "sudo heap-based buffer overflow when unescaping command line arguments"}

F = []
for x in W.open:
    F.append(dict(id=x["id"], title=TITLE.get(x["id"], x["title"]), v={"exposed": "exposed", "affected_exposure_unknown": "unknown", "version_unknown": "noversion", "affected_not_exposed": "stopped", "potential": "banner"}[x["verdict"]],
                  m=x["machine"], own=x["owner"] or "", pkg=x["fam"] or "nginx", os=x["machine"]["os"], prio=x["priority"], cvss=(x["severity"] or {}).get("cvss_v3"), have=x["installed_version"], fix=x["fixed_version"], due=x["due"], first=x["first"], kev=bool(x["kev"]), work=x.get("work")))
for g in W.feed:
    for c in g["cves"]:
        for m in g["machines"]:
            F.append(dict(id=c["id"], title=TITLE.get(c["id"], c["title"]), v="byver", m=m, own=m["owner"] or "", pkg=g["pkg"], os=g["os"], prio=c["priority"], cvss=c["cvss"], have=g["installed"], fix=c["fixed"], due=g["first"] + dt.timedelta(days=14 if c["kev"] else {"critical": 15, "high": 30, "medium": 90, "low": 180}[c["priority"]]), first=g["first"], kev=c["kev"], work=None))
CACHE = os.path.join(os.path.dirname(__file__), "..", "work", "ssvc.json")
if os.path.exists(CACHE): SSVC = json.load(open(CACHE))
else:
    want = {f["id"][4:] for f in F}; SSVC = {}
    for l in open(FACTS):
        r = json.loads(l)
        if r["id"] in want and "ssvc" in r: SSVC["CVE-" + r["id"]] = [r["ssvc"]["Exploitation"], r["ssvc"]["ts"]]
    json.dump(SSVC, open(CACHE, "w"))
def attack(f):
    """used, code, none, unknown. Never one word that says a flaw is not exploited."""
    if f["kev"]: return "used"
    s = SSVC.get(f["id"])
    if f["id"] == "CVE-2024-6387" or (s and s[0] == "poc"): return "code"
    return "none" if s else "unknown"
for f in F: f["att"] = attack(f); f["late"] = bool(f["due"] and f["due"] < TODAY and f["v"] in ("exposed", "byver"))
PO = ["critical", "high", "medium", "low"]; VO = ["exposed", "byver", "unknown", "noversion", "banner", "stopped"]
F.sort(key=lambda f: (f["att"] != "used", VO.index(f["v"]), f["due"] or D(2099, 1, 1), PO.index(f["prio"]), f["m"]["name"], f["id"]))
BYM = defaultdict(list); [BYM[f["m"]["name"]].append(f) for f in F]

def state(m):
    """The worst thing that is known about a machine. Not checked comes first, because everything else is then old."""
    fs = BYM[m["name"]]; vs = {f["v"] for f in fs}
    if m["fail"]: return "nx" if "exposed" in vs else "n"
    if any(f["v"] == "exposed" and f["kev"] for f in fs): return "xa"
    if "exposed" in vs: return "x"
    if any(f["v"] == "byver" and f["kev"] for f in fs): return "va"
    if "byver" in vs: return "v"
    if vs & {"unknown", "noversion", "banner"}: return "u"
    if vs: return "s"
    return "o"
SO = ["xa", "x", "va", "v", "u", "s", "o", "nx", "n"]
for m in MS: m["st"] = state(m); m["olds"] = m["fail"] and next((f["v"] for f in BYM[m["name"]] if f["v"] in ("exposed", "byver")), None)
SC = Counter(m["st"] for m in MS)
EXP = [f for f in F if f["v"] == "exposed"]; EXPM = {f["m"]["name"] for f in EXP}
USED = [f for f in F if f["att"] == "used" and f["v"] in ("exposed", "byver")]; USEDM = {f["m"]["name"] for f in USED}
USEDX = {f["m"]["name"] for f in USED if f["v"] == "exposed"}
LATEX = [f for f in EXP if f["late"]]; LATE = [f for f in F if f["late"]]
NO = [m for m in MS if m["fail"]]
VC = Counter(f["v"] for f in F); AC = Counter(f["att"] for f in F)
OWN = {}
for o in OWNERS:
    ms = [m for m in MS if m["owner"] == o]; fs = [f for f in F if f["m"]["owner"] == o]
    OWN[o] = dict(n=len(ms), ms=sorted(ms, key=lambda m: (SO.index(m["st"]), m["name"])), x=len({f["m"]["name"] for f in fs if f["v"] == "exposed"}), xf=sum(f["v"] == "exposed" for f in fs), v=sum(f["v"] == "byver" for f in fs), used=len({f["m"]["name"] for f in fs if f["att"] == "used"}), late=sum(f["late"] for f in fs), latex=sum(f["late"] and f["v"] == "exposed" for f in fs), no=sum(bool(m["fail"]) for m in ms), all=len(fs), sc=Counter(m["st"] for m in ms))
FIX = W.fix

# ---- one CVE on every machine
def debcmp(a, b): return subprocess.run(["dpkg", "--compare-versions", a, "lt", b]).returncode == 0
def answers(cve="CVE-2023-4911"):
    rows = {r["id"]: r for r in DET[cve]["applicability"]["rows"]}; out = defaultdict(list)
    has = {f["m"]["name"]: f for f in F if f["id"] == cve}
    for m in MS:
        f = has.get(m["name"])
        if f and f["v"] == "exposed": out["has"].append(m)
        elif not m["last"]: out["never"].append(m)
        elif m["fail"]: out["old"].append(m)
        elif f: out["nostatement"].append(m)
        elif not m["osk"]: out["web"].append(m)
        elif m["osk"].startswith("alpine"): out["notinstalled"].append(m)
        else:
            r = rows.get(m["osk"]); out["notaffected" if not r or r["status"] == "not_affected" else "repaired"].append(m)
    return out
ANS = answers()
HIST = W.hist
if __name__ == "__main__":
    print(len(F), VC, AC); print("states", SC, sum(SC.values())); print("exposed", len(EXP), "on", len(EXPM), "used on", len(USEDM), "proven", len(USEDX), "late exposed", len(LATEX), "late all", len(LATE), "no", len(NO))
    for o, d in OWN.items(): print(own(o), {k: v for k, v in d.items() if k not in ("ms",)})
    print({k: len(v) for k, v in ANS.items()}); print("cves", len({f["id"] for f in F}), "used cves", {f["id"] for f in USED}, Counter(f["pkg"] for f in F).most_common(8))
    print("late updates", len([f for f in FIX if f["due"] and f["due"] < TODAY]), "all", len(FIX))
