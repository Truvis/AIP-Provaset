"""The three sample estates: 3 machines on the first day, 41 machines, and 500
machines with version data from bundles. Machines, owners and dates are
invented. Package versions, CVE ids and titles of the version data are real
rows of the feeds, read from the prototype bundles of docs/research/coverage.md."""
import gzip, json, pickle, random, re, functools, copy, os, subprocess, sys, datetime as dt
from collections import defaultdict, Counter
from sample41 import build, TODAY, NOW, LONG, OSN, DET, REVIEWED, h
BUNDLE = "/tmp/claude-0/s/972188543131/scratchpad/cov-plan"
VO = ["exposed", "potential", "affected_exposure_unknown", "version_unknown", "affected_not_exposed"]
FAMILY = {"nginx-common": "nginx"}

def vcmp(a, b):
    k = lambda s: [(1, int(t)) if t.isdigit() else (0, t) for t in re.findall(r"\d+|[^\d]+", s)]
    ka, kb = k(a), k(b); return (ka > kb) - (ka < kb)
def debcmp(a, b):
    if a == b: return 0
    return -1 if subprocess.run(["dpkg", "--compare-versions", a, "lt", b]).returncode == 0 else 1
def prio_of(cvss): return "medium" if cvss is None else "critical" if cvss >= 9 else "high" if cvss >= 7 else "medium" if cvss >= 4 else "low"
DAYS = {"critical": 15, "high": 30, "medium": 90, "low": 180}

def ukey(x): return (not x["kev"], VO.index(x["verdict"]), x["due"] or dt.date(2099, 1, 1), x["machine"]["name"])

class World:
    def __init__(w, suf, ms, fs, feed, scan, hist):
        w.suf, w.ms, w.fs, w.feed, w.scan, w.hist = suf, ms, fs, feed, scan, hist
        for x in fs: x["fam"] = FAMILY.get(x["pkgsrc"], x["pkgsrc"])
        w.open = [x for x in fs if x["state"] == "open"]
        w.exp = [x for x in w.open if x["verdict"] == "exposed"]
        w.kev = [x for x in w.exp if x["kev"]]
        w.late = [x for x in w.exp if x["due"] < TODAY]
        w.accepted = [x for x in fs if x["state"] == "accepted"]
        w.no = [m for m in ms if m["fail"]]
        w.checked = len(ms) - len(w.no)
        w.reduced = [m for m in ms if m.get("reduced") and not m["fail"]]
        w.nfeed = sum(len(g["cves"]) * len(g["machines"]) for g in feed)
        w.kevfeed = sum(sum(c["kev"] for c in g["cves"]) * len(g["machines"]) for g in feed)
        w.total = len(w.open) + w.nfeed
        for m in ms: m["fx"] = sorted([x for x in fs if x["machine"] is m], key=ukey); m["feedn"] = 0
        for g in feed:
            for m in g["machines"]: m["feedn"] += len(g["cves"])
        w.fixes()
    def expm(w): return {x["machine"]["name"] for x in w.exp}
    def fixes(w):
        d = defaultdict(lambda: dict(xs=[], feed=[]))
        for x in w.open:
            if x["fixed_version"] and x["verdict"] != "potential": d[(x["machine"]["os"], x["fam"])]["xs"].append(x)
        for g in w.feed: d[(g["os"], g["pkg"])]["feed"].append(g)
        out = []
        for (o, p), f in d.items():
            xs = sorted(f["xs"], key=ukey); vs = [x["fixed_version"] for x in xs] + [c["fixed"] for g in f["feed"] for c in g["cves"]]
            ver = max(vs, key=functools.cmp_to_key(debcmp if ("Debian" in o or "Ubuntu" in o) else vcmp))
            ex = [x for x in xs if x["verdict"] == "exposed"]
            cves = {x["id"] for x in xs} | {c["id"] for g in f["feed"] for c in g["cves"]}
            mach = {x["machine"]["name"]: x["machine"] for x in xs}; mach.update({m["name"]: m for g in f["feed"] for m in g["machines"]})
            nv = sum(len(g["cves"]) * len(g["machines"]) for g in f["feed"])
            nk = sum(1 for x in ex if x["kev"]) + sum(sum(c["kev"] for c in g["cves"]) * len(g["machines"]) for g in f["feed"])
            dues = [x["due"] for x in ex if x["due"]] + [g["due"] for g in f["feed"]]
            out.append(dict(os=o, pkg=p, ver=ver, xs=xs, feed=f["feed"], ex=ex, kev=nk, machines=mach, nv=nv, n=len(xs) + nv, cves=cves,
                            owners=Counter(m["owner"] or "" for m in mach.values()), due=min(dues, default=None)))
        out.sort(key=lambda f: (not f["kev"], -len(f["ex"]), -f["kev"], -f["n"], f["os"]))
        w.fix = out
        w.nofix = sorted([x for x in w.open if not any(x in f["xs"] for f in out)], key=ukey)

def w41():
    ms, fs = build()
    g = lambda c, n: next(x for x in fs if x["id"] == c and x["machine"]["name"] == n)
    g("CVE-2021-3156", "legacy-erp-01")["state"] = "accepted"
    g("CVE-2024-6387", "web-02")["work"] = "Reported fixed"
    hist = dict(expo=[13,13,13,12,12,12,13,13,13,12,12,12,12,14,14,13,13,12,12,12,14,14,14,14,14,14,16,17,17,16],
                no=[0,0,0,3,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,1,1,1,1,2,3,3,5,6], tot=[39]*26+[40,40,41,41], ymax=20, nmax=10,
                ledger=[("18 December","",14),("New on a machine","glibc, nginx and OpenSSH, 3 machines","+3"),("Found by a new detection","","0"),("Came back","web-01, older package installed again","+1"),("Closed, fixed version read","web-03","\u22121"),("Risk accepted","legacy-erp-01, until 31 January","\u22121"),("25 December","",16)],
                note="Content 41: a new detection found 2")
    w = World("", ms, fs, [], "Last scan today, 05:12 UTC", hist)
    assert len(w.exp) == 16 and len(w.no) == 6, (len(w.exp), len(w.no))
    return w

def w3(base):
    pick = {"web-01"}; ms = [copy.copy(m) for m in base.ms if m["name"] in pick]; fs = []
    for m in ms:
        m["last"] = dt.datetime(2026, 12, 25, 7, 31); m["fail"] = None
        for x in base.fs:
            if x["machine"]["name"] == m["name"]:
                y = dict(x); y["machine"] = m; y["first"] = TODAY; y["days"] = 0; y["owner"] = ""; y["due"] = TODAY + dt.timedelta(days=30) if x["due"] else None; fs.append(y)
        m["owner"] = ""; m["tag"] = ""
    ms.append(dict(name="db-primary-01", addr="10.30.0.10", os="", osk=None, tag="", owner="", net=0, how="SSH", reduced=None, last=None, fail=dict(cause="approval", text="Its host key waits for your approval.", step="Step 3 of 5", act=("Compare the fingerprint", "machine-new-identity.html"))))
    ms.append(dict(name="backup-01", addr="10.70.0.2", os="", osk=None, tag="", owner="", net=0, how="SSH", reduced=None, last=None, fail=dict(cause="key", text="The public key is not on the machine yet.", step="Step 2 of 5", act=("Show the commands again", "machine-new.html"))))
    return World("-3", ms, fs, [], "First scan today, 07:31 UTC", None)

# ---------- 500 machines ----------
GROUPS = [("k8s", "Containers", "debian-12", 96), ("stores", "Stores", "debian-13", 88), ("web", "Web", "ubuntu-22.04", 84), ("database", "Data", "rhel-9", 58),
          ("build", "Platform", "ubuntu-24.04", 40), ("payments", "Payments", "debian-12", 34), ("edge", "Platform", "debian-12", 28), ("platform", "Platform", "debian-13", 28),
          ("office", "Workplace", "ubuntu-22.04", 26), ("legacy", "", "rhel-8", 18)]
CITY = "aarhus bergen bremen cork ghent graz lahti lille lund malmo metz oslo porto riga split tartu turku vigo ystad zwolle".split()
# package, how many updates behind, share of the machines of a tag that lag
LAG = {"debian-12": [("openssl", 1, .22), ("expat", 1, .17), ("git", 1, .09), ("curl", 1, .2), ("krb5", 1, .26), ("gnutls28", 1, .1), ("systemd", 1, .3), ("python3.11", 1, .06), ("libxml2", 1, .16), ("libarchive", 1, .1)],
       "debian-13": [("openssl", 1, .14), ("glibc", 1, .1), ("expat", 1, .12), ("sudo", 1, .2), ("libxml2", 1, .1), ("gnutls28", 1, .07), ("systemd", 1, .16), ("curl", 1, .2)],
       "ubuntu-22.04": [("openssl", 1, .14), ("curl", 1, .3), ("expat", 1, .1), ("krb5", 1, .2), ("vim", 1, .06), ("sqlite3", 1, .2), ("tar", 1, .3)],
       "ubuntu-24.04": [("sudo", 5, .16), ("openssl", 1, .2), ("curl", 1, .2), ("perl", 1, .16)],
       "rhel-9": [("openssl", 1, .14), ("curl", 1, .2), ("glibc", 1, .28), ("sudo", 1, .3), ("vim", 1, .1)],
       "rhel-8": [("curl", 1, .6), ("glibc", 1, .5), ("krb5", 1, .3), ("expat", 1, .5)]}
OSL = {"debian-12": "Debian 12", "debian-13": "Debian 13", "ubuntu-22.04": "Ubuntu 22.04", "ubuntu-24.04": "Ubuntu 24.04", "rhel-9": "RHEL 9.4", "rhel-8": "RHEL 8.10"}

def feed_rows():
    kev = {v["cveID"] for v in json.load(open(f"{BUNDLE}/feeds/kev.json"))["vulnerabilities"]}
    meta = {}
    for y in range(2018, 2027):
        for l in gzip.open(f"{BUNDLE}/bundle/meta/{y}.jsonl.gz", "rt"):
            r = json.loads(l); meta[r["id"]] = r
    out = {}
    for o in LAG:
        rows = {}
        for l in gzip.open(f"{BUNDLE}/bundle/rows/{o}.jsonl.gz", "rt"):
            r = json.loads(l)
            if "package" in r:
                r["fixed"] = {re.sub(r"^0:", "", v): c for v, c in (r.get("fixed") or {}).items()}; rows[r["package"]] = r
        for p, lag, _ in LAG[o]:
            fx = rows[p]["fixed"]; suf = {"debian-12": "deb12", "debian-13": "deb13", "ubuntu-22.04": "ubuntu", "ubuntu-24.04": "ubuntu", "rhel-9": "el9", "rhel-8": "el8"}[o]
            vs = sorted([v for v in fx if suf in v], key=functools.cmp_to_key(debcmp if o[0] in "du" else vcmp))
            newer = vs[-lag:]; inst = vs[-lag - 1] if len(vs) > lag else None
            if inst is None: continue
            cv = []
            for v in newer:
                for c in fx[v]:
                    i = "CVE-" + c; mt = meta.get(i, {}); s = mt.get("cvss")
                    cv.append(dict(id=i, fixed=v, title=mt.get("title") or "No title in the feed", cvss=s, kev=i in kev, priority=prio_of(s)))
            out[(o, p)] = dict(os=OSL[o], osk=o, pkg=p, installed=inst, cves=sorted(cv, key=lambda c: (not c["kev"], -(c["cvss"] or 0), c["id"])))
    return out

def w500(base):
    rnd = random.Random(500); ms = [copy.copy(m) for m in base.ms]; fs = []; new = {m["name"]: m for m in ms}
    for x in base.fs:
        y = dict(x); y["machine"] = new[x["machine"]["name"]]; fs.append(y)
    have = Counter(m["tag"] for m in ms); names = {m["name"] for m in ms}
    tmpl = lambda n: [x for x in base.fs if x["machine"]["name"] == n]
    def add(tag, own, o, i):
        base_ = {"k8s": f"k8s-node-{'abc'[i % 3]}-{i // 3 + 1:02d}", "stores": f"pos-{CITY[i % len(CITY)]}-{i // len(CITY) + 1:02d}", "database": f"db-shard-{i + 1:02d}", "payments": f"payments-worker-{i + 1:02d}", "edge": f"edge-node-{i + 1:02d}", "office": f"desk-{i + 101}", "legacy": f"legacy-app-{i + 1:02d}", "platform": f"infra-{i + 1:02d}"}.get(tag, f"{'web' if tag == 'web' else 'build-runner'}-{i + 11:02d}")
        assert base_ not in names; names.add(base_)
        m = dict(name=base_, addr=f"10.{100 + i % 7}.{i // 7}.{i + 10}", os=OSL[o], osk=o, tag=tag, owner=own, net=int(tag in ("web", "edge", "stores")), fail=None, reduced=None, how="SSH", last=dt.datetime(2026, 12, 25, 5, 12)); ms.append(m); return m
    T = {"debian-12": [("bastion-01", .1), ("git-01", .16), ("bastion-02", .05)], "ubuntu-22.04": [("web-01", .13)], "rhel-9": [("db-replica-01", .07)], "ubuntu-24.04": [("build-runner-01", .16)], "rhel-8": [("reporting-01", .3)], "debian-13": []}
    for tag, own, o, n in GROUPS:
        for i in range(n - have[tag]):
            m = add(tag, own, o, i); r = rnd.random()
            for t, share in T[o]:
                if r < share:
                    for x in tmpl(t):
                        if x["kev"] and rnd.random() < .5: continue
                        y = dict(x); y["machine"] = m; y["owner"] = own; y["days"] = rnd.choice([2, 5, 9, 14, 20, 27, 36, 52]); y["first"] = TODAY - dt.timedelta(days=y["days"]); y["state"] = "open"; y.pop("work", None)
                        if y["due"]: y["due"] = y["first"] + dt.timedelta(days=14 if y["kev"] else {"high": 30, "medium": 90}[y["priority"]])
                        fs.append(y)
                    break
                r -= share
    by = defaultdict(list); [by[m["tag"]].append(m) for m in ms if m["name"] not in new]
    def fail(m, cause, text, last, act): m["fail"] = dict(cause=cause, text=text, act=act, last=last); m["last"] = last
    for m in rnd.sample(by["k8s"], 14): fail(m, "login", "The machine did not accept the key.", dt.datetime(2026, 12, 22, 2, 4), ("Install the key again", "access.html"))
    for m in rnd.sample(by["stores"], 11): fail(m, "unreachable", "No answer on port 22 within 15 seconds.", dt.datetime(2026, 12, 23, 2, 6), ("Check the network path", "access.html"))
    for m in rnd.sample(by["database"], 3): fail(m, "hostkey", "The host key changed. The login was refused.", dt.datetime(2026, 12, 19, 2, 4), ("Compare the two keys", "access.html"))
    for m in rnd.sample(by["office"], 4): fail(m, "approval", "The host key waits for approval.", None, ("Approve the host keys", "access.html"))
    for t, n in (("database", 6), ("web", 3)):
        for m in rnd.sample([m for m in by[t] if not m["fail"]], n): m["reduced"] = dict(since=dt.date(2026, 12, 21), facts=["sshd"], reason="sshd -T failed")
    fs = [x for x in fs if not (x["machine"]["fail"] and not x["machine"]["last"])]
    rows = feed_rows(); feed = []
    for (o, p), g in rows.items():
        share = next(s for q, _, s in LAG[o] if q == p); busy = {x["machine"]["name"] for x in fs if FAMILY.get(x["pkgsrc"], x["pkgsrc"]) == p}; cand = [m for m in ms if m["osk"] == o and m["last"] and m["name"] not in busy]
        k = max(1, round(share * len(cand))); mm = sorted(rnd.sample(cand, k), key=lambda m: m["name"])
        first = TODAY - dt.timedelta(days=rnd.choice([4, 8, 11, 19, 26, 33])); worst = min((14 if c["kev"] else DAYS[c["priority"]]) for c in g["cves"])
        feed.append(dict(g, machines=mm, first=first, due=first + dt.timedelta(days=worst)))
    expo = 0
    w = World("-500", ms, fs, feed, "Last scan today, 05:12 UTC", None); n = len(w.exp)
    ser = [n - 9, n - 8, n - 8, n - 11, n - 11, n - 10, n - 12, n - 14, n - 14, n - 13, n - 15, n - 15, n - 12, n - 12, n - 9, n - 9, n - 10, n - 10, n - 8, n - 8, n - 3, n - 3, n - 4, n - 6, n - 6, n - 5, n - 2, n + 1, n + 2, n]
    no = [4, 4, 3, 3, 9, 4, 3, 3, 3, 4, 4, 3, 3, 3, 5, 4, 4, 4, 4, 4, 4, 5, 5, 5, 8, 8, 9, 23, 34, len(w.no)]
    w.hist = dict(expo=ser, no=no, tot=[486]*12 + [492]*9 + [500]*9, ymax=80, nmax=40,
                  ledger=[("18 December", "", n - 6), ("New on a machine", "OpenSSH and nginx, 11 machines", "+12"), ("Found by a new detection", "Content 42", "+2"), ("Came back", "4 container nodes, old image", "+4"), ("Closed, fixed version read", "9 machines", "\u221210"), ("Risk accepted", "2 machines", "\u22122"), ("25 December", "", n)], note="Content 41: a new detection found 5")
    assert len(ms) == 500, len(ms)
    return w

import types
NOBODY = types.SimpleNamespace(ms=[], fs=[], no=[], reduced=[], feed=[], suf="", scan="", kev=[], open=[], total=0)   # a console without a machine

def load():
    """The three estates: 41, 3 and 500 machines. The verdicts take half a minute
    to compute. PROVASET_CACHE names a file that keeps them."""
    c = os.environ.get("PROVASET_CACHE"); sys.setrecursionlimit(20000)
    if c and os.path.exists(c): return pickle.load(open(c, "rb"))
    a = w41(); ws = a, w3(a), w500(a)
    for w in ws: w.base_names = {m["name"] for m in a.ms}
    for m in ws[2].ms: m["big"] = True
    if c: pickle.dump(ws, open(c, "wb"))
    return ws
if __name__ == "__main__":
    for w in load():
        print(repr(w.suf), len(w.ms), "machines", len(w.fs), "findings", "exposed", len(w.exp), "on", len(w.expm()), "kev", len(w.kev), "feed", w.nfeed, "kevfeed", w.kevfeed, "fixes", len(w.fix), "no", len(w.no), "total", w.total)
    for f in w.fix[:14]: print(f["os"], f["pkg"], f["ver"], "ex", len(f["ex"]), "by version", f["nv"], "machines", len(f["machines"]), "cves", len(f["cves"]), "kev", f["kev"], f["due"])
