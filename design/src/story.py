"""What people do in the samples: tasks, comments, exceptions, the last events.
All of it is invented. What can be counted from the data is counted."""
from model import *
D_ = dt.date
def task(w, os, pkg, state, who="", team=None, proven=0, reported="", note=""):
    fs = [f for f in w.f if (f["os"], f["pkg"]) == (os, pkg) and (team is None or f["owner"] == team) and f["fix"]]
    on = sorted({f["m"]["name"] for f in fs}); u = w.updates_[os, pkg]; act = [f["due"] for f in fs if f["due"] and f["v"] in ("exposed", "byver")]
    owners = Counter(w.m[m]["owner"] for m in on); t = dict(id=f"t-{len(w.tasks) + 1}", os=os, pkg=pkg, ver=u["ver"], state=state, who=who, team=team if team is not None else (next(iter(owners)) if len(owners) == 1 else None), teams=owners, fs=fs, on=on, n=len(on) + proven, proven=proven, due=min(act, default=None), exposed=sum(f["v"] == "exposed" for f in fs), used=any(f["used"] for f in fs), code=any(f["att"] == "code" for f in fs), reported=reported, note=note)
    t["late"] = bool(t["due"] and t["due"] < TODAY and state != "done"); w.tasks.append(t)
    for f in fs: f["task"] = t
def done(w, title, on, day_, who, note=""): w.tasks.append(dict(id=f"t-{len(w.tasks) + 1}", title=title, state="done", n=on, proven=on, day=day_, who=who, late=False, note=note, team=None))
def tell(w):
    big = w.n > 100; w.tasks = []
    if big:
        task(w, "RHEL 9.4", "glibc", "todo", "", "Data"); task(w, "RHEL 7.9", "sudo", "todo", "", ""); task(w, "Debian 12", "openssh", "todo", "", "Payments"); task(w, "Debian 11", "nginx", "todo", "J. Hale", "Platform"); task(w, "Debian 12", "systemd", "todo", "", "Containers")
        task(w, "Debian 12", "glibc", "doing", "T. Nakamura", "Payments"); task(w, "Debian 12", "git", "doing", "L. Costa"); task(w, "Ubuntu 22.04", "openssh", "doing", "P. Ahmadi", "Web"); task(w, "Ubuntu 20.04", "nginx", "doing", "P. Ahmadi", "Web")
        task(w, "Ubuntu 24.04", "openssh", "wait", "J. Hale", "Platform", 2, "today, 06:50"); task(w, "Debian 12", "openssl", "wait", "T. Nakamura", "Payments", 3, "today, 07:05"); task(w, "Debian 13", "expat", "wait", "S. Brandt", "Stores", 5, "today, 07:20")
        done(w, "Install curl on 21 machines", 21, D_(2026, 12, 24), "S. Brandt"); done(w, "Set LoginGraceTime 0 on bastion-02", 1, D_(2026, 12, 22), "L. Costa"); done(w, "Install openssh on 10 machines", 10, D_(2026, 12, 21), "P. Ahmadi")
        done(w, "Install libxml2 on 12 machines", 12, D_(2026, 12, 18), "S. Brandt"); done(w, "Install krb5 on 9 machines", 9, D_(2026, 12, 16), "L. Costa"); done(w, "Install vim on 6 machines", 6, D_(2026, 12, 14), "T. Nakamura")
    else:
        task(w, "RHEL 7.9", "sudo", "todo", "", ""); task(w, "RHEL 9.4", "openssh", "todo", "", "Data"); task(w, "Debian 11", "nginx", "todo", "J. Hale", "Platform"); task(w, "Debian 12", "openssh", "todo", "", "Platform")
        task(w, "Debian 12", "glibc", "doing", "T. Nakamura", "Payments"); task(w, "RHEL 9.4", "glibc", "doing", "S. Brandt", "Data"); task(w, "Ubuntu 20.04", "nginx", "doing", "P. Ahmadi", "Web"); task(w, "Debian 12", "openssh", "doing", "T. Nakamura", "Payments")
        task(w, "Ubuntu 22.04", "openssh", "wait", "P. Ahmadi", "Web", 1, "today, 06:50"); task(w, "Ubuntu 24.04", "openssh", "wait", "J. Hale", "Platform", 0, "today, 07:05")
        done(w, "Install openssh on web-03", 1, D_(2026, 12, 25), "P. Ahmadi"); done(w, "Set LoginGraceTime 0 on bastion-02", 1, D_(2026, 12, 22), "L. Costa"); done(w, "Install curl on 3 machines", 3, D_(2026, 12, 16), "S. Brandt")
    for f in w.f: f.setdefault("task", None)
    w.accepted[0].update(task=None, exception=dict(who="M. Okafor", why="The machine is replaced in the first quarter. Two people have an account on it.", since=D_(2026, 12, 19), until=D_(2027, 1, 31)))
    w.new_exposed = [f for f in w.exposed if f["first"] > D_(2026, 12, 18)]
    # closed before the date, closed after it, in the last 90 days, exposed findings: by rule and by importance of the machine
    w.kept = {"used": (7, 2), "high": (61, 13), "medium": (38, 3), "low": (4, 0)} if big else {"used": (2, 1), "high": (17, 4), "medium": (6, 0), "low": (1, 0)}
    w.matrix = {"used": [(3, 1), (3, 1), (1, 0)], "high": [(22, 6), (33, 5), (6, 2)], "medium": [(9, 0), (24, 2), (5, 1)], "low": [(1, 0), (2, 0), (1, 0)]} if big else {"used": [(1, 1), (1, 0), (0, 0)], "high": [(8, 2), (7, 1), (2, 1)], "medium": [(2, 0), (3, 0), (1, 0)], "low": [(0, 0), (1, 0), (0, 0)]}
    for k, v in w.matrix.items(): assert tuple(map(sum, zip(*v))) == w.kept[k], k
    w.before = dict(exposed=w.days["exposed"][0], unchecked=w.days["unchecked"][0], late=17 if big else 5, used=15 if big else 2)   # 30 days ago
    w.closed_all = dict(total=1284, version=1266, setting=14, removed=4) if big else dict(total=31, version=28, setting=2, removed=1)
    w.team_closed = 37 if big else 4
    w.nights = [("October", 31, 31, ""), ("November", 30, 29, "14 November: the console was being updated"), ("December", 25, 25, "")]
    w.months = [("October", w.weeks["machines"][4], w.weeks["unchecked"][4]), ("November", w.population[1][1] + w.population[1][2] - w.population[1][3], w.weeks["unchecked"][8]), ("December", w.n, len(w.no))]
    # findings that a scan has closed: machine, flaw, version before, first seen, closed
    done_ = [("web-33", "CVE-2024-6387", "1:8.9p1-3ubuntu0.7", D_(2026, 11, 19), D_(2026, 12, 21)), ("web-28", "CVE-2024-6387", "1:8.9p1-3ubuntu0.7", D_(2026, 11, 28), D_(2026, 12, 21)), ("payments-api-01", "CVE-2023-4911", "2.36-9+deb12u1", D_(2026, 10, 25), D_(2026, 11, 3)), ("vault-01", "CVE-2024-6387", "1:9.2p1-2+deb12u2", D_(2026, 10, 2), D_(2026, 10, 20))] if big else [("web-03", "CVE-2024-6387", "1:8.9p1-3ubuntu0.7", D_(2026, 11, 17), D_(2026, 12, 25)), ("payments-api-01", "CVE-2023-4911", "2.36-9+deb12u1", D_(2026, 10, 25), D_(2026, 11, 3)), ("vault-01", "CVE-2024-6387", "1:9.2p1-2+deb12u2", D_(2026, 10, 2), D_(2026, 10, 20))]
    w.closed = []
    for n, c, old, first, end in done_:
        m, d = w.m[n], DET[c]; r = d["rows"][m["osk"]]; assert not any(f["id"] == c for f in m["fs"]), (n, c)
        w.closed.append(dict(id=c, m=m, v="resolved", prio=d["severity"]["label"], pkg=r["pkg"], source=r["pkg"], have=old, fix=r["fixed"], due=first + dt.timedelta(days=USED_DAYS if d["kev"] else DAYS[d["severity"]["label"]]), first=first, end=end, title=d["title"], cvss=d["severity"]["cvss_v3"], kev=d["kev"], own=True, row=m["osk"], os=m["os"], owner=m["owner"], att=attack(c, d["kev"]), late=False, used=False, task=None, ev=[], basis=""))
    back = next(f for f in w.exposed if f["pkg"] == "openssh" and (f["owner"] == "Containers" and f["first"] < D_(2026, 12, 10) if big else f["m"]["name"] == "web-01"))
    ledger = w.finding("CVE-2023-4911", "payments-ledger"); lost = [m for m in w.no if m["fail"]["cause"] == "approval"]
    # what happened since the last visit, yesterday at 17:40: icon, tone, text, second line, time, where it leads
    w.news = [("v-exposed", "x", f"openssh came back on {back['m']['name']}", ("An old image" if big else "The older package") + " was installed again. <span class='nw'>CVE-2024-6387</span>".replace("'", '"'), "05:12", ("finding", back)), ("no-read", "u", "build-runner-07 does not answer any more", "Read last on 24 December. Its findings stay", "05:12", "unchecked"),
      ("check", "d", "3 exposed findings closed, fixed version read" if big else "1 exposed finding closed, fixed version read", "openssh on web servers" if big else "openssh on web-03", "05:12", "activity"), ("comment", "a", "T. Nakamura wrote to you", "The image build is fixed. I replace the worker on Monday", "24 Dec", ("finding", ledger)), ("key", "", f"{len(lost)} host keys wait for approval", "Nobody has compared them yet", "05:12", "unchecked")]
    w.day = [("work", "", "J. Hale reported openssh as installed", "Build runners. A scan has to prove it", "06:50"), ("reports", "", "Management report, December is ready", "Made by the monthly plan", "06:00"), ("scans", "", f"Nightly scan: {w.read} checked, {len(w.no)} not", ("1 finding came back, 3 closed" if big else "1 finding closed"), "05:12"), ("comment", "a", "T. Nakamura wrote about glibc", "On payments-ledger-reconciliation-worker-03", "24 Dec, 18:20"), ("detections", "", "Content 42 loaded", "2 detections new. They found nothing here", "24 Dec, 13:30")]
    w.audit = [("24 Dec, 15:02", "T. Nakamura", "Set the task for glibc to In progress"), ("22 Dec, 09:31", "M. Okafor", "Compared and approved the host key of monitor-01"), ("19 Dec, 10:14", "M. Okafor", "Accepted the risk of sudo on legacy-erp-01 until 31 January 2027"), ("17 Dec, 08:40", "J. Hale", "Added 8 machines from a file" if big else "Added 1 machine"), ("3 Dec, 16:22", "S. Brandt", "Linked a report to CVE-2023-4911")]
    w.asked = "CVE-2023-4911"
    w.quality = dict(failed_on=3 if big else 1, reviewed=sum(1 for d in DET.values() if d["reviewed"]), of=len(DET), alarms=2)
    return w
