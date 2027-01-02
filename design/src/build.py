"""Writes every page of design/: python3 build.py. Nothing in the pages is typed twice."""
import os, shutil, sys
import themes, icons, model, parts, story, findings, finding, cve, start, work, actions, gate, sheets
import fixes, exceptions, machines, logs, setup_, scans, stop, activity, tasks, detections, reports, paper, settings
from intel import INTEL
OUT = parts.OUT
def estate(n):
    w = story.tell(model.Estate(n)); findings.pins(w); start.build(w); findings.build(w); work.build(w); actions.build(w)
    for part in (fixes, exceptions, machines, logs, setup_, scans, stop, activity, tasks, detections, reports, paper, settings): part.build(w)
    # the states of a finding that no list shows first, and the first eight of each list that a finding can come from
    for t in [w.finding("CVE-2024-6387", "bastion-02"), w.finding("CVE-2024-47176", "print-gw-01"), next(f for f in w.f if f["v"] == "banner"), w.finding("CVE-2023-4911", "payments-ledger"), w.finding("CVE-2024-6387", "payments-ledger")] + w.closed + w.accepted: findings.fhref(w, t)
    did = set()
    while True:
        todo = [(k, v) for k, v in findings.WANT.items() if k[0] == n and k not in did]
        if not todo: break
        for (key, kind, name), v in todo:
            did.add((key, kind, name))
            if f"{n}/{name}" in parts.PAGES: continue
            {"finding": lambda: finding.build(w, name, v), "cve": lambda: cve.build(w, name, v), "list": lambda: findings.filtered(w, name, v), "fix": lambda: fixes.fix(w, name, v), "task": lambda: tasks.task(w, name, v)}[kind]()
    if n == "500": settings.checking(w)
    return w
def main():
    bad = themes.check(False)
    if bad: sys.exit("\n".join(bad))
    open(os.path.join(OUT, "themes.css"), "w").write(themes.css()); icons.write(os.path.join(OUT, "icons"))
    open(os.path.join(OUT, "icons", "logo.svg"), "w").write('<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 32 32"><rect width="32" height="32" rx="7" fill="#043a54"/><g transform="translate(4 3.500) scale(.76)" fill="none" stroke="#fff" stroke-width="3.600"><path d="M7 27V5h10a7 7 0 0 1 0 14H12"/><circle cx="24.500" cy="25" r="2.600" fill="#fff" stroke="none"/></g></svg>\n')
    ws = [estate("500"), estate("41")]; gate.build(); sheets.build(ws)
    for d in ("41", "500"):
        shutil.rmtree(os.path.join(OUT, d), ignore_errors=True); os.makedirs(os.path.join(OUT, d))
    for path, t in parts.PAGES.items(): open(os.path.join(OUT, path), "w", encoding="utf-8").write(t)
    n = len(parts.PAGES); print(n, "pages,", round(sum(len(t.encode()) for t in parts.PAGES.values()) / 1e6, 2), "MB")
if __name__ == "__main__": main()
