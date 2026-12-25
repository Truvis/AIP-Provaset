"""Why is this CVE there, not there, or not known: one of ten answers for each machine."""
from ui import *
def answers(w, id):
    st_ = {r["id"]: r["status"] for r in DET[id]["applicability"]["rows"]}; o = {}
    for m in w.ms:
        x = next((x for x in w.fs if x["id"] == id and x["machine"] is m), None); osk = m["osk"] or ""
        if m["fail"]: k = "unread"
        elif m["how"] == "HTTPS": k = "web"
        elif x and x["verdict"] == "exposed": k = "exposed"
        elif x and x["verdict"] == "affected_not_exposed": k = "held"
        elif x and x["verdict"] == "affected_exposure_unknown": k = "gap"
        elif x: k = "nostate"
        else: k = "vendor" if any(i == osk and s == "not_affected" for i, s in st_.items()) else "fixed"
        o.setdefault(k, []).append(m)
    return o
HAS, NOT, UNK = ("exposed", "held", "gap"), ("fixed", "vendor"), ("nostate", "web", "unread")
def three(o): return [sum(len(o.get(k, [])) for k in g) for g in (HAS, NOT, UNK)]
