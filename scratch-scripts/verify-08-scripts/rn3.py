import sys, json, collections, re
rels = {}
for path in sys.argv[1:]:
    d = json.load(open(path, encoding="utf-8"))
    for h in d["data"]["hits"]["hits"]:
        rels[h["_id"]] = h["_source"]
new = {}
for k in sorted(rels):
    for c in rels[k].get("changes") or []:
        if c.get("change_type") == "new":
            new[c.get("plugin_id")] = c.get("plugin") or ""
print("releases", len(rels), "range", min(rels), max(rels), "unique new plugins", len(new))
def bucket(fn):
    f = fn.lower()
    m = re.match(r"([a-z]+)", f)
    lead = m.group(1) if m else "?"
    if "unpatched" in f: return "unpatched_*"
    return lead
c = collections.Counter(bucket(v) for v in new.values())
tot = len(new)
for k, v in c.most_common(30):
    print(f"  {v:6d} {100*v/tot:5.1f}%  {k}")
ex = collections.defaultdict(list)
for v in new.values():
    b = bucket(v)
    if len(ex[b]) < 2: ex[b].append(v)
for k, _ in c.most_common(12): print("   e.g.", k, ex[k])
distro = {"unpatched_*","unity","azure","tuxcare","redhat","ubuntu","photonos","euleros","ciq","fedora","rocky","oraclelinux","suse","al","alma","tencentos","miracle","opensuse","freebsd","debian","alinux","mariner","centos","gentoo","slackware","sl","newstart","oraclevm","virtuozzo","anolis","kylin","openeuler","amazon","ala","mageia","aix","macos","solaris","hpux","vmware","nutanix","ibm"}
# azure bucket mixes azure_linux_* and others; split precisely
d = 0; other = collections.Counter()
for v in new.values():
    b = bucket(v); f = v.lower()
    if b == "azure" and not f.startswith("azure_linux"): other[b] += 1; continue
    if b in distro and b not in ("macos","vmware","nutanix","ibm","aix","solaris","hpux"): d += 1
    else: other[b] += 1
print("linux/bsd distro advisory or unpatched plugins:", d, f"{100*d/tot:.1f}%", "| everything else:", sum(other.values()), f"{100*sum(other.values())/tot:.1f}%")
print("top of everything else:", other.most_common(45))
