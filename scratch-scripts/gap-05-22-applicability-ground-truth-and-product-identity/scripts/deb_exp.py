import sys, json, gzip, collections, random, re
S = sys.argv[1]; sys.path.insert(0, S + '/scripts')
import match as M
from common import *
idx = M.build_cve_index(); M.init_fuzzy(idx)
pairs, cves, exact, normp = idx
print('distinct (vendor,product) pairs in 2026 affected[]:', len(pairs), 'distinct normalised product keys:', len(normp))
pop = set(json.load(gzip.open(S + '/out/join_flags.json.gz')).keys())
deb = json.load(open(S + '/debian/tracker.json'))
top = json.load(open(S + '/inv/popcon_top500.json'))
truth = {}
for t in top:
    truth[t['name']] = {c for c in deb.get(t['name'], {}) if c in pop}
with_cve = [p for p in truth if truth[p]]
print('top-500 source packages with >=1 CVE published 2026 in Debian tracker:', len(with_cve), 'total (pkg,CVE) pairs:', sum(len(v) for v in truth.values()), 'excluding linux:', sum(len(v) for k, v in truth.items() if k != 'linux'))
def strip_ver(n): return re.sub(r'[-.]?\d+(\.\d+)*$', '', n) or n      # gcc-17 -> gcc, python3.13 -> python
res = {}
for t in top:
    p = t['name']; names = list(dict.fromkeys([p, strip_ver(p), p.replace('-', ' ')]))
    m = M.match(names, None, idx)
    res[p] = {k: set().union(*[cves[vp] for vp in v]) if v else set() for k, v in m.items()}
    res[p]['_pairs'] = m
def evalu(tiers, excl=('linux',)):
    tp = fp = fn = 0; prod_hit = 0; prod_false = 0; prod_any = 0; denom = 0
    falseprods = []
    for p in truth:
        if p in excl: continue
        pred = set().union(*[res[p][t] for t in tiers])
        T = truth[p]
        tp += len(pred & T); fp += len(pred - T); fn += len(T - pred)
        if T:
            denom += 1
            if pred & T: prod_hit += 1
        if pred:
            prod_any += 1
            if not (pred & T): prod_false += 1; falseprods.append(p)
    return dict(tp=tp, fp=fp, fn=fn, cve_precision=round(tp / max(1, tp + fp), 3), cve_recall=round(tp / max(1, tp + fn), 3), products_with_truth=denom, products_linked_correctly=prod_hit,
                product_recall=round(prod_hit / max(1, denom), 3), products_with_any_link=prod_any, products_only_false_links=prod_false, false_link_rate=round(prod_false / max(1, prod_any), 3)), falseprods
out = {}
for name, tiers in [('exact', ['exact']), ('exact+normalised', ['exact', 'norm']), ('exact+normalised+fuzzy', ['exact', 'norm', 'fuzzy'])]:
    r, fpz = evalu(tiers); out[name] = r; print(name, r); 
    if name != 'exact': print('   only-false-link packages:', fpz[:40])
r, _ = evalu(['exact', 'norm'], excl=()); print('incl. linux, exact+norm:', r)
# which truth products are missed by exact+norm+fuzzy
missed = [p for p in with_cve if p != 'linux' and not (set().union(res[p]['exact'], res[p]['norm'], res[p]['fuzzy']) & truth[p])]
print('missed products (have CVEs, no correct link):', len(missed)); print(missed)
json.dump({'summary': out, 'missed': missed}, open(S + '/out/deb_exp.json', 'w'), indent=1)
# detail for false positives by CVE: sample
random.seed(4)
fpl = []
for p in truth:
    if p == 'linux': continue
    pred = res[p]['exact'] | res[p]['norm']
    for vp in res[p]['_pairs']['exact'] + res[p]['_pairs']['norm']:
        extra = cves[vp] - truth[p]
        if extra: fpl.append((p, vp, len(extra), len(cves[vp] & truth[p])))
fpl.sort(key=lambda x: -x[2]); print('top false-positive sources (pkg, CVE pair, extra CVEs not in tracker for pkg, CVEs in tracker):'); 
for x in fpl[:45]: print('  ', x)
