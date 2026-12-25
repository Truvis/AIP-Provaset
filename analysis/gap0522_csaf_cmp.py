import sys, json, glob, collections, re, random
S = sys.argv[1]; sys.path.insert(0, S + '/scripts')
from common import *
def nrm(s): return re.sub(r'[^a-z0-9]+', ' ', (s or '').lower()).strip()
def tree(doc):
    out = {}
    def walk(b, path):
        for c in b.get('branches') or []:
            p = path + [(c.get('category'), c.get('name'))]
            if 'product' in c: out[c['product']['product_id']] = p
            walk(c, p)
    pt = doc.get('product_tree') or {}
    walk(pt, [])
    for fp in pt.get('full_product_names') or []: out.setdefault(fp['product_id'], [('full', fp.get('name'))])
    rel = {}
    for r in pt.get('relationships') or []:
        rel[r['full_product_name']['product_id']] = (r.get('product_reference'), r.get('relates_to_product_reference'))
    return out, rel
def load(dirname):
    cv = collections.defaultdict(lambda: collections.defaultdict(set))  # cve -> product name -> versions
    for f in glob.glob(S + '/csaf/' + dirname + '/*.json'):
        try: doc = json.load(open(f))
        except Exception: continue
        if 'vulnerabilities' not in doc: continue
        t, rel = tree(doc)
        for v in doc['vulnerabilities']:
            c = v.get('cve')
            if not c: continue
            for pid in (v.get('product_status') or {}).get('known_affected') or []:
                pids = [pid]
                if pid in rel: pids = [rel[pid][0]]
                for q in pids:
                    path = t.get(q) or []
                    pn = next((n for cat, n in path if cat in ('product_name', 'product_family') and cat == 'product_name'), None) or next((n for cat, n in path if cat == 'product_family'), None) or (path[0][1] if path else q)
                    ver = next((n for cat, n in reversed(path) if cat in ('product_version', 'product_version_range', 'service_pack', 'patch_level')), None)
                    cv[c][nrm(pn)].add(ver or '')
    return cv
# ---------- Oracle
orc = load('oracle')
recs = {r['id']: r for r in load2026(S + '/out/cve2026.jsonl.gz')}
def oracle_tokens(vs):
    out = set()
    for x in vs:
        x = re.sub(r'^vers:[a-z]+/', '', x or '')
        x = re.sub(r'^.* version ', '', x, flags=re.I).strip()
        m = re.match(r'^>=(.+)\|<=(.+)$', x)
        if m: x = m.group(1) + '-' + m.group(2)
        out.add(x.lower())
    return out
res = collections.Counter(); ex = collections.defaultdict(list); per = {}
for c, r in recs.items():
    if r['cna'] != 'oracle': continue
    if c not in orc: res['no_csaf'] += 1; per[c] = 'no_csaf'; continue
    cna = collections.defaultdict(set)
    shapes = set()
    for a in r['affected']:
        for v in a.get('versions') or []:
            if (v.get('status') or 'affected') != 'affected': continue
            if v.get('lessThanOrEqual'): cna[nrm(a.get('product'))].add(('%s-%s' % (v.get('version'), v['lessThanOrEqual'])).lower()); shapes.add('range_le')
            elif v.get('lessThan'): cna[nrm(a.get('product'))].add(('%s-<%s' % (v.get('version'), v['lessThan'])).lower()); shapes.add('range_lt')
            else: cna[nrm(a.get('product'))].add(str(v.get('version')).lower()); shapes.add('exact')
    ref = {p: oracle_tokens(vs) for p, vs in orc[c].items()}
    allc = set().union(*cna.values()) if cna else set(); allr = set().union(*ref.values()) if ref else set()
    if allc == allr: k = 'versions_identical'
    elif allc < allr: k = 'cna_subset_of_csaf (under-claim)'
    elif allr < allc: k = 'cna_superset_of_csaf'
    else: k = 'different'
    pn_ok = set(cna) == set(ref)
    res[k] += 1; per[c] = k
    if not pn_ok: res['(product name strings differ)'] += 1
    if k != 'versions_identical': ex[k].append((c, sorted(allc)[:4], sorted(allr)[:4]))
    for s in shapes: res['(shape) ' + s] += 1
print('ORACLE', sum(v for k, v in res.items() if not k.startswith('(')))
for k, v in res.most_common(): print('   %-40s %6d' % (k, v))
random.seed(5)
for k in ex:
    for e in random.sample(ex[k], min(5, len(ex[k]))): print('  ', k, e)
json.dump({'classes': dict(res), 'per_cve': per}, open(S + '/out/oracle_cmp.json', 'w'))
# ---------- Cisco
cis = load('cisco')
res = collections.Counter(); ex = collections.defaultdict(list); per = {}; jac = []
for c, r in recs.items():
    if r['cna'] != 'cisco': continue
    vend = {(a.get('vendor') or '') for a in r['affected']}
    if c not in cis: res['no_csaf (%s)' % ('Splunk' if 'Splunk' in vend else 'Cisco' if 'Cisco' in vend else 'other')] += 1; per[c] = 'no_csaf'; continue
    cna = set(); shapes = set()
    for a in r['affected']:
        for v in a.get('versions') or []:
            if (v.get('status') or 'affected') != 'affected': continue
            if v.get('lessThan') or v.get('lessThanOrEqual'): shapes.add('range')
            else: shapes.add('exact')
            cna.add(str(v.get('version')).lower().strip())
    ref = set()
    for p, vs in cis[c].items():
        for x in vs: ref.add((x or '').lower().strip())
    ref.discard('')
    if not ref: k = 'csaf_no_versions (product-level only)'
    elif cna == ref: k = 'versions_identical'
    elif cna < ref: k = 'cna_subset_of_csaf (under-claim)'
    elif ref < cna: k = 'cna_superset_of_csaf'
    else: k = 'different'
    if ref: jac.append(len(cna & ref) / len(cna | ref))
    res[k] += 1; per[c] = k
    if k not in ('versions_identical',): ex[k].append((c, len(cna), len(ref), sorted(cna - ref)[:3], sorted(ref - cna)[:3]))
    for s in shapes: res['(shape) ' + s] += 1
print('CISCO', sum(v for k, v in res.items() if not k.startswith('(')))
for k, v in res.most_common(): print('   %-40s %6d' % (k, v))
print('   mean Jaccard', round(sum(jac) / max(1, len(jac)), 3), 'n', len(jac))
for k in ex:
    for e in random.sample(ex[k], min(4, len(ex[k]))): print('  ', k, e)
json.dump({'classes': dict(res), 'per_cve': per}, open(S + '/out/cisco_cmp.json', 'w'))
