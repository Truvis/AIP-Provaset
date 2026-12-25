import sys, json, gzip, collections, re, random
S = sys.argv[1]; sys.path.insert(0, S + '/scripts')
import match as M
idx = M.build_cve_index(); M.init_fuzzy(idx)
pairs, cves, exact, normp = idx
# loose retrieval index: token -> keys
tokidx = collections.defaultdict(set)
for k in normp:
    for t in k.split():
        if len(t) >= 3: tokidx[t].add(k)
def retrieve(names, vendor, n=4):
    sc = collections.Counter()
    for nm in names:
        ts = [t for t in M.nprod(nm, vendor).split() if len(t) >= 3]
        for t in ts:
            ks = tokidx.get(t, ())
            if len(ks) > 400: continue
            for k in ks: sc[k] += 1.0 / (1 + abs(len(k.split()) - len(ts)))
    out = []
    for k, s in sc.most_common(40):
        for vp in normp[k]: out.append((s, len(cves[vp]), vp))
    out.sort(key=lambda x: (-x[0], -x[1]))
    seen = []; 
    for s, c, vp in out:
        if vp not in seen: seen.append(vp)
        if len(seen) >= n: break
    return seen
def run(label, items):
    stats = collections.Counter(); rows = []
    for it in items:
        m = M.match(it['names'], it.get('vendor'), idx)
        # vendor-consistent filter for norm tier
        tier = 'exact' if m['exact'] else 'norm' if m['norm'] else 'fuzzy' if m['fuzzy'] else 'none'
        stats[tier] += 1
        best = (m['exact'] or m['norm'] or m['fuzzy'])
        vok = None
        if best and it.get('vendor'):
            vs = [M.vend_ok(it['vendor'], vp[0]) for vp in best]
            vok = any(x for x in vs if x) if any(x is not None for x in vs) else None
        if tier != 'none': stats[tier + ('_vendor_agrees' if vok else '_vendor_conflict' if vok is False else '_vendor_unknown')] += 1
        rows.append({'id': it['id'], 'names': it['names'][:2], 'vendor': it.get('vendor'), 'tier': tier, 'vok': vok, 'links': [list(vp) + [len(cves[vp])] for vp in best[:3]],
                     'retr': [list(vp) + [len(cves[vp])] for vp in retrieve(it['names'], it.get('vendor'))] if tier in ('none', 'fuzzy') else []})
    n = len(items)
    print(label, n, {k: '%d (%.1f%%)' % (v, 100 * v / n) for k, v in sorted(stats.items())})
    return rows, dict(stats)
wg = json.load(open(S + '/inv/winget_top500.json'))
wg_items = [{'id': a['_id'], 'names': list(dict.fromkeys([a['name']] + a.get('arp_names', []))), 'vendor': a.get('publisher')} for a in wg]
br = json.load(open(S + '/inv/brew_top300.json'))
br_items = [{'id': c['token'], 'names': list(dict.fromkeys(c['name'] + [c['token'].replace('-', ' ')] + [re.sub(r'\.app$', '', x.split('/')[-1]) for x in c['apps']])), 'vendor': None} for c in br]
out = {}
for label, items in (('winget_top500', wg_items), ('brew_cask_top300', br_items)):
    rows, st = run(label, items); out[label] = {'rows': rows, 'stats': st}
json.dump(out, open(S + '/out/inv_exp.json', 'w'))
random.seed(31)
for label in out:
    rows = out[label]['rows']
    for tier, k in (('exact', 30), ('norm', 15), ('fuzzy', 15), ('none', 40)):
        xs = [r for r in rows if r['tier'] == tier]
        print('##', label, tier, len(xs))
        for r in random.sample(xs, min(k, len(xs))):
            src = r['links'] if tier != 'none' else r['retr']
            extra = (' || R: ' + '; '.join('%s/%s(%d)' % (x[0][:14], x[1][:26], x[2]) for x in r['retr'][:3])) if tier == 'fuzzy' else ''
            print('%s [%s] %s -> %s%s' % (r['id'][:34], (r['vendor'] or '')[:16], '' if r['vok'] is None else ('V+' if r['vok'] else 'V-'), '; '.join('%s/%s(%d)' % (x[0][:16], x[1][:30], x[2]) for x in src[:3]), extra))
