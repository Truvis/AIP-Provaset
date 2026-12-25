import json, sys, collections
d = json.load(open(sys.argv[1]))
print({k: d[k] for k in d if k != 'vulnerabilities'})
vs = d['vulnerabilities']
pubs = sorted(v['cve']['published'] for v in vs)
print('n', len(vs), 'published range', pubs[0], pubs[-1])
withcfg = 0; withand = 0; nonv = collections.Counter(); nonv_examples = []
andkinds = collections.Counter(); status = collections.Counter()
for v in vs:
    c = v['cve']; status[c.get('vulnStatus')] += 1
    cfgs = c.get('configurations') or []
    if cfgs: withcfg += 1
    hasand = False
    for cfg in cfgs:
        if cfg.get('operator') == 'AND':
            hasand = True
        for n in cfg.get('nodes', []):
            if n.get('operator') == 'AND': andkinds['node-level AND'] += 1
            for m in n.get('cpeMatch', []):
                if not m.get('vulnerable'):
                    part = m['criteria'].split(':')[2]
                    nonv[part] += 1
                    if part != 'h' and len(nonv_examples) < 20:
                        nonv_examples.append((c['id'], m['criteria']))
    if hasand: withand += 1
print('with configurations', withcfg, 'with AND configuration', withand)
print('non-vulnerable CPE parts', dict(nonv), 'total', sum(nonv.values()))
print('non-hardware examples', nonv_examples)
print('status', dict(status)); print(andkinds)
