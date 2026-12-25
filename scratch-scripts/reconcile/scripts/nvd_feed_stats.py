import gzip, json, sys, collections
d = json.load(gzip.open(sys.argv[1], 'rt', encoding='utf-8'))
vs = d['vulnerabilities']
tot = len(vs); st = collections.Counter(); cfg = 0; nonrej = 0
bym = collections.Counter(); bym_cfg = collections.Counter(); idy = collections.Counter(); puby = collections.Counter()
for v in vs:
    c = v['cve']; s = c.get('vulnStatus'); st[s] += 1
    idy[c['id'][4:8]] += 1; puby[(c.get('published') or '')[:4]] += 1
    if s == 'Rejected':
        continue
    nonrej += 1
    m = (c.get('published') or '')[:7]; bym[m] += 1
    if c.get('configurations'):
        cfg += 1; bym_cfg[m] += 1
print(json.dumps({'feed_timestamp': d.get('timestamp'), 'total': tot, 'status': dict(st), 'id_years': dict(idy), 'published_years': dict(puby),
                  'non_rejected': nonrej, 'non_rejected_with_configurations': cfg, 'share': round(100.0 * cfg / nonrej, 2),
                  'by_month_share': {k: [bym_cfg[k], bym[k], round(100.0 * bym_cfg[k] / bym[k], 1)] for k in sorted(bym)}}, indent=1))
