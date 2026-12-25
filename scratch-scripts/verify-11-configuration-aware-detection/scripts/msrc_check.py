import json, sys, re, collections
b = sys.argv[1]
s = json.load(open(b + '/sug-30080.json'))
print('sug keys', sorted(s.keys())[:40])
for a in s.get('articles', []):
    print('  article', a.get('articleType'), '|', re.sub(r'<[^>]+>', ' ', a.get('description') or '')[:400].strip())
c = json.load(open(b + '/csaf-30080.json'))
txt = json.dumps(c)
print('csaf version', c['document'].get('csaf_version'), 'tracking', c['document']['tracking'].get('current_release_date'), 'rev', c['document']['tracking'].get('version'))
rem = collections.Counter(r['category'] for v in c['vulnerabilities'] for r in v.get('remediations', []))
print('csaf remediations', dict(rem))
for kw in ('message queuing', 'Message Queuing', 'MSMQ', 'needs to be enabled', 'HTTP-Support', '1801'):
    print('  csaf contains', repr(kw), kw in txt)
for v in c['vulnerabilities']:
    print('  notes', [(n.get('category'), n.get('title'), (n.get('text') or '')[:160]) for n in v.get('notes', [])])
    print('  flags', v.get('flags'), 'threats', [(t.get('category'), t.get('details')[:80]) for t in v.get('threats', [])][:4])
print('doc notes', [(n.get('category'), n.get('title')) for n in c['document'].get('notes', [])])
d = json.load(open(b + '/cvrf-2024-Jun.json'))
vs = d['Vulnerability']
print('CVRF Jun 2024 vulnerabilities', len(vs))
types = collections.Counter(); withmw = []
for v in vs:
    ts = set(r.get('Type') for r in v.get('Remediations', []))
    for t in ts: types[t] += 1
    if ts & {0, 1}: withmw.append((v.get('CVE'), sorted(ts & {0, 1})))
print('remediation type presence', dict(types)); print('with Type 0 or 1:', len(withmw), withmw)
for v in vs:
    if v.get('CVE') == 'CVE-2024-30080':
        for r in v['Remediations']:
            if r.get('Type') in (0, 1):
                print('  30080 type', r['Type'], re.sub(r'<[^>]+>', ' ', r.get('Description', {}).get('Value', ''))[:300])
