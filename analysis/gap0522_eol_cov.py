import json, sys, re, collections
S = sys.argv[1]; sys.path.insert(0, S + '/scripts')
import match as M
f = json.load(open(S + '/ident/eol_full'))['result']
keys = collections.defaultdict(set)
for p in f:
    for n in [p['name'], p.get('label')] + (p.get('aliases') or []):
        if n: keys[M.nprod(n)].add(p['name']); keys[n.lower()].add(p['name'])
def cov(items):
    hits = []
    for names in items:
        if any((n.lower() in keys or (M.nprod(n) and M.nprod(n) in keys)) for n in names): hits.append(names[0])
    return len(hits), hits
wg = json.load(open(S + '/inv/winget_top500.json')); br = json.load(open(S + '/inv/brew_top300.json')); pc = json.load(open(S + '/inv/popcon_top500.json'))
h, hs = cov([[a['name'], a['_id'].split('.')[-1]] for a in wg]); print('winget top500 covered by endoflife.date (name match):', h, hs[:22])
h, hs = cov([c['name'] + [c['token'].replace('-', ' '), c['token'].split('@')[0]] for c in br]); print('brew top300:', h, hs[:22])
h, hs = cov([[p['name'], re.sub(r'[-.]?\d+(\.\d+)*$', '', p['name'])] for p in pc]); print('popcon top500:', h, hs[:30])
print('releases isEol true', sum(1 for p in f for r in p.get('releases', []) if r.get('isEol')), 'of', sum(len(p.get('releases', [])) for p in f))
print('devices:', [p['name'] for p in f if p.get('category') == 'device'])
print('windows releases:', [(r['name'], r.get('eolFrom'), r.get('isEol')) for p in f if p['name'] == 'windows' for r in p['releases']][:6])
