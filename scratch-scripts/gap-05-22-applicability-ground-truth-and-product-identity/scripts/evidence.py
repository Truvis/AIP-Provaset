import sys, json, gzip, collections, re
S = sys.argv[1]; cna = sys.argv[2]; sys.path.insert(0, S + '/scripts')
from rangecmp import *
samp = json.load(open(S + '/out/samples50.json'))[cna]
git = {g['id']: g for g in json.load(open(S + '/out/git_results.json'))}
det = {d[0]: d for d in json.load(gzip.open(S + '/out/ghsa_cmp_detail.json.gz')).get(cna, [])}
flags = json.load(gzip.open(S + '/out/join_flags.json.gz'))
def tagmatch(tags, v):
    if not tags or not v: return None
    nv = norm(v)
    return any(norm(t) == nv or norm(t).endswith('-' + nv) or norm(t).endswith('/' + nv) or norm(t).endswith('@' + nv) for t in tags)
for r in sorted(samp, key=lambda x: x['id']):
    civ, fl = cve_intervals(r['affected'])
    a = r['affected'][0] if r['affected'] else {}
    g = git.get(r['id'], {})
    line = '%s | %s/%s | %s %s' % (r['id'], str(a.get('vendor'))[:18], str(a.get('product'))[:28], sorted(fl), [(l, h, '<=' if i else '<') for l, h, i in civ[:4]])
    d = det.get(r['id'])
    if d: line += ' | GHSA[%s] %s' % (d[1], [(l, h, '<=' if i else '<') for l, h, i in d[3][:4]])
    if g.get('repo'):
        ups = [h for l, h, i in civ if h]
        tm = [tagmatch(g.get('tags_tail'), h) for h in ups[:3]]
        line += ' | git %s tags=%s bound_tag_exists=%s' % (g['repo'], g.get('tags_n'), tm)
        for sha, tg in (g.get('contains') or {}).items(): line += ' | %s in %s' % (sha[:8], tg[:4] if isinstance(tg, list) else tg[:40])
    ff = [x for x in flags.get(r['id'], []) if x.startswith('osv_') or x in ('debian', 'redhat')]
    line += ' | ' + ','.join(ff)
    print(line[:520])
    if len(sys.argv) > 3: print('    D:', (r['desc'] or '')[:230].replace('\n', ' '))
