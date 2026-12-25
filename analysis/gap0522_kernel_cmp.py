import sys, json, collections, re, random
S = sys.argv[1]; sys.path.insert(0, S + '/scripts')
from common import *
def vt(v):
    return tuple(int(x) for x in re.findall(r'\d+', v)[:3])
def series(v):
    t = vt(v); return t[:2]
deb = json.load(open(S + '/debian/tracker.json')).get('linux', {})
recs = [r for r in load2026(S + '/out/cve2026.jsonl.gz') if r['cna'] == 'Linux']
ROOT = '1da177e4c3f41524e886b7f1b8a0c1fc7321cac2'
st = collections.Counter(); pair = collections.Counter(); ex = collections.defaultdict(list); per = {}
for r in recs:
    git = [a for a in r['affected'] if any((v.get('versionType') == 'git') for v in a.get('versions') or [])]
    sem = [a for a in r['affected'] if a not in git]
    intro_root = any(v.get('version') == ROOT for a in git for v in a.get('versions') or [])
    intro = None; fixes = {}; mainline = None
    for a in sem:
        for v in a.get('versions') or []:
            s = v.get('status'); ver = str(v.get('version'))
            if s == 'affected' and not v.get('lessThan') and not v.get('lessThanOrEqual'):
                intro = ver
            elif s == 'unaffected' and v.get('lessThanOrEqual'):
                if v.get('versionType') == 'original_commit_for_fix' or v['lessThanOrEqual'] == '*': mainline = ver
                else: fixes[series(ver)] = ver
    st['records'] += 1
    if intro_root: st['git_introduced_is_root_commit (lower bound unknown)'] += 1
    if intro is None: st['no_semver_introduced'] += 1
    if not sem: st['no_semver_block'] += 1
    if mainline: st['has_mainline_fix'] += 1
    if not fixes and not mainline: st['no_fix_version_at_all'] += 1
    d = deb.get(r['id'])
    if not d: st['not_in_debian_linux'] += 1; continue
    st['in_debian_linux'] += 1
    cls_cve = set()
    for rel, ri in (d.get('releases') or {}).items():
        if rel not in ('bullseye', 'bookworm', 'trixie', 'forky', 'sid'): continue
        stt = ri.get('status'); fv = ri.get('fixed_version')
        cur = (ri.get('repositories') or {}).get(rel)
        if stt == 'resolved' and fv == '0':
            # Debian: not affected. Does the CNA exclude this release's series?
            if not cur: continue
            ser = series(cur)
            if intro and vt(intro)[:2] > ser: k = 'agree_not_affected'
            elif intro and vt(intro)[:2] <= ser:
                # maybe fixed in series before debian shipped it
                f = fixes.get(ser)
                if f and vt(cur) >= vt(f): k = 'agree_not_affected'   # release never shipped vulnerable version
                elif mainline and vt(mainline)[:2] <= ser: k = 'agree_not_affected'
                else: k = 'debian_not_affected_but_cna_affected'
            else:
                f = fixes.get(ser)
                if f and vt(cur) >= vt(f): k = 'agree_not_affected'
                elif mainline and vt(mainline)[:2] <= ser: k = 'agree_not_affected'
                else: k = 'debian_not_affected_cna_lower_bound_unknown'
        elif stt == 'resolved' and fv:
            up = fv.split('-')[0].split('~')[0]; ser = series(up)
            f = fixes.get(ser)
            if f:
                k = 'agree_fixed' if vt(up) >= vt(f) else 'debian_fixed_earlier_than_cna'
            elif mainline and vt(mainline)[:2] <= ser: k = 'agree_fixed'
            elif mainline and vt(up) >= vt(mainline): k = 'agree_fixed'
            else: k = 'debian_fixed_cna_no_fix_for_series'
        else:
            continue
        pair[k] += 1; cls_cve.add(k)
        if not k.startswith('agree'): ex[k].append((r['id'], rel, fv, cur, intro, {'.'.join(map(str, s)): v for s, v in fixes.items()}, mainline))
    bad = {k for k in cls_cve if not k.startswith('agree')}
    per[r['id']] = sorted(bad) if bad else (['agree'] if cls_cve else ['no_comparable_release'])
n = st['records']
for k, v in st.most_common(): print('%-55s %6d %5.1f%%' % (k, v, 100 * v / n))
tp = sum(pair.values()); print('release-level comparisons', tp)
for k, v in pair.most_common(): print('   %-50s %6d %5.1f%%' % (k, v, 100 * v / tp))
pc = collections.Counter(tuple(v) for v in per.values()); print('per-CVE:', pc.most_common(8))
random.seed(2)
for k in ex:
    for e in random.sample(ex[k], min(3, len(ex[k]))): print(k, e)
json.dump({'stats': dict(st), 'pairs': dict(pair), 'per_cve': per}, open(S + '/out/kernel_cmp.json', 'w'))
