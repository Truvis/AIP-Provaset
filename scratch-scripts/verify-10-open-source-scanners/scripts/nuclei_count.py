import os, re, sys, collections
root = sys.argv[1]
tot = 0; top = collections.Counter(); cve_files = []; 
for dp, dn, fn in os.walk(root):
    if '/.git' in dp or dp.endswith('/.git'): 
        continue
    dn[:] = [d for d in dn if d != '.git']
    for f in fn:
        if f.endswith('.yaml') or f.endswith('.yml'):
            tot += 1
            rel = os.path.relpath(os.path.join(dp, f), root)
            t = rel.split(os.sep)[0] if os.sep in rel else '(root)'
            top[t] += 1
            if re.match(r'^CVE-\d{4}-\d+', f, re.I):
                cve_files.append(rel)
print('total yaml/yml', tot)
for k, v in top.most_common(): print(f'  {v:6d} {k}')
print('CVE-named files', len(cve_files))
ids = collections.Counter()
for r in cve_files:
    m = re.match(r'^(CVE-\d{4}-\d+)', os.path.basename(r), re.I); ids[m.group(1).upper()] += 1
print('unique CVE ids', len(ids), 'dups', [k for k, v in ids.items() if v > 1])
bytop = collections.Counter(r.split(os.sep)[0] for r in cve_files); print('by top', bytop.most_common())
byyear = collections.Counter(k.split('-')[1] for k in ids); print('by CVE year (unique ids)', sorted(byyear.items())[-6:])
byyear_f = collections.Counter(re.match(r'^CVE-(\d{4})', os.path.basename(r), re.I).group(1) for r in cve_files); print('by CVE year (files)', sorted(byyear_f.items())[-6:])
# content stats over CVE files
st = collections.Counter(); st26 = collections.Counter(); st25 = collections.Counter()
digest = 0; frag = collections.Counter(); nodigest_top = collections.Counter()
def tags_of(s):
    m = re.search(r'^\s*tags:\s*(.+)$', s, re.M)
    return set(x.strip() for x in m.group(1).split(',')) if m else set()
for r in cve_files:
    s = open(os.path.join(root, r), encoding='utf-8', errors='replace').read()
    tg = tags_of(s)
    feats = {
        'compare_versions': 'compare_versions' in s,
        'passive': 'passive' in tg, 'intrusive': 'intrusive' in tg, 'kev': 'kev' in tg, 'vkev': 'vkev' in tg,
        'interactsh': 'interactsh' in s, 'verified': bool(re.search(r'verified:\s*true', s)),
        'flow': bool(re.search(r'^flow:', s, re.M)),
    }
    yr = re.match(r'^CVE-(\d{4})', os.path.basename(r), re.I).group(1)
    is_http = r.split(os.sep)[0] == 'http'
    for k, v in feats.items():
        if v:
            st[k] += 1
            if is_http and yr == '2026': st26[k] += 1
            if is_http and yr == '2025': st25[k] += 1
    if is_http and yr == '2026': st26['_n'] += 1
    if is_http and yr == '2025': st25['_n'] += 1
print('CVE template features', dict(st))
print('http CVE-2026', dict(st26))
print('http CVE-2025', dict(st25))
# digest across all yaml
alln = 0
for dp, dn, fn in os.walk(root):
    dn[:] = [d for d in dn if d != '.git']
    for f in fn:
        if f.endswith('.yaml') or f.endswith('.yml'):
            p = os.path.join(dp, f); s = open(p, encoding='utf-8', errors='replace').read()
            m = re.search(r'^# digest: ([0-9a-f]+):([0-9a-f]+)\s*$', s, re.M)
            if m: digest += 1; frag[m.group(2)] += 1
            else: nodigest_top[os.path.relpath(p, root).split(os.sep)[0]] += 1
            if re.search(r'^\s*-?\s*type:\s*llm', s, re.M): alln += 1
print('with digest', digest, 'fragments', frag.most_common(3), 'no digest by top', nodigest_top.most_common())
print('templates with type: llm', alln)
