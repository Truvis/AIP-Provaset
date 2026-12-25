#!/usr/bin/env python3
"""(1) vendor:product set of NVD CPE dictionary feed. (2) CNA-supplied CPEs for 2026 CVEs from cvelist tarball. Output coverage."""
import tarfile, json, sys, collections, gzip, re
dict_tar, cve_tar, flags_path, out = sys.argv[1:5]
def vp(cpe):
    # cpe:2.3:part:vendor:product:...  with escaped colons
    parts = re.split(r'(?<!\\):', cpe)
    if cpe.startswith('cpe:/'):
        if len(parts) < 4: return None
        return (parts[1].lstrip('/'), parts[2].lower(), parts[3].lower())
    if len(parts) < 5: return None
    return (parts[2], parts[3].lower(), parts[4].lower())
D = set(); n = 0; dep = 0
with tarfile.open(dict_tar, 'r|gz') as tf:
    for m in tf:
        if not m.isfile(): continue
        d = json.load(tf.extractfile(m))
        for p in d.get('products') or []:
            c = p.get('cpe') or {}
            n += 1
            if c.get('deprecated'): dep += 1
            k = vp(c.get('cpeName') or '')
            if k: D.add(k)
print('dict names', n, 'deprecated', dep, 'distinct part:vendor:product', len(D), file=sys.stderr)
Dvp = {(v, p) for _, v, p in D}
flags = {k: set(v) for k, v in json.load(gzip.open(flags_path)).items()}
IDK = {'osv_lang_eco', 'osv_wordpress', 'osv_linux_kernel', 'osv_android', 'debian', 'ubuntu', 'redhat', 'suse', 'osv_other_distro', 'msrc'}
res = collections.defaultdict(collections.Counter)
ex = collections.defaultdict(list)
def nodes_cpes(ca):
    out = []
    for cfg in ca or []:
        for nd in cfg.get('nodes') or []:
            for cm in nd.get('cpeMatch') or []:
                if cm.get('criteria'): out.append(cm['criteria'])
    return out
with tarfile.open(cve_tar, 'r|gz') as tf:
    for m in tf:
        if not m.isfile() or not m.name.endswith('.json') or '/CVE-' not in m.name: continue
        try: d = json.load(tf.extractfile(m))
        except Exception: continue
        md = d.get('cveMetadata', {})
        if md.get('state') != 'PUBLISHED' or (md.get('datePublished') or '')[:4] != '2026': continue
        cna = d.get('containers', {}).get('cna', {}) or {}
        cpes = [c for a in cna.get('affected') or [] for c in (a.get('cpes') or [])] + nodes_cpes(cna.get('cpeApplicability'))
        if not cpes: continue
        cid = md.get('cveId'); asg = md.get('assignerShortName')
        keys = {vp(c) for c in cpes if isinstance(c, str)} - {None}
        if not keys: res[asg]['unparseable'] += 1; continue
        kvp = {(v, p) for _, v, p in keys}
        allin = all(k in Dvp for k in kvp); anyin = any(k in Dvp for k in kvp)
        slice_ = 'idk' if (flags.get(cid, set()) & IDK) else 'cpe_only_slice'
        for grp in (asg, 'ALL', 'ALL:' + slice_, asg + ':' + slice_):
            res[grp]['n'] += 1
            res[grp]['all_in_dict' if allin else ('some_in_dict' if anyin else 'none_in_dict')] += 1
        if not anyin and len(ex[asg]) < 4: ex[asg].append((cid, sorted(kvp)[:2]))
o = {k: dict(v) for k, v in res.items()}
json.dump({'dict_names': n, 'dict_deprecated': dep, 'dict_vp': len(Dvp), 'res': o, 'examples': ex}, open(out, 'w'), indent=1)
for k in sorted(o, key=lambda x: -o[x].get('n', 0))[:40]:
    v = o[k]; nn = v.get('n', 0)
    if nn: print('%-34s n=%6d all_in=%5.1f%% some=%5.1f%% none=%5.1f%%' % (k, nn, 100 * v.get('all_in_dict', 0) / nn, 100 * v.get('some_in_dict', 0) / nn, 100 * v.get('none_in_dict', 0) / nn))
print(json.dumps(ex)[:1500])
