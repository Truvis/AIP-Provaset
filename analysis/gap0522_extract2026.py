#!/usr/bin/env python3
"""Stream the cvelistV5 tarball; write compact JSONL of records published in 2026 (population = IDs in cve_flags with year 2026),
plus all-years stats on the unsupported-when-assigned tag."""
import tarfile, json, gzip, sys, collections
tar_path, flags_path, out_path, stats_path = sys.argv[1:5]
flags = json.load(gzip.open(flags_path))['flags']
pop = {k for k, v in flags.items() if v[1] == '2026'}
print('population', len(pop), file=sys.stderr)
tagstats = collections.Counter(); tag_by_cna = collections.Counter(); tag_by_year = collections.Counter()
tag_records = []
n = 0; commit = None
with tarfile.open(tar_path, 'r|gz') as tf, gzip.open(out_path, 'wt') as out:
    for m in tf:
        if commit is None and tf.pax_headers.get('comment'):
            commit = tf.pax_headers.get('comment')
        if not m.isfile() or not m.name.endswith('.json') or '/CVE-' not in m.name:
            continue
        try:
            d = json.load(tf.extractfile(m))
        except Exception as e:
            continue
        md = d.get('cveMetadata', {})
        cid = md.get('cveId')
        cna = d.get('containers', {}).get('cna', {})
        tags = cna.get('tags') or []
        if md.get('state') == 'PUBLISHED':
            for t in tags:
                tagstats[t] += 1
            if 'unsupported-when-assigned' in tags:
                tag_by_cna[md.get('assignerShortName')] += 1
                tag_by_year[(md.get('datePublished') or '')[:4]] += 1
                aff = cna.get('affected') or []
                tag_records.append([cid, md.get('assignerShortName'), (md.get('datePublished') or '')[:10],
                                    [(a.get('vendor'), a.get('product')) for a in aff][:3]])
        if cid in pop:
            desc = ''
            for x in cna.get('descriptions') or []:
                if (x.get('lang') or '').lower().startswith('en'):
                    desc = x.get('value') or ''; break
            adp = []
            for a in d.get('containers', {}).get('adp') or []:
                item = {'org': (a.get('providerMetadata') or {}).get('shortName')}
                if a.get('affected'): item['affected'] = a['affected']
                refs = [r.get('url') for r in a.get('references') or []]
                if refs: item['refs'] = refs
                if len(item) > 1: adp.append(item)
            rec = {'id': cid, 'cna': md.get('assignerShortName'), 'pub': md.get('datePublished'), 'upd': md.get('dateUpdated'),
                   'title': cna.get('title'), 'desc': desc, 'affected': cna.get('affected') or [],
                   'refs': [[r.get('url'), r.get('tags') or []] for r in cna.get('references') or []],
                   'tags': tags, 'cpeApp': bool(cna.get('cpeApplicability')), 'adp': adp,
                   'src': (cna.get('source') or {})}
            out.write(json.dumps(rec, separators=(',', ':')) + '\n'); n += 1
json.dump({'commit': commit, 'n_2026': n, 'tagstats': tagstats, 'uwa_by_cna': tag_by_cna.most_common(), 'uwa_by_year': sorted(tag_by_year.items()),
           'uwa_records': tag_records}, open(stats_path, 'w'))
print('wrote', n, 'commit', commit, file=sys.stderr)
