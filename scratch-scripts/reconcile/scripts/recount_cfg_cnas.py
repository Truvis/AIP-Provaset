import tarfile, json, sys, collections
src = sys.argv[1]
cfg_all = collections.Counter(); cfg_narrow = collections.Counter()
tot_all = collections.Counter()
extra = []
with tarfile.open(src, 'r|gz') as tf:
    for m in tf:
        if not m.isfile() or not m.name.endswith('.json') or '/cves/' not in m.name:
            continue
        base = m.name.rsplit('/', 1)[1]
        if not base.startswith('CVE-'):
            continue
        try:
            d = json.load(tf.extractfile(m))
        except Exception:
            continue
        md = d.get('cveMetadata', {})
        if md.get('state') != 'PUBLISHED':
            continue
        if (md.get('datePublished') or '')[:4] != '2026':
            continue
        cna = (md.get('assignerShortName') or '').lower()
        tot_all[cna] += 1
        if d.get('containers', {}).get('cna', {}).get('configurations'):
            cfg_all[cna] += 1
            if base[4:8] in ('2024', '2025', '2026'):
                cfg_narrow[cna] += 1
            else:
                extra.append((md.get('cveId'), cna, md.get('datePublished')))
print(json.dumps({'cfg_records_all_ids': sum(cfg_all.values()), 'cfg_cnas_all_ids': len(cfg_all),
                  'cfg_records_ids_2024_2026': sum(cfg_narrow.values()), 'cfg_cnas_ids_2024_2026': len(cfg_narrow),
                  'records_all': sum(tot_all.values()), 'cnas_publishing': len(tot_all),
                  'cfg_outside_2024_2026_ids': extra, 'top': cfg_all.most_common(8),
                  'top_totals': {k: tot_all[k] for k, _ in cfg_all.most_common(8)}}, indent=1))
