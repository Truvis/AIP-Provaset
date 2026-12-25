import tarfile, json, sys, collections
CVSSK = ('cvssV2_0', 'cvssV3_0', 'cvssV3_1', 'cvssV4_0')
types = collections.Counter(); keys = collections.Counter(); n = 0
with tarfile.open(sys.argv[1], 'r|gz') as tf:
    for m in tf:
        if not m.isfile() or '/cves/' not in m.name or not m.name.rsplit('/', 1)[1].startswith('CVE-'):
            continue
        try: d = json.load(tf.extractfile(m))
        except Exception: continue
        md = d.get('cveMetadata', {})
        if md.get('state') != 'PUBLISHED' or (md.get('datePublished') or '')[:4] != '2026':
            continue
        mets = d.get('containers', {}).get('cna', {}).get('metrics') or []
        if not mets or any(any(k in x for k in CVSSK) for x in mets if isinstance(x, dict)):
            continue
        n += 1
        for x in mets:
            for k in x: keys[k] += 1
            o = x.get('other') or {}
            types[str(o.get('type'))[:60]] += 1
print('records with metrics but no CVSS object', n)
print('keys', keys.most_common(8))
print('other.type', types.most_common(12))
