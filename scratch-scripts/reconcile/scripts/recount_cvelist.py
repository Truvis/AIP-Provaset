import tarfile, json, sys, collections
src = sys.argv[1]
pub_year = collections.Counter()          # PUBLISHED by datePublished year
id_year_pub = collections.Counter()       # PUBLISHED by id year (directory)
by_dp2026_idyear = collections.Counter()  # datePublished 2026 -> id year
state = collections.Counter()
n_cvss = n_metrics = n_cfg = 0
n_cvss_id = n_metrics_id = n_cfg_id = 0
nofield = 0
maxdp = ''
months = collections.Counter()
CVSSK = ('cvssV2_0', 'cvssV3_0', 'cvssV3_1', 'cvssV4_0')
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
            state['parse_error'] += 1
            continue
        md = d.get('cveMetadata', {})
        st = md.get('state')
        state[st] += 1
        if st != 'PUBLISHED':
            continue
        idy = base[4:8]
        id_year_pub[idy] += 1
        dp = md.get('datePublished') or ''
        if not dp:
            nofield += 1
        y = dp[:4]
        pub_year[y] += 1
        cna = d.get('containers', {}).get('cna', {})
        mets = cna.get('metrics') or []
        has_metrics = bool(mets)
        has_cvss = any(any(k in x for k in CVSSK) for x in mets if isinstance(x, dict))
        has_cfg = bool(cna.get('configurations'))
        if y == '2026':
            by_dp2026_idyear[idy] += 1
            months[dp[:7]] += 1
            n_metrics += has_metrics; n_cvss += has_cvss; n_cfg += has_cfg
            if dp > maxdp: maxdp = dp
        if idy == '2026':
            n_metrics_id += has_metrics; n_cvss_id += has_cvss; n_cfg_id += has_cfg
out = {
 'state': dict(state),
 'published_by_datePublished_year': {k: pub_year[k] for k in sorted(pub_year) if k >= '2019' or k == ''},
 'published_total': sum(pub_year.values()),
 'published_by_id_year_2024_2027': {k: id_year_pub[k] for k in ('2024','2025','2026','2027')},
 'datePublished_2026_by_id_year': dict(sorted(by_dp2026_idyear.items())),
 'datePublished_2026_total': sum(by_dp2026_idyear.values()),
 'datePublished_2026_id_in_2024_2025_2026': sum(by_dp2026_idyear[k] for k in ('2024','2025','2026')),
 'datePublished_2026_cna_cvss': n_cvss, 'datePublished_2026_cna_metrics_any': n_metrics, 'datePublished_2026_configurations': n_cfg,
 'id2026_published': id_year_pub['2026'], 'id2026_cna_cvss': n_cvss_id, 'id2026_cna_metrics_any': n_metrics_id, 'id2026_configurations': n_cfg_id,
 'months_2026': dict(sorted(months.items())), 'max_datePublished_2026': maxdp, 'published_without_datePublished': nofield,
}
json.dump(out, sys.stdout, indent=1)
