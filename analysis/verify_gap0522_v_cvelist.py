#!/usr/bin/env python3
"""Independent re-scan of cvelistV5 tarball for verification of gap-05-22 notes."""
import tarfile, json, sys, collections, re, gzip
tar_path, out_path = sys.argv[1:3]
HEX40 = re.compile(r'^[0-9a-f]{40}$')
n_pub_2026 = 0
state_ct = collections.Counter()
cna_ct = collections.Counter()
uwa_total = 0; uwa_year = collections.Counter(); uwa_cna = collections.Counter(); uwa_vendor_2026 = collections.Counter()
cpe_or_purl = 0; cpe_only = 0; purl_only = 0; cpeapp = 0; adp_cpe = 0
pairs = set()
shape = collections.defaultdict(collections.Counter)
splunk_cisco = 0
commit = None
ids2026 = {}
vuldb_fix = collections.Counter()
FIXRE = re.compile(r'(?:upgrad\w+ to version|upgrad\w+ to|fixed in version|fixed in|patched in version|update to version)\s+v?(\d[\w.\-]*)', re.I)
with tarfile.open(tar_path, 'r|gz') as tf:
    for m in tf:
        if commit is None and tf.pax_headers.get('comment'):
            commit = tf.pax_headers.get('comment')
        if not m.isfile() or not m.name.endswith('.json') or '/CVE-' not in m.name:
            continue
        try:
            d = json.load(tf.extractfile(m))
        except Exception:
            continue
        md = d.get('cveMetadata', {})
        st = md.get('state'); state_ct[st] += 1
        if st != 'PUBLISHED':
            continue
        cna = d.get('containers', {}).get('cna', {}) or {}
        tags = cna.get('tags') or []
        yr = (md.get('datePublished') or '')[:4]
        asg = md.get('assignerShortName')
        aff = cna.get('affected') or []
        if 'unsupported-when-assigned' in tags:
            uwa_total += 1; uwa_year[yr] += 1; uwa_cna[asg] += 1
            if yr == '2026':
                for a in aff[:1]:
                    uwa_vendor_2026[a.get('vendor')] += 1
        if yr != '2026':
            continue
        n_pub_2026 += 1
        cna_ct[asg] += 1
        has_cpe = any(a.get('cpes') for a in aff)
        has_purl = any(a.get('packageURL') for a in aff)
        has_cpeapp = bool(cna.get('cpeApplicability'))
        if has_cpe or has_purl or has_cpeapp: cpe_or_purl += 1
        if has_cpe: cpe_only += 1
        if has_purl: purl_only += 1
        if has_cpeapp: cpeapp += 1
        a_cpe = False
        for a in d.get('containers', {}).get('adp') or []:
            for x in a.get('affected') or []:
                if x.get('cpes'): a_cpe = True
        if a_cpe: adp_cpe += 1
        for a in aff:
            pairs.add((a.get('vendor'), a.get('product')))
        ids2026[md.get('cveId')] = [asg, int(has_cpe), int(has_purl), int(has_cpeapp), int(a_cpe)]
        if asg == 'cisco' and any('splunk' in str(a.get('vendor') or '').lower() or 'splunk' in str(a.get('product') or '').lower() for a in aff):
            splunk_cisco += 1
        if asg in ('VulDB', 'VulnCheck', 'GitHub_M', 'Patchstack', 'Linux', 'microsoft', 'oracle', 'cisco'):
            s = shape[asg]; s['records'] += 1
            vers = [v for a in aff for v in (a.get('versions') or []) if (v.get('status') or 'affected') == 'affected']
            rng = [v for v in vers if 'lessThan' in v or 'lessThanOrEqual' in v]
            if rng: s['has_range'] += 1
            else: s['no_range'] += 1
            if len(vers) == 1 and not rng: s['single_version_no_range'] += 1
            if len(vers) == 1: s['single_version_entry'] += 1
            if any(HEX40.match(str(v.get('version') or '')) for v in vers): s['hex40_version'] += 1
            if any(HEX40.match(str(v.get('version') or '')) for v in vers if not ('lessThan' in v or 'lessThanOrEqual' in v)): s['hex40_enumerated'] += 1
            if rng:
                zero = all(str(v.get('version') or '').strip().lower() in ('0', '', 'n/a', 'unspecified', '*', 'none', '0.0.0', '0.0', 'unknown', '-') for v in rng)
                if zero: s['all_ranges_zero_or_placeholder_lower'] += 1
            if not rng and vers:
                # textual
                txt = [str(v.get('version') or '') for v in vers]
                if any(re.search(r'[<>]', t) for t in txt):
                    s['textual_range'] += 1
                    if not any(re.search(r'>', t) for t in txt): s['textual_no_lower'] += 1
            if any(v.get('changes') for v in rng): s['has_changes'] += 1
            if asg == 'VulDB':
                desc = ''
                for x in cna.get('descriptions') or []:
                    if (x.get('lang') or '').lower().startswith('en'): desc = x.get('value') or ''; break
                mm = FIXRE.search(desc)
                if mm:
                    vuldb_fix['desc_names_fix'] += 1
                    fv = mm.group(1).rstrip('.')
                    allv = {str(v.get('version')) for a in aff for v in (a.get('versions') or [])}
                    allany = {str(v.get('version')) for a in aff for v in (a.get('versions') or [])} | {str(v.get('lessThan')) for a in aff for v in (a.get('versions') or [])}
                    if fv not in allany: vuldb_fix['fix_not_in_record'] += 1
res = {'commit': commit, 'states': state_ct, 'n_pub_2026': n_pub_2026, 'cna_top': cna_ct.most_common(40), 'uwa_total': uwa_total,
       'uwa_year': sorted(uwa_year.items()), 'uwa_cna': uwa_cna.most_common(10), 'uwa_vendor_2026': uwa_vendor_2026.most_common(10),
       'cpe_or_purl_or_cpeapp': cpe_or_purl, 'cpe': cpe_only, 'purl': purl_only, 'cpeapp': cpeapp, 'adp_cpe': adp_cpe, 'pairs': len(pairs),
       'shape': {k: dict(v) for k, v in shape.items()}, 'splunk_cisco': splunk_cisco, 'vuldb_fix': dict(vuldb_fix)}
json.dump(res, open(out_path, 'w'), indent=1)
json.dump(ids2026, gzip.open(out_path + '.ids.gz', 'wt'))
print(json.dumps(res, indent=1))
