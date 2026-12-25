import sys, json, subprocess, time, re, collections
S = sys.argv[1]; sys.path.insert(0, S + '/scripts')
from rangecmp import vcmp
samp = json.load(open(S + '/out/samples50.json'))['Patchstack']
out = []
for r in samp:
    a = r['affected'][0] if r['affected'] else {}
    slug = a.get('packageName'); coll = a.get('collectionURL') or ''
    v = (a.get('versions') or [{}])[0]
    le = v.get('lessThanOrEqual'); lt = v.get('lessThan'); fixed = next((c.get('at') for c in v.get('changes') or [] if c.get('status') == 'unaffected'), None)
    kind = 'theme' if 'themes' in coll else 'plugin'
    res = {'id': r['id'], 'slug': slug, 'kind': kind, 'le': le, 'lt': lt, 'fixed': fixed, 'lower': v.get('version'), 'collection': coll}
    if slug and 'wordpress.org' in coll:
        if kind == 'plugin': url = 'https://api.wordpress.org/plugins/info/1.2/?action=plugin_information&request[slug]=%s&request[fields][versions]=1' % slug
        else: url = 'https://api.wordpress.org/themes/info/1.2/?action=theme_information&request[slug]=%s&request[fields][versions]=1' % slug
        p = subprocess.run(['curl', '-sSL', '-g', '-m', '40', '-A', 'research-fetch/1.0', url], capture_output=True, text=True)
        try: d = json.loads(p.stdout)
        except Exception: d = {'error': 'parse'}
        if isinstance(d, dict) and d.get('error'):
            res['api'] = 'error:' + str(d.get('error'))[:40]; res['closed'] = d.get('closed'); res['reason'] = d.get('reason_text') or d.get('reason')
        elif isinstance(d, dict):
            vers = [x for x in (d.get('versions') or {}).keys() if x != 'trunk']
            res['api'] = 'ok'; res['latest'] = d.get('version'); res['nvers'] = len(vers)
            res['le_exists'] = (le in vers or le == d.get('version')) if le else None
            res['fixed_exists'] = (fixed in vers or fixed == d.get('version')) if fixed else None
            # next release after le
            if le and vers:
                later = sorted([x for x in vers + [d.get('version')] if x and vcmp(x, le) > 0], key=lambda x: [int(t) if t.isdigit() else 0 for t in re.findall(r'\d+|[a-z]+', x.lower())])
                res['next_after_le'] = later[0] if later else None
        time.sleep(0.4)
    else:
        res['api'] = 'not_wordpress_org'
    out.append(res)
json.dump(out, open(S + '/out/wp_check.json', 'w'), indent=0)
c = collections.Counter()
for x in out:
    if x['api'] != 'ok': c[x['api'] + ('|closed' if x.get('closed') else '')] += 1; continue
    if x['fixed']:
        if x['fixed_exists'] and x['next_after_le'] == x['fixed']: c['fixed_is_next_release_after_last_affected'] += 1
        elif x['fixed_exists']: c['fixed_exists_but_not_next (%s vs %s)' % (x['fixed'], x['next_after_le'])] += 1
        else: c['fixed_version_not_in_wporg_list'] += 1
    else:
        if x['next_after_le'] is None: c['no_fix_claimed_and_no_later_release'] += 1
        else: c['no_fix_claimed_but_later_release_exists'] += 1
for k, v in c.most_common(): print(v, k)
print(collections.Counter((x['lower'], bool(x['le']), bool(x['lt']), bool(x['fixed'])) for x in out))
