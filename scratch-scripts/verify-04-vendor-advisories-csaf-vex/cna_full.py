import tarfile,json,sys,re,collections
src=sys.argv[1]; out=sys.argv[2]
SENT=re.compile(r'no special configuration|not applicable|no specific configuration|\bn/a\b',re.I)
rows=[]
n=0
with tarfile.open(src,'r|gz') as tf:
    for m in tf:
        if not m.isfile() or not m.name.endswith('.json') or '/cves/' not in m.name: continue
        base=m.name.rsplit('/',1)[1]
        if not base.startswith('CVE-'): continue
        # only 2025 and 2026 ids and anything published 2025+: cheap filter on id year
        y=base[4:8]
        if y not in ('2024','2025','2026'): continue
        try: d=json.load(tf.extractfile(m))
        except Exception: continue
        md=d.get('cveMetadata',{})
        if md.get('state')!='PUBLISHED': continue
        dp=(md.get('datePublished') or '')
        if dp[:4] not in ('2025','2026'): continue
        cna=d.get('containers',{}).get('cna',{})
        c=cna.get('configurations') or []
        txt=' '.join((x.get('value') or '') for x in c)
        aff=cna.get('affected') or []
        rows.append({
          'id':md.get('cveId'),'cna':md.get('assignerShortName'),'dp':dp,
          'cfg':1 if c else 0,'cfg_sent':1 if (c and SENT.search(txt)) else 0,'cfg_txt':re.sub(r'\s+',' ',txt)[:300],
          'wk':1 if cna.get('workarounds') else 0,'sol':1 if cna.get('solutions') else 0,
          'rng':1 if any((x.get('lessThan') or x.get('lessThanOrEqual')) for a in aff for x in (a.get('versions') or [])) else 0,
          'mods':1 if any(a.get('modules') for a in aff) else 0,
          'cpa':1 if cna.get('cpeApplicability') else 0,
          'vendors':sorted(set((a.get('vendor') or '') for a in aff))[:3]})
        n+=1
json.dump(rows,open(out,'w'))
print('rows',len(rows))
