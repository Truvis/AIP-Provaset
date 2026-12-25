import json,sys,re
for f in sys.argv[1:]:
    d=json.load(open(f)); cna=d['containers']['cna']; md=d['cveMetadata']
    print('==',md['cveId'],md.get('assignerShortName'),md.get('datePublished'),'keys',sorted(cna.keys()))
    for k in ('configurations','workarounds'):
        for x in cna.get(k,[]): print('  ',k,':',re.sub(r'\s+',' ',x.get('value',''))[:420])
    for a in cna.get('affected',[]): print('   affected',a.get('vendor'),a.get('product'),'modules',a.get('modules'),'versions',json.dumps(a.get('versions'))[:200])
