import json,sys
d=json.load(open(sys.argv[1]))
c=d['vulnerabilities'][0]['cve']
print(c['id'], c.get('vulnStatus'), c.get('lastModified'))
for conf in c.get('configurations',[]):
    for n in conf['nodes']:
        for m in n['cpeMatch']:
            print(n.get('operator'), m['vulnerable'], m['criteria'], {k:v for k,v in m.items() if k.startswith('version')})
