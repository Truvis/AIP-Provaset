import json,sys,collections
d=json.load(open(sys.argv[1]))
print('source packages',len(d))
ids=set(); st=collections.Counter(); urg=collections.Counter(); nr=collections.Counter(); rels=collections.Counter()
fv0=collections.Counter(); nodsa_total=0; scope=collections.Counter()
fv0_status=collections.Counter()
for pkg,cves in d.items():
    for cve,rec in cves.items():
        ids.add(cve)
        scope[rec.get('scope')]+=1
        for rel,r in rec.get('releases',{}).items():
            rels[rel]+=1
            st[r.get('status')]+=1; urg[r.get('urgency')]+=1
            if 'nodsa' in r:
                nodsa_total+=1
                nr[r.get('nodsa_reason')]+=1
            if r.get('fixed_version')=='0':
                fv0_status[r.get('status')]+=1
print('distinct ids',len(ids), 'TEMP', sum(1 for i in ids if i.startswith('TEMP-')), 'CVE', sum(1 for i in ids if i.startswith('CVE-')))
print('other prefixes', collections.Counter(i.split('-')[0] for i in ids))
print('status',st); print('urgency',urg); print('nodsa total',nodsa_total,'reasons',nr); print('releases',rels)
print('fixed_version 0 by status',fv0_status); print('scope',scope)
print(json.dumps(d['openssh']['CVE-2024-6387'],indent=1))
z=d.get('7zip',{})
for cve,rec in z.items():
    for rel,r in rec['releases'].items():
        if 'really' in json.dumps(r) :
            print('7zip',cve,rel,json.dumps(r)[:400]); break
print(json.dumps(z.get('CVE-2026-130067'),indent=1)[:1500])
