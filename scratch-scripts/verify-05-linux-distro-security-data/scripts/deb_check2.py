import json,sys,collections
d=json.load(open(sys.argv[1]))
pairs=0; tp=0; ids=set()
for pkg,cves in d.items():
    for cve in cves:
        pairs+=1
        if cve.startswith('TEMP-'): tp+=1; ids.add(cve)
print('pairs',pairs,'TEMP pairs',tp,'TEMP distinct',len(ids))
# top-level keys are source packages? check some binary-only names
for n in ['openssh','openssh-server','libssl3','openssl','linux','linux-image-amd64','7zip','p7zip']:
    print(n, n in d)
