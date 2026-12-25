import json,sys,collections
d=json.load(open(sys.argv[1]))
v=d['vulnerabilities']
print('catalogVersion',d.get('catalogVersion'),'dateReleased',d.get('dateReleased'),'count',d.get('count'),len(v))
c=collections.Counter(x['vendorProject'] for x in v)
c26=collections.Counter(x['vendorProject'] for x in v if x['dateAdded'].startswith('2026'))
n26=sum(1 for x in v if x['dateAdded'].startswith('2026'))
print('added 2026',n26)
names=['Cisco','Ivanti','Pulse Secure','Fortinet','Citrix','SonicWall','Palo Alto Networks','F5','Juniper','Check Point','Arista']
tot=0;tot26=0
for n in names:
    print(n,c.get(n,0),c26.get(n,0)); tot+=c.get(n,0); tot26+=c26.get(n,0)
print('total',tot,round(100*tot/len(v),2),'2026',tot26,round(100*tot26/n26,2))
# look for near-variants
import re
for k in sorted(c):
    if re.search(r'cisco|ivanti|pulse|fortinet|citrix|netscaler|sonicwall|palo|f5|juniper|check ?point|arista|cloud software',k,re.I):
        print('  variant:',repr(k),c[k],c26.get(k,0))
