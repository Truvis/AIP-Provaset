import json,sys,collections,re
v=json.load(open(sys.argv[1]))['vulnerabilities']
names=['Cisco','Ivanti','Pulse Secure','Fortinet','Citrix','SonicWall','Palo Alto Networks','F5','Juniper','Check Point','Arista']
# products that have a virtual appliance edition among the twelve lines in the note
pat={
 'Cisco':r'\bIOS\b|IOS XE|Adaptive Security Appliance|\bASA\b|Firepower Threat Defense|\bFTD\b|Secure Firewall',
 'Ivanti':r'Connect Secure|Policy Secure|Pulse Connect',
 'Pulse Secure':r'Connect Secure|Pulse Connect',
 'Fortinet':r'FortiOS|FortiGate|FortiProxy',
 'Citrix':r'NetScaler|Application Delivery Controller|\bADC\b|Gateway',
 'SonicWall':r'SonicOS|\bNSv\b',
 'Palo Alto Networks':r'PAN-OS',
 'F5':r'BIG-IP',
 'Juniper':r'Junos',
 'Check Point':r'Gateway|Quantum|CloudGuard',
 'Arista':r'\bEOS\b|Extensible Operating System',
}
tot=0;tot26=0;all_=0;all26=0
for n in names:
    rows=[x for x in v if x['vendorProject']==n]
    m=[x for x in rows if re.search(pat[n],x['product'],re.I)]
    m26=[x for x in m if x['dateAdded'].startswith('2026')]
    tot+=len(m);tot26+=len(m26)
    prods=collections.Counter(x['product'] for x in rows)
    print(f"{n}: {len(m)}/{len(rows)} match; 2026 {len(m26)}; top products: {prods.most_common(6)}")
n26=sum(1 for x in v if x['dateAdded'].startswith('2026'))
print('matched total',tot,round(100*tot/len(v),1),'2026',tot26,round(100*tot26/n26,1))
amb=[x for x in v if x['vendorProject'] in names and re.search(r'Multiple Products',x['product'],re.I)]
print('ambiguous "Multiple Products" rows',len(amb), '2026', sum(1 for x in amb if x['dateAdded'].startswith('2026')))
print('upper bound incl. ambiguous',tot+len(amb),round(100*(tot+len(amb))/len(v),1))
for x in v:
    if x['vendorProject']=='Arista': print('  Arista:',x['cveID'],x['product'],x['dateAdded'])
