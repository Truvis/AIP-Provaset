import sys, glob, os, re, collections
import xml.etree.ElementTree as ET
d = sys.argv[1]
files = sorted(glob.glob(os.path.join(d, 'xml', '*.xml')))
keys = collections.Counter(); vals = collections.defaultdict(set); fpwith = collections.Counter()
tot=0
for f in files:
    root = ET.parse(f).getroot()
    for e in root.iter('fingerprint'):
        tot+=1
        seen=set()
        for p in e.findall('param'):
            k=p.get('name'); v=p.get('value')
            keys[k]+=1; vals[k].add(v); seen.add(k)
        for k in seen: fpwith[k]+=1
print('total', tot)
for k in ['service.product','os.product','hw.product','service.version','os.version','service.cpe23','os.cpe23','hw.cpe23']:
    print(k, 'fingerprints with:', fpwith[k], 'distinct values:', len(vals[k]))
allprod=set()
for k in vals:
    if k.endswith('product'): allprod|=vals[k]
print('union *.product', len(allprod))
print('union service+os+hw product', len(vals['service.product']|vals['os.product']|vals['hw.product']))
# raw regex counting like a grep would
txt=''.join(open(f,encoding='utf-8').read() for f in files)
print('grep <fingerprint ', len(re.findall(r'<fingerprint[ >]', txt)), ' <fingerprint pattern', len(re.findall(r'<fingerprint pattern', txt)))
print('regex name="service.product" distinct', len(set(re.findall(r'name="service\.product" value="([^"]*)"', txt))))
print('regex any .product distinct', len(set(re.findall(r'name="[a-z.]*product" value="([^"]*)"', txt))))
print('regex cpe23 fps', len(re.findall(r'cpe23', txt)))
print('regex version params', len(re.findall(r'name="[a-z.]*\.version"', txt)), 'service.version', len(re.findall(r'name="service\.version"', txt)))
# commented fingerprints
com=re.findall(r'<!--.*?-->', txt, flags=re.S)
print('fingerprints inside comments', sum(len(re.findall(r'<fingerprint pattern', c)) for c in com))
