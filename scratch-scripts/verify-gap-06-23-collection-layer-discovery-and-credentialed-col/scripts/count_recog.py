import sys, glob, os
import xml.etree.ElementTree as ET
d = sys.argv[1]
files = sorted(glob.glob(os.path.join(d, 'xml', '*.xml')))
fp = 0; cpe = 0; ver = 0; prods = set(); prods_l=set(); per = {}
for f in files:
    root = ET.parse(f).getroot()
    n = 0
    for e in root.iter('fingerprint'):
        n += 1; fp += 1
        names = {p.get('name'): p.get('value') for p in e.findall('param')}
        if any(k and k.endswith('cpe23') for k in names): cpe += 1
        if any(k and k.endswith('.version') for k in names): ver += 1
        for k, v in names.items():
            if k and k.endswith('.product') and v:
                prods.add(v); prods_l.add(v.lower())
    per[os.path.basename(f)] = n
print('files', len(files), 'fingerprints', fp, 'with cpe23', cpe, 'with version param', ver, 'distinct product values', len(prods), 'lower', len(prods_l))
for k in ['operating_system.xml','ssh_banners.xml','smb_native_os.xml','snmp_sysdescr.xml','tls_jarm.xml']:
    print(k, per.get(k))
