import sys, glob, os, re, collections
import xml.etree.ElementTree as ET
d = sys.argv[1]
XS = '{http://www.w3.org/2001/XMLSchema}'
want = sys.argv[2].split(',')
tot_dep = 0; tot = 0
for p in sorted(glob.glob(os.path.join(d, '*-definitions-schema.xsd'))):
    b = os.path.basename(p).replace('-definitions-schema.xsd', '')
    if b == 'oval': continue
    root = ET.parse(p).getroot()
    for el in root.findall(XS + 'element'):
        nm = el.get('name', '')
        if not nm.endswith('_test'): continue
        tot += 1
        ann = el.find(XS + 'annotation')
        di = None
        if ann is not None:
            for ai in ann.findall(XS + 'appinfo'):
                for ch in ai:
                    if ch.tag.endswith('deprecated_info'):
                        di = ch
        if di is not None:
            tot_dep += 1
            if b in want:
                ver = ''.join(x.text or '' for x in di if x.tag.endswith('version'))
                reason = ' '.join(''.join(x.itertext()) for x in di if x.tag.endswith('reason'))
                print(f'{b}:{nm} deprecated in {ver}: {re.sub(r"\s+"," ",reason)[:230]}')
        elif b in want:
            print(f'{b}:{nm} ACTIVE')
print('total', tot, 'deprecated (direct annotation)', tot_dep)
