import sys, os, re, glob
import xml.etree.ElementTree as ET
d = sys.argv[1]
files = sorted(glob.glob(os.path.join(d, '*.xml')))
tot_parsed = 0; tot_sub = 0; tot_open = 0; tot_roots = 0; tot_comment = 0
per = {}
for f in files:
    txt = open(f, encoding='utf-8').read()
    root = ET.parse(f).getroot()
    n = len(root.findall('.//fingerprint'))
    per[os.path.basename(f)] = n
    tot_parsed += n
    tot_sub += txt.count('<fingerprint')
    tot_roots += len(re.findall(r'<fingerprints[\s>]', txt))
    tot_open += len(re.findall(r'<fingerprint[\s>]', txt))
    for c in re.findall(r'<!--.*?-->', txt, flags=re.S):
        tot_comment += len(re.findall(r'<fingerprint[\s>]', c))
print('files', len(files))
print('parsed <fingerprint> elements', tot_parsed)
print('substring "<fingerprint" count', tot_sub)
print('"<fingerprints" root tags', tot_roots)
print('"<fingerprint " or "<fingerprint>" opening tags by regex', tot_open)
print('of which inside XML comments', tot_comment)
for k, v in sorted(per.items(), key=lambda x: -x[1])[:6]:
    print(' ', k, v)
