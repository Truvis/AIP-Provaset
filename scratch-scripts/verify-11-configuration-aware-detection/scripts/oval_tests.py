import sys, glob, os, re, collections
import xml.etree.ElementTree as ET
d = sys.argv[1]
XS = '{http://www.w3.org/2001/XMLSchema}'
tot = 0; per = {}; dep = {}
names = {}
for p in sorted(glob.glob(os.path.join(d, '*-definitions-schema.xsd'))):
    b = os.path.basename(p).replace('-definitions-schema.xsd', '')
    if b == 'oval':
        continue
    root = ET.parse(p).getroot()
    tests = []
    deps = []
    for el in root.findall(XS + 'element'):
        nm = el.get('name', '')
        if nm.endswith('_test'):
            tests.append(nm)
            # deprecated?
            txt = ET.tostring(el, encoding='unicode')
            if 'deprecated_info' in txt:
                deps.append(nm)
    per[b] = len(tests); dep[b] = deps; names[b] = tests
    tot += len(tests)
print('total tests', tot, 'schemas', len(per))
for b, n in sorted(per.items(), key=lambda x: -x[1]):
    print(f'{b}: {n} (deprecated {len(dep[b])})')
print('total deprecated', sum(len(v) for v in dep.values()))
for b in ('independent','unix','linux','windows','ios','iosxe','asa','junos','panos','netconf','aws'):
    print(b, names.get(b))
print('windows deprecated', dep.get('windows'))
