import sys,collections
import xml.etree.ElementTree as ET
ns='{http://oval.mitre.org/XMLSchema/oval-definitions-5}'
n=0; multi=0; c2=collections.Counter(); anystate=0
for ev,el in ET.iterparse(open(sys.argv[1],'rb'),events=('end',)):
    if el.tag==ns+'definition':
        if el.get('class')=='vulnerability':
            sts=[s.get('state') for s in el.iter() if s.tag.split('}')[-1]=='resolution']
            if sts: anystate+=1
            if len(set(sts))>1: multi+=1
            if not sts:
                n+=1
                # what does it contain
                md=el.find(ns+'metadata')
                title=md.find(ns+'title').text if md is not None else None
                crit=[c.get('comment') for c in el.iter() if c.tag==ns+'criterion']
                kinds=collections.Counter()
                for c in crit:
                    if c is None: continue
                    if ' is installed' in c: kinds['is installed']+=1
                    elif 'earlier than' in c: kinds['earlier than']+=1
                    elif 'is signed' in c: kinds['signed']+=1
                    else: kinds['other']+=1
                c2[tuple(sorted(kinds))]+=1
                if n<=3:
                    print(el.get('id'), title); print(ET.tostring(el,encoding='unicode')[:1800]); print('....')
        el.clear()
print('vuln defs with no resolution',n,'with any state',anystate,'multi-state',multi, c2)
