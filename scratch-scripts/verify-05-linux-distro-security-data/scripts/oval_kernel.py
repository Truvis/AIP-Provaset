import sys,collections,re
import xml.etree.ElementTree as ET
ns='{http://oval.mitre.org/XMLSchema/oval-definitions-5}'
c=collections.Counter(); titles={}
for ev,el in ET.iterparse(open(sys.argv[1],'rb'),events=('end',)):
    if el.tag==ns+'definition':
        cls=el.get('class'); kinds=set()
        for s in el.iter(ns+'criterion'):
            cm=s.get('comment') or ''
            if re.match(r'kernel earlier than .* is currently running',cm): c[(cls,'kernel running')]+=1; kinds.add('kr')
            elif re.match(r'kernel-rt earlier than .* is currently running',cm): c[(cls,'kernel-rt running')]+=1
            elif re.match(r'kernel earlier than .* is set to boot',cm): c[(cls,'kernel boot')]+=1
            elif 'kpatch-patch not installed' in cm: c[(cls,'kpatch not installed')]+=1; kinds.add('kp')
            elif re.match(r'kernel version .* is currently running',cm): c[(cls,'kernel version running')]+=1
        for k in kinds:
            titles.setdefault(k, el.find(ns+'metadata').find(ns+'title').text)
            c[(cls,'defs with '+k)]+=1
        el.clear()
for k,v in sorted(c.items()): print(k,v)
print(titles)
