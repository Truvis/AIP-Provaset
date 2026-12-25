import sys,re
import xml.etree.ElementTree as ET
ns='{http://oval.mitre.org/XMLSchema/oval-definitions-5}'
both=0; shown=0
def dump(c,d=0):
    out=[]
    for x in c:
        t=x.tag.split('}')[-1]
        if t=='criteria': out.append('  '*d+'criteria '+x.get('operator','')); out+=dump(x,d+1)
        elif t=='criterion': out.append('  '*d+'- '+(x.get('comment') or ''))
    return out
for ev,el in ET.iterparse(open(sys.argv[1],'rb'),events=('end',)):
    if el.tag==ns+'definition':
        cms=[s.get('comment') or '' for s in el.iter(ns+'criterion')]
        kr=any(re.match(r'kernel(-rt)? earlier than .* is currently running',c) for c in cms)
        kp=any('kpatch' in c for c in cms)
        if kr and kp: both+=1
        if kp and shown<1:
            shown+=1
            print(el.find(ns+'metadata').find(ns+'title').text)
            print('\n'.join(dump(el.findall(ns+'criteria'))[:22]))
        el.clear()
print('definitions with both kernel-earlier-running and kpatch criteria:',both)
