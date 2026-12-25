import sys
import xml.etree.ElementTree as ET
ns='{http://oval.mitre.org/XMLSchema/oval-definitions-5}'
def dump(c,d=0):
    out=[]
    for x in c:
        t=x.tag.split('}')[-1]
        if t=='criteria': out.append('  '*d+'criteria '+x.get('operator','')+(' negate' if x.get('negate')=='true' else '')); out+=dump(x,d+1)
        elif t=='criterion': out.append('  '*d+'- '+(x.get('comment') or '')+(' [negate]' if x.get('negate')=='true' else ''))
    return out
n=0; ids=0
for ev,el in ET.iterparse(open(sys.argv[1],'rb'),events=('end',)):
    if el.tag==ns+'definition':
        i=el.get('id')
        if 'unaffected' in i:
            ids+=1
            if n<1:
                n+=1; print(i, el.get('class')); print('\n'.join(dump(el.findall(ns+'criteria'))[:14]))
        el.clear()
print('definitions with unaffected in id:',ids)
