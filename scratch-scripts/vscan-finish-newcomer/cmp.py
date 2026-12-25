import re,sys
doc=open(sys.argv[1]).read(); log=open(sys.argv[2]).read()
def n(l):
    l=re.sub(r'20\d\d-\d\d-\d\dT\d\d:\d\d:\d\dZ','TS',l); l=re.sub(r'20\d{6}T\d{6}Z','TS2',l)
    l=re.sub(r'127\.0\.0\.1:\d+','ADDR',l); l=re.sub(r'\b[0-9a-f]{40,64}\b','HASH',l); l=re.sub(r'\b\d{10}\b','RID',l); l=re.sub(r'age \d+s','age Ns',l)
    l=re.sub(r'\d+h0m\d+s','DUR',l); l=re.sub(r'in \d+ s','in N s',l)
    return l.strip()
blocks=[];cur=None
for l in doc.splitlines():
    if l.startswith('```'):
        if cur is None: cur=[] if l.strip()=='```' else False
        else:
            if cur: blocks.append('\n'.join(cur))
            cur=None
        continue
    if cur is not None and cur is not False: cur.append(l)
L=set(n(x) for x in log.splitlines())
seen=set()
for b in blocks:
    for l in b.splitlines():
        if l.strip() and not l.startswith('...') and n(l) not in L: print('DOC-ONLY:',l)
        seen.add(n(l))
print('----')
for l in log.splitlines():
    if l.strip() and n(l) not in seen: print('LOG-ONLY:',l[:200])
