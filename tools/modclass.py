import re,json,collections,sys
C='/tmp/claude-0/s/972188543131/scratchpad/applies/'
n=lambda s:re.sub(r'\.ko.*$','',s.split('/')[-1]).replace('-','_')
al=collections.defaultdict(set); rdep=collections.defaultdict(set)
for l in open(C+'check-1/modules.alias'):
    p=l.split()
    if len(p)==3 and p[0]=='alias': al[n(p[2])].add(p[1])
for l in open(C+'check-1/modules.dep'):
    a,b=l.split(':',1)
    for x in b.split(): rdep[n(x)].add(n(a))
BUS=re.compile(r'^(?!devname:|ip_set|ledtrig:)[a-z0-9_]+\*?:')
NODE=re.compile(r'^(devname:|char-major-|block-major-)')
def ways(m):
    out=collections.defaultdict(set)
    for d in {m}|rdep[m]:
        for a in al[d]:
            k='device' if BUS.match(a) else 'node' if NODE.match(a) else 'account'
            out[k].add((a if k!='device' else a[:20])+('' if d==m else ' via '+d))
    return out
if __name__=='__main__':
    S=json.load(open(C+'kernel/sorted.json')); d=json.load(open(C+'plan/applies-here.json'))
    F=[f for f in d['flaws'] if f['package']=='linux']
    done=set()
    for f in F:
        if f['door'] in('absent','arch','version','absent-src'): continue
        for m in S[f['cve']]['modules']:
            m=m.replace('-','_')
            if (f['door'],m) in done: continue
            done.add((f['door'],m))
            w=ways(m)
            if w['account'] or w['node'] or f['door'] in('hw','gpu','service','badserver','can','sctp','l2tp'): print(f['door'],m,'| account',sorted(w['account'])[:3],len(w['account']),'| node',sorted(w['node'])[:3],'| device',len(w['device']))
