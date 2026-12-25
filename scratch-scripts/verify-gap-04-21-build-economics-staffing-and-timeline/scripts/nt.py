import sys,collections
for y in ('2025','2026'):
    by=collections.Counter(); files=set(); n=0; cur=None; dup=0
    for l in open(sys.argv[1]+f'/nt_added_{y}.txt'):
        l=l.rstrip('\n')
        if not l: continue
        if l.startswith('@'): cur=l[1:].lower(); continue
        if not (l.endswith('.yaml') or l.endswith('.yml')): 
            continue
        n+=1
        if l in files: dup+=1
        files.add(l); by[cur]+=1
    top=by.most_common()
    print(y,'yaml adds',n,'distinct paths',len(files),'dup',dup,'emails',len(by))
    print('  top15',[c for _,c in top[:15]],'top12 sum',sum(c for _,c in top[:12]),'share %.1f%%'%(100*sum(c for _,c in top[:12])/n))
    dom=collections.Counter()
    for e,c in by.items(): dom[e.split('@')[-1]]+=c
    print('  domains',dom.most_common(8))
