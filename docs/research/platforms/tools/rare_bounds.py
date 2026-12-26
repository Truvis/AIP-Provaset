# Counts of PLATFORMS.md section 4.2 and the month rule of 2.5. Input: win-data/ms.jsonl
import json,sys,collections
LINE={'Windows Server 2016':'10.0.14393','Windows Server 2019':'10.0.17763','Windows Server 2022':'10.0.20348','Windows Server 2025':'10.0.26100','Windows 10 Version 21H2':'10.0.19044','Windows 10 Version 22H2':'10.0.19045','Windows 11 Version 23H2':'10.0.22631','Windows 11 Version 24H2':'10.0.26100','Windows 11 Version 25H2':'10.0.26200','Windows 11 version 26H1':'10.0.28000','Windows 11 Version 26H2':'10.0.26300'}
rows=collections.defaultdict(lambda: collections.defaultdict(collections.Counter)); ids=collections.defaultdict(set)
n=pub=other=odd=0
for l in open(sys.argv[1]):
    r=json.loads(l)
    for p,vs in r.get('aff',[]):
        if p not in LINE: continue
        for v in vs:
            b=v[1]
            if not b: continue
            ids[p,b].add(r['id']); rows[p][b][r['pub'][:7]]+=1
            if b=='publication': pub+=1
            elif not b.startswith(LINE[p]+'.'): other+=1
            odd+=any(ord(c)>126 for c in b)
pairs=sum(len(i) for i in ids.values()); rare={k:len(i) for k,i in ids.items() if len(i)<=3}
print('bounds',len(ids),'rare',len(rare),'pairs',pairs,'in rare',sum(rare.values()),'publication',pub,'other line',other,'hidden characters',odd)
HOT={'Windows Server 2025':[32313,32463,32772,33222,33730,33917],'Windows Server 2022':[4711,4830,5074,5440],'Windows 11 Version 24H2':[7781,7979,8390,9106,9911,10185]}
MON={32313:2,32463:3,32772:5,33222:8,33730:11,33917:12,4711:2,4830:3,5074:5,5440:8,7781:2,7979:3,8390:5,9106:8,9911:11,10185:12}
ok=0
for p,hs in HOT.items():
    m={}
    for b,c in rows[p].items():
        if (p,b) in rare or not b.startswith(LINE[p]+'.'): continue
        mode=c.most_common(1)[0][0]
        if mode.startswith('2026-'): m[int(mode[5:])]=int(b.split('.')[3])
    for h in hs: ok+= m[MON[h]-1] < h < m[MON[h]]
print('hotpatch builds of 2026 between two monthly builds:',ok,'of',sum(map(len,HOT.values())))
