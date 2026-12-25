import json,sys,collections
rows=json.load(open(sys.argv[1]))
for w in sys.argv[2:]:
    L=sorted([r for r in rows if (r['cna'] or '').lower()==w and r['dp'][:4]=='2026'],key=lambda r:r['dp'],reverse=True)
    print('==',w,len(L),'dates of last60:',L[min(59,len(L)-1)]['dp'][:10] if L else None,'..',L[0]['dp'][:10] if L else None)
    k=0
    for r in L:
        if r['cfg'] and k<4:
            k+=1; print('  ',r['id'],r['dp'][:10],r['vendors'],'|',r['cfg_txt'][:230])
