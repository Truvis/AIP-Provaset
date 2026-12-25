import json,sys,collections,re
for path in sys.argv[1:]:
    d=json.load(open(path))
    doc=d['document']
    print('=====',path)
    print('title',doc.get('title'))
    tr=doc['tracking']
    print('tracking id',tr.get('id'),'status',tr.get('status'),'version',tr.get('version'))
    print('initial',tr.get('initial_release_date'),'current',tr.get('current_release_date'))
    print('generator',json.dumps(tr.get('generator')))
    print('revisions',len(tr.get('revision_history',[])), [ (r.get('date'),r.get('number'),r.get('summary')) for r in tr.get('revision_history',[])][-3:])
    print('publisher',doc.get('publisher'))
    print('distribution',json.dumps(doc.get('distribution'))[:400])
    v=d['vulnerabilities'][0]
    ps=v.get('product_status',{})
    for k,ids in ps.items():
        print('STATUS',k,len(ids))
        hits=[i for i in ids if re.search(r'rhel-10|rhel-9\.6|red_hat_enterprise_linux_10|enterprise_linux_10|10Base|el10', i)]
        print('   rhel10/9.6 hits',len(hits)); 
        for h in hits[:40]: print('      ',h)
    cats=collections.Counter()
    det=collections.Counter()
    for r in v.get('remediations',[]):
        cats[r['category']]+=1
        det[(r['category'],r.get('details','')[:80])]+=len(r.get('product_ids',[]))
    print('remediation cats',cats)
    for k,n in det.items(): print('   ',k,n)
    print('flags',[(f.get('label'),len(f.get('product_ids',[]))) for f in v.get('flags',[])])
