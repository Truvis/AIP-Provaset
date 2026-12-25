import json,glob,sys,collections,os,re
d=sys.argv[1]
ver=collections.Counter(); cat=collections.Counter(); bad=0; addl=0; remc=collections.Counter(); names=collections.Counter(); rng=[]; n=0; notetitles=collections.Counter(); docs_with_mit=0
def walk(b):
    for x in b:
        if x.get('category')=='product_version_range': rng.append(x.get('name'))
        walk(x.get('branches',[]))
for f in sorted(glob.glob(os.path.join(d,'c*.json'))):
    try: j=json.load(open(f))
    except Exception as e:
        bad+=1; print('bad',f,open(f,'rb').read()[:120]); continue
    n+=1
    doc=j.get('document',{})
    ver[doc.get('csaf_version')]+=1; cat[doc.get('category')]+=1
    walk(j.get('product_tree',{}).get('branches',[]))
    has=False; hm=False
    for v in j.get('vulnerabilities',[]):
        for nt in v.get('notes',[]):
            notetitles[nt.get('title')]+=1
            if nt.get('title')=='Additional info': has=True
        for r in v.get('remediations',[]):
            remc[r.get('category')]+=1
            if r.get('category') in ('mitigation','workaround'): hm=True
    for nt in doc.get('notes',[]): notetitles['DOC:'+str(nt.get('title'))]+=1
    if has: addl+=1
    if hm: docs_with_mit+=1
    if doc.get('csaf_version')=='2.1': print('2.1:',f,doc.get('tracking',{}).get('id'),doc.get('tracking',{}).get('current_release_date'))
print('parsed',n,'bad',bad)
print('csaf_version',dict(ver)); print('category',dict(cat)); print('docs with Additional info note',addl); print('rem cats',dict(remc),'docs with mitigation/workaround',docs_with_mit)
print('note titles',notetitles.most_common(12))
print('range names sample',rng[:8], 'n',len(rng))
pat=collections.Counter()
for r in rng:
    if r.startswith('vers:'): pat['vers:']+=1
    elif re.match(r'^[A-Za-z][\w .-]*/',r or ''): pat['Product/...']+=1
    else: pat['other']+=1
print('range patterns',dict(pat))
