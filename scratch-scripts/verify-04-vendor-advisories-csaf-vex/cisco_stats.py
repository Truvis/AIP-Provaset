import json,glob,sys,os,re,collections
d=sys.argv[1]
n=0; vp=0; det=0; detany=0; cond=0; ver=collections.Counter(); cat=collections.Counter(); ranges=0; flags=0; remc=collections.Counter(); titles=collections.Counter()
pat=re.compile(r'\bDetermin(e|ing)\b')
cpat=re.compile(r'(is configured|are configured|is enabled|are enabled|enabled by default|not enabled by default|have .* enabled|has .* enabled|configured with|feature enabled)',re.I)
hits=[]
for f in sorted(glob.glob(os.path.join(d,'*.json'))):
    j=json.load(open(f)); n+=1
    doc=j['document']; ver[doc.get('csaf_version')]+=1; cat[doc.get('category')]+=1
    t=None
    for nt in doc.get('notes',[]):
        titles[nt.get('title')]+=1
        if nt.get('title')=='Vulnerable Products': t=nt.get('text') or ''
    if t is not None:
        vp+=1
        if pat.search(t): det+=1; hits.append(os.path.basename(f))
        if cpat.search(t): cond+=1
    allt=json.dumps(doc.get('notes',[]))
    if pat.search(allt): detany+=1
    def walk(b):
        global ranges
        for x in b:
            if x.get('category')=='product_version_range': ranges+=1
            walk(x.get('branches',[]))
    walk(j.get('product_tree',{}).get('branches',[]))
    for v in j.get('vulnerabilities',[]):
        if v.get('flags'): flags+=1
        for r in v.get('remediations',[]): remc[r.get('category')]+=1
print('n',n,'with Vulnerable Products note',vp,'VP note with Determine/Determining',det,'any doc note with Determine',detany,'VP note with config-language',cond)
print('csaf_version',dict(ver),'category',dict(cat),'product_version_range branches',ranges,'vulns with flags',flags,'remediation cats',dict(remc))
print('note titles',titles.most_common(12))
print('hits',hits[:30])
