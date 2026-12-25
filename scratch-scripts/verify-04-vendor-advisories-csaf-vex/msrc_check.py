import json,sys,collections,re,html
def strip(s):
    s=re.sub(r'<[^>]+>',' ',s or ''); s=html.unescape(s); return re.sub(r'\s+',' ',s).strip()
for f in sys.argv[1:]:
    d=json.load(open(f)); vs=d['Vulnerability']
    rem=collections.Counter(); sub=collections.Counter()
    v01=0; msn=0; ms_faq=0; ms_cfg=0; vf=0; vf_sup=0; exi=collections.Counter()
    pat=re.compile(r'(configured|enabled|by default|feature|role)',re.I)
    ex=[]
    for v in vs:
        types=set()
        for r in v.get('Remediations',[]):
            rem[r.get('Type')]+=1; types.add(r.get('Type'))
        if types & {0,1}: v01+=1; ex.append((v['CVE'],[ (r.get('Type'),strip(r.get('Description',{}).get('Value'))[:260]) for r in v['Remediations'] if r.get('Type') in (0,1)][:1]))
        ms=any(n.get('Type')==8 and n.get('Title')=='Microsoft' for n in v.get('Notes',[]))
        if ms:
            msn+=1
            faqs=[strip(n.get('Value')) for n in v.get('Notes',[]) if n.get('Title')=='FAQ']
            if faqs: ms_faq+=1
            if any(pat.search(t) for t in faqs): ms_cfg+=1
            for r in v.get('Remediations',[]):
                if r.get('Type')==2:
                    vf+=1
                    if r.get('Supercedence'): vf_sup+=1
            for t in v.get('Threats',[]):
                if t.get('Type')==1:
                    m=re.search(r'Latest Software Release:([^;]+)',t.get('Description',{}).get('Value') or '')
                    if m: exi[m.group(1).strip()]+=1; break
    print('==',f.rsplit('/',1)[1],'title',d['DocumentTitle'].get('Value'),'| vulns',len(vs),'| FullProductName',len(d['ProductTree']['FullProductName']))
    print('   tracking',json.dumps(d['DocumentTracking'])[:330])
    print('   remediation types',sorted(rem.items()),'| vulns with Type 0 or 1:',v01, ex[:2])
    print('   MS-assigned',msn,'with FAQ',ms_faq,'FAQ cfg-regex',ms_cfg,'| vendor-fix entries on MS CVEs',vf,'with Supercedence',vf_sup,'| exploitability',dict(exi))
