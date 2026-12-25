import json,sys
def enums(o,path,out):
    if isinstance(o,dict):
        if 'enum' in o: out[path]=o['enum']
        for k,v in o.items(): enums(v,path+'/'+k,out)
    elif isinstance(o,list):
        for i,v in enumerate(o): enums(v,path+'/%d'%i,out)
for f in sys.argv[1:]:
    d=json.load(open(f))
    print('=====',f,d.get('$id'))
    v=d['properties']['vulnerabilities']['items']['properties']
    print('vuln keys:',sorted(v.keys()))
    print('product_status:',sorted(v['product_status']['properties'].keys()))
    print('doc keys:',sorted(d['properties']['document']['properties'].keys()))
    print('product_tree keys:',sorted(d['properties']['product_tree']['properties'].keys()))
    fp=d['$defs']['full_product_name_t']['properties']
    print('pih keys:',sorted(fp['product_identification_helper']['properties'].keys()))
    print('top-level:',sorted(d['properties'].keys()))
    if 'metrics' in v: print('metrics content:',sorted(v['metrics']['items']['properties']['content']['properties'].keys()))
    if 'scores' in v: print('scores:',sorted(v['scores']['items']['properties'].keys()))
    out={}; enums(d,'',out)
    for p,e in out.items():
        pp=p.replace('/properties','')
        if any(k in pp for k in ('flags','remediations','branches','tlp','relationship','product_paths','threats','notes','label','csaf_version')) or 'category' in pp:
            print(' ',pp,'=>',e)
