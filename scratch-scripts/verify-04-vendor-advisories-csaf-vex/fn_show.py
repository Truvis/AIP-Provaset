import json,glob,sys,os
for f in sorted(glob.glob(os.path.join(sys.argv[1],'c*.json'))):
    j=json.load(open(f)); tid=j['document']['tracking']['id']
    if tid in sys.argv[2:]:
        print('==',tid,j['document'].get('csaf_version'),sorted(j.keys()),sorted(j['document'].keys()))
        for v in j.get('vulnerabilities',[]):
            print(' vuln keys',sorted(v.keys()))
            for nt in v.get('notes',[]):
                if nt.get('title')=='Additional info': print('  ADDL:',repr(nt.get('text'))[:600])
            for r in v.get('remediations',[]):
                if r['category']!='vendor_fix': print('  REM',r['category'],repr(r.get('details'))[:300])
