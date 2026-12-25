import json,sys,glob,collections
try:
    import jsonschema
except Exception as e:
    print('no jsonschema',e); sys.exit(0)
S='/tmp/claude-0/s/972188543131/scratchpad/verify-04-vendor-advisories-csaf-vex/'
def strip_remote(o):
    # replace remote $ref (http...) with permissive schema so no network is needed
    if isinstance(o,dict):
        if '$ref' in o and isinstance(o['$ref'],str) and o['$ref'].startswith('http'):
            return {}
        return {k:strip_remote(v) for k,v in o.items()}
    if isinstance(o,list): return [strip_remote(x) for x in o]
    return o
s20=strip_remote(json.load(open(S+'oasis/csaf20.json'))); s21=strip_remote(json.load(open(S+'oasis/csaf21.json')))
for s in (s20,s21):
    s.pop('$id',None)
def check(f):
    j=json.load(open(f)); ver=j.get('document',{}).get('csaf_version')
    sch=s21 if ver=='2.1' else s20
    cls=jsonschema.validators.validator_for(sch)
    v=cls(sch)
    errs=sorted(v.iter_errors(j),key=lambda e:list(e.absolute_path))
    return ver,errs
groups={'fortinet':sorted(glob.glob(S+'fortinet/c*.json')),'pan':sorted(glob.glob(S+'pan/csaf_*.json')),'arista':[S+'omit/https___www.arista.com_assets_data_SecurityAdvisories_CSAF_arista_networks_security_advisory_144_CSAF.json.out',S+'omit/arista162.json'],'hpe':[S+'omit/https___csaf.arubanetworking.hpe.com_2026_hpe_networking_-_hpesbnw05134.json.out'],'msrc':[S+'msrc_csaf/adv.json',S+'msrc_csaf/vex.json'],'siemens':[S+'prov/ssa.json'],'oracle':[S+'prov/oracle_dec.json'],'redhat':[S+'lic/rh_vex.json'],'cisco':sorted(glob.glob(S+'cisco/docs/*.json'))[:10]}
for g,fs in groups.items():
    ok=0;bad=0;ex=collections.Counter();byver=collections.Counter()
    for f in fs:
        try: ver,errs=check(f)
        except Exception as e:
            print(g,'EXC',type(e).__name__,str(e)[:200]); continue
        if errs:
            bad+=1; byver[(ver,'invalid')]+=1
            for e in errs[:3]: ex[('/'.join(str(p) for p in list(e.absolute_path)[:4]),e.message[:110])]+=1
        else: ok+=1; byver[(ver,'valid')]+=1
    print('==',g,'valid',ok,'invalid',bad,dict(byver))
    for (p,m),c in ex.most_common(4): print('    ',c,'x',p,'|',m)
