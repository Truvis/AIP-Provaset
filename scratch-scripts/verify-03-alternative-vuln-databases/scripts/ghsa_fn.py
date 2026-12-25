import zipfile, json, sys, os, collections
base = sys.argv[1]
for fn in ('Go.zip','crates.io.zip','Maven.zip','PyPI.zip'):
    z = zipfile.ZipFile(os.path.join(base, fn))
    tot = collections.Counter(); withfn = collections.Counter(); keys = collections.Counter(); ex=None
    pysec_imports = 0
    for name in z.namelist():
        b = name.split('/')[-1]
        pre = b.split('-')[0]
        if pre not in ('GHSA','PYSEC'): continue
        d = json.loads(z.read(name)); tot[pre] += 1
        f = False; pi=False
        for af in d.get('affected', []):
            es = af.get('ecosystem_specific') or {}
            for k in es: keys[pre+'.'+k] += 1
            if es.get('affected_functions'): f = True; ex = ex or (d['id'], es['affected_functions'][:3])
            if es.get('imports'): pi=True
        withfn[pre] += f; pysec_imports += pi
    print(fn, 'totals', dict(tot), 'with affected_functions', dict(withfn), 'with imports', pysec_imports, 'keys', dict(keys), 'example', ex)
