import zipfile, json, sys, os, collections
base = sys.argv[1]
z = zipfile.ZipFile(os.path.join(base, 'crates.io.zip'))
names = z.namelist()
print('crates.io files', len(names), collections.Counter(n.split('/')[-1].split('-')[0] for n in names).most_common(6))
tot = os_n = arch_n = fn_n = withdrawn = 0
any_affects_key = collections.Counter()
for name in names:
    b = name.split('/')[-1]
    if not b.startswith('RUSTSEC'): continue
    d = json.loads(z.read(name)); tot += 1
    if d.get('withdrawn'): withdrawn += 1
    o = a = f = False
    for af in d.get('affected', []):
        es = af.get('ecosystem_specific') or {}
        for k in es: any_affects_key['es.'+k] += 1
        aff = es.get('affects') or {}
        for k in aff: any_affects_key['affects.'+k] += 1
        if aff.get('os'): o = True
        if aff.get('arch'): a = True
        if aff.get('functions'): f = True
    os_n += o; arch_n += a; fn_n += f
print('RUSTSEC total', tot, 'withdrawn', withdrawn, 'os', os_n, 'arch', arch_n, 'functions', fn_n, dict(any_affects_key))
z = zipfile.ZipFile(os.path.join(base, 'Go.zip'))
names = z.namelist()
print('Go files', len(names), collections.Counter(n.split('/')[-1].split('-')[0] for n in names).most_common(6))
tot = imp = sym = goos = withdrawn = 0; keys = collections.Counter(); imkeys = collections.Counter()
for name in names:
    b = name.split('/')[-1]
    if not b.startswith('GO-'): continue
    d = json.loads(z.read(name)); tot += 1
    if d.get('withdrawn'): withdrawn += 1
    i = s = g = False
    for af in d.get('affected', []):
        es = af.get('ecosystem_specific') or {}
        for k in es: keys[k] += 1
        for im in es.get('imports') or []:
            i = True
            for k in im: imkeys[k] += 1
            if im.get('symbols'): s = True
            if im.get('goos') or im.get('goarch'): g = True
    imp += i; sym += s; goos += g
print('GO total', tot, 'withdrawn', withdrawn, 'imports', imp, 'symbols', sym, 'goos/goarch', goos, dict(keys), dict(imkeys))
