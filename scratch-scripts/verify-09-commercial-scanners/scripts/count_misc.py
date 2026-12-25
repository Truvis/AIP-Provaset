import sys, re, os, glob, collections
mode = sys.argv[1]
if mode == 'recog':
    d = sys.argv[2]
    tot = 0; per = {}
    files = sorted(glob.glob(os.path.join(d, '*.xml')))
    for f in files:
        s = open(f, encoding='utf-8', errors='replace').read()
        n = len(re.findall(r'<fingerprint[\s>]', s))
        per[os.path.basename(f)] = n; tot += n
    print('xml files', len(files), 'fingerprints', tot)
    for k, v in sorted(per.items(), key=lambda x: -x[1])[:6]: print(' ', v, k)
elif mode == 'tvl':
    s = open(sys.argv[2], encoding='utf-8', errors='replace').read()
    print('bytes', len(s))
    ids = re.findall(r'<li>\s*(CVE-\d{4}-\d+)\s*</li>', s)
    print('li entries', len(ids), 'unique', len(set(ids)))
    yr = collections.Counter(i.split('-')[1] for i in set(ids))
    for y in sorted(yr)[-8:]: print(' ', y, yr[y])
    other = re.findall(r'<li>\s*((?!CVE-)[^<]{1,60})</li>', s)
    print('non-CVE li entries', len(other), other[:5])
