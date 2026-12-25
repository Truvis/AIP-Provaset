import re, sys, collections
sp = sys.argv[1]
slash=set(); anyd=set(); nodollar=set(); lower=set()
svc_counts=collections.Counter()
for line in open(sp, encoding='latin-1'):
    if not (line.startswith('match ') or line.startswith('softmatch ')): continue
    svc = line.split(' ',2)[1]
    svc_counts[svc]+=1
    m = re.search(r' p/([^/]*)/', line)
    if m: slash.add(m.group(1))
    for mm in re.finditer(r'\sp([/|%=@#!,;:])', line):
        d = mm.group(1); end = line.find(d, mm.end())
        if end > 0:
            p=line[mm.end():end]; anyd.add(p); lower.add(p.lower())
            if '$' not in p: nodollar.add(p)
            break
print('slash-only', len(slash), 'any-delim', len(anyd), 'no-$', len(nodollar), 'lowercased', len(lower))
print('http', svc_counts['http'], 'ssl/http', svc_counts.get('ssl/http'), 'http-proxy', svc_counts.get('http-proxy'), 'https', svc_counts.get('https'))
print('non-http service names', len([s for s in svc_counts if s!='http']))
print('top', svc_counts.most_common(8))
