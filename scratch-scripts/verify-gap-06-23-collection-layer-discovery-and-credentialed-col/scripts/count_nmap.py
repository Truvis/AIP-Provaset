import re, sys
sp, osdb = sys.argv[1], sys.argv[2]
probes = udp = match = soft = 0
services = set(); products = set(); http = 0
prod_re = re.compile(r'\sp/([^/]*)/')
with open(sp, encoding='latin-1') as f:
    for line in f:
        if line.startswith('Probe '):
            probes += 1
            if line.startswith('Probe UDP '): udp += 1
        elif line.startswith('match ') or line.startswith('softmatch '):
            is_soft = line.startswith('softmatch ')
            if is_soft: soft += 1
            else: match += 1
            parts = line.split(' ', 2)
            svc = parts[1]
            services.add(svc)
            if not is_soft and svc in ('http',): http += 1
            # product: p/.../ with arbitrary delimiter
            m = re.search(r'\sp(.)', line)
            # generic delimiter handling
            for mm in re.finditer(r'\sp([/|%=@#!,;:])', line):
                d = mm.group(1)
                end = line.find(d, mm.end())
                if end > 0:
                    products.add(line[mm.end():end]); break
print('probes', probes, 'udp', udp, 'match', match, 'softmatch', soft, 'match+soft', match+soft)
print('service names (match+softmatch)', len(services))
print('distinct products', len(products))
print('http match lines', http)
n = 0
with open(osdb, encoding='latin-1') as f:
    for line in f:
        if line.startswith('Fingerprint '): n += 1
print('os fingerprints', n)
