import sys, collections, re
path = sys.argv[1]
rows = 0; ids = set(); eco = collections.Counter(); ecoset=set()
order_ok = True; prev = None; bad = 0
for line in open(path, encoding='utf-8', errors='replace'):
    line = line.rstrip('\n')
    if not line: continue
    rows += 1
    ts, _, p = line.partition(',')
    if prev is not None and ts > prev: bad += 1
    prev = ts
    e, _, i = p.rpartition('/')
    ids.add(i); ecoset.add(e)
print('rows', rows, 'unique ids', len(ids), 'ecosystem dirs', len(ecoset), 'out-of-order rows', bad)
pc = collections.Counter()
for i in ids:
    m = re.match(r'^([A-Za-z]+(?:-[A-Z]+)?)', i)
    pc[i.split('-')[0]] += 1
for k, v in pc.most_common(30): print(k, v)
print('total prefixes', len(pc))
print(sorted(ecoset))
