import re
def norm(v):
    v = (v or '').strip().lower()
    v = re.sub(r'^(v|version|release-|rel-|r)(?=\d)', '', v)
    return v
def vkey(v):
    v = norm(v)
    out = []
    for tok in re.findall(r'\d+|[a-z]+', v):
        if tok.isdigit(): out.append((1, int(tok), ''))
        else: out.append((0, 0, tok))   # alpha sorts before numeric => pre-release-ish
    return out
def vcmp(a, b):
    ka, kb = vkey(a), vkey(b)
    # pad: treat missing numeric as 0; a trailing alpha (pre-release) as lower
    n = max(len(ka), len(kb))
    for i in range(n):
        x = ka[i] if i < len(ka) else None
        y = kb[i] if i < len(kb) else None
        if x == y: continue
        if x is None: return 1 if y[0] == 0 else (-1 if y[1] > 0 else 0) if True else 0
        if y is None: return -1 if x[0] == 0 else (1 if x[1] > 0 else 0)
        return -1 if x < y else 1
    return 0
OP_RE = re.compile(r'(<=|>=|<|>|=|≤|≥)\s*([^\s,;]+)')
def parse_text_range(s):
    """Parse GitHub-style textual range. Returns list of intervals (lo, hi, hi_incl) or None if unparseable."""
    s0 = (s or '').strip()
    if not s0: return None
    low = s0.lower()
    if low in ('n/a', 'unspecified', 'unknown', '*', 'all', 'all versions', 'all versions'): return 'ALL'
    parts = OP_RE.findall(s0.replace('≤', '<=').replace('≥', '>='))
    if not parts:
        m = re.match(r'^(?:prior to|before)\s+v?([\w.\-+]+)$', low)
        if m: return [('0', m.group(1), False)]
        if re.match(r'^v?\d[\w.\-+]*$', s0): return [(norm(s0), norm(s0), True)]
        return None
    lo = '0'; hi = None; hi_incl = False; eq = None
    for op, v in parts:
        v = norm(v)
        if op == '>=': lo = v
        elif op == '>': lo = v
        elif op == '<': hi, hi_incl = v, False
        elif op == '<=': hi, hi_incl = v, True
        elif op == '=': eq = v
    if eq is not None and hi is None: return [(eq, eq, True)]
    if hi is None: return [(lo, None, False)]
    return [(lo, hi, hi_incl)]
def cve_intervals(affected):
    """All intervals for status=affected version objects across products. Returns (intervals, flags)."""
    iv = []; flags = set()
    for a in affected:
        ds = a.get('defaultStatus')
        for v in a.get('versions') or []:
            if (v.get('status') or 'affected') != 'affected': continue
            ver = v.get('version')
            if 'lessThan' in v:
                iv.append((norm(ver) if ver not in (None, '', 'n/a', 'unspecified', '*') else '0', norm(v['lessThan']), False)); flags.add('structured')
            elif 'lessThanOrEqual' in v:
                iv.append((norm(ver) if ver not in (None, '', 'n/a', 'unspecified', '*') else '0', norm(v['lessThanOrEqual']), True)); flags.add('structured')
            else:
                p = parse_text_range(ver or '')
                if p is None: flags.add('unparseable')
                elif p == 'ALL': flags.add('all'); iv.append(('0', None, False))
                else: iv.extend(p); flags.add('text' if re.search(r'[<>=]', ver or '') else 'exact')
    return iv, flags
def osv_intervals(rec, ecosystems=None):
    iv = []
    for a in rec.get('affected') or []:
        eco = ((a.get('package') or {}).get('ecosystem') or '')
        if ecosystems is not None and eco.split(':')[0] not in ecosystems: continue
        got = False
        for r in a.get('ranges') or []:
            if r.get('type') == 'GIT': continue
            lo = None
            for e in r.get('events') or []:
                if 'introduced' in e: lo = norm(e['introduced'])
                elif 'fixed' in e: iv.append((lo or '0', norm(e['fixed']), False)); lo = None; got = True
                elif 'last_affected' in e: iv.append((lo or '0', norm(e['last_affected']), True)); lo = None; got = True
            if lo is not None:
                lk = (a.get('database_specific') or {}).get('last_known_affected_version_range')
                if lk:
                    p = parse_text_range(lk)
                    if isinstance(p, list): iv.append((lo, p[0][1], p[0][2])); got = True; continue
                iv.append((lo, None, False)); got = True
        if not got and a.get('versions'):
            for v in a['versions'][:40]: iv.append((norm(v), norm(v), True))
    return iv
def uppers(iv): return {(h, i) for (_, h, i) in iv}
def lowers(iv): return {l for (l, _, _) in iv}
def compare(cve_iv, ref_iv):
    """Classify CVE intervals against reference intervals."""
    if not cve_iv: return 'cve_no_interval'
    if not ref_iv: return 'ref_no_interval'
    cs, rs = set(cve_iv), set(ref_iv)
    def eqset(a, b):
        if len(a) != len(b): return False
        b = list(b)
        for x in a:
            hit = None
            for y in b:
                if vcmp(x[0], y[0]) == 0 and ((x[1] is None and y[1] is None) or (x[1] is not None and y[1] is not None and vcmp(x[1], y[1]) == 0 and x[2] == y[2])): hit = y; break
            if hit is None: return False
            b.remove(hit)
        return True
    if eqset(cs, rs): return 'identical'
    cu, ru = uppers(cs), uppers(rs)
    def ueq(a, b):
        return eqset({('0', h, i) for h, i in a}, {('0', h, i) for h, i in b})
    if ueq(cu, ru):
        cl, rl = lowers(cs), lowers(rs)
        c0 = all(vcmp(x, '0') == 0 for x in cl); r0 = all(vcmp(x, '0') == 0 for x in rl)
        if c0 and not r0: return 'upper_same_cve_lower_is_0'
        if r0 and not c0: return 'upper_same_ref_lower_is_0'
        return 'upper_same_lower_differs'
    # upper bounds differ: compare max finite uppers
    def maxu(u):
        fin = [h for h, i in u if h is not None]
        if not fin: return None
        m = fin[0]
        for h in fin[1:]:
            if vcmp(h, m) > 0: m = h
        return m
    if any(h is None for h, _ in cu) and not any(h is None for h, _ in ru): return 'cve_open_ended_ref_bounded'
    if any(h is None for h, _ in ru) and not any(h is None for h, _ in cu): return 'cve_bounded_ref_open_ended'
    mc, mr = maxu(cu), maxu(ru)
    if mc is None or mr is None: return 'upper_differs_other'
    c = vcmp(mc, mr)
    # inclusive <= X vs exclusive < next: treat as "equivalent-ish" needs manual; mark by direction
    if c == 0:
        ci = [i for h, i in cu if h is not None and vcmp(h, mc) == 0][0]; ri = [i for h, i in ru if h is not None and vcmp(h, mr) == 0][0]
        if ci != ri: return 'max_upper_same_value_inclusivity_differs'
        return 'max_upper_same_branches_differ'
    return 'cve_max_upper_higher' if c > 0 else 'cve_max_upper_lower'
