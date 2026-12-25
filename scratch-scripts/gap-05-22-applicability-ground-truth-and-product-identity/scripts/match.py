import sys, json, gzip, re, collections, difflib
S = sys.argv[1]; sys.path.insert(0, S + '/scripts')
from common import *
CORP = set('inc incorporated llc ltd limited corporation corp gmbh co company foundation project projects team software technologies technology the sa ag pbc bv srl sas plc group labs lab systems solutions international developers development community contributors org'.split())
NOISE = set('x64 x86 64bit 32bit 64 32 bit arm64 amd64 for windows macos mac linux desktop app application client edition version release update installer setup'.split())
def toks(s):
    s = (s or '').lower()
    s = re.sub(r'\(.*?\)', ' ', s)
    s = re.sub(r'[^a-z0-9+#.]+', ' ', s)
    out = []
    for t in s.split():
        t = t.strip('.')
        if not t or re.fullmatch(r'v?\d+(\.\d+)*', t): continue
        out.append(t.replace('.', ''))
    return out
def nprod(s, vendor=None):
    t = [x for x in toks(s) if x not in NOISE]
    if vendor:
        vt = set(x for x in toks(vendor) if x not in CORP)
        t2 = [x for x in t if x not in vt]
        if t2: t = t2
    return ' '.join(t)
def nvend(s): return ' '.join(x for x in toks(s) if x not in CORP)
def build_cve_index():
    pairs = collections.Counter(); cves = collections.defaultdict(set)
    for r in load2026(S + '/out/cve2026.jsonl.gz'):
        for a in r['affected']:
            v = (a.get('vendor') or '').strip(); p = (a.get('product') or '').strip()
            if not p or p.lower() in ('n/a', 'unknown', 'unspecified'): continue
            pairs[(v, p)] += 1; cves[(v, p)].add(r['id'])
    exact = collections.defaultdict(list); normp = collections.defaultdict(list)
    for (v, p) in pairs:
        exact[p.lower()].append((v, p))
        exact[(v + ' ' + p).lower()].append((v, p))
        normp[nprod(p, v)].append((v, p)); 
        np2 = nprod(p)
        if np2 != nprod(p, v): normp[np2].append((v, p))
    return pairs, cves, exact, normp
def vend_ok(inv_vendor, cve_vendor):
    a = set(nvend(inv_vendor).split()); b = set(nvend(cve_vendor).split())
    if not a or not b: return None
    return bool(a & b) or any(x in y or y in x for x in a for y in b if len(x) >= 4 and len(y) >= 4)
def match(names, vendor, idx, fuzzy_cut=0.88):
    """names: list of candidate inventory names. Returns dict tier -> list of (v,p)."""
    pairs, cves, exact, normp = idx
    res = {'exact': [], 'norm': [], 'fuzzy': []}
    for n in names:
        for vp in exact.get(n.lower(), []):
            if vp not in res['exact']: res['exact'].append(vp)
        if vendor:
            for vp in exact.get((vendor + ' ' + n).lower(), []):
                if vp not in res['exact']: res['exact'].append(vp)
    keys = set()
    for n in names:
        k = nprod(n, vendor); k2 = nprod(n)
        for kk in (k, k2):
            if kk: keys.add(kk)
    for kk in keys:
        for vp in normp.get(kk, []):
            if vp not in res['norm']: res['norm'].append(vp)
    # fuzzy: difflib over normalised product keys sharing a first token or 4-gram
    cand = set()
    for kk in keys:
        if len(kk) < 3: continue
        for m in difflib.get_close_matches(kk, FUZZ_KEYS, n=5, cutoff=fuzzy_cut):
            cand.add(m)
    for m in cand:
        for vp in normp.get(m, []):
            if vp not in res['fuzzy'] and vp not in res['norm']: res['fuzzy'].append(vp)
    return res
FUZZ_KEYS = []
def init_fuzzy(idx):
    global FUZZ_KEYS
    FUZZ_KEYS = [k for k in idx[3].keys() if k]
