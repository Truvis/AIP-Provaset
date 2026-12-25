import sys, json, gzip, collections, random, re
S = sys.argv[1]; sys.path.insert(0, S + '/scripts')
from common import *; from rangecmp import *
T = ['VulnCheck', 'GitHub_M', 'VulDB', 'Patchstack', 'microsoft', 'oracle', 'cisco', 'Linux']
by = collections.defaultdict(list)
for r in load2026(S + '/out/cve2026.jsonl.gz'):
    if r['cna'] in T: by[r['cna']].append(r)
random.seed(20261224)
samp = {}
for c in T:
    ids = sorted(x['id'] for x in by[c])
    pick = set(random.sample(ids, 50))
    samp[c] = [x for x in by[c] if x['id'] in pick]
json.dump(samp, open(S + '/out/samples50.json', 'w'))
# git evidence list for the three OSS-heavy CNAs
GH = re.compile(r'https?://github\.com/([\w.\-]+)/([\w.\-]+)(?:/(commit|pull|security/advisories|releases/tag|issues|blob|compare)/([\w.\-]+))?')
jobs = []
for c in ['VulnCheck', 'GitHub_M', 'VulDB']:
    for r in samp[c]:
        repos = collections.Counter(); commits = []
        for u, tags in r['refs']:
            m = GH.match(u or '')
            if m:
                repo = (m.group(1) + '/' + re.sub(r'\.git$', '', m.group(2))).lower()
                repos[repo] += 1
                if m.group(3) == 'commit': commits.append((repo, m.group(4)))
        for a in r['affected']:
            if a.get('repo'):
                m = GH.match(a['repo'])
                if m: repos[(m.group(1) + '/' + re.sub(r'\.git$', '', m.group(2))).lower()] += 5
        jobs.append({'cna': c, 'id': r['id'], 'repos': repos.most_common(3), 'commits': commits[:4]})
json.dump(jobs, open(S + '/out/git_jobs.json', 'w'))
print(sum(1 for j in jobs if j['repos']), sum(1 for j in jobs if j['commits']), len(jobs))
print(collections.Counter((j['cna'], bool(j['repos']), bool(j['commits'])) for j in jobs))
