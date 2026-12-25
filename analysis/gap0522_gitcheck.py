import sys, json, subprocess, os, re
S = sys.argv[1]
jobs = json.load(open(S + '/out/git_jobs.json'))
env = dict(os.environ, GIT_TERMINAL_PROMPT='0')
tags_cache = {}; out = []
def run(cmd, t=180):
    try:
        p = subprocess.run(cmd, capture_output=True, text=True, timeout=t, env=env)
        return p.returncode, p.stdout, p.stderr
    except subprocess.TimeoutExpired:
        return 124, '', 'timeout'
for j in jobs:
    res = {'id': j['id'], 'cna': j['cna'], 'repo': None, 'tags_n': None, 'contains': {}}
    if j['repos']:
        repo = j['commits'][0][0] if j['commits'] else j['repos'][0][0]
        res['repo'] = repo
        if repo not in tags_cache:
            rc, o, e = run(['git', 'ls-remote', '--tags', '--refs', 'https://github.com/' + repo], 60)
            tags_cache[repo] = [l.split('refs/tags/')[1] for l in o.splitlines() if 'refs/tags/' in l] if rc == 0 else None
        tg = tags_cache[repo]
        res['tags_n'] = None if tg is None else len(tg)
        res['tags_tail'] = None if tg is None else tg[-400:]
        if j['commits'] and tg is not None:
            d = S + '/gitcache/' + repo.replace('/', '__')
            if not os.path.isdir(d):
                rc, o, e = run(['git', 'clone', '--bare', '--filter=tree:0', '--quiet', 'https://github.com/' + repo, d], 300)
                if rc != 0: res['clone_err'] = e[-200:]
            if os.path.isdir(d):
                for rp, sha in j['commits']:
                    if rp != repo: continue
                    rc, o, e = run(['git', '-C', d, 'tag', '--contains', sha, '--sort=creatordate'], 120)
                    res['contains'][sha[:12]] = o.split()[:12] if rc == 0 else ('ERR ' + e[-120:])
    out.append(res)
    json.dump(out, open(S + '/out/git_results.json', 'w'))
print('done', len(out))
