import os, shutil, subprocess, sys
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
SRC=Path("/home/user/vscan"); OUT=Path("/tmp/claude-0/s/972188543131/scratchpad/vscan-finish-pipeline/mut")
PY="/tmp/claude-0/s/972188543131/scratchpad/vscan-pipeline/venv/bin/python"
M=[
 ("CONTROL","release.py",'ALGORITHM = "ed25519"','ALGORITHM = "ed25519"'),
 ("gate-off","release.py","        if not is_reviewed(document):","        if False:"),
 ("dev-key-rule-off","release.py","    if allow_unreviewed and not key.key_id.startswith(DEV_KEY_PREFIX):","    if False:"),
 ("draft-released","release.py",'        if tier == "draft":','        if False:'),
 ("version-stuck","release.py",'"content_version": previous_version + 1','"content_version": max(previous_version, 1)'),
 ("unrevoke-noop","release.py","[i for i in revoked if i not in unrevoke]","list(revoked)"),
 ("vector-schema-skip","release.py","len(index_bytes) > config.MAX_INDEX_BYTES or schemas.schema_errors(schemas.INDEX_REF, index)","False"),
 ("push-main-too","publish.py",'f"refs/heads/{branch}:refs/heads/{branch}", check=False','f"refs/heads/{branch}:refs/heads/{branch}", f"refs/heads/{branch}:refs/heads/main", check=False'),
 ("branch-guard-off","publish.py","    if branch in protected or not branch.startswith(BRANCH_PREFIX):","    if False:"),
 ("publish-commits-all","publish.py",'''        _git(worktree, "add", "--", f"{DETECTIONS_DIR}/{cve_id}.json")''','''        (worktree / "content/index.json").write_text("x"); _git(worktree, "add", "-A")'''),
 ("quotes-unchecked","extract.py","            if reason:\n","            if False:\n"),
 ("catalogue-unchecked","extract.py","        if errors:\n            problems.append(f\"requires[","        if False:\n            problems.append(f\"requires["),
 ("scope-ignored","discover.py","            matched = scope.matched(kev.terms(entry))",'            matched = ["x"]'),
 ("mark-not-saved","discover.py",'            state["delta_last_fetch_time"] = mark','            pass'),
 ("spend-cap-as-rate-limit","model/anthropic_backend.py","except anthropic.EnforcedSpendLimitReachedError as exc:","except ZeroDivisionError as exc:"),
 ("temperature-sent","model/anthropic_backend.py",'            "max_tokens": request.max_tokens,','            "max_tokens": request.max_tokens, "temperature": 0,'),
 ("run-ignores-blocked","run.py","                if status[\"status\"] != STATUS_AGREED:","                if False:"),
 ("offline-connects","fetch.py","        if self._offline:\n            raise","        if False:\n            raise"),
]
def one(m):
    name,file,a,b=m
    d=OUT/name; shutil.rmtree(d,ignore_errors=True); d.mkdir(parents=True)
    for part in ("pipeline","schema"): shutil.copytree(SRC/part,d/part,ignore=shutil.ignore_patterns("__pycache__",".pytest_cache","*.egg-info"))
    shutil.copytree(SRC/"internal/content/testdata",d/"internal/content/testdata")
    p=d/"pipeline/vforge"/file; s=p.read_text(); assert s.count(a)==1,(name,s.count(a)); p.write_text(s.replace(a,b))
    r=subprocess.run([PY,"-m","pytest","-q","-x","-p","no:cacheprovider","tests"],cwd=d/"pipeline",env={**os.environ,"PYTHONPATH":str(d/"pipeline"),"VFORGE_TEST_VSCAN_BIN":str(OUT.parent/"enginecheck")},capture_output=True,text=True)
    fail=[l for l in r.stdout.splitlines() if l.startswith("FAILED")]
    return name, "KILLED" if r.returncode==1 and fail else f"SURVIVED rc={r.returncode}", (fail or r.stdout.splitlines()[-3:])[0][:150]
with ThreadPoolExecutor(4) as ex:
    for r in ex.map(one,[m for m in M if len(sys.argv)<2 or m[0] in sys.argv[1:]]): print(*r,sep=" | ")
shutil.rmtree(OUT)
