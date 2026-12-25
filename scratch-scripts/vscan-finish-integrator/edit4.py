def sub(path, pairs):
    text = open(path).read()
    for old, new in pairs:
        assert text.count(old) == 1, (path, text.count(old), old[:90])
        text = text.replace(old, new)
    open(path, "w").write(text)

sub("lab/e2e.py", [('        "run_id": lab.run_id,\n', '')])
sub("lab/demo.sh", [
('''run_id() { tools field "$WORK/lab/results.json" run_id; }
''','''# The harness names its containers and its network after its run id.
run_id() { sed -n 's/.*, run id \\([0-9]*\\),.*/\\1/p' "$WORK/lab.log"; }
'''),
('''  [ -z "${LAB_JOB:-}" ] || wait "$LAB_JOB" 2>/dev/null || true
  [ -n "$RUN_ID" ] || RUN_ID=$(run_id 2>/dev/null) || true
''','''  if [ -n "${LAB_JOB:-}" ]; then
    kill "$LAB_JOB" 2>/dev/null || true
    wait "$LAB_JOB" 2>/dev/null || true
    RUN_ID=$(run_id 2>/dev/null) || true
  fi
'''),
('''RUN_ID=$(run_id)
ok "$(echo''','''RUN_ID=$(run_id)
[ -n "$RUN_ID" ] || fail "the run id of the lab is not in its log"
ok "$(echo'''),
])
