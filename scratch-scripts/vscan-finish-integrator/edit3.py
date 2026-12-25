def sub(path, pairs):
    text = open(path).read()
    for old, new in pairs:
        assert text.count(old) == 1, (path, text.count(old), old[:90])
        text = text.replace(old, new)
    open(path, "w").write(text)

sub("internal/collect/unit.go", [("	err   error // nil or an error that matches fs.ErrNotExist\n", "	err   error // nil, or an error that isNotExist accepts\n")])

sub("lab/demo_tools.py", [
('''    # A report does not list not_affected and not_applicable. To tell them
    # apart, evaluate each detection once more on the facts of the fixture.
    def evaluate(fixture):
        facts = scanner("facts", "--target", prefix + fixture, "--for", *samples.values(), *made.values(), codes=(0,))
        with tempfile.NamedTemporaryFile("w", suffix=".json") as fh:
            fh.write(facts)
            fh.flush()
            return fixture, {
                (kind, i): json.loads(scanner("eval", "--detection", files[i], "--facts", fh.name))
                for kind, files in (("sample", samples), ("pipeline", made)) for i in files
            }

    with ThreadPoolExecutor(max_workers=4) as pool:
        evaluated = dict(pool.map(evaluate, fixtures))
''',
'''    # A report counts not_affected and not_applicable and does not list them.
    # To tell them apart, those detections are evaluated once more on the
    # facts of the fixture. Both verdicts follow from the package list alone,
    # except where a detection has a product row, so only those ask for more.
    def verdicts_on(fixture):
        out, open_questions = {}, []
        for kind, files in (("sample", samples), ("pipeline", made)):
            for i, path in files.items():
                listed = scanned[kind][fixture].get(i)
                if listed:
                    out[(kind, i)] = listed
                else:
                    open_questions.append((kind, i, path))
        need = [p for _, _, p in open_questions if any(r["ecosystem"] == "product" for r in load(p)["applicability"]["rows"])]
        facts = scanner("facts", "--target", prefix + fixture, *(["--for", *need] if need else []), codes=(0,))
        with tempfile.NamedTemporaryFile("w", suffix=".json") as fh:
            fh.write(facts)
            fh.flush()
            for kind, i, path in open_questions:
                verdict = json.loads(scanner("eval", "--detection", path, "--facts", fh.name))["verdict"]
                if verdict not in UNLISTED:
                    raise DemoError(f"{i} on {fixture}: the {kind} report does not list it and eval says {verdict}")
                out[(kind, i)] = verdict
        return fixture, out

    with ThreadPoolExecutor(max_workers=4) as pool:
        verdict = dict(pool.map(verdicts_on, fixtures))
'''),
('''            got = {}
            for kind in ("sample", "pipeline"):
                verdict = evaluated[fixture][(kind, i)]["verdict"]
                listed = scanned[kind][fixture].get(i)
                if (listed or "") != ("" if verdict in UNLISTED else verdict):
                    problems.append(f"{i} on {fixture}: the {kind} scan says {listed}, eval says {verdict}")
                got[kind] = verdict
''','''            got = {kind: verdict[fixture][(kind, i)] for kind in ("sample", "pipeline")}
'''),
('''    print(f"{'CVE':<16}{'FIXTURE':<18}{'SAMPLE':<28}{'PIPELINE':<28}")
''','''    print(f"{'CVE':<16}{'FIXTURE':<18}{'SAMPLE':<28}PIPELINE")
'''),
])

sub("lab/demo.sh", [
('''# t <expected exit code> <lines to show> <command...>
''','''# The command as somebody would type it.
shown() {
  local line="$*"
  line=${line/#pull /"SSL_CERT_FILE=$WORK/ca/ca.pem vscan content pull "}
  line=${line/#tools /"python3 lab/demo_tools.py "}
  line=${line/#"$PYTHON "/"python3 "}
  printf '%s\\n' "${line/#"env SSL_CERT_FILE=$WORK/ca/ca.pem $BIN "/"SSL_CERT_FILE=$WORK/ca/ca.pem vscan "}" | tidy
}

# t <expected exit code> <lines to show> <command...>
'''),
('''  printf '\\n$ %s\\n' "$*" | tidy
''','''  printf '\\n$ '
  shown "$@"
'''),
('''part() { printf '\\n\\n== %s\\n' "$1"; }''','''part() { printf '\\n\\n== %s   (%d s)\\n' "$1" "$(($(date +%s) - STARTED))"; }'''),
('''vscan scan --target "${TARGETS[@]}" --state "$WORK/state" --output "$WORK/samples.json" || [ $? = 1 ] || fail "the scan with the samples"
vscan scan --target "${TARGETS[@]}" --state "$WORK/state-pipeline" --output "$WORK/pipeline.json" || [ $? = 1 ] || fail "the scan with the pipeline's detections"
''','''vscan scan --target "${TARGETS[@]}" --state "$WORK/state" --output "$WORK/samples.json" &
SAMPLES_JOB=$!
code=0
vscan scan --target "${TARGETS[@]}" --state "$WORK/state-pipeline" --output "$WORK/pipeline.json" || code=$?
is "$code" 1 "exit code of the scan with the pipeline's detections"
code=0
wait "$SAMPLES_JOB" || code=$?
is "$code" 1 "exit code of the scan with the samples"
'''),
('''
printf '\\n\\ndemo: passed''','''
say "A case that no fixture covers: nginx.org's own package on Debian 12. Its name is also the name of Debian's source package."
cat >"$WORK/nginx-org.json" <<'EOT'
{"os": {"id": "debian", "version_id": "12", "family": "debian"},
 "pkg": {"nginx": {"version": "1.20.0-1~bookworm", "source": "nginx", "manager": "dpkg", "arch": "amd64"}},
 "product": {"nginx": {"version": "1.20.0"}},
 "nginx": {"version": "1.20.0", "modules": [], "directives": [{"name": "resolver", "args": ["127.0.0.11"], "context": "http"}]}}
EOT
t 1 0 vscan eval --detection "$WORK/content/detections/CVE-2021-23017.json" --facts "$WORK/nginx-org.json"
is "$(tools field "$WORK/out" verdict)" exposed "the sample, which has a product row and rows on nginx-common"
t 0 0 vscan eval --detection "$WORK/www/pipeline/content/detections/CVE-2021-23017.json" --facts "$WORK/nginx-org.json"
is "$(tools field "$WORK/out" verdict)" not_affected "the pipeline's detection, WRONG: a known limit, see docs/LIMITS.md"

printf '\\n\\ndemo: passed'''),
])
