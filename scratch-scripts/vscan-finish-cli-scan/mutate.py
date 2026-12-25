import subprocess, pathlib
R = pathlib.Path("/tmp/claude-0/s/972188543131/scratchpad/vscan-finish-cli-scan/mut")
M = [
 ("internal/scan/scan.go", "stale := set.Stale || set.Index != nil && started.After(set.Index.ExpiresAt)", "stale := set.Stale\n\t_ = started", "./internal/scan"),
 ("internal/scan/scan.go", "strict := opts.Strict || stale", "strict := opts.Strict", "./internal/scan"),
 ("internal/scan/scan.go", "slots <- struct{}{}\n", "", "./internal/scan"),
 ("internal/scan/scan.go", "results[i] = s.target(ctx, target)", "results[len(targets)-1-i] = s.target(ctx, target)", "./internal/scan"),
 ("internal/scan/host.go", "if blind(facts, t.Live()) {", "if false {", "./internal/scan"),
 ("internal/scan/host.go", "seen := map[model.FactRequest]bool{}", "seen := map[model.FactRequest]bool{}\n\tids := map[string]bool{}\n\tfor _, r := range reqs {\n\t\tif ids[r.ID()] {\n\t\t\tseen[r] = true\n\t\t}\n\t\tids[r.ID()] = true\n\t}", "./internal/scan"),
 ("internal/scan/host.go", "for _, r := range eval.Need(det, facts, s.eval) {\n\t\t\tif !asked", "for _, r := range det.Requires {\n\t\t\tif !asked", "./internal/scan"),
 ("internal/scan/web.go", "case tr.DetectionsWithoutProbe == len(s.dets):", "case false:", "./internal/scan"),
 ("internal/eval/need.go", "if len(out) > 0 {\n\t\treturn out\n\t}", "", "./internal/eval"),
 ("internal/eval/condition.go", "node, ok = node.Parent()", "ok = false", "./internal/eval"),
 ("internal/collect/product.go", "case found != \"\":", "case false:", "./internal/collect ./internal/scan"),
 ("cmd/vscan/main.go", "return model.ExitContent\n", "return model.ExitError\n", "./cmd/vscan"),
 ("cmd/vscan/service.go", "s.set = set\n\t\t}\n\t\tif s.set == nil {", "}\n\t\ts.set = set\n\t\tif s.set == nil {", "./cmd/vscan"),
 ("cmd/vscan/service.go", "if ok && onStart {", "if _ = ok; onStart {", "./cmd/vscan"),
 ("cmd/vscan/service.go", "+ s.jitter(time.Duration(jitter)))", ")", "./cmd/vscan"),
 ("cmd/vscan/service.go", "if err := s.set.CheckAge(", "if err := (*content.Set)(nil).CheckAge(", "./cmd/vscan"),
 ("cmd/vscan/config.go", "dec.KnownFields(true)", "", "./cmd/vscan"),
 ("cmd/vscan/flags.go", "if !fi.Mode().IsRegular() {", "if false {", None),
 ("internal/report/report.go", "case found:\n\t\treturn model.ExitFindings\n\tcase failed:\n\t\treturn model.ExitError", "case failed:\n\t\treturn model.ExitError\n\tcase found:\n\t\treturn model.ExitFindings", "./cmd/vscan ./internal/scan"),
]
import sys
for path, a, b, pk in [x for x in M if any(k in x[1] for k in sys.argv[1:])]:
    if pk is None: continue
    p = R / path; s = p.read_text()
    assert s.count(a) == 1, (path, s.count(a), a)
    p.write_text(s.replace(a, b))
    if "slots" in a: p.write_text(p.read_text().replace("defer func() { <-slots }()", "_ = slots"))
    r = subprocess.run(["go", "test", "-timeout", "60s", *pk.split()], cwd=R, capture_output=True, text=True)
    out = r.stdout + r.stderr
    kind = "BUILD" if "[build failed]" in out else ("caught" if r.returncode else "SURVIVED")
    print(kind, path, "|", a[:60].replace("\n", " "), "|", next((l.strip() for l in out.splitlines() if "--- FAIL" in l or "undefined" in l or "declared" in l), "")[:90])
    p.write_text(s)
