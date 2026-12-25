import os, re, sys
root = sys.argv[1]
n = 0; multi = 0; multi_no_and = 0; single = 0; zero = 0; and_files = 0
for dp, dn, fn in os.walk(root):
    if ".git" in dp: continue
    for f in fn:
        if not f.endswith(".yaml"): continue
        n += 1
        t = open(os.path.join(dp, f), encoding="utf-8", errors="replace").read()
        # count matcher entries: lines "- type:" that occur inside a matchers: block (approximate: count '- type:' after 'matchers:' and before 'extractors:')
        cnt = 0
        for block in re.split(r"\n\s*matchers:\s*\n", t)[1:]:
            block = re.split(r"\n\s*extractors:\s*\n", block)[0]
            cnt += len(re.findall(r"^\s*-\s*type:\s*\w+", block, flags=re.M))
        has_and = bool(re.search(r"matchers-condition:\s*and", t))
        if has_and: and_files += 1
        if cnt == 0: zero += 1
        elif cnt == 1: single += 1
        else:
            multi += 1
            if not has_and: multi_no_and += 1
print("files", n, "zero-matcher", zero, "single-matcher", single, "multi-matcher", multi, "multi without matchers-condition and", multi_no_and, "and_files", and_files)
