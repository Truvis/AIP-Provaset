import json, sys
d = json.load(open(sys.argv[1]))
print("top keys:", list(d.keys()))
for k, v in d.items():
    if not isinstance(v, list): continue
    for row in v[:4]:
        y = row.get("year")
        data = row.get("data")
        vals = []
        tot = 0
        for e in data:
            val = e.get("value")
            vals.append((e.get("quarter") or e.get("month"), val))
            try: tot += int(str(val).replace(",", ""))
            except Exception: pass
        print(k, y, vals, "sum=", tot)
