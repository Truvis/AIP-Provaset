import json,sys
r=json.load(open(sys.argv[1]))
for t in r["targets"]:
  c={k:v for k,v in t["counts"].items() if v}
  print(t["target"],c,'error=',t.get("error"),'unknown=',[u["path"] for u in t["unknown"]],'failed=',t["detections_failed"])
  for f in t["findings"]: print("  ",f["id"],f["verdict"],f["basis"],(f.get("matched_row") or {}).get("id"),f.get("installed_version"),f.get("notes"))
