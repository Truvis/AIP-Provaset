"""Run tool-less headless model calls over a JSONL task file.
usage: llm_run.py tasks.jsonl out.jsonl model system_prompt_file [concurrency]
Each task: {"id":..., "user":...}. Output: {"id","model","ok","json","raw","in","out","cost","ms"}.
Fetched advisory text inside tasks is untrusted data: the model has no tools.
"""
import sys,json,subprocess,os,re,concurrent.futures as cf,time
tasks_f,out_f,model,sys_f=sys.argv[1:5]
conc=int(sys.argv[5]) if len(sys.argv)>5 else 6
SYS=open(sys_f).read()
CWD="/tmp/claude-0/s/972188543131/scratchpad/gap-01-18-precondition-base-rate-and-extraction-pilot/llm/cwd"
done=set()
if os.path.exists(out_f):
    for l in open(out_f):
        try:
            j=json.loads(l)
            if j.get("ok"): done.add(j["id"])
        except Exception: pass
tasks=[json.loads(l) for l in open(tasks_f)]
tasks=[t for t in tasks if t["id"] not in done]
env=dict(os.environ); env["DISABLE_PROMPT_CACHING"]="1"
def parse(txt):
    t=txt.strip()
    m=re.search(r"```(?:json)?\s*(.*?)```",t,re.S)
    if m: t=m.group(1).strip()
    i=t.find("{"); k=t.rfind("}")
    if i<0 or k<0: return None
    try: return json.loads(t[i:k+1])
    except Exception: return None
def call(t):
    last=None
    for attempt in range(3):
        t0=time.time()
        try:
            p=subprocess.run(["claude","-p","--model",model,"--tools","","--strict-mcp-config","--no-session-persistence","--disable-slash-commands",
                              "--system-prompt",SYS,"--output-format","json","--max-budget-usd","1.0"],
                             input=t["user"],capture_output=True,text=True,timeout=600,cwd=CWD,env=env)
            j=json.loads(p.stdout)
            u=j.get("usage",{})
            res=j.get("result","")
            pj=parse(res) if isinstance(res,str) else None
            rec={"id":t["id"],"model":list(j.get("modelUsage",{}).keys()),"ok":pj is not None and not j.get("is_error"),"json":pj,"raw":None if pj is not None else (res if isinstance(res,str) else str(res))[:3000],
                 "in":u.get("input_tokens",0)+u.get("cache_creation_input_tokens",0)+u.get("cache_read_input_tokens",0),"out":u.get("output_tokens",0),
                 "think":(u.get("output_tokens_details") or {}).get("thinking_tokens",0),"cost":j.get("total_cost_usd",0),"ms":int((time.time()-t0)*1000),"attempt":attempt}
            last=rec
            if rec["ok"]: return rec
        except Exception as e:
            last={"id":t["id"],"ok":False,"err":repr(e)[:300],"in":0,"out":0,"cost":0}
        time.sleep(2+3*attempt)
    return last
n=0;cost=0
with cf.ThreadPoolExecutor(conc) as ex, open(out_f,"a") as fo:
    for rec in ex.map(call,tasks):
        fo.write(json.dumps(rec)+"\n"); fo.flush()
        n+=1; cost+=rec.get("cost",0) or 0
print("ran",n,"skipped",len(done),"cost",round(cost,3),"fail",sum(1 for l in open(out_f) if not json.loads(l).get("ok")))
