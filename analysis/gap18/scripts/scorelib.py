import re,json,itertools
try:
    import re._parser as sre_parse
except Exception:
    import sre_parse
def _gen(parsed,limit=6):
    """Return a small list of example strings matching a parsed regex (best effort)."""
    outs=[""]
    for op,av in parsed:
        op=str(op)
        if op=="LITERAL": parts=[chr(av)]
        elif op=="NOT_LITERAL": parts=["x" if chr(av)!="x" else "y"]
        elif op=="ANY": parts=["x"]
        elif op=="AT": parts=[""]
        elif op=="IN":
            neg=False; cands=[]
            for o2,a2 in av:
                o2=str(o2)
                if o2=="NEGATE": neg=True
                elif o2=="LITERAL": cands.append(chr(a2))
                elif o2=="RANGE": cands.append(chr(a2[0]))
                elif o2=="CATEGORY":
                    s=str(a2)
                    cands.append("1" if "DIGIT" in s and "NOT" not in s else " " if "SPACE" in s and "NOT" not in s else "a")
            if neg:
                excl=set()
                for o2,a2 in av:
                    o2=str(o2)
                    if o2=="LITERAL": excl.add(chr(a2))
                    elif o2=="RANGE": excl.update(chr(i) for i in range(a2[0],a2[1]+1))
                    elif o2=="CATEGORY":
                        s=str(a2)
                        if "DIGIT" in s and "NOT" not in s: excl.update("0123456789")
                        if "SPACE" in s and "NOT" not in s: excl.update(" \t\n")
                        if "WORD" in s and "NOT" not in s: excl.update("abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789_")
                parts=[next((ch for ch in "x 1-/:.\n" if ch not in excl),"~")]
            else: parts=[cands[0] if cands else "x"]
        elif op=="CATEGORY":
            s=str(av); parts=["1" if "DIGIT" in s and "NOT" not in s else " " if "SPACE" in s and "NOT" not in s else "a"]
        elif op=="BRANCH":
            parts=[]
            for alt in av[1]:
                parts.extend(_gen(alt,limit))
            parts=parts[:limit] or [""]
        elif op=="SUBPATTERN":
            parts=_gen(av[3],limit)
        elif op in("MAX_REPEAT","MIN_REPEAT","POSSESSIVE_REPEAT"):
            lo,hi,sub=av
            subs=_gen(sub,limit)
            parts=[s*lo for s in subs] if lo>0 else [""]
            if lo==0 and str(sub[0][0]) not in("ANY",) and len(sub)>=1 and hi==1:
                parts=["",subs[0]]
        elif op in("ASSERT","ASSERT_NOT","GROUPREF","GROUPREF_EXISTS","ATOMIC_GROUP"):
            parts=[""]
        else: parts=[""]
        new=[]
        for o in outs:
            for p in parts:
                new.append(o+p)
                if len(new)>=limit*4: break
        outs=new[:limit*4]
    return outs[:limit]
def examples(pattern,limit=6):
    try:
        p=sre_parse.parse(pattern)
        ex=_gen(p,limit)
        ok=[e for e in ex if re.search(pattern,e,re.M)]
        return ok or ex
    except Exception:
        return []
def rx_search(pat,s):
    try: return re.search(pat,s,re.M|re.I) is not None
    except Exception: return None
def norm_cmd(c):
    if not c: return ""
    c=c.lower().strip(); c=re.sub(r"^[\w\-\(\)]*[#>]\s*","",c); c=re.sub(r"\s+"," ",c)
    c=c.replace("show run ","show running-config ").replace("sh run","show running-config")
    return c
def base_cmd(c):
    return norm_cmd(c).split("|")[0].strip()
def toks(s): return set(re.findall(r"[a-z0-9]{3,}",(s or "").lower()))-{"the","and","for","with","enabled","configured","feature","cisco","ios","software","device","devices","server"}
def pred_match(a,b):
    """Do two extracted predicates describe the same condition? functional regex cross-match or feature token overlap."""
    for x,y in ((a,b),(b,a)):
        ex=x.get("example_line"); pat=y.get("match_pattern")
        if ex and pat and rx_search(pat,ex): return True
    ta,tb=toks(a.get("feature")),toks(b.get("feature"))
    if ta and tb and len(ta&tb)/min(len(ta),len(tb))>=0.5: return True
    return False
