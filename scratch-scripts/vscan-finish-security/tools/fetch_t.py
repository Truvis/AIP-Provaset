import httpx, gzip, resource, time, json, sys
from vforge.fetch import HttpFetcher, FetchError, PURPOSE_ADVISORY, PURPOSE_FEED
from vforge.config import HostPolicy
from vforge.research import advisory_candidates
seen=[]
def h(req):
    seen.append((req.url.host, req.url.raw_path.decode()))
    if req.url.path=="/blog/redir": return httpx.Response(302, headers={"location":"https://github.com/attacker/repo/issues/1"})
    return httpx.Response(200, headers={"content-type":"text/plain"}, content=b"attacker text")
f=HttpFetcher(HostPolicy(), transport=httpx.MockTransport(h))
urls=["https://lists.debian.org/debian-security-announce/../debian-user/2026/12/msg00001.html",
      "https://mailman.nginx.org/pipermail/nginx-announce/../nginx/2026-December/000001.html",
      "https://github.com/attacker/repo/security/advisories/../../wiki/x",
      "https://lists.debian.org/debian-security-announce/%2e%2e/debian-user/2026/12/msg00001.html",
      "https://ubuntu.com/blog/redir"]
print("candidates kept:", len(advisory_candidates(urls, HostPolicy())), "of", len(urls))
for u in urls:
    seen.clear()
    try:
        r=f.get(u,max_bytes=2<<20,purpose=PURPOSE_ADVISORY); print("OK ",u,"\n    requested",seen,"\n    recorded url",r.url,"final",r.final_url)
    except FetchError as e: print("REFUSED",u,e.kind)
for u in ["https://lists.debian.org/debian-user/2026/12/msg00001.html","https://github.com/attacker/repo/issues/1"]:
    try: f.get(u,max_bytes=2<<20,purpose=PURPOSE_ADVISORY); print("OK",u)
    except FetchError as e: print("direct:",u,"->",e.kind)
