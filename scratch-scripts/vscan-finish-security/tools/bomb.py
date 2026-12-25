import httpx, gzip, zlib, resource, time, sys
from vforge.fetch import HttpFetcher, FetchError, PURPOSE_ADVISORY
from vforge.config import HostPolicy
n=int(sys.argv[1])*1024*1024
c=zlib.compressobj(9,zlib.DEFLATED,31); inner=bytearray()
z=b"\0"*(1<<20)
for _ in range(n>>20): inner+=c.compress(z)
inner+=c.flush()
outer=gzip.compress(bytes(inner),9); outer2=gzip.compress(outer,9)
print("wire bytes", len(outer), "double", "expands to", n)
class St(httpx.SyncByteStream):
    def __iter__(self): yield bytes(outer)
def h(req): return httpx.Response(200, headers={"content-type":"text/html","content-encoding":"gzip, gzip"}, stream=St())
f=HttpFetcher(HostPolicy(), transport=httpx.MockTransport(h))
before=resource.getrusage(resource.RUSAGE_SELF).ru_maxrss
t=time.time()
try: f.get("https://ubuntu.com/blog/x",max_bytes=2<<20,purpose=PURPOSE_ADVISORY)
except FetchError as e: print("refused:",e.kind)
print("peak RSS MB before",before//1024,"after",resource.getrusage(resource.RUSAGE_SELF).ru_maxrss//1024,"secs",round(time.time()-t,1))
