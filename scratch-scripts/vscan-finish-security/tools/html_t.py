import time,json
from vforge.htmltext import body_to_text
def t(name,b):
    s=time.time(); 
    try: r=len(body_to_text(b,"text/html"))
    except Exception as e: r=type(e).__name__
    print(f"{name:28s} {len(b)>>10}KB {time.time()-s:6.2f}s ->",r)
for k in (200,400):
    n=k<<10
    t("<a repeated",(b"<a "*n)[:n]); t("<!-- unclosed",(b"<!--"*n)[:n]); t("</ repeated",(b"</a"*n)[:n]); t("<! repeated",(b"<!"*n)[:n]); t("<?",(b"<?"*n)[:n]); t("&#",(b"&#"*n)[:n]); t("<![CDATA[",(b"<![CDATA["*n)[:n]); t("<script",(b"<script>"*n)[:n]); t("<a attr",(b"<a x='"*n)[:n]); t("<a =",b"<a "+(b"=a "*n)[:n]); t("<div",(b"<div>"*n)[:n])
t("codec idna", b"a"*(1<<20))
s=time.time()
try: r=body_to_text(b"a"*200000,"text/plain; charset=idna"); print("idna ok",len(r))
except Exception as e: print("charset=idna ->",type(e).__name__, str(e)[:80])
for cs in ("idna","punycode","rot13","hex","zip","bz2","base64","unicode_escape","raw_unicode_escape","utf-7","mbcs","undefined","uu"):
    try: body_to_text(b"<p>hello world AAAA</p>","text/html; charset="+cs); print(cs,"ok")
    except Exception as e: print(cs,"->",type(e).__name__,e)
try: json.loads("["*200000)
except Exception as e: print("deep json:",type(e).__name__, isinstance(e,ValueError))
from vforge.util import is_cve_id
print("CVE id with newline accepted:", is_cve_id("CVE-2024-1234\n"))
