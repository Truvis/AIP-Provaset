import sys,re,html
s=open(sys.argv[1],errors='replace').read()
s=re.sub(r'(?is)<(script|style).*?</\1>','',s)
s=re.sub(r'(?s)<[^>]+>',' ',s)
s=html.unescape(s)
s=re.sub(r'[ \t\r\n\xa0]+',' ',s)
open(sys.argv[2],'w').write(s)
