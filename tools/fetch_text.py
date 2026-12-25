#!/usr/bin/env python3
"""Fetch a URL through the session proxy and print readable text.

Usage: python3 -I fetch_text.py URL [--max N] [--raw] [--start N]
  --max N    max characters to print (default 40000)
  --start N  character offset to start printing from (default 0)
  --raw      print the body unmodified (for JSON, XML, plain text)
HTML is reduced to text with links kept as "text [url]". PDFs go through pdftotext.
"""
import subprocess, sys, tempfile, os, re

def main():
    args = sys.argv[1:]
    if not args:
        print(__doc__); sys.exit(2)
    url = args[0]
    mx, start, raw = 40000, 0, False
    i = 1
    while i < len(args):
        if args[i] == "--max": mx = int(args[i+1]); i += 2
        elif args[i] == "--start": start = int(args[i+1]); i += 2
        elif args[i] == "--raw": raw = True; i += 1
        else: i += 1
    d = tempfile.mkdtemp(prefix="fetch_")
    body = os.path.join(d, "body"); hdr = os.path.join(d, "hdr")
    cmd = ["curl", "-sSL", "--compressed", "-m", "90", "--retry", "2",
           "-A", "Mozilla/5.0 (X11; Linux x86_64) research-fetch/1.0",
           "-H", "Accept: text/html,application/json,application/xml;q=0.9,*/*;q=0.8",
           "-D", hdr, "-o", body, "-w", "%{http_code} %{content_type} %{url_effective}", url]
    p = subprocess.run(cmd, capture_output=True, text=True)
    meta = p.stdout.strip()
    print(f"[fetch] {meta}", file=sys.stderr)
    if p.returncode != 0:
        print(f"[fetch] curl failed rc={p.returncode}: {p.stderr.strip()[:500]}", file=sys.stderr); sys.exit(1)
    ctype = meta.split(" ")[1].lower() if len(meta.split(" ")) > 1 else ""
    data = open(body, "rb").read()
    if data[:5] == b"%PDF-" or "pdf" in ctype:
        out = subprocess.run(["pdftotext", "-layout", body, "-"], capture_output=True, text=True).stdout
    elif raw or "json" in ctype or ("xml" in ctype and "html" not in ctype) or "text/plain" in ctype or "yaml" in ctype:
        out = data.decode("utf-8", "replace")
    else:
        from bs4 import BeautifulSoup
        soup = BeautifulSoup(data, "lxml")
        for t in soup(["script", "style", "noscript", "svg", "iframe"]):
            t.decompose()
        for a in soup.find_all("a", href=True):
            h = a["href"]
            if h.startswith("http"):
                a.append(f" [{h}]")
        out = soup.get_text("\n")
        out = re.sub(r"[ \t]+\n", "\n", out)
        out = re.sub(r"\n{3,}", "\n\n", out)
    total = len(out)
    sys.stdout.write(out[start:start+mx])
    if total > start + mx:
        print(f"\n[fetch] truncated: showed {start}..{start+mx} of {total} chars; rerun with --start {start+mx}", file=sys.stderr)

if __name__ == "__main__":
    main()
