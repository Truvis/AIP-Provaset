import zipfile, re, sys, html
z = zipfile.ZipFile(sys.argv[1])
names = z.namelist()
ss = []
if 'xl/sharedStrings.xml' in names:
    x = z.read('xl/sharedStrings.xml').decode('utf-8', 'replace')
    for si in re.findall(r'<si>(.*?)</si>', x, re.S):
        ss.append(html.unescape(''.join(re.findall(r'<t[^>]*>(.*?)</t>', si, re.S))))
wb = z.read('xl/workbook.xml').decode('utf-8','replace')
print('SHEETS', re.findall(r'<sheet [^>]*name="([^"]+)"', wb))
for n in sorted(n for n in names if n.startswith('xl/worksheets/sheet')):
    x = z.read(n).decode('utf-8', 'replace')
    print('=====', n)
    for row in re.findall(r'<row [^>]*>(.*?)</row>', x, re.S):
        cells = []
        for c in re.findall(r'<c ([^>]*)>(.*?)</c>', row, re.S):
            attrs, body = c
            v = re.search(r'<v>(.*?)</v>', body, re.S)
            if not v:
                t = re.findall(r'<t[^>]*>(.*?)</t>', body, re.S)
                if t: cells.append(html.unescape(''.join(t)))
                continue
            if 't="s"' in attrs: cells.append(ss[int(v.group(1))])
            else: cells.append(v.group(1))
        if cells: print(' | '.join(c.replace('\n',' ') for c in cells))
