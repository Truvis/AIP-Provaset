import zipfile, re, sys, html
z = zipfile.ZipFile(sys.argv[1])
x = z.read('word/document.xml').decode('utf-8', 'replace')
x = re.sub(r'</w:p>', '\n', x)
x = re.sub(r'<w:tab/>', '\t', x)
x = re.sub(r'<[^>]+>', '', x)
print(html.unescape(x))
