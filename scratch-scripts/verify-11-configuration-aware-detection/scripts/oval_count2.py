import sys, bz2, collections, re
import xml.etree.ElementTree as ET
p = sys.argv[1]
f = bz2.open(p, 'rb')
classes = collections.Counter(); tests = collections.Counter(); gen = {}
tfc_paths = collections.Counter(); objs = {}
depth = 0
for ev, el in ET.iterparse(f, events=('start', 'end')):
    if ev == 'start':
        depth += 1
        continue
    depth -= 1
    tag = el.tag.split('}')[-1]; ns = el.tag.split('}')[0].strip('{').split('#')[-1]
    if tag == 'definition':
        classes[el.get('class')] += 1
        el.clear()
    elif tag.endswith('_test'):
        tests[ns + ':' + tag] += 1
        el.clear()
    elif tag == 'textfilecontent54_object':
        fp = ''; 
        for ch in el:
            ct = ch.tag.split('}')[-1]
            if ct in ('filepath', 'path', 'filename'):
                fp += (ch.text or '') + '|'
        tfc_paths[re.sub(r'/[^/|]+\.module', '/<name>.module', fp)] += 1
        el.clear()
    elif tag in ('schema_version', 'timestamp', 'product_name', 'content_version'):
        gen[tag] = el.text
print('generator', gen)
print('classes', dict(classes), 'total', sum(classes.values()))
print('tests', tests.most_common(), 'total', sum(tests.values()))
print('textfilecontent54 object paths', tfc_paths.most_common(12))
