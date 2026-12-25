import sys, os, re, collections
root = sys.argv[1]
# Map test id -> "platform:type"
tmap = {}
for dp, dn, fn in os.walk(os.path.join(root, 'tests')):
    for f in fn:
        if not f.endswith('.xml'): continue
        m = re.match(r'oval_(.+)_tst_(\d+)\.xml$', f)
        if not m: continue
        tid = 'oval:' + m.group(1) + ':tst:' + m.group(2)
        parts = os.path.relpath(dp, os.path.join(root, 'tests')).split(os.sep)
        tmap[tid] = parts[0] + ':' + parts[1]
print('tests indexed', len(tmap))
# definitions: collect test_refs and extend_definition refs
defs = {}
cls = {}
year = {}
for c in ('vulnerability','patch','inventory','compliance','miscellaneous'):
    for dp, dn, fn in os.walk(os.path.join(root, 'definitions', c)):
        for f in fn:
            if not f.endswith('.xml'): continue
            s = open(os.path.join(dp, f), encoding='utf-8', errors='replace').read()
            m = re.search(r'<definition[^>]*\bid="([^"]+)"', s)
            if not m: continue
            did = m.group(1)
            cls[did] = c
            defs[did] = (set(re.findall(r'test_ref="([^"]+)"', s)), set(re.findall(r'definition_ref="([^"]+)"', s)))
            sm = re.search(r'<submitted[^>]*date="(\d{4})', s)
            year[did] = sm.group(1) if sm else '?'
print('definitions', collections.Counter(cls.values()))
CONFIG = {
 'ios:line_test','iosxe:line_test','ios:global_test','iosxe:global_test','ios:section_test','iosxe:section_test',
 'ios:acl_test','ios:snmpview_test','iosxe:snmpview_test','asa:line_test','pixos:line_test',
 'unix:process_test','unix:inetd_test','linux:inetlisteningservers_test','windows:metabase_test','windows:port_test',
 'windows:service_test','windows:wmi_test','windows:wmi57_test','windows:cmdlet_test','solaris:smf_test',
 'independent:textfilecontent54_test','independent:textfilecontent_test','independent:xmlfilecontent_test',
 'macos:plist_test','macos:plist510_test',
}
STRICT = {'ios:line_test','iosxe:line_test','ios:global_test','iosxe:global_test','ios:section_test','iosxe:section_test',
 'ios:acl_test','ios:snmpview_test','iosxe:snmpview_test','asa:line_test','pixos:line_test',
 'unix:process_test','unix:inetd_test','linux:inetlisteningservers_test','windows:metabase_test','windows:port_test','solaris:smf_test'}
def direct_types(did):
    return collections.Counter(tmap.get(t, 'UNKNOWN') for t in defs[did][0])
vul = [d for d in defs if cls[d] == 'vulnerability']
alltypes = collections.Counter()
for d in vul:
    for t in set(tmap.get(x, 'UNKNOWN') for x in defs[d][0]):
        alltypes[t] += 1
print('vulnerability definitions by direct test type (defs referencing at least one):')
for t, n in alltypes.most_common(): print('  ', n, t)
for label, S in (('STRICT (ios/iosxe/asa/pixos config lines, process, inetd, listeners, metabase, port, smf)', STRICT),):
    hits = [d for d in vul if any(tmap.get(x) in S for x in defs[d][0])]
    print(label, len(hits), f'{100*len(hits)/len(vul):.2f}%')
    yc = collections.Counter(year[d] for d in hits)
    print('  by submitted year', sorted(yc.items()))
    # of these, how many also have a version-ish test
    per = collections.Counter()
    for d in hits:
        for t in set(tmap.get(x) for x in defs[d][0]) & S:
            per[t] += 1
    print('  per type', per.most_common())
print('vuln def submitted year overall', sorted(collections.Counter(year[d] for d in vul).items()))
