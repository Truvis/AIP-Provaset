import sys, os, re, collections
root = sys.argv[1]
tmap = {}
for dp, dn, fn in os.walk(os.path.join(root, 'tests')):
    for f in fn:
        m = re.match(r'oval_(.+)_tst_(\d+)\.xml$', f)
        if not m: continue
        parts = os.path.relpath(dp, os.path.join(root, 'tests')).split(os.sep)
        tmap['oval:' + m.group(1) + ':tst:' + m.group(2)] = parts[0] + ':' + parts[1]
vul = {}
year = {}
ext = {}
for dp, dn, fn in os.walk(os.path.join(root, 'definitions', 'vulnerability')):
    for f in fn:
        m = re.match(r'oval_(.+)_def_(\d+)\.xml$', f)
        if not m: continue
        did = 'oval:' + m.group(1) + ':def:' + m.group(2)
        s = open(os.path.join(dp, f), encoding='utf-8', errors='replace').read()
        vul[did] = set(re.findall(r'test_ref="([^"]+)"', s))
        ext[did] = set(re.findall(r'definition_ref="([^"]+)"', s))
        sm = re.search(r'<submitted[^>]*date="(\d{4})', s)
        year[did] = sm.group(1) if sm else '?'
print('vulnerability defs', len(vul))
BASE = {'ios:line_test','iosxe:line_test','ios:global_test','iosxe:global_test','ios:section_test','iosxe:section_test',
 'ios:acl_test','ios:snmpview_test','iosxe:snmpview_test','asa:line_test','pixos:line_test',
 'unix:process_test','unix:inetd_test','linux:inetlisteningservers_test','windows:metabase_test','windows:port_test','solaris:smf_test'}
def count(S, label):
    hits = [d for d in vul if any(tmap.get(x) in S for x in vul[d])]
    yc = collections.Counter(year[d] for d in hits)
    y1820 = sum(yc[y] for y in ('2018','2019','2020'))
    print(f'{label}: {len(hits)} ({100*len(hits)/len(vul):.2f}%); 2018-2020: {y1820}; before 2012: {sum(v for k,v in yc.items() if k < "2012")}; years {sorted(yc.items())}')
    return hits
h = count(BASE, 'BASE')
count(BASE | {'windows:wmi_test','windows:wmi57_test'}, 'BASE+wmi')
count(BASE | {'windows:wmi_test','windows:wmi57_test','windows:service_test'}, 'BASE+wmi+service')
count(BASE - {'unix:inetd_test','solaris:smf_test','pixos:line_test','asa:line_test'}, 'only the 7 listed types + small ios ones')
count({'ios:line_test','iosxe:line_test','unix:process_test','ios:global_test','iosxe:global_test','linux:inetlisteningservers_test','windows:metabase_test'}, 'exactly the 7 listed types')
NET = {'ios:line_test','iosxe:line_test','ios:global_test','iosxe:global_test','ios:section_test','iosxe:section_test','ios:acl_test','ios:snmpview_test','iosxe:snmpview_test','asa:line_test','pixos:line_test'}
count(NET, 'network device config tests only')
# join with version test?
VER = {'ios:version55_test','ios:version_test','iosxe:version_test','asa:version_test','pixos:version_test','linux:rpminfo_test','unix:uname_test','windows:file_test','windows:registry_test','unix:file_test','linux:dpkginfo_test','solaris:package_test','solaris:patch_test','solaris:patch54_test','hpux:swlist_test','aix:fileset_test'}
both = [d for d in h if any(tmap.get(x) in VER for x in vul[d]) or ext[d]]
print('BASE hits that also reference a version/package/file test or extend another definition:', len(both))
