import os, re, sys, collections
root = sys.argv[1]
items = collections.Counter(); vt_nonver = 0; vt_reg = 0; ex = []
verlike = re.compile(r'version|path|install|location|root|dir|displayname|productname|currentbuild|csdversion|pathname|uninstall|releaseid|ubr|edition|sp$|build|inprocserver|shell|appid|^$|default', re.I)
re_cve = re.compile(r'script_cve_id\s*\(')
re_item = re.compile(r'registry_get_(?:sz|dword|binary)\s*\((.*?)\)\s*;', re.S)
vuldet = collections.Counter(); cfgword = 0; cfgword_ex = []
re_vd = re.compile(r'script_tag\s*\(\s*name\s*:\s*"vuldetect"\s*,\s*value\s*:\s*"(.*?)"\s*\)\s*;', re.S)
for dp, dn, fn in os.walk(root):
    for f in fn:
        if not f.endswith('.nasl'): continue
        s = open(os.path.join(dp, f), encoding='latin-1').read()
        if not re_cve.search(s): continue
        m = re_vd.search(s)
        if m:
            v = re.sub(r'\s+', ' ', m.group(1)).strip()
            vuldet[v] += 1
            if re.search(r'configur|setting|registry (?:key|value|config)|option is|is enabled|is disabled|workaround|mitigation', v, re.I):
                cfgword += 1
                if len(cfgword_ex) < 12: cfgword_ex.append((os.path.relpath(os.path.join(dp, f), root), v[:140]))
        calls = re_item.findall(s)
        if calls:
            vt_reg += 1; nonver = False
            for c in calls:
                mi = re.search(r'item\s*:\s*"([^"]*)"', c)
                it = mi.group(1) if mi else '(var)'
                items[it] += 1
                if mi and not verlike.search(it): nonver = True
            if nonver:
                vt_nonver += 1
                if len(ex) < 15: ex.append(os.path.relpath(os.path.join(dp, f), root))
print('CVE VTs with registry_get_* calls', vt_reg, 'with at least one literal item not version/path-like', vt_nonver)
print('top items', items.most_common(40))
print('examples', ex)
print('distinct vuldetect texts', len(vuldet)); 
for k, v in vuldet.most_common(8): print(f'  {v:6d} {k[:150]}')
print('CVE VTs whose vuldetect mentions configuration/setting/workaround/mitigation', cfgword)
for e in cfgword_ex: print('   ', e)
