import os, re, sys, collections
root = sys.argv[1]
C = collections.Counter
fam = C(); qod = C(); cre_y = C(); cre_m = C(); cat = C(); sol = C(); spdx = C(); spdx_nasl = C(); spdx_inc = C()
n = 0; ninc = 0; with_cve = 0; cves = set(); dep = 0; dep_cve = 0
vt_cve26 = 0; cve26 = set()
cve_reg_dword = 0; cve_ssh_cmd = 0; cve_reg_any = 0; cve_ssh_any = 0; all_reg_dword = 0; all_ssh_cmd = 0
cve_reg_dword_nondep = 0; cve_ssh_cmd_nondep = 0
cve_cfg_other = C()
qod_cve = C(); qod_nondep = C(); fam26 = C(); dep_fam = C()
re_fam = re.compile(r'script_family\s*\(\s*"([^"]+)"')
re_qod = re.compile(r'script_tag\s*\(\s*name\s*:\s*"qod_type"\s*,\s*value\s*:\s*"([^"]+)"')
re_qodn = re.compile(r'script_tag\s*\(\s*name\s*:\s*"qod"\s*,\s*value\s*:\s*"([^"]+)"')
re_cre = re.compile(r'script_tag\s*\(\s*name\s*:\s*"creation_date"\s*,\s*value\s*:\s*"(\d{4})-(\d{2})')
re_cat = re.compile(r'script_category\s*\(\s*(\w+)')
re_cveblock = re.compile(r'script_cve_id\s*\((.*?)\)\s*;', re.S)
re_sol = re.compile(r'script_tag\s*\(\s*name\s*:\s*"solution_type"\s*,\s*value\s*:\s*"([^"]+)"')
re_spdx = re.compile(r'SPDX-License-Identifier:\s*(.+?)\s*$', re.M)
re_dep = re.compile(r'script_tag\s*\(\s*name\s*:\s*"deprecated"\s*,\s*value\s*:\s*TRUE\s*\)')
others = ['registry_get_sz(', 'registry_key_exists(', 'registry_get_binary(', 'registry_enum_', 'ssh_cmd_exec', 'get_kb_item("ssh/', 'policy_', 'wmi_', 'smb_read_file', 'win_cmd_exec', 'powershell_cmd', 'ssh_find_file', 'http_get(', 'http_post']
for dp, dn, fn in os.walk(root):
    for f in fn:
        p = os.path.join(dp, f)
        if f.endswith('.inc'):
            ninc += 1
            s = open(p, encoding='latin-1').read()
            m = re_spdx.search(s); k = m.group(1) if m else '(none)'; spdx[k] += 1; spdx_inc[k] += 1
            continue
        if not f.endswith('.nasl'): continue
        n += 1
        s = open(p, encoding='latin-1').read()
        m = re_spdx.search(s); k = m.group(1) if m else '(none)'; spdx[k] += 1; spdx_nasl[k] += 1
        m = re_fam.search(s); fm = m.group(1) if m else '(none)'; fam[fm] += 1
        m = re_qod.search(s)
        if m: q = m.group(1)
        else:
            m2 = re_qodn.search(s); q = ('num:' + m2.group(1)) if m2 else '(none)'
        qod[q] += 1
        m = re_cre.search(s)
        if m:
            cre_y[m.group(1)] += 1; cre_m[m.group(1) + '-' + m.group(2)] += 1
            if m.group(1) == '2026': fam26[fm] += 1
        else: cre_y['(none)'] += 1
        m = re_cat.search(s); cat[m.group(1) if m else '(none)'] += 1
        m = re_sol.search(s); sol[m.group(1) if m else '(none)'] += 1
        isdep = bool(re_dep.search(s))
        if isdep: dep += 1; dep_fam[fm] += 1
        else: qod_nondep[q] += 1
        ids = set()
        for b in re_cveblock.findall(s):
            ids |= set(re.findall(r'CVE-\d{4}-\d{4,}', b))
        if ids:
            with_cve += 1; cves |= ids; qod_cve[q] += 1
            if isdep: dep_cve += 1
            i26 = {i for i in ids if i.startswith('CVE-2026-')}
            if i26: vt_cve26 += 1; cve26 |= i26
            # strip comments crudely for call detection
            if 'registry_get_dword(' in s:
                cve_reg_dword += 1
                if not isdep: cve_reg_dword_nondep += 1
            if re.search(r'\bssh_cmd\s*\(', s):
                cve_ssh_cmd += 1
                if not isdep: cve_ssh_cmd_nondep += 1
            if 'registry_get_dword(' in s or 'registry_get_sz(' in s or 'registry_key_exists(' in s: cve_reg_any += 1
            if 'ssh_cmd' in s: cve_ssh_any += 1
            for o in others:
                if o in s: cve_cfg_other[o] += 1
        if 'registry_get_dword(' in s: all_reg_dword += 1
        if re.search(r'\bssh_cmd\s*\(', s): all_ssh_cmd += 1
print('nasl', n, 'inc', ninc, 'families', len(fam))
print('with script_cve_id', with_cve, 'unique CVEs', len(cves), 'deprecated', dep, 'deprecated CVE VTs', dep_cve)
print('top families', fam.most_common(12))
for k in ['CISCO', 'Huawei', 'JunOS Local Security Checks', 'F5 Local Security Checks', 'Palo Alto PAN-OS Local Security Checks', 'FortiOS Local Security Checks']: print('  fam', k, fam.get(k))
print('  fam-like', [(k, v) for k, v in fam.items() if re.search(r'cisco|huawei|junos|f5|palo|forti', k, re.I)])
print('qod', qod.most_common(20))
act = sum(qod[k] for k in ['exploit', 'remote_vul', 'remote_app', 'remote_active']); unrel = sum(v for k, v in qod.items() if k.endswith('_unreliable'))
print('active proofs', act, round(100 * act / n, 2), 'unreliable', unrel, round(100 * unrel / n, 2))
below70 = sum(qod[k] for k in ['remote_probe', 'package_unreliable', 'remote_banner_unreliable', 'executable_version_unreliable', 'general_note'])
print('below 70 by type', below70, round(100 * below70 / n, 2))
print('qod among CVE VTs', qod_cve.most_common(12))
print('qod among non-deprecated', qod_nondep.most_common(12), 'n nondep', n - dep)
print('category', cat.most_common())
print('solution_type', sol.most_common())
print('creation by year', sorted(cre_y.items())[-8:])
print('creation 2026 by month', sorted((k, v) for k, v in cre_m.items() if k.startswith('2026')))
print('families created 2026', fam26.most_common(10))
print('VTs referencing CVE-2026', vt_cve26, 'unique CVE-2026', len(cve26))
print('SPDX all', spdx.most_common(8)); print('SPDX nasl', spdx_nasl.most_common(8)); print('SPDX inc', spdx_inc.most_common(8))
print('CVE VTs: registry_get_dword', cve_reg_dword, '(nondep', cve_reg_dword_nondep, ') ssh_cmd(', cve_ssh_cmd, '(nondep', cve_ssh_cmd_nondep, ') any registry func', cve_reg_any, 'any ssh_cmd*', cve_ssh_any)
print('all VTs: registry_get_dword', all_reg_dword, 'ssh_cmd(', all_ssh_cmd)
print('CVE VTs other signals', cve_cfg_other.most_common())
print('deprecated by family', dep_fam.most_common(8))
