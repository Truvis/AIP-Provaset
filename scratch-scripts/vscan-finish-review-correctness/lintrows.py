import json,subprocess,copy,sys,os
S=os.path.dirname(os.path.abspath(__file__))
base=json.load(open('/home/user/vscan/content/detections/CVE-2023-4911.json'))
def t(name,mod):
    d=copy.deepcopy(base); mod(d); p=f'{S}/CVE-2023-4911.json'; json.dump(d,open(p,'w'))
    r=subprocess.run(['/home/user/vscan/bin/vscan','lint',p],capture_output=True,text=True); print('##',name,'exit',r.returncode,(r.stdout+r.stderr).strip()[:400])
R=lambda d,i:[r for r in d['applicability']['rows'] if r['id']==i][0]
t('unchanged',lambda d:None)
t('rhel-8.6 fixed is not an rpm version',lambda d:R(d,'rhel-8.6').update(fixed='glibc-2.28-189.6.el8_6'))
t('debian-13 fixed not deb',lambda d:R(d,'debian-13').update(fixed='2.37_12'))
t('ubuntu release 24',lambda d:R(d,'ubuntu-24.04').update(release='24'))
t('introduced above fixed',lambda d:R(d,'debian-13').update(introduced='9.0-1'))
def shadow(d):
    rows=d['applicability']['rows']; a=R(d,'rhel-8.6'); rows.remove(a); rows.append(a)
t('rhel-8.6 row after rhel-8 (never reached)',shadow)
t('ecosystem apk for rhel',lambda d:R(d,'rhel-8.6').update(ecosystem='apk'))
