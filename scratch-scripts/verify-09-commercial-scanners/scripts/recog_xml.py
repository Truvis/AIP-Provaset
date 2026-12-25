import sys, glob, os, re
import xml.etree.ElementTree as ET
tot=0; raw=0; per={}
for f in sorted(glob.glob(os.path.join(sys.argv[1],'*.xml'))):
    s=open(f,encoding='utf-8',errors='replace').read()
    raw += s.count('<fingerprint')
    try:
        root=ET.parse(f).getroot()
        n=len(root.findall('.//fingerprint'))
    except Exception as e:
        n=-1; print('parse fail', f, e)
    per[os.path.basename(f)]=n; tot+=max(n,0)
print('parsed <fingerprint> elements:', tot, '| raw substring "<fingerprint" count:', raw)
for k in ['snmp_sysdescr.xml','favicons.xml','html_title.xml','http_servers.xml','ssh_banners.xml']: print(' ',k,per[k])
