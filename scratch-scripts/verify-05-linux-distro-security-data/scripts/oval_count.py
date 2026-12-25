import bz2,sys,collections,re
import xml.etree.ElementTree as ET
f=bz2.open(sys.argv[1],'rb')
cls=collections.Counter(); res=collections.Counter(); res_by_def=collections.Counter()
mod=0; mod_distinct=set(); kpatch=0; kern_run=0; kern_boot=0
crit_comments=collections.Counter()
ndef=0; total=0
ns_def='{http://oval.mitre.org/XMLSchema/oval-definitions-5}'
samples={}
for ev,el in ET.iterparse(f,events=('end',)):
    tag=el.tag
    if tag==ns_def+'definition':
        ndef+=1
        c=el.get('class'); cls[c]+=1
        states=set()
        for sub in el.iter():
            t=sub.tag.split('}')[-1]
            if t=='resolution':
                res[sub.get('state')]+=1; states.add(sub.get('state'))
            elif t=='criterion':
                cm=sub.get('comment') or ''
                if re.match(r'Module .* is enabled',cm):
                    mod+=1; mod_distinct.add(cm)
                if 'kpatch-patch not installed' in cm: 
                    kpatch+=1; samples.setdefault('kpatch',cm)
                if re.match(r'kernel version .* is currently running',cm):
                    kern_run+=1; samples.setdefault('run',cm)
                if re.match(r'kernel version .* is set to boot up on next boot',cm):
                    kern_boot+=1; samples.setdefault('boot',cm)
        for s in states: res_by_def[s]+=1
        if not states: res_by_def[(c,'none')]+=1
        el.clear()
    elif tag==ns_def+'definitions':
        el.clear()
    elif tag.endswith('}tests') or tag.endswith('}objects') or tag.endswith('}states'):
        print(tag.split('}')[-1], len(el)); el.clear()
print('definitions',ndef,cls)
print('resolution elements',res)
print('definitions by state',res_by_def)
print('module criteria',mod,'distinct',len(mod_distinct), list(mod_distinct)[:5])
print('kpatch criteria',kpatch,'kernel running',kern_run,'kernel boot',kern_boot)
print(samples)
