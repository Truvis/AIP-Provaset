import random
random.seed(7)
def deb():
    parts=['1','0','10','01','9','2','a','b','rc','p','+','~','.','-','+b1','+deb12u1','~bpo12+1','ubuntu','1.2','00','~~','~rc1','+dfsg','z','Z']
    e=random.choice(['','','','0:','1:','2:','10:'])
    u=random.choice('0123')+''.join(random.choice(parts) for _ in range(random.randint(0,4)))
    r=random.choice(['','-1','-0','-1+b1','-2ubuntu1.10','-2ubuntu1.9','-1~bpo1','-3+deb12u2','-3+deb12u10'])
    v=e+u+r
    return v if not v.endswith('-') else v+'1'
def rpm():
    parts=['1','0','10','01','9','a','b','rc1','p1','.','_','+','~','^','^git1','~rc1','.1','el9','00','Z']
    e=random.choice(['','','0:','1:','2:'])
    u=random.choice('0123')+''.join(random.choice(parts) for _ in range(random.randint(0,4)))
    r=random.choice(['-1','-1.el9','-1.el9_4','-1.el9_4.1','-10.el9','-1.el9.rocky.0.1','-1^1','-1~1',''])
    return e+u+r
def apk():
    v='.'.join(random.choice(['0','1','2','9','10','01','20210101']) for _ in range(random.randint(1,4)))
    if random.random()<.3: v+=random.choice('abz')
    for _ in range(random.choice([0,0,1,1,2])): v+='_'+random.choice(['alpha','beta','pre','rc','cvs','svn','git','hg','p'])+random.choice(['','1','2','10','20210101'])
    v+=random.choice(['','-r0','-r1','-r10'])
    return v
def mut(v,g):
    return g() if random.random()<.5 else v[:random.randint(1,len(v))]+g()[1:]
import re
ok={'deb':re.compile(r'^(\d+:)?[0-9A-Za-z.+~-]*[0-9A-Za-z.+~]$'),'rpm':re.compile(r'^(\d+:)?[0-9A-Za-z._+~^]+(-[0-9A-Za-z._+~^]+)?$'),'apk':re.compile(r'^\d+(\.\d+)*[a-z]?(_(alpha|beta|pre|rc|cvs|svn|git|hg|p)\d*)*(-r\d+)?$')}
for n,g,c in(('deb',deb,3000),('rpm',rpm,4000),('apk',apk,2500)):
    with open(n+'.pairs','w') as f:
        k=0
        while k<c:
            a=g();b=mut(a,g)
            if ok[n].match(a) and ok[n].match(b) and ':' not in a.split(':',1)[-1] and ':' not in b.split(':',1)[-1]: f.write(a+' '+b+'\n');k+=1
