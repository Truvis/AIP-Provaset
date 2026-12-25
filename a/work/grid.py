import sys,json; sys.path.insert(0,'../source'); from themes import ok,con,lab
import math,itertools
def lin(x): 
    c=[int(x[i:i+2],16)/255 for i in(1,3,5)]; return [v/12.92 if v<=.04045 else((v+.055)/1.055)**2.4 for v in c]
P=[[.152286,1.052583,-.204868],[.114503,.786281,.099216],[-.003882,-.048116,1.051998]]
D=[[.367322,.860646,-.227968],[.280085,.672501,.047413],[-.01182,.04294,.968881]]
def olab(c):
    r,g,b=[max(0,min(1,v)) for v in c]; l,m,s=[v**(1/3) for v in(.4122214708*r+.5363325363*g+.0514459929*b,.2119034982*r+.6806995451*g+.1073969566*b,.0883024619*r+.2817188376*g+.6299787005*b)]
    return(.2104542553*l+.793617785*m-.0040720468*s,1.9779984951*l-2.428592205*m+.4505937099*s,.0259040371*l+.7827717662*m-.808675766*s)
def views(x): c=lin(x); return [olab(c)]+[olab([sum(a*b for a,b in zip(r,c)) for r in M]) for M in(P,D)]
def score(cs):
    v=[views(c) for c in cs]; n=c_=99
    for a,b in itertools.combinations(v,2):
        n=min(n,100*math.dist(a[0],b[0])); c_=min(c_,*(100*math.dist(a[k],b[k]) for k in(1,2)))
    return n,c_
for mode in (0,1):
    best=[]
    X=[(L,.2,h) for L in((.46,.48,.50,.52) if mode==0 else(.64,.66,.68,.70)) for h in(25,28,32)]
    U=[(L,.14,h) for L in((.60,.615,.625) if mode==0 else(.80,.83,.86)) for h in(70,78,86)]
    S=[(L,C,h) for L in((.46,.50,.54) if mode==0 else(.70,.74,.78)) for C in(.10,.12,.14) for h in(240,248,255)]
    G=[(L,C,h) for L in((.50,.54,.58) if mode==0 else(.72,.76,.80)) for C in(.12,.14) for h in(150,158,165)]
    V={}
    for c in X+U+S+G: x=ok(*c); V[c]=(x,views(x),con(x,'#eceff0' if mode==0 else '#1c2c33'))
    def d(a,b):
        a,b=V[a][1],V[b][1]; return 100*math.dist(a[0],b[0]),min(100*math.dist(a[k],b[k]) for k in(1,2))
    ok_=lambda c:V[c][2]>=3.05
    for x in filter(ok_,X):
        for u in filter(ok_,U):
            q=d(x,u)
            for g in filter(ok_,G):
                w=d(x,g);z=d(u,g); m=min(q[1],w[1],z[1])
                if m<7: continue
                for s in filter(ok_,S):
                    k=[d(s,o) for o in(x,u,g)]; best.append((min(m,*(a[1] for a in k)),min(q[0],w[0],z[0],*(a[0] for a in k)),x,u,s,g))
    best.sort(key=lambda b:-(min(b[0],10)+min(b[1],17)*.5)); 
    for b in best[:6]: print(mode,[round(v,1) for v in b[:2]],b[2:],[V[c][0] for c in b[2:]])
