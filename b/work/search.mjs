import {contrast,deltaE} from './vp.mjs';
const g=x=>x<=.0031308?12.92*x:1.055*x**(1/2.4)-.055;
function hex(L,C,H){for(;;){const a=C*Math.cos(H*Math.PI/180),b=C*Math.sin(H*Math.PI/180);const l=(L+.3963377774*a+.2158037573*b)**3,m=(L-.1055613458*a-.0638541728*b)**3,s=(L-.0894841775*a-1.291485548*b)**3;
const c=[4.0767416621*l-3.3077115913*m+.2309699292*s,-1.2684380046*l+2.6097574011*m-.3413193965*s,-.0041960863*l-.7034186147*m+1.707614701*s];
if(c.every(x=>x>=-1e-4&&x<=1.0001)||C<=0)return'#'+c.map(x=>Math.round(Math.max(0,Math.min(1,g(Math.max(0,x))))*255).toString(16).padStart(2,'0')).join('');C-=.004;}}
const R=(a,b)=>a+Math.random()*(b-a);
function run(name,surf,ranges,minc,n=60000){let best=null;const keys=Object.keys(ranges);
 for(let i=0;i<n;i++){const p=keys.map(k=>{const r=ranges[k];return hex(R(...r[0]),R(...r[1]),R(...r[2]))});
  if(p.some((c,j)=>contrast(c,surf)<(minc[keys[j]]??3)))continue;
  let mc=99,mn=99,mt=99;for(let a=0;a<p.length;a++)for(let b=a+1;b<p.length;b++){mc=Math.min(mc,deltaE(p[a],p[b],'protan'),deltaE(p[a],p[b],'deutan'));mn=Math.min(mn,deltaE(p[a],p[b]));mt=Math.min(mt,deltaE(p[a],p[b],'tritan'));}
  const s=Math.min(mc/9,mn/17,1.15)+.15*Math.min(mt/8,1);if(!best||s>best.s)best={s,p,mc,mn,mt};}
 console.log(name,keys.map((k,i)=>k+' '+best.p[i]).join(', '),'cvd',best.mc.toFixed(1),'normal',best.mn.toFixed(1),'tritan',best.mt.toFixed(1),best.p.map(c=>contrast(c,surf).toFixed(1)).join('/'));}
run('verdict light','#fbfcfd',{exposed:[[.46,.56],[.17,.21],[24,31]],byver:[[.6,.72],[.09,.16],[18,42]],unk:[[.55,.75],[.12,.16],[75,95]],stop:[[.40,.6],[.1,.17],[245,262]],done:[[.38,.62],[.08,.13],[155,178]]},{byver:3,unk:3});
run('verdict dark','#131b20',{exposed:[[.62,.74],[.16,.22],[22,32]],byver:[[.44,.6],[.08,.15],[20,42]],unk:[[.76,.88],[.12,.17],[80,95]],stop:[[.55,.76],[.1,.15],[240,262]],done:[[.55,.82],[.08,.14],[155,178]]},{});
run('sev light','#fbfcfd',{critical:[[.32,.45],[.13,.2],[0,20]],high:[[.55,.66],[.16,.21],[32,48]],medium:[[.62,.76],[.13,.16],[78,95]],low:[[.42,.6],[.03,.06],[235,255]]},{medium:3});
run('sev dark','#131b20',{critical:[[.55,.7],[.18,.24],[0,16]],high:[[.68,.8],[.13,.19],[40,58]],medium:[[.82,.92],[.12,.16],[88,100]],low:[[.55,.72],[.03,.06],[235,255]]},{});
