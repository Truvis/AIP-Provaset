import {contrast,deltaE} from './vp.mjs';
const p=['#ff6a5a','#bd6e63','#ecc42c','#86aca0'];for(const s of ['#04283a','#072885','#072c1d','#450f2b','#382116','#1a1c1e'])console.log(s,p.map(c=>contrast(c,s).toFixed(1)).join(' '));
for(let a=0;a<4;a++)for(let b=a+1;b<4;b++)console.log(p[a],p[b],['protan','deutan','tritan',undefined].map(k=>deltaE(p[a],p[b],k).toFixed(1)).join(' '));
