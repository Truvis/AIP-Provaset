import pw from '/opt/node22/lib/node_modules/playwright/index.js'; import http from 'http'; import fs from 'fs'; import path from 'path';
const root='/tmp/claude-0/s/972188543131/scratchpad/console-design-2/b/site', T={'.html':'text/html; charset=utf-8','.css':'text/css','.js':'text/javascript','.woff2':'font/woff2','.png':'image/png'};
const CSP="default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self' data:; connect-src 'self'; font-src 'self'; form-action 'self'; frame-ancestors 'none'; base-uri 'none'";
const srv=http.createServer((q,s)=>{const p=path.join(root,decodeURIComponent(new URL(q.url,'http://x').pathname));if(!p.startsWith(root)||!fs.existsSync(p)||fs.statSync(p).isDirectory()){s.writeHead(404);return s.end();}s.writeHead(200,{'content-type':T[path.extname(p)]||'application/octet-stream','content-security-policy':CSP});fs.createReadStream(p).pipe(s);}).listen(0);
await new Promise(r=>srv.on('listening',r)); const base=`http://127.0.0.1:${srv.address().port}/`;
export async function shots(list,out,scale=1){const b=await pw.chromium.launch();fs.mkdirSync(out,{recursive:true});
 for(const [name,pg,pal,th,w,h,full,act] of list){const c=await b.newContext({viewport:{width:w,height:h},deviceScaleFactor:scale,colorScheme:th==='dark'?'dark':'light',reducedMotion:'reduce'});const p=await c.newPage();p.on('console',m=>{if(['error','warning'].includes(m.type()))console.log(name,m.text().slice(0,200))});p.on('requestfailed',r=>console.log(name,'failed',r.url()));
  await p.goto(`${base}${pg}.html?palette=${pal}&theme=${th}`);await p.evaluate(()=>document.fonts.ready);
  const o=await p.evaluate(()=>{const W=document.documentElement.clientWidth;const r=[];if(document.documentElement.scrollWidth>W)r.push('PAGE '+document.documentElement.scrollWidth);for(const e of document.querySelectorAll('main *')){const b=e.getBoundingClientRect();if(b.width&&b.right>W+1&&!e.closest('.seg,.kan,.stages,.pulse-w,.tabs,.runs,.drawer'))r.push(e.tagName+'.'+(e.className.baseVal??e.className)+' '+Math.round(b.right));if(r.length>4)break;}return r;});if(o.length)console.log(name,'overflow',o.join(' | '));
  if(act)await act(p);await p.screenshot({path:`${out}/${name}.png`,fullPage:!!full});await c.close();}
 await b.close();}
export const done=()=>srv.close();
if(process.argv[2]){const list=process.argv.slice(3).map(a=>{const [pg,pal='harbour',th='light',vp='1440x900',full='1']=a.split(':');const [w,h]=vp.split('x').map(Number);return [`${pg}-${pal}-${th}-${w}`,pg,pal,th,w,h,full==='1'];});await shots(list,process.argv[2]);done();}
