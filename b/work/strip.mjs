import pw from '/opt/node22/lib/node_modules/playwright/index.js'; import fs from 'fs';
const [out,w,h,...f]=process.argv.slice(2);const b=await pw.chromium.launch();const p=await b.newPage({viewport:{width:(+w+16)*f.length,height:+h}});
await p.setContent('<body style="margin:0;display:flex;gap:16px;background:#888">'+f.map(x=>`<img style="width:${w}px;object-fit:cover;object-position:top;height:${h}px" src="data:image/png;base64,${fs.readFileSync(x).toString('base64')}">`).join(''));await p.screenshot({path:out});await b.close();
