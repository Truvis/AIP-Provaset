// several tall pictures side by side, cut into the first h pixels
import pw from '/opt/node22/lib/node_modules/playwright/index.js'; import fs from 'fs';
const [out,h,...f]=process.argv.slice(2);const b=await pw.chromium.launch();const p=await b.newPage({viewport:{width:Math.min(420*f.length,1700),height:+h}});
await p.setContent('<body style="margin:0;display:flex;gap:16px;background:#888">'+f.map(x=>`<img style="width:390px;object-fit:cover;object-position:top;height:${h}px" src="data:image/png;base64,${fs.readFileSync(x).toString('base64')}">`).join(''));await p.screenshot({path:out});await b.close();
