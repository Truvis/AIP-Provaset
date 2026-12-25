// node sheet.js out.png cols width a.png b.png ... : puts pictures beside each other
const {chromium}=require('/opt/node-tools/node_modules/playwright');const fs=require('fs');
(async()=>{const [,,out,cols,w,...f]=process.argv;const b=await chromium.launch();const p=await b.newPage({viewport:{width:+cols*(+w+10)+10,height:600}});
await p.setContent(`<body style="margin:10px;display:grid;grid-template-columns:repeat(${cols},${w}px);gap:10px;background:#888;align-items:start">`+f.map(x=>`<img style="width:100%" src="data:image/png;base64,${fs.readFileSync(x).toString('base64')}">`).join(''));await p.waitForTimeout(300);await p.screenshot({path:out,fullPage:true});await b.close()})();
