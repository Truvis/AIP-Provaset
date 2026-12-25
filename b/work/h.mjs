import pw from '/opt/node22/lib/node_modules/playwright/index.js';
const b=await pw.chromium.launch();const p=await b.newPage({viewport:{width:860,height:1180}});await p.goto('file:///tmp/claude-0/s/972188543131/scratchpad/console-design-2/b/site/report.html');await p.evaluate(()=>document.fonts.ready);console.log(await p.evaluate(()=>document.querySelector('.paper').getBoundingClientRect().height));
await p.pdf({path:'/tmp/claude-0/s/972188543131/scratchpad/console-design-2/b/work/report.pdf',preferCSSPageSize:true,printBackground:true});await b.close();
