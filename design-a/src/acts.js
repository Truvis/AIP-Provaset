const {chromium}=require('playwright');(async()=>{const b=await chromium.launch({env:{...process.env,LANG:'en_GB.UTF-8'}});const S='file:///tmp/claude-0/s/972188543131/scratchpad/simple/one/site/',O='/tmp/claude-0/s/972188543131/scratchpad/simple/peek/';
const go=async(w,h,o,n,u,f,full)=>{const c=await b.newContext({viewport:{width:w,height:h},locale:'en-GB',...o});const p=await c.newPage();p.on('pageerror',e=>console.log(n,e.message));await p.goto(S+u);await p.waitForTimeout(300);if(f)await f(p);await p.waitForTimeout(300);await p.screenshot({path:O+n+'.png',fullPage:!!full});await c.close()};
const ph={isMobile:true,hasTouch:true,deviceScaleFactor:1.5};
await go(1440,900,{},'a-accept','v-linux-kernel.html',async p=>{await p.selectOption('#st','Accept the risk');await p.click('.ask [type=submit]')});
await go(1440,900,{},'a-pick','scans.html#new',async p=>{await p.check('input[value=some]');await p.fill('.picker input[type=text]','web');await p.check('.pl input');});
await go(1440,900,{},'a-cve','vulnerabilities.html',async p=>{await p.fill('.search input','CVE-2026-74475')});
await go(1440,900,{},'a-filter','vulnerabilities.html',async p=>{await p.click('.pop>summary');await p.check('.panel input[value="1"]')});
await go(1440,900,{},'a-sel','machines.html',async p=>{await p.check('tr[data-name="log-01"] [data-pick]');await p.check('tr[data-name="web-01"] [data-pick]')});
await go(1280,800,{},'b-kern','v-linux-kernel.html',null,1);await go(1280,800,{},'b-rep','reports.html');await go(1280,800,{},'b-dash','index.html',null,1);await go(1280,800,{},'b-log','m-web-01.html');
for(const t of ['work','one','proof','data'])await go(1440,900,{},'r-'+t,'reports.html',async p=>{await p.check(`input[value=${t}]`,{force:true})},1);
await go(1440,900,{},'r-slides','reports.html',async p=>{await p.check('input[value=slides]',{force:true})},1);
await go(390,844,ph,'p-filter','vulnerabilities.html',async p=>{await p.tap('.pop>summary');await p.tap('.panel label.ck')});
await go(390,844,ph,'p-new','scans.html#new',async p=>{await p.check('input[value=some]')});
await b.close()})()
