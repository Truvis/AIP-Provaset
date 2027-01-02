// Takes the pictures of the page from the demo of the console. Sample data only.
//   NODE_PATH=$(npm root -g) node shots.js OUT-DIR http://localhost:8293 [only,these,names]
// The demo is the one of the repository with demo/sample.patch (build.py says how to make it).
// A name ends with its width and its theme. build.py turns every PNG into a WebP.
const { chromium } = require('playwright'), fs = require('fs');
const [out, base, only = ''] = process.argv.slice(2);
const go = (p, sel) => Promise.all([p.waitForNavigation({ waitUntil: 'load' }), p.locator(sel).first().click()]);
const machine = p => go(p, 'table a[href^="/machines/"]');
const tab = name => async p => { await machine(p); await go(p, `a[href$="/${name}"]`); };
const running = async p => { await go(p, '.when-now'); await p.waitForTimeout(4200); await p.reload(); };
const kernel = p => go(p, 'a[href^="/vulnerabilities/"]');
const S = {
  'one-1440-light': { size: '1', next: '/vulnerabilities', f: kernel },
  // who decides
  'dashboard-1440-light': { as: 'l.costa', next: '/' },
  'dashboard-1440-dark': { as: 'l.costa', next: '/' },
  'summary-1440-light': { as: 'l.costa', next: '/reports', f: p => go(p, 'a:text-is("Management summary")') },
  // the engineer
  'list-1180-light': { next: '/vulnerabilities' },
  'machines-1180-light': { next: '/machines' },
  'add-1440-light': { next: '/machines/new' },
  'machine-1180-light': { size: '1', next: '/machines', f: machine },
  'software-1180-light': { size: '1', next: '/machines', f: tab('software') },
  'services-1180-light': { size: '1', next: '/machines', f: tab('services') },
  'history-1180-light': { size: '1', next: '/machines', f: tab('history') },
  'newscan-1440-light': { next: '/scans/new' },
  'scans-1180-light': { next: '/scans' },
  'scan-1180-light': { more: '&pace=3s', next: '/scans/new', f: running },
  'log-1440-light': { next: '/scans', f: async p => { await go(p, 'tr:has-text("22 December") a'); await go(p, 'tr:has-text("db-replica-01") a[href$="/log"]'); } },
  'stop-1440-light': { more: '&pace=1h', next: '/scans/new', f: async p => { await go(p, '.when-now'); await p.goto(new URL('/stop', p.url()).href); await p.fill('[name=reason]', 'The storage gives an alarm'); } },
  // the team that fixes
  'mine-1180-light': { as: 't.nakamura', next: '/vulnerabilities?who=me' },
  'work-1440-light': { next: '/reports', f: async p => { await p.click('.tcard:has(input[value="work"])'); await p.waitForTimeout(600); await p.selectOption('select[name=who]', { label: 'T. Nakamura' }); await p.waitForTimeout(1600); } },
  // who runs Provaset, who reads checks, who audits
  'discovery-1180-light': { as: 'm.okafor', next: '/settings/discovery' },
  'logins-1180-light': { as: 'm.okafor', next: '/settings/logins' },
  'hostkey-1440-light': { as: 'm.okafor', next: '/settings/logins/host-keys', f: p => go(p, 'tr:has-text("legacy-billing-02") a') },
  'content-1180-light': { size: '500', as: 'm.okafor', next: '/settings/content' },
  'users-1180-light': { as: 'm.okafor', next: '/settings/users' },
  'due-1180-light': { as: 'm.okafor', next: '/settings/due-dates' },
  'review-1440-light': { as: 'r.lindqvist', next: '/settings/content/review/CVE-2024-6387' },
  'audit-1180-light': { as: 'audit-2026', next: '/settings/audit' },
  // phone
  'one-390-light': { size: '1', full: false, next: '/vulnerabilities', f: async p => { await kernel(p); await p.locator('h2:has-text("Does it apply here?")').evaluate(h => scrollTo(0, h.getBoundingClientRect().top + scrollY - 76)); } },
  'list-390-light': { full: false, next: '/vulnerabilities' },
  'scan-390-light': { full: false, more: '&pace=3s', next: '/scans/new', f: running },
};
(async () => {
  fs.mkdirSync(out, { recursive: true });
  const b = await chromium.launch();
  for (const [name, x] of Object.entries(S)) {
    if (only && !only.split(',').some(o => name.startsWith(o))) continue;
    const [, w, theme] = name.match(/-(\d+)-(light|dark)$/), width = +w;
    const c = await b.newContext({ viewport: { width, height: width < 700 ? 844 : 900 }, deviceScaleFactor: 2, locale: 'en-GB', timezoneId: 'Europe/Berlin', isMobile: width < 700, hasTouch: width < 700, reducedMotion: 'reduce', colorScheme: theme });
    const p = await c.newPage(); p.on('pageerror', e => console.log(name, 'page error', e.message));
    try {
      await p.goto(`${base}/demo/open?size=${x.size || 41}&as=${x.as || 'j.hale'}&theme=${theme}${x.more || ''}&next=${encodeURIComponent(x.next)}`);
      if (x.f) await x.f(p);
      await p.waitForTimeout(250);
      await p.evaluate(() => { const s = document.querySelector('.side'); if (s && innerWidth > 1000) { s.style.height = 'auto'; s.style.minHeight = '100vh'; } });
      await p.screenshot({ path: `${out}/${name}.png`, fullPage: x.full !== false });
      const said = await p.evaluate(() => document.body.innerText + [...document.links].map(a => a.href).join(' '));
      console.log(name, p.url(), await p.evaluate(() => document.documentElement.scrollHeight), /truv|person has read this/i.test(said) ? 'LOOK: a name or a claim that the page must not show' : '');
    } catch (e) { console.log(name, 'FAILED', e.message.split('\n')[0]); process.exitCode = 1; }
    await c.close();
  }
  await b.close();
})();
