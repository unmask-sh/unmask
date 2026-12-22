// BAN > the list: the dialog a manual ban is added and edited in.
//
// An edit has to open with the ban as it is.  The dialog saves every field it
// shows, so one that opens empty is written back empty: a ban set to deny
// would fall to the default action, a reason would be gone.  The time is the
// one field that is not put back, and the page has to say what empty means.
//
// run.sh seeds the ban (203.0.113.78, manual, "scraper").  Nothing is saved:
// the form is read off the wire.
//
// Env: UI_E2E_BASE, UI_E2E_USER, UI_E2E_PASS, CHROME_BIN, UI_E2E_SHOT_DIR.
const puppeteer = require('puppeteer-core');

const BASE = process.env.UI_E2E_BASE || 'http://127.0.0.1:9815/unmask';
const USER = process.env.UI_E2E_USER || 'ui-e2e';
const PASS = process.env.UI_E2E_PASS || '';
const CHROME = process.env.CHROME_BIN || '/usr/bin/chromium-browser';
const SHOTS = process.env.UI_E2E_SHOT_DIR || '';

const fails = [];
const ok = (cond, msg) => { if (!cond) fails.push(msg); };

(async () => {
  const browser = await puppeteer.launch({
    executablePath: CHROME,
    headless: 'new',
    args: ['--no-sandbox', '--disable-gpu'],
    defaultViewport: { width: 1366, height: 900 },
  });
  const page = await browser.newPage();

  await page.goto(BASE + '/admin/login', { waitUntil: 'networkidle2' });
  await page.type('input[name="username"]', USER);
  await page.type('input[name="password"]', PASS);
  await Promise.all([
    page.waitForNavigation({ waitUntil: 'networkidle2' }),
    page.click('button[type="submit"], input[type="submit"]'),
  ]);

  const posted = [];
  await page.setRequestInterception(true);
  page.on('request', req => {
    if (req.method() === 'POST' && /\/admin\/bans\/save$/.test(req.url())) {
      posted.push(new URLSearchParams(req.postData() || ''));
      req.respond({ status: 204 });
    } else req.continue();
  });
  async function save() {
    const before = posted.length;
    await page.click('.ban-edit-dialog button[type="submit"]');
    for (let i = 0; i < 30 && posted.length === before; i++) await new Promise(r => setTimeout(r, 100));
    return posted[before] || new URLSearchParams();
  }
  const shown = id => page.evaluate(id => {
    const e = document.getElementById(id);
    return !!(e && e.getClientRects().length);
  }, id);

  const resp = await page.goto(BASE + '/admin/bans/', { waitUntil: 'networkidle2' });
  ok(resp.status() === 200, `/admin/bans/ status ${resp.status()}`);

  // --- edit: the ban as it is -----------------------------------------------
  const seeded = await page.evaluate(() => {
    const b = Array.from(document.querySelectorAll('.js-ban-edit')).find(b => b.dataset.ip === '203.0.113.78');
    if (b) b.click();
    return !!b;
  });
  ok(seeded, 'the seeded manual ban has no edit button -- run.sh seeding changed');
  if (seeded) {
    const f = await page.evaluate(() => {
      const v = id => document.getElementById(id).value;
      return { open: document.querySelector('.ban-edit-dialog').open, ip: v('ban-edit-ip'), ja4: v('ban-edit-ja4'),
               scope: v('ban-edit-scope'), reason: v('ban-edit-reason'), dur: v('ban-edit-duration') };
    });
    ok(f.open && f.ip === '203.0.113.78' && f.ja4 === 't13d_uiban2' && f.scope === 'ip_ja4' && f.reason === 'scraper',
       `the dialog does not open with the ban: ${JSON.stringify(f)}`);
    ok(f.dur === '' && await shown('ban-edit-duration-hint'), `the time does not open empty with a word on what that means: "${f.dur}"`);
    if (SHOTS) await page.screenshot({ path: SHOTS + '/bans-edit.png' });
    const form = await save();
    ok(form.get('op') === 'edit' && form.get('ja4') === 't13d_uiban2' && form.get('reason') === 'scraper' && form.get('duration_sec') === '',
       `saving the ban unchanged posts ${form}`);
  }

  await browser.close();
  if (fails.length) {
    console.error('FAIL bans-edit:');
    fails.forEach(f => console.error('  - ' + f));
    process.exit(1);
  }
  console.log('ok bans-edit: an edit opens with the ban as it is, the time empty and explained');
})().catch(e => { console.error(e); process.exit(1); });
