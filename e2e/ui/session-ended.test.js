// A session that ends while a page is open.  The parts a page loads by itself
// -- the notices, the figures of the overview -- got the login form in their
// place, its styles over the whole page; a form's button led to the login form
// without a word, and from there to an address that opens no page (405).
//
// Also the profile's time zone: back to "the browser's", the page was loaded
// once more at every visit.
//
// Env: UI_E2E_BASE, UI_E2E_USER, UI_E2E_PASS, CHROME_BIN.
const puppeteer = require('puppeteer-core');

const BASE = process.env.UI_E2E_BASE || 'http://127.0.0.1:9815/unmask';
const USER = process.env.UI_E2E_USER || 'ui-e2e';
const PASS = process.env.UI_E2E_PASS || '';
const CHROME = process.env.CHROME_BIN || '/usr/bin/chromium-browser';

const fails = [];
const ok = (c, m) => { if (!c) fails.push(m); };

(async () => {
  const browser = await puppeteer.launch({
    executablePath: CHROME, headless: 'new',
    args: ['--no-sandbox', '--disable-gpu'], defaultViewport: { width: 1360, height: 900 },
  });
  const page = await browser.newPage();
  const errors = [];
  page.on('pageerror', e => errors.push(String(e)));

  const signIn = async () => {
    await page.type('input[name="username"]', USER);
    await page.type('input[name="password"]', PASS);
    await Promise.all([page.waitForNavigation({ waitUntil: 'networkidle2' }), page.click('button[type="submit"]')]);
  };
  const end = async () => {
    const c = (await page.cookies(BASE + '/admin/')).filter(c => /session/.test(c.name));
    ok(c.length === 1, 'one session cookie to take away: ' + c.map(x => x.name));
    await page.deleteCookie(...c);
  };
  const loginHere = () => page.evaluate(() => !!document.querySelector('input[name="password"]'));

  await page.goto(BASE + '/admin/login', { waitUntil: 'networkidle2' });
  await signIn();

  // 1) The overview's figures and the notices: said to have failed, and the
  //    page is still the page.
  await page.goto(BASE + '/admin/', { waitUntil: 'networkidle2' });
  const figures = await page.evaluate(() => document.getElementById('day-section').textContent.length);
  await end();
  await page.evaluate(() => unmaskRefreshDay());
  const day = await page.evaluate(() => ({ err: !document.getElementById('day-err').hidden, length: document.getElementById('day-section').textContent.length }));
  ok(day.err && day.length === figures && !(await loginHere()), 'the figures, asked for without a session: ' + JSON.stringify([figures, day]));
  await page.click('#nbell-btn');
  await page.waitForFunction(() => { const l = document.getElementById('nbell-list'); return l.textContent === document.getElementById('nbell').getAttribute('data-l-failed'); }, { timeout: 5000 }).catch(() => {});
  const bell = await page.evaluate(() => [document.getElementById('nbell-list').textContent, document.getElementById('nbell').getAttribute('data-l-failed')]);
  ok(bell[0] === bell[1] && !(await loginHere()), 'the notices, opened without a session: ' + JSON.stringify(bell).slice(0, 300));

  // 2) A form: the login form says that nothing was done, and leads back to
  //    the page the form was on.
  await page.goto(BASE + '/admin/', { waitUntil: 'networkidle2' });
  await signIn();
  await page.goto(BASE + '/admin/auto-ban/', { waitUntil: 'networkidle2' });
  await end();
  await Promise.all([
    page.waitForNavigation({ waitUntil: 'networkidle2' }),
    page.evaluate(() => { const b = document.querySelectorAll('.ab-form button[type="submit"]'); b[0].click(); }),
  ]);
  const said = await page.evaluate(() => (document.querySelector('.err') || {}).textContent || '');
  ok(await loginHere() && said.trim().length > 30, 'a form sent without a session: ' + JSON.stringify([page.url(), said]));
  await signIn();
  ok(new URL(page.url()).pathname.endsWith('/admin/auto-ban/') && await page.$('.ab-form'), 'signed in again, and on ' + page.url());

  // 3) A save of the settings: refused in the page, with what was typed kept.
  await page.goto(BASE + '/admin/settings/challenge/', { waitUntil: 'networkidle2' });
  const field = 'input[name="debug_rate_limit_per_5min"]';
  await page.$eval(field, e => { e.value = String(+e.value + 1); });
  const typed = await page.$eval(field, e => e.value);
  await end();
  await page.$eval(field, e => { const b = e.form.querySelectorAll('button[type="submit"]:not([formaction])'); b[b.length - 1].click(); });
  await page.waitForSelector('dialog[open]', { timeout: 10000 });
  const refusal = await page.$eval('dialog[open]', d => d.textContent.replace(/\s+/g, ' ').trim());
  ok(!/HTTP|unauthorized/.test(refusal) && refusal.length > 40 && typed === await page.$eval(field, e => e.value), 'a save without a session: ' + refusal);

  // 4) The time zone, picked and given back to the browser.
  await page.goto(BASE + '/admin/login', { waitUntil: 'networkidle2' });
  await signIn();
  await page.goto(BASE + '/admin/profile/', { waitUntil: 'networkidle2' });
  let loads = 0;
  page.on('load', () => loads++);
  const pick = async v => {
    await Promise.all([page.waitForNavigation({ waitUntil: 'networkidle2' }), page.select('#picker-tz', v)]);
    await new Promise(r => setTimeout(r, 500));
  };
  const zone = () => page.evaluate(() => decodeURIComponent((document.cookie.match(/unmask_tz=([^;]*)/) || [])[1] || ''));
  await pick('UTC');
  ok(await zone() === 'UTC', 'UTC picked, and the cookie says ' + await zone());
  loads = 0;
  await pick('');
  const own = await page.evaluate(() => Intl.DateTimeFormat().resolvedOptions().timeZone);
  ok(loads === 1 && await zone() === own, `back to the browser's zone: loaded ${loads} times, cookie ${await zone()}, the browser's ${own}`);
  loads = 0;
  await page.goto(BASE + '/admin/profile/', { waitUntil: 'networkidle2' });
  await new Promise(r => setTimeout(r, 500));
  ok(loads === 1 && await page.$eval('#picker-tz', e => e.value) === '', `the profile, opened again: loaded ${loads} times`);

  ok(!errors.length, 'script errors: ' + errors.join(' | '));
  await browser.close();
  if (fails.length) {
    console.error('FAIL\n- ' + fails.join('\n- '));
    process.exit(1);
  }
  console.log('session-ended: OK');
})().catch(e => { console.error('session-ended: FAIL (exception)', e, '\n  - ' + fails.join('\n  - ')); process.exit(1); });
