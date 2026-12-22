// The CAPTCHA tab stops at an outside provider's empty key field (2026-12-22).
// A provider works with both of its keys only, and the server refuses to save
// it with one; the browser asks for the missing one first, so that the key
// already typed stays in its field.  The keys of the providers not chosen are
// not asked for, and neither is a secret key that is stored.
//
// Saves nothing: the one save it lets through is the built-in CAPTCHA, which
// is what the instance runs.
//
// Driven by run.sh. Env: UI_E2E_BASE, UI_E2E_USER, UI_E2E_PASS, CHROME_BIN.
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

  await page.goto(BASE + '/admin/login', { waitUntil: 'networkidle2' });
  await page.type('input[name="username"]', USER);
  await page.type('input[name="password"]', PASS);
  await Promise.all([
    page.waitForNavigation({ waitUntil: 'networkidle2' }),
    page.click('button[type="submit"]'),
  ]);
  const tab = BASE + '/admin/settings/captcha/';
  await page.goto(tab, { waitUntil: 'networkidle2' });

  const form = 'form[action$="section=captcha"]';
  const asked = () => page.$$eval(form + ' input:required', els => els.map(e => e.name));
  ok((await asked()).length === 0, 'the built-in CAPTCHA asks for keys: ' + await asked());

  await page.click(form + ' input[name="provider"][value="turnstile"]');
  ok(String(await asked()) === 'turnstile_site_key,turnstile_secret_key', 'Turnstile asks for: ' + await asked());
  await page.type(form + ' input[name="turnstile_site_key"]', '0x4AAA-typed');

  // The save goes nowhere: the empty field has the focus, what was typed is there.
  let posts = 0;
  page.on('request', r => { if (r.method() === 'POST' && /\/admin\/settings\/save/.test(r.url())) posts++; });
  await page.click(form + ' button[type="submit"]');
  await new Promise(r => setTimeout(r, 500));
  const at = await page.evaluate(f => ({
    focus: document.activeElement.name, typed: document.querySelector(f + ' input[name="turnstile_site_key"]').value,
  }), form);
  ok(posts === 0 && at.focus === 'turnstile_secret_key' && at.typed === '0x4AAA-typed',
    `a save without the secret key: ${posts} posted, focus on ${at.focus}, site key field "${at.typed}"`);

  await page.click(form + ' input[name="provider"][value="hcaptcha"]');
  ok(String(await asked()) === 'hcaptcha_site_key,hcaptcha_secret_key', 'hCaptcha asks for: ' + await asked());
  await page.click(form + ' input[name="provider"][value="builtin"]');
  ok((await asked()).length === 0, 'back on the built-in CAPTCHA, keys are asked for: ' + await asked());
  await page.$eval(form + ' input[name="turnstile_site_key"]', el => { el.value = ''; });
  await Promise.all([
    page.waitForNavigation({ waitUntil: 'networkidle2' }),
    page.click(form + ' button[type="submit"]'),
  ]);
  ok(posts === 1 && /saved=1/.test(page.url()), `the built-in CAPTCHA saves: ${posts} posted, at ${page.url()}`);

  ok(errors.length === 0, 'page errors: ' + errors.join(' | '));
  await browser.close();
  if (fails.length) {
    console.error('FAIL captcha-keys-required:\n  ' + fails.join('\n  '));
    process.exit(1);
  }
  console.log('ok captcha-keys-required');
})().catch(e => { console.error('ERROR captcha-keys-required: ' + (e.stack || e)); process.exit(1); });
