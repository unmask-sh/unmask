// The challenge page's posts are the only ones its endpoints take: a body
// named application/json.  The daemon refuses any other type at
// /unmask/api/verify, /api/debug and /api/bvj -- the kind of POST another
// site's page can have a visitor's browser send without a preflight -- so a
// post of the page's own that went out without the type would be refused
// too, silently: no beacon, or no roaming credential after the PoW.
//
// This drives the proof-of-work page to its pass and reads the type on every
// post it made (the beacons, the /bvj issue), then checks from the CAPTCHA
// page that a text/plain post is the one refused.
//
// Driven by run.sh. Env: UI_E2E_BASE, CHROME_BIN.
const puppeteer = require('puppeteer-core');

const BASE = process.env.UI_E2E_BASE || 'http://127.0.0.1:9815/unmask';
const CHROME = process.env.CHROME_BIN || '/usr/bin/chromium-browser';

const fails = [];
const ok = (c, m) => { if (!c) fails.push(m); };
const sleep = (ms) => new Promise(r => setTimeout(r, ms));

(async () => {
  const browser = await puppeteer.launch({
    executablePath: CHROME, headless: 'new',
    args: ['--no-sandbox', '--disable-gpu'], defaultViewport: { width: 1280, height: 900 },
  });

  // The PoW page: solve, write _bv, ask /bvj for the roaming credential.
  const page = await browser.newPage();
  const posts = [];
  page.on('request', q => {
    const u = q.url();
    if (q.method() === 'POST' && /\/api\/(debug|bvj|verify)/.test(u)) {
      posts.push({ path: new URL(u).pathname, type: q.headers()['content-type'] || '' });
    }
  });
  const answers = [];
  page.on('response', r => {
    const u = r.url();
    if (r.request().method() === 'POST' && /\/api\/(debug|bvj|verify)/.test(u)) answers.push({ path: new URL(u).pathname, status: r.status() });
  });
  await page.goto(BASE + '/test/force-pow', { waitUntil: 'domcontentloaded' });
  for (let i = 0; i < 150 && !posts.some(p => p.path.endsWith('/api/bvj')); i++) await sleep(100);
  await sleep(500);
  ok(posts.some(p => p.path.endsWith('/api/bvj')), 'the PoW page asked /api/bvj for the roaming credential, saw ' + JSON.stringify(posts));
  ok(posts.some(p => p.path.endsWith('/api/debug')), 'the PoW page sent its beacons, saw ' + JSON.stringify(posts));
  for (const p of posts) {
    ok(/^application\/json\b/.test(p.type), p.path + ' went out as ' + JSON.stringify(p.type) + ', want application/json');
  }
  for (const a of answers) {
    ok(a.status !== 415 && a.status !== 403, a.path + ' answered ' + a.status + ' to the page\'s own post');
  }
  await page.close().catch(() => {});

  // From a challenge page that stays put: the same endpoint refuses a
  // text/plain body (what another site's form or fetch would send) and
  // takes the page's JSON.
  const card = await browser.newPage();
  await card.goto(BASE + '/test/force-captcha', { waitUntil: 'domcontentloaded' });
  await card.waitForSelector('#notRobot', { timeout: 10000 });
  const got = await card.evaluate(async (base) => {
    const bt = (window.UNMASK && window.UNMASK.beacon_token) || '';
    const body = JSON.stringify({ phase: 'load', flags: 0, reload_count: 0, bt });
    const plain = await fetch(base + '/api/debug', { method: 'POST', headers: { 'Content-Type': 'text/plain' }, body });
    const json = await fetch(base + '/api/debug', { method: 'POST', headers: { 'Content-Type': 'application/json' }, body });
    return { plain: plain.status, json: json.status };
  }, BASE);
  ok(got.plain === 415, 'a text/plain beacon answered ' + got.plain + ', want 415');
  // The JSON one is taken: 200, or 429 once the address's beacon budget (20
  // in five minutes) is spent.  Every test of the suite reaches the one
  // daemon from 127.0.0.1, and the challenge pages the tests before this one
  // opened can have used it up.  The daemon counts the budget after it has
  // checked the type, the body and the page's token, so a 429 says the type
  // was let through as surely as a 200 does.
  ok(got.json === 200 || got.json === 429, 'the page\'s JSON beacon answered ' + got.json + ', want 200 (or 429, the address\'s beacon budget)');
  await card.close().catch(() => {});

  await browser.close();
  if (fails.length) {
    console.error('FAIL challenge-page-posts:\n  ' + fails.join('\n  '));
    process.exit(1);
  }
  console.log('ok challenge-page-posts');
})().catch(e => { console.error('ERROR challenge-page-posts: ' + (e.stack || e)); process.exit(1); });
