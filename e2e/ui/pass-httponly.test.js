// A visitor whose pass cookie no script may replace.
//
// The daemon writes the pass itself after a CAPTCHA, or when it carries one to
// a new address, and the challenge page writes it after a proof of work.  Some
// load balancers mark every cookie of an answer HttpOnly.  The page's write was
// then refused by the browser, and it told the visitor to enable cookies, on
// each visit for the year that cookie lives.  The page now has the daemon take
// the old one away first.
//
// nginx and the load balancer before it are stood in for by request
// interception; the page and what takes the cookie away are the daemon's.
//
// Driven by run.sh. Env: UI_E2E_BASE, CHROME_BIN.
const puppeteer = require('puppeteer-core');

const BASE = process.env.UI_E2E_BASE || 'http://127.0.0.1:9815/unmask';
const CHROME = process.env.CHROME_BIN || '/usr/bin/chromium-browser';
const DAEMON = new URL(BASE).origin;
const SITE = 'https://marked.example';

const fails = [];
const ok = (c, m) => { if (!c) fails.push(m); };

// One visitor, who comes with a pass of the daemon's that has run out.  Gives
// back where the browser came to rest, and the pass cookie it holds then.
// knowsClear: whether the daemon that answers has /api/bv-clear.
async function visit(browser, knowsClear) {
  const ctx = await browser.createBrowserContext();
  const page = await ctx.newPage();
  // A plain Chrome name: the daemon sends a HeadlessChrome UA straight to the
  // CAPTCHA, and the proof of work is the path under test.
  await page.setUserAgent((await browser.userAgent()).replace('HeadlessChrome', 'Chrome'));
  const held = async () => (await page.cookies(SITE + '/page')).find(c => c.name === '_bv');
  await page.setCookie({ name: '_bv', value: 'old', url: SITE + '/', path: '/', httpOnly: true, secure: true, sameSite: 'Lax',
    expires: Date.now() / 1000 + 86400 * 300 });
  let cleared = 0;
  await page.setRequestInterception(true);
  page.on('request', async req => {
    const u = new URL(req.url());
    try {
      // The proof of work runs in a worker made from a blob.
      if (u.protocol === 'blob:' || u.protocol === 'data:') return req.continue();
      if (u.origin !== SITE) return req.abort();
      if (u.pathname.startsWith('/unmask/')) {
        // The page's beacons stay here (challenge-return.test.js).
        if (u.pathname.indexOf('/api/debug') >= 0) return req.respond({ status: 204, body: '' });
        if (u.pathname.indexOf('/api/bv-clear') >= 0) {
          cleared++;
          if (!knowsClear) return req.respond({ status: 404, body: '' });
        }
        const r = await fetch(DAEMON + u.pathname + u.search, { method: req.method(), body: req.postData(),
          headers: { 'Content-Type': 'application/json', 'X-Forwarded-Proto': 'https' } });
        const headers = {}, set = r.headers.get('set-cookie');
        if (set) headers['Set-Cookie'] = set + '; HttpOnly';
        return req.respond({ status: r.status, headers, contentType: r.headers.get('content-type') || '', body: Buffer.from(await r.arrayBuffer()) });
      }
      if (u.pathname !== '/page') return req.respond({ status: 404, body: '' });
      const bv = await held();
      if (bv && bv.value !== 'old') return req.respond({ status: 200, contentType: 'text/html; charset=utf-8', body: '<!doctype html><title>SITE</title><p>the site' });
      const ua = req.headers()['user-agent'], hint = `"Chromium";v="${(ua.match(/Chrome\/(\d+)/) || [])[1]}"`;
      const r = await fetch(DAEMON + '/unmask/challenge/?_orig=%2Fpage',
        { headers: { 'User-Agent': ua, 'Sec-CH-UA': hint, 'Sec-Fetch-Dest': 'document', Accept: 'text/html', 'X-Forwarded-Proto': 'https' } });
      return req.respond({ status: 403, contentType: 'text/html; charset=utf-8', body: await r.text() });
    } catch (e) { fails.push('the stand-in for nginx: ' + e.message); }
  });
  await page.goto(SITE + '/page', { waitUntil: 'domcontentloaded' });
  const h = await page.waitForFunction(() => {
    if (document.title === 'SITE') return 'the site';
    const e = document.getElementById('cookieErr');
    return e && e.offsetParent !== null ? 'cookie screen' : false;
  }, { timeout: 40000 }).catch(() => null);
  const at = h ? await h.jsonValue() : 'neither the site nor a screen';
  const bv = await held();
  await ctx.close();
  return { at, bv, cleared };
}

(async () => {
  const browser = await puppeteer.launch({ executablePath: CHROME, headless: 'new', args: ['--no-sandbox', '--disable-dev-shm-usage'] });
  try {
    let v = await visit(browser, true);
    ok(v.at === 'the site', 'the visitor ends at: ' + v.at);
    ok(v.cleared === 1, 'the daemon was asked ' + v.cleared + ' times');
    ok(v.bv && v.bv.value.length > 10 && !v.bv.httpOnly, 'the pass now: ' + JSON.stringify(v.bv && { value: v.bv.value, httpOnly: v.bv.httpOnly }));

    // A daemon of an older version answers 404: the screen, as before.
    v = await visit(browser, false);
    ok(v.at === 'cookie screen', 'with nobody to take the cookie away: ' + v.at);
  } catch (e) {
    fails.push(e.message);
  } finally {
    await browser.close();
  }
  if (fails.length) {
    console.error('FAIL pass-httponly:\n  ' + fails.join('\n  '));
    process.exit(1);
  }
  console.log('pass-httponly: OK');
})().catch(e => { console.error('ERROR pass-httponly: ' + (e.stack || e)); process.exit(1); });
