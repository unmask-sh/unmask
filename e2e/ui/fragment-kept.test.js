// A passed challenge keeps the fragment of the address it was shown at
// (2026-11-24).  A fragment -- a section of the page, a single-page app's
// route -- never reaches the server, and the page used to leave for the
// address without it: the visitor landed at the top of the page, or on the
// app's first screen.  Put back on the address it would load nothing (an
// address that differs from the page's own only in its fragment is a move
// within the page), so the page's own entry first takes an address that
// differs in its query too, and the page then loads, fragment and all.
//
// The page is served here by request interception at <origin>/__frag/page, as
// nginx would: the daemon's real challenge page (asked for with _orig, as
// protect.inc does) until the pass cookie is set, then a long page with an
// anchor half-way down.  Checked: a visit with a fragment lands on the address
// with it and at the anchor; a single-page app's route survives the same way;
// a visit without one leaves as it always did (no reload); and a visit from
// another site, which steps back to the entry it arrived on, keeps it too.
//
// Two more answers send a visitor on and have to do the same.  A visitor whose
// address changed since the pass is handed over without a challenge: the
// daemon re-binds the pass and answers with a redirect to the same address
// (the request here carries another address, as nginx would name it), or,
// where that is too long for a header, with a small page that asks for it
// again.  And the relay of a step back, where the entry before it is not the
// page, loads the page itself.
//
// Driven by run.sh. Env: UI_E2E_BASE, CHROME_BIN.
const puppeteer = require('puppeteer-core');

const BASE = process.env.UI_E2E_BASE || 'http://127.0.0.1:9815/unmask';
const CHROME = process.env.CHROME_BIN || '/usr/bin/chromium-browser';
const ORIGIN = new URL(BASE).origin;
const SEARCH = 'http://search.test/';
const PAGE = ORIGIN + '/__frag/page?x=1';

const fails = [];
const ok = (c, m) => { if (!c) fails.push(m); };

// One visit in a fresh context: start(page) makes the first navigation.
async function visit(browser, name, start, target) {
  const ctx = await browser.createBrowserContext();
  const page = await ctx.newPage();
  // A plain Chrome name: the daemon sends a HeadlessChrome UA straight to the
  // CAPTCHA, and the proof of work is the path under test.
  const ua = (await browser.userAgent()).replace('HeadlessChrome', 'Chrome');
  await page.setUserAgent(ua);
  const seen = [];
  const errors = [];
  let land;
  const landed = new Promise(r => { land = r; });
  page.on('pageerror', e => errors.push(String(e)));
  await page.setRequestInterception(true);
  page.on('request', async req => {
    const u = req.url();
    try {
      if (u.startsWith(SEARCH)) {
        return req.respond({ status: 200, contentType: 'text/html; charset=utf-8', body:
          `<!doctype html><title>search</title><a id=go href="${target}">result</a>` });
      }
      if (new URL(u).pathname === '/__frag/page') {
        const orig = u.slice(ORIGIN.length);
        const passed = (await ctx.cookies()).some(c => c.name === '_bv' && c.value);
        if (!passed) {
          seen.push({ kind: 'challenge', url: u });
          const r = await fetch(BASE + '/challenge/?_orig=' + encodeURIComponent(orig), {
            headers: { 'Sec-Fetch-Dest': 'document', Accept: 'text/html', 'User-Agent': ua },
          });
          return req.respond({ status: 403, contentType: 'text/html; charset=utf-8',
            headers: { 'Cache-Control': 'no-store, no-cache, must-revalidate' }, body: await r.text() });
        }
        seen.push({ kind: 'page', url: u });
        land();
        return req.respond({ status: 200, contentType: 'text/html; charset=utf-8',
          headers: { 'Cache-Control': 'no-store' }, body:
          '<!doctype html><title>landed</title><body style="margin:0">' +
          '<div style="height:2400px">top</div><h2 id="sec2" style="margin:0;height:40px">two</h2>' +
          '<div style="height:2400px">bottom</div><script>window.__landed = { hash: location.hash, ' +
          'nav: (performance.getEntriesByType("navigation")[0] || {}).type };</script>' });
      }
      if (u.startsWith(ORIGIN + '/unmask/static/back.html')) seen.push({ kind: 'relay' });
      return req.continue();
    } catch (e) {
      errors.push('interception: ' + e);
      try { await req.continue(); } catch (_) {}
    }
  });

  await start(page);
  const arrived = await Promise.race([landed.then(() => true), new Promise(r => setTimeout(() => r(false), 30000))]);
  ok(arrived, `${name}: never reached the page; requests: ${JSON.stringify(seen)}`);
  let info = null;
  if (arrived) {
    await page.waitForFunction(() => window.__landed && document.readyState === 'complete', { timeout: 10000 }).catch(() => {});
    // The browser goes to the fragment once the page has loaded.
    await new Promise(r => setTimeout(r, 300));
    info = await page.evaluate(() => {
      const el = document.getElementById('sec2');
      return Object.assign({}, window.__landed, {
        href: location.href, y: Math.round(window.scrollY),
        top: el ? Math.round(el.getBoundingClientRect().top) : null,
      });
    }).catch(() => null);
  }
  return { ctx, seen, info, errors };
}

// A visitor who holds a pass, at an address the pass is not bound to: each
// visit is answered with the daemon's hand-over, then with the page.
// The last visit goes through the relay, from an entry that is not the page.
async function onTheMove(browser) {
  const ctx = await browser.createBrowserContext();
  const page = await ctx.newPage();
  const ua = (await browser.userAgent()).replace('HeadlessChrome', 'Chrome');
  await page.setUserAgent(ua);
  let seen = [], moved = false, hop = 0;
  const errors = [];
  page.on('pageerror', e => errors.push(String(e)));
  const jar = async () => (await ctx.cookies()).map(c => c.name + '=' + c.value).join('; ');
  const ask = async (orig, extra) => {
    const r = await fetch(BASE + '/challenge/?_orig=' + encodeURIComponent(orig), {
      redirect: 'manual', // the redirect is the browser's to follow
      headers: Object.assign({ 'Sec-Fetch-Dest': 'document', Accept: 'text/html', 'User-Agent': ua }, extra),
    });
    return { status: r.status, contentType: 'text/html; charset=utf-8', body: await r.text(),
      headers: Object.assign({ 'Cache-Control': 'no-store', 'X-Unmask-Mode': r.headers.get('x-unmask-mode') || '' },
        r.headers.get('location') ? { Location: r.headers.get('location') } : {},
        r.headers.getSetCookie().length ? { 'Set-Cookie': r.headers.getSetCookie() } : {}) };
  };
  await page.setRequestInterception(true);
  page.on('request', async req => {
    const u = new URL(req.url());
    try {
      if (u.origin !== ORIGIN) return req.abort();
      if (u.pathname.indexOf('/api/debug') >= 0) return req.abort();
      if (u.pathname === '/__frag/start') {
        return req.respond({ status: 200, contentType: 'text/html; charset=utf-8', body: '<!doctype html><title>start</title>' });
      }
      if (u.pathname === '/__frag/page') {
        const orig = u.pathname + u.search; // what reaches a server: req.url() names the fragment too
        const passed = (await ctx.cookies()).some(c => c.name === '_bv' && c.value);
        if (!passed) { seen.push('challenge'); return req.respond(await ask(orig, {})); }
        if (moved) {
          moved = false;
          const a = await ask(orig, { Cookie: await jar(), 'X-Real-IP': '203.0.113.' + (40 + hop++), 'X-Client-JA4': 't13d1516h2_8daaf6152771_d8a2da3f94cd' });
          seen.push(a.headers['X-Unmask-Mode'] === 'rebind' ? 'hand-over ' + a.status : 'answered ' + a.status + ' ' + a.body.slice(0, 60));
          return req.respond(a);
        }
        seen.push('page');
        return req.respond({ status: 200, contentType: 'text/html; charset=utf-8', headers: { 'Cache-Control': 'no-store' }, body:
          '<!doctype html><title>landed</title><body style="margin:0"><div style="height:2400px">top</div>' +
          '<h2 id="sec2" style="margin:0;height:40px">two</h2><div style="height:2400px">bottom</div><script>window.__landed = 1;</script>' });
      }
      return req.continue();
    } catch (e) {
      errors.push('interception: ' + e);
      try { await req.continue(); } catch (_) {}
    }
  });
  const landed = async (name) => {
    const at = await page.waitForFunction(() => window.__landed && document.readyState === 'complete', { timeout: 20000 }).then(() => true, () => false);
    ok(at, `${name}: never reached the page; requests: ${JSON.stringify(seen)}`);
    await new Promise(r => setTimeout(r, 300));
    return page.evaluate(() => ({ href: location.href, y: Math.round(window.scrollY) })).catch(() => ({}));
  };

  // The pass, and the credential that lets it move with the visitor: the
  // challenge page asks for that as it leaves.
  await page.goto(PAGE);
  await landed('a pass');
  for (let i = 0; i < 50 && !(await ctx.cookies()).some(c => c.name === '_bvj'); i++) await new Promise(r => setTimeout(r, 100));

  for (const [name, url, atAnchor, status] of [
    ['a changed address, a section', PAGE + '#sec2', true, 307],
    ['a changed address, an app route on a plain path', ORIGIN + '/__frag/page#/orders/12', false, 307],
    ['a changed address, no fragment', PAGE, false, 307],
    ['a changed address, too long for a header', PAGE + '&q=' + 'a'.repeat(2100) + '#sec2', true, 200],
  ]) {
    await page.goto('about:blank');
    seen = []; moved = true;
    await page.goto(url).catch(() => {});
    const at = await landed(name);
    ok(JSON.stringify(seen) === `["hand-over ${status}","page"]`, `${name}: the requests were ${JSON.stringify(seen)}`);
    ok(at.href === url, `${name}: landed on ${at.href}`);
    ok(!atAnchor || at.y > 1000, `${name}: the page is not at the anchor: ${JSON.stringify(at)}`);
  }

  await page.goto(ORIGIN + '/__frag/start');
  await page.evaluate(() => sessionStorage.setItem('unmask_back',
    JSON.stringify({ to: '/__frag/page?x=1', hash: '#sec2', t: Date.now() })));
  seen = [];
  await page.goto(ORIGIN + '/unmask/static/back.html').catch(() => {});
  const at = await landed('the relay, not from the page');
  ok(JSON.stringify(seen) === '["page"]' && at.href === PAGE + '#sec2' && at.y > 1000,
    'the relay, not from the page: ' + JSON.stringify(seen) + ', landed on ' + JSON.stringify(at));
  ok(errors.length === 0, 'on the move: ' + errors.join(' | '));
}

(async () => {
  const browser = await puppeteer.launch({
    executablePath: CHROME, headless: 'new',
    args: ['--no-sandbox', '--disable-gpu'], defaultViewport: { width: 1280, height: 800 },
  });
  const challenges = v => v.seen.filter(s => s.kind === 'challenge').length;
  const relays = v => v.seen.filter(s => s.kind === 'relay').length;

  // 1) A section of the page: the address keeps it, and the page is at it.
  let v = await visit(browser, 'a section', async p => { await p.goto(PAGE + '#sec2'); });
  ok(challenges(v) === 1, 'a section: challenged ' + challenges(v) + ' times: ' + JSON.stringify(v.seen));
  ok(v.info && v.info.hash === '#sec2' && v.info.href === PAGE + '#sec2',
    'a section: landed without the fragment: ' + JSON.stringify(v.info));
  ok(v.info && v.info.y > 1000 && Math.abs(v.info.top) < 5,
    'a section: the page is not at the anchor: ' + JSON.stringify(v.info));
  ok(v.info && v.info.nav === 'navigate', 'a section: the page did not load as a navigation: ' + JSON.stringify(v.info));
  ok(v.errors.length === 0, 'a section: ' + v.errors.join(' | '));
  await v.ctx.close();

  // 2) A single-page app's route: the address keeps it for the app to read.
  v = await visit(browser, 'an app route', async p => { await p.goto(PAGE + '#/settings/profile'); });
  ok(v.info && v.info.hash === '#/settings/profile', 'an app route: landed with ' + JSON.stringify(v.info));
  ok(v.errors.length === 0, 'an app route: ' + v.errors.join(' | '));
  await v.ctx.close();

  // 3) No fragment: the page leaves as it always did, not by a reload.
  v = await visit(browser, 'no fragment', async p => { await p.goto(PAGE); });
  ok(v.info && v.info.hash === '' && v.info.href === PAGE && v.info.nav === 'navigate',
    'no fragment: ' + JSON.stringify(v.info));
  ok(v.errors.length === 0, 'no fragment: ' + v.errors.join(' | '));
  await v.ctx.close();

  // 4) From another site: the pass steps back to the entry the visitor
  //    arrived on, and that entry's address carries the fragment.
  v = await visit(browser, 'from another site', async p => {
    await p.goto(SEARCH);
    await p.click('#go');
  }, PAGE + '#sec2');
  ok(relays(v) === 1, 'from another site: the relay was asked for ' + relays(v) + ' times: ' + JSON.stringify(v.seen));
  ok(v.info && v.info.hash === '#sec2', 'from another site: landed with ' + JSON.stringify(v.info));
  ok(v.errors.length === 0, 'from another site: ' + v.errors.join(' | '));
  await v.ctx.close();

  // 5) The hand-over after a change of address, and the relay that cannot
  //    step back.
  await onTheMove(browser);

  await browser.close();
  if (fails.length) {
    for (const f of fails) console.error('FAIL: ' + f);
    process.exit(1);
  }
  console.log('ok: a passed challenge keeps the fragment of its address');
})().catch(e => { console.error(e); process.exit(1); });
