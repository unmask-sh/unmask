// A visitor whose pass does not get them in the way it was given.
//
// Three ways that comes about.  A proxy gives each request an exit of its own
// out of a pool (the web filter of a school): the page is solved for one
// address, the call for the roaming credential comes from a second, and the
// page is asked for again from a third.  The browser takes the cookie and asks
// for the page without it: Firefox does, out of sight, to draw the picture of a
// page for its new tab, and so it looks behind a proxy that takes the cookies
// out.  Or the pass is on the request and nginx refuses it.  Each time the
// challenge was solved and came back, once a second, for as long as the page
// was open.
//
// In the first the visitor now gets through: the call says which seed was
// solved for, and the daemon hands out the credential, which carries the pass
// from exit to exit.  In the other two nothing can help.  Without its cookie the
// page stops after two rounds, under the word about cookies -- later, where
// nobody is looking at it, than Firefox takes its picture.  With it the page
// stops after five, says that it did not work, and offers to try again.  Not
// where the page was shown in between, and not under a limit on the rate, which
// ends by itself.  Nor behind the pool where the credential is not to be had (a
// protected path, no JA4): an exit solved for comes round again in the end, so
// that one is stopped after a hundred.
//
// nginx and what is before it are stood in for by request interception; the
// page and the credential are the daemon's.
//
// Driven by run.sh. Env: UI_E2E_BASE, CHROME_BIN.
const puppeteer = require('puppeteer-core');

const BASE = process.env.UI_E2E_BASE || 'http://127.0.0.1:9815/unmask';
const CHROME = process.env.CHROME_BIN || '/usr/bin/chromium-browser';
const DAEMON = new URL(BASE).origin;
const SITE = 'https://rounds.example';
const JA4 = 't13d1516h2_8daaf6152771_02713d6af862';

// The page asks by one function that names the credentials (below: a browser
// that leaves the cookies out unless told).  Another way out would not.
const SCRIPT = require('fs').readFileSync(require('path').join(__dirname, '../../admin/assets/static/challenge.js'), 'utf8').replace(/^\s*\/\/.*$/gm, '');

const fails = [];
const ok = (c, m) => { if (!c) fails.push(m); };

// A visitor: exits (each request leaves from another), strips (no cookie on the
// requests), unseen (the page has no focus), never (nginx takes no pass), bare
// (the credential is not to be had), limited (too many requests, and this for an
// answer).  net is the /24 of the exits.
async function visitor(browser, net, { exits, strips, unseen, never, bare, limited }) {
  const ctx = await browser.createBrowserContext();
  const page = await ctx.newPage();
  // A plain Chrome name: the daemon sends a HeadlessChrome UA straight to the
  // CAPTCHA, and the proof of work is the path under test.
  const ua = (await browser.userAgent()).replace('HeadlessChrome', 'Chrome');
  await page.setUserAgent(ua);
  // A browser of 2017: it does not know keepalive, so a call still on its way
  // when the page is left is dropped, and its fetch leaves the cookies out, on
  // the request and of the answer, unless told.  And the beacons go out by
  // fetch, whose body the interception sees.
  await page.evaluateOnNewDocument(unseen => {
    const f = window.fetch;
    window.fetch = (u, o) => {
      o = Object.assign({ credentials: 'omit' }, o, { keepalive: false });
      if (o.credentials === 'omit') o.headers = Object.assign({}, o.headers, { 'X-Omit': '1' });
      return f(u, o);
    };
    Object.defineProperty(navigator, 'sendBeacon', { value: undefined });
    if (unseen) document.hasFocus = () => false;
  }, !!unseen);
  const seen = { pages: 0, redirects: 0, credentials: 0, refused: 0, errors: [], said: '', at: 0, box: true };
  const goodAt = {}; // the entry of a pass (by its start) -> the exit it is good at
  let n = 10;
  await page.setRequestInterception(true);
  page.on('request', async req => {
    const u = new URL(req.url());
    try {
      // The proof of work runs in a worker made from a blob.
      if (u.protocol === 'blob:' || u.protocol === 'data:') return await req.continue();
      if (u.origin !== SITE) return await req.abort();
      const omit = !!req.headers()['x-omit'];
      const jar = strips || omit ? [] : await page.cookies(SITE + '/');
      const exit = net + (exits ? n++ : n);
      const headers = { 'User-Agent': ua, 'Sec-CH-UA': `"Chromium";v="${(ua.match(/Chrome\/(\d+)/) || [])[1]}"`,
        'X-Forwarded-Proto': 'https', 'X-Forwarded-Host': 'rounds.example', 'X-Real-IP': exit, 'X-Client-JA4': JA4,
        Cookie: jar.map(c => c.name + '=' + c.value).join('; ') };
      if (u.pathname.startsWith('/unmask/')) {
        // The page's beacons stay here (challenge-return.test.js).
        if (u.pathname.indexOf('/api/debug') >= 0) {
          const b = JSON.parse(req.postData() || '{}');
          if (b.phase === 'error' || b.phase === 'cookie_err') { seen.errors.push(b.phase + ' ' + (b.kind || b.probe_at)); seen.said = b.error_msg; seen.at = Date.now(); }
          return await req.respond({ status: 204, body: '' });
        }
        // The sum is right; the box is enough or is not (seen.box).
        if (u.pathname.endsWith('/api/verify')) {
          const pass = 'answer' in JSON.parse(req.postData()) || seen.box;
          return await req.respond({ status: pass ? 200 : 403, contentType: 'application/json', body: pass ? '{"ok":1}' : '{"ok":0}' });
        }
        if (bare && u.pathname.endsWith('/api/bvj')) return await req.respond({ status: 403, contentType: 'application/json', body: '{"ok":0}' });
        const r = await fetch(DAEMON + u.pathname + u.search, { method: req.method(), body: req.postData(),
          headers: Object.assign(headers, { 'Content-Type': 'application/json' }) });
        if (u.pathname.endsWith('/api/bvj')) {
          // Longer than the page stays after a solve (pow_min_display_ms).
          await new Promise(done => setTimeout(done, 2500));
          if (r.status !== 200) seen.refused++; else if (r.headers.get('set-cookie')) seen.credentials++;
        }
        const set = omit ? [] : r.headers.getSetCookie();
        return await req.respond({ status: r.status, headers: set.length ? { 'Set-Cookie': set } : {},
          contentType: r.headers.get('content-type') || '', body: Buffer.from(await r.arrayBuffer()) });
      }
      if (!u.pathname.startsWith('/page')) return await req.respond({ status: 404, body: '' });
      const bv = (jar.find(c => c.name === '_bv') || { value: '' }).value;
      if (!never && bv.split('~').some(e => goodAt[e.split('.')[0] + '@' + exit] || goodAt[e + '@' + exit])) {
        return await req.respond({ status: 200, contentType: 'text/html; charset=utf-8', body: '<!doctype html><title>SITE</title><p>the site' });
      }
      const r = await fetch(DAEMON + (limited ? '/unmask/_rl' + u.pathname : '/unmask/challenge/?_orig=' + encodeURIComponent(u.pathname)), { redirect: 'manual',
        headers: Object.assign(headers, limited ? { 'X-Unmask-Rule-Rate-Action': limited } : { 'X-Unmask-Phase': 'bv' },
          { 'Sec-Fetch-Dest': 'document', 'Sec-Fetch-Mode': 'navigate', Accept: 'text/html' }) });
      if (r.status === 307) {
        // The pass, good at this exit now; the browser asks again by the
        // connection the answer came on.
        seen.redirects++;
        if (exits) n--;
        const set = r.headers.getSetCookie(), v = (set.find(c => c.startsWith('_bv=')) || '').slice(4).split(';')[0];
        goodAt[v.split('~')[0] + '@' + exit] = true;
        return await req.respond({ status: 307, headers: { Location: u.href, 'Set-Cookie': set }, body: '' });
      }
      const html = await r.text();
      seen.pages++;
      goodAt[(html.match(/\/\*__ISSUED_AT__\*\/"?(\d+)/) || [])[1] + '@' + exit] = true;
      return await req.respond({ status: 403, contentType: 'text/html; charset=utf-8', body: html });
    } catch (e) {
      // A request the page has left behind cannot be answered any more.
      if (!/Request is already handled|Invalid InterceptionId|Session closed|Target closed/.test(e.message)) fails.push('the stand-in for nginx: ' + e.message);
    }
  });
  const rest = async () => {
    const h = await page.waitForFunction(() => {
      if (document.title === 'SITE') return 'the site';
      const c = document.getElementById('cookieErr');
      if (c && c.offsetParent !== null) return 'cookies: ' + document.getElementById('cookieErrTitle').textContent;
      const b = document.getElementById('ctExpiredReload');
      return b && b.offsetParent !== null ? document.getElementById('ctExpiredMsg').textContent + ' [' + b.textContent + ']' : false;
    }, { timeout: 60000 }).catch(() => null);
    return h ? h.jsonValue() : 'neither the site nor a word';
  };
  return { page, seen, rest, move: () => n++, close: () => ctx.close() };
}

(async () => {
  const browser = await puppeteer.launch({ executablePath: CHROME, headless: 'new', args: ['--no-sandbox', '--disable-dev-shm-usage'],
    env: Object.assign({}, process.env, { LANGUAGE: 'en', LANG: 'en_US.UTF-8' }) }); // the page's words are compared
  try {
    // An exit of its own for each request.
    let v = await visitor(browser, '198.51.100.', { exits: true });
    await v.page.goto(SITE + '/page', { waitUntil: 'domcontentloaded' });
    let at = await v.rest();
    ok(at === 'the site', 'behind the pool of exits the visitor ends at: ' + at + ' ' + JSON.stringify(v.seen));
    ok(v.seen.pages === 2 && v.seen.refused === 0, 'the first page took ' + JSON.stringify(v.seen) + ', want two challenges and no call refused');
    for (const p of ['/page2', '/page3']) {
      await v.page.goto(SITE + p, { waitUntil: 'domcontentloaded' });
      at = await v.rest();
      ok(at === 'the site', p + ' from another exit: ' + at);
    }
    ok(v.seen.pages === 2 && v.seen.redirects === 3, 'the pages after it took ' + JSON.stringify(v.seen) + ', want no challenge more, and a redirect for each');
    // One solve is carried to ten addresses an hour.  The page after the tenth
    // is a challenge, the credential in the browser being refused; what is
    // solved there takes its place, and the pages go on.
    for (let i = 4; i <= 13; i++) {
      await v.page.goto(SITE + '/page' + i, { waitUntil: 'domcontentloaded' });
      at = await v.rest();
      ok(at === 'the site', '/page' + i + ' from another exit: ' + at);
    }
    ok(v.seen.pages === 3 && v.seen.redirects === 13, 'thirteen pages took ' + JSON.stringify(v.seen) + ', want one challenge more, and a redirect for each');
    await v.close();

    // The browser asks without the cookie it has.
    const spins = () => ['spinner', 'msg', 'clickRow'].filter(id => { const e = document.getElementById(id); return e && e.offsetParent !== null; });
    v = await visitor(browser, '203.0.113.', { strips: true });
    await v.page.goto(SITE + '/page', { waitUntil: 'domcontentloaded' });
    at = await v.rest();
    ok(at === 'cookies: Please enable cookies', 'without cookies the visitor ends at: ' + at);
    ok(v.seen.pages === 3, 'the page was served ' + v.seen.pages + ' times, want two solves and the one that stops');
    ok(v.seen.errors.join() === 'cookie_err request', 'reported: ' + JSON.stringify(v.seen.errors));
    let on = await v.page.evaluate(spins);
    ok(on.length === 0, 'still on screen: ' + on.join());
    // Loaded again it starts over: solved, not stopped at once.
    await v.page.reload({ waitUntil: 'domcontentloaded' });
    for (let i = 0; i < 100 && v.seen.pages < 5; i++) await new Promise(done => setTimeout(done, 100));
    ok(v.seen.pages >= 5, 'after a reload the page was served ' + (v.seen.pages - 3) + ' times, want it solved again');
    await v.close();

    // The same where nobody looks: reported at once, and the page still at work
    // when the picture is taken.
    v = await visitor(browser, '203.0.114.', { strips: true, unseen: true });
    await v.page.goto(SITE + '/page', { waitUntil: 'domcontentloaded' });
    for (let i = 0; i < 600 && !v.seen.at; i++) await new Promise(done => setTimeout(done, 100));
    ok(v.seen.errors.join() === 'cookie_err request', 'out of sight, reported: ' + JSON.stringify(v.seen.errors));
    await new Promise(done => setTimeout(done, 3000));
    on = await v.page.evaluate(spins);
    ok(on.includes('spinner'), 'three seconds on, on screen: ' + on.join());
    at = await v.rest();
    ok(at === 'cookies: Please enable cookies', 'out of sight the page ends at: ' + at);
    ok(v.seen.pages === 3, 'out of sight the page was served ' + v.seen.pages + ' times');
    await v.close();

    // The pass is on every request, and nginx takes none.
    v = await visitor(browser, '203.0.115.', { never: true });
    await v.page.goto(SITE + '/page', { waitUntil: 'domcontentloaded' });
    at = await v.rest();
    ok(/ \(E-PASS\) \[.+\]$/.test(at), 'with no pass taken the visitor ends at: ' + at);
    ok(v.seen.pages === 6, 'the page was served ' + v.seen.pages + ' times, want five solves and the one that stops');
    ok(v.seen.errors.join() === 'error pass_not_taken', 'reported: ' + JSON.stringify(v.seen.errors));
    on = await v.page.evaluate(spins);
    ok(on.length === 0, 'still on screen: ' + on.join());
    // The button starts over: solved again, not stopped at once.
    await v.page.click('#ctExpiredReload');
    for (let i = 0; i < 100 && v.seen.pages < 8; i++) await new Promise(done => setTimeout(done, 100));
    ok(v.seen.pages >= 8, 'after the button the page was served ' + (v.seen.pages - 6) + ' times, want it solved again');
    await v.close();

    // Back half a minute later at an address of its own each time, and no
    // credential to carry the pass there: a challenge each time, and each time
    // the page after it.
    v = await visitor(browser, '203.0.116.', { bare: true });
    for (let i = 1; i <= 7; i++) {
      await v.page.evaluateOnNewDocument(() => { const now = Date.now; Date.now = () => now() + 30000; });
      v.move();
      await v.page.goto(SITE + '/page', { waitUntil: 'domcontentloaded' });
      at = await v.rest();
      ok(at === 'the site' && v.seen.pages === i, 'opened ' + i + ' times over some minutes, the page ends at: ' + at + ' after ' + v.seen.pages + ' challenges');
    }
    ok(v.seen.errors.length === 0, 'reported: ' + JSON.stringify(v.seen.errors));
    await v.close();

    // Too many requests, and a proof of work for an answer: it goes on until
    // there is room again.
    v = await visitor(browser, '203.0.117.', { never: true, limited: 'pow_only' });
    await v.page.goto(SITE + '/page', { waitUntil: 'domcontentloaded' });
    for (let i = 0; i < 300 && v.seen.pages < 8; i++) await new Promise(done => setTimeout(done, 100));
    const why = await v.page.evaluate(() => window.UNMASK && window.UNMASK.force_reason + ' ' + window.UNMASK.challenge_mode).catch(() => '');
    ok(v.seen.pages >= 8 && v.seen.errors.length === 0 && (!why || /^(rate|reuse)_limit pow_only$/.test(why)),
      'limited (' + why + '): the page was served ' + v.seen.pages + ' times, reported: ' + JSON.stringify(v.seen.errors));
    await v.close();

    // The pool, and no credential: on beyond the five, for the exit that comes
    // round again.  Not for good.
    v = await visitor(browser, '203.0.118.', { exits: true, bare: true, never: true });
    await v.page.goto(SITE + '/page', { waitUntil: 'domcontentloaded' });
    for (let i = 0; i < 300 && v.seen.pages < 8; i++) await new Promise(done => setTimeout(done, 100));
    ok(v.seen.pages >= 8 && v.seen.errors.length === 0, 'with a new address for each request and no credential the page was served ' + v.seen.pages + ' times, reported: ' + JSON.stringify(v.seen.errors));
    await v.page.evaluateOnNewDocument(() => { // the ninety in between
      const s = JSON.parse(sessionStorage.getItem('unmask_solved') || '{}');
      if (s.n < 99) sessionStorage.setItem('unmask_solved', JSON.stringify(Object.assign(s, { n: 99 })));
    });
    at = await v.rest();
    ok(/ \(E-PASS\) \[.+\]$/.test(at) && v.seen.errors.join() === 'error pass_not_taken' && /^solved 100 times/.test(v.seen.said),
      'there the visitor ends at: ' + at + ', reported: ' + JSON.stringify(v.seen.errors) + ' ' + v.seen.said);
    await v.close();

    // A CAPTCHA's solve is one as well: the box, and the sum that follows it.
    v = await visitor(browser, '203.0.119.', { strips: true, limited: 'captcha_only' });
    await v.page.goto(SITE + '/page', { waitUntil: 'domcontentloaded' });
    for (const sum of [false, true]) {
      const pages = v.seen.pages;
      v.seen.box = !sum;
      await v.page.waitForSelector('#notRobot', { visible: true, timeout: 30000 });
      await v.page.click('#notRobot');
      if (sum) {
        await v.page.waitForFunction(() => { const b = document.getElementById('submitBtn'); return b.offsetParent !== null && !b.disabled; }, { timeout: 30000 });
        await v.page.type('#answerInput', '7');
        await v.page.click('#submitBtn');
      }
      for (let i = 0; i < 300 && v.seen.pages === pages; i++) await new Promise(done => setTimeout(done, 100));
    }
    at = await v.rest();
    ok(at === 'cookies: Please enable cookies' && v.seen.pages === 3, 'two CAPTCHAs solved and no cookie: the visitor ends at: ' + at + ' after ' + v.seen.pages + ' pages');
    await v.close();

    ok((SCRIPT.match(/\bfetch\(/g) || []).length === 1, 'challenge.js calls fetch( outside ask()');
    // One way on is no solve: a flagged browser's reload.
    ok((SCRIPT.match(/(?<!noteSolved\(\);\s*)passAndRedirect\(\);/g) || []).length === 1, 'a solve goes on without noteSolved()');
  } catch (e) {
    fails.push(e.message);
  } finally {
    await browser.close();
  }
  if (fails.length) {
    console.error('FAIL challenge-rounds:\n  ' + fails.join('\n  '));
    process.exit(1);
  }
  console.log('challenge-rounds: OK');
})().catch(e => { console.error('ERROR challenge-rounds: ' + (e.stack || e)); process.exit(1); });
