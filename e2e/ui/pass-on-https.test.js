// A site that answers on http and on https, and a visitor who has passed on
// https.
//
// The pass cookie of the https side is Secure.  The browser does not send it
// to the http side, and refuses that side a cookie of the same name: whatever
// the visitor solved there was thrown away, and the page ended with "turn on
// cookies" for cookies that were on.  The challenge page of the http side now
// takes them to the same address on https, where the pass is known.
//
// Once for an address: a site that sends https back to http would have the
// browser go round for good.  The next link of the kind is taken there as well,
// and a file behind one is said to be a download.  And a visitor of the http
// side who has no pass yet passes there as ever, with no trace of the question
// the page asked its cookie jar -- also where a proxy makes every cookie of the
// site HttpOnly, which that question cannot tell from a pass on https.
//
// Both sides are answered here by request interception, as nginx would: the
// daemon's real challenge page until the pass is in the request, then a page
// of the site's own.
//
// Driven by run.sh. Env: UI_E2E_BASE, CHROME_BIN.
const puppeteer = require('puppeteer-core');

const BASE = process.env.UI_E2E_BASE || 'http://127.0.0.1:9815/unmask';
const CHROME = process.env.CHROME_BIN || '/usr/bin/chromium-browser';
const DAEMON = new URL(BASE).origin;
const HOST = 'two-sides.example';

const fails = [];
const ok = (c, m) => { if (!c) fails.push(m); };

// One tab of the visitor: open(url) loads it and gives back where the browser
// came to rest -- 'SITE <address>', or 'cookie screen' -- and what was asked
// for on the way.
async function tab(browser, ctx, httpsGoesBack) {
  const page = await ctx.newPage();
  // A plain Chrome name: the daemon sends a HeadlessChrome UA straight to the
  // CAPTCHA, and the proof of work is the path under test.
  await page.setUserAgent((await browser.userAgent()).replace('HeadlessChrome', 'Chrome'));
  // The file's answer is a download all the same; nothing is written.
  const cdp = await page.createCDPSession();
  await cdp.send('Browser.setDownloadBehavior', { behavior: 'deny', browserContextId: ctx.id }).catch(() => {});
  let asked = [];
  await page.setRequestInterception(true);
  page.on('request', async req => {
    const u = new URL(req.url());
    try {
      // The proof of work runs in a worker made from a blob.
      if (u.protocol === 'blob:' || u.protocol === 'data:') return req.continue();
      if (u.hostname !== HOST) return req.abort();
      if (u.pathname.startsWith('/unmask/')) {
        // The page's beacons stay here (challenge-return.test.js).
        if (u.pathname.indexOf('/api/debug') >= 0) return req.respond({ status: 204, body: '' });
        const r = await fetch(DAEMON + u.pathname + u.search, { method: req.method(), body: req.postData(),
          headers: { 'Content-Type': 'application/json', 'X-Forwarded-Proto': u.protocol.slice(0, -1) } });
        return req.respond({ status: r.status, contentType: r.headers.get('content-type') || '', body: Buffer.from(await r.arrayBuffer()) });
      }
      if (u.pathname !== '/page' && u.pathname !== '/list.zip') return req.respond({ status: 404, body: '' });
      asked.push(u.protocol);
      if (u.protocol === 'https:' && httpsGoesBack) {
        return req.respond({ status: 302, headers: { Location: 'http://' + HOST + u.pathname + u.search }, body: '' });
      }
      const bv = (await page.cookies(req.url())).filter(c => c.name === '_bv');
      if (bv.some(c => c.value.length > 10)) {
        if (u.pathname === '/list.zip') {
          return req.respond({ status: 200, contentType: 'application/zip', headers: { 'Content-Disposition': 'attachment' }, body: 'PK' });
        }
        return req.respond({ status: 200, contentType: 'text/html; charset=utf-8', body: '<!doctype html><title>SITE</title><p>the site' });
      }
      // Sec-CH-UA as a Chrome sends it on https; the name set above takes it
      // off, and a Chrome without it gets a CAPTCHA.
      const ua = req.headers()['user-agent'], hint = `"Chromium";v="${(ua.match(/Chrome\/(\d+)/) || [])[1]}"`;
      const r = await fetch(DAEMON + '/unmask/challenge/?_orig=' + encodeURIComponent(u.pathname + u.search),
        { headers: { 'User-Agent': ua, 'Sec-CH-UA': hint, 'Sec-Fetch-Dest': 'document', Accept: 'text/html', 'X-Forwarded-Proto': u.protocol.slice(0, -1),
          Cookie: bv.map(c => '_bv=' + c.value).join('; ') } });
      return req.respond({ status: 403, contentType: 'text/html; charset=utf-8', body: await r.text() });
    } catch (e) { fails.push('the stand-in for nginx: ' + e.message); }
  });
  return {
    page,
    open: async url => {
      asked = [];
      await page.goto(url, { waitUntil: 'domcontentloaded' });
      const h = await page.waitForFunction(() => {
        if (document.title === 'SITE') return 'SITE ' + location.href;
        if (document.getElementById('stayAgain')) return 'a download, from ' + document.getElementById('stayAgain').href;
        const e = document.getElementById('cookieErr');
        return e && e.offsetParent !== null ? 'cookie screen' : false;
      }, { timeout: 40000 }).catch(e => null);
      return { at: h ? await h.jsonValue() : 'neither the site nor a screen: ' + page.url(), asked };
    },
  };
}

(async () => {
  const browser = await puppeteer.launch({
    executablePath: CHROME, headless: 'new', defaultViewport: { width: 1200, height: 800 },
    // http is to stay http: the browser would try https first by itself.
    args: ['--no-sandbox', '--disable-gpu', '--disable-features=HttpsUpgrades,HttpsFirstBalancedModeAutoEnable'],
  });

  // Passed on https; the link in an old mail names http.
  let ctx = await browser.createBrowserContext();
  let t = await tab(browser, ctx, false);
  let r = await t.open('https://' + HOST + '/page?a=1');
  ok(r.at === 'SITE https://' + HOST + '/page?a=1', 'https, first visit: ' + r.at);
  const pass = (await t.page.cookies()).find(c => c.name === '_bv');
  ok(pass && pass.secure, 'the pass of the https side is not Secure: the case is not the one this is about');
  r = await t.open('http://' + HOST + '/page?a=2');
  ok(r.at === 'SITE https://' + HOST + '/page?a=2', 'http, with a pass on https: ' + r.at);
  ok(r.asked.join() === 'http:,https:', 'http, with a pass on https, asked for ' + r.asked.join());
  // The next link in the same tab names http as well, and one more a file.
  r = await t.open('http://' + HOST + '/page?a=5');
  ok(r.at === 'SITE https://' + HOST + '/page?a=5', 'http, a second address of the same tab: ' + r.at);
  r = await t.open('http://' + HOST + '/list.zip');
  ok(r.at === 'a download, from https://' + HOST + '/list.zip', 'http, a file: ' + r.at);

  // The site sends https back to http: one try, and then the page as it was.
  t = await tab(browser, ctx, true);
  r = await t.open('http://' + HOST + '/page?a=3');
  ok(r.at === 'cookie screen', 'http, where https leads back to it: ' + r.at);
  ok(r.asked.join() === 'http:,https:,http:', 'http, where https leads back to it, asked for ' + r.asked.join());
  await ctx.close();

  // No pass anywhere: the http side gives one.
  ctx = await browser.createBrowserContext();
  t = await tab(browser, ctx, false);
  r = await t.open('http://' + HOST + '/page?a=4');
  ok(r.at === 'SITE http://' + HOST + '/page?a=4', 'http, first visit: ' + r.at);
  ok(r.asked.join() === 'http:,http:', 'http, first visit, asked for ' + r.asked.join());
  const own = (await t.page.cookies()).find(c => c.name === '_bv');
  ok(own && !own.secure && !/(^|~)0(~|$)/.test(own.value), 'the pass of the http side is ' + (own ? own.value : 'missing'));
  await ctx.close();

  // No https side, and a proxy that makes every cookie HttpOnly: this one has
  // run out, comes with the request, and is out of the script's sight.
  ctx = await browser.createBrowserContext();
  t = await tab(browser, ctx, false);
  await t.page.setCookie({ name: '_bv', value: 'old', domain: HOST, path: '/', httpOnly: true, url: 'http://' + HOST + '/' });
  r = await t.open('http://' + HOST + '/page?a=6');
  ok(r.asked.indexOf('https:') < 0, 'http, a pass cookie the script cannot see, asked for ' + r.asked.join());
  await ctx.close();

  await browser.close();
  if (fails.length) {
    console.error('FAIL pass-on-https:\n  ' + fails.join('\n  '));
    process.exit(1);
  }
  console.log('pass-on-https: OK');
})().catch(e => { console.error('ERROR pass-on-https: ' + (e.stack || e)); process.exit(1); });
