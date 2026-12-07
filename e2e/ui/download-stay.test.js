// A pass whose address is a file (2026-12-07).  The browser hands the answer
// to its downloads and keeps on screen the page that asked for it: the
// challenge page, or the relay after a step back.  Both went on saying the
// site was loading, with a spinner, for as long as the tab stayed open, and a
// reload of the relay fetched the file again.  No event tells a page that its
// navigation ended as a download, so it goes by the clock (challenge.js
// "leave", back.html).  Still here two seconds after leaving for an
// address that ends as a file's does, it stops the spinner and says what a
// file would have done; after five seconds for any other address it says so
// under the loading line, which stays with its spinner, since a slow page is
// still on its way.  Either way it offers the page before the check and the
// same address once more.
//
// nginx can tell the page (http.inc, "A pass that ends as a download"): the
// page leaves with a mark, the cookie _bvd of eight characters, and a file's
// answer comes with the mark rewritten.  Then the page says that the
// download started, at once and without an "if", and -- a desktop Chromium
// with a mouse, a visit the visitor started, a page before the check and no
// other tab waiting -- steps back to that page by itself a moment later.
//
// The site is served here by request interception under <origin>/__dl/, as
// nginx would: the daemon's real challenge page until the pass cookie is set,
// then a zip (or, for /__dl/slow, a page that takes its time).  Under
// /__dl/told/ the zip is answered as nginx answers it where the site's
// configuration lets unmask's header through; everywhere else without that
// cookie, as a location with an add_header of its own answers.  Checked:
//   1. a .zip linked from another site does not step back (the file's entry
//      would sit behind the relay), shows the line and both links after the
//      short wait, fetches again on "Open it again", and goes back to the
//      linking page on "Back to the previous page";
//   2. a download behind an address without an extension does step back; the
//      relay adds the notice after five seconds, stays put on a reload without
//      fetching (nothing is loading then: no spinner), and its back link
//      passes the file's entry; the challenge page does the same when it left
//      the plain way;
//   3. with nothing before the page (a tab of its own) there is no back link;
//   4. a page that is only slow still lands, once, with its referrer;
//   5. after the CAPTCHA the line goes under "Verified" on the card;
//   6. the relay puts the line where the loading one was, as wide as the card
//      allows, moves what stood below it down and lets the card grow;
//   7. told by nginx after a step back, the relay says the download started
//      and goes on to the page before the check by itself, leaving no cookie
//      behind;
//   8. so does the challenge page, for a file by its name; and on either
//      page the visitor ends one step back, not two, whether a link is
//      clicked ahead of the page's own step or while that step is still on
//      its way -- "Open it again" then fetches nothing more;
//   9. in a tab of its own it says so and stays: there is no page to go to;
//  10. with another tab's mark in the jar it says so and leaves the step to
//      the visitor, and so does a browser that is not a desktop Chromium (a
//      tablet's, one showing the desktop site on a touch screen, and one
//      that says nothing of what it is) -- whose relay keeps the line over a
//      reload, and fetches nothing;
//  11. an answer that comes after the clock's notice takes its place;
//  12. a visit the visitor did not start (the page before sent them on) is
//      told and stays, on either page;
//  13. an ordinary pass leaves no mark behind as the page it asked for comes.
//
// Driven by run.sh. Env: UI_E2E_BASE, CHROME_BIN.
const puppeteer = require('puppeteer-core');

const BASE = process.env.UI_E2E_BASE || 'http://127.0.0.1:9815/unmask';
const CHROME = process.env.CHROME_BIN || '/usr/bin/chromium-browser';
const ORIGIN = new URL(BASE).origin;
const SEARCH = 'http://search.test/';
const ZIP = '/__dl/book/notes.zip';
const STAYED = 'If this was a file, your download has started.';
const STARTED = 'Your download has started.';
// Longer than the relay's five seconds by a margin a loaded machine keeps.
const SLOW_MS = 8000;
// A file whose answer comes after the clock's notice (five seconds).
const LATE_MS = 6500;

const fails = [];
const ok = (c, m) => { if (!c) fails.push(m); };
const sleep = ms => new Promise(r => setTimeout(r, ms));
const until = async (f, ms) => {
  const end = Date.now() + ms;
  while (Date.now() < end) { if (await f()) return true; await sleep(50); }
  return false;
};
// A stuck navigation must not hold the whole run.
setTimeout(() => { console.error('ERROR download-stay: watchdog'); process.exit(1); }, 600000).unref();

// A page of a fresh context, wired as the site.  init: a script for every
// document of the page, ahead of its own.  opt.touch: a touch screen, which
// is then the pointer the browser names first.
async function open(browser, init, opt) {
  const ctx = await browser.createBrowserContext();
  const page = await ctx.newPage();
  if (init) await page.evaluateOnNewDocument(init);
  if (opt && opt.touch) await page.setViewport({ width: 1280, height: 800, hasTouch: true });
  // A plain Chrome name: the daemon sends a HeadlessChrome UA straight to the
  // CAPTCHA, and the proof-of-work is the path most passes take.
  // And what a desktop Chrome says of itself beside the name: an override
  // of the name alone leaves navigator.userAgentData without a platform,
  // and the pages step back by themselves only on a desktop's.
  const ua = (await browser.userAgent()).replace('HeadlessChrome', 'Chrome');
  const major = (/Chrome\/(\d+)/.exec(ua) || [])[1] || '0';
  await page.setUserAgent(ua, {
    brands: [{ brand: 'Chromium', version: major }, { brand: 'Google Chrome', version: major }],
    platform: 'Linux', platformVersion: '', architecture: 'x86', model: '', mobile: false,
  });
  // The answer is still a download with nowhere to save it; nothing is written.
  const cdp = await page.createCDPSession();
  await cdp.send('Browser.setDownloadBehavior', { behavior: 'deny', browserContextId: ctx.id }).catch(() => {});
  // byUser: the visit is one the visitor started (the scenes follow a link
  // or open an address); a scene sets it to false for a visit the page
  // before started.  slowBack: how long the linking page takes when it is
  // fetched a second time, by a step back.
  const v = { ctx, page, seen: [], errors: [], said: [], looks: [], byUser: true, slowBack: 0 };
  page.on('pageerror', e => v.errors.push(String(e)));
  // The notice, reported by the page itself: while a navigation is pending
  // (the slow page) the browser answers nothing the test asks the page.  And
  // what the notice looked like each time it changed (looks): a page that
  // steps back by itself is gone before the test can ask.
  page.on('console', m => {
    const t = m.text();
    if (t === 'stay-notice') v.said.push(Date.now());
    else if (t.startsWith('stay-look ')) { try { v.looks.push(Object.assign(JSON.parse(t.slice(10)), { at: Date.now() })); } catch (_) {} }
  });
  await page.evaluateOnNewDocument(() => {
    let first = true, was = '';
    setInterval(() => {
      if (!document.getElementById('stayAgain')) { was = ''; return; }
      if (first) { first = false; console.log('stay-notice'); }
      const text = (document.body.innerText || '').replace(/\u200b/g, '').replace(/\s+/g, ' ');
      const how = document.getElementById('stayNote') ? 'slow' : text.includes('Your download has started.') ? 'started' : 'sure';
      if (how === was) return;
      was = how;
      const up = e => e.getClientRects().length > 0 && getComputedStyle(e).visibility !== 'hidden';
      console.log('stay-look ' + JSON.stringify({ how, path: location.pathname, loading: /Loading/.test(text),
        clock: text.includes('If this was a file'), back: !!document.getElementById('stayBack'),
        spinning: [...document.querySelectorAll('div')].filter(e =>
          (e.classList.contains('spinner') || (e.style.animation || '').includes('unmask-spin')) && up(e)).length }));
    }, 50);
  });
  await page.setRequestInterception(true);
  page.on('request', async req => {
    const u = req.url();
    try {
      if (u.startsWith(SEARCH)) {
        // The page itself, not what the browser asks for beside it (its icon).
        if (req.isNavigationRequest()) {
          const again = v.seen.some(s => s.kind === 'search' && s.url === u);
          v.seen.push({ kind: 'search', url: u, at: Date.now() });
          // A scene that holds the second fetch has the page fetched again
          // by a step back: not kept by the browser (no-store, an unload
          // handler).
          if (again && v.slowBack) await sleep(v.slowBack);
        }
        return req.respond({ status: 200, contentType: 'text/html; charset=utf-8',
          headers: v.slowBack ? { 'Cache-Control': 'no-store' } : {},
          body: `<!doctype html><title>search</title><a id=go href="${ORIGIN}${new URL(u).searchParams.get('to') || ZIP}">result</a>` +
            (v.slowBack ? '<script>addEventListener("unload", function () {});</script>' : '') });
      }
      // No beacons: every test shares one address and one beacon budget.
      if (u.includes('/unmask/api/debug')) return req.abort();
      // The CAPTCHA's verdict is the test's: no verify budget is spent.
      if (req.method() === 'POST' && u.includes('/api/verify')) {
        return req.respond({ status: 200, contentType: 'application/json', headers: { 'Set-Cookie': '_bv=canned; Path=/' }, body: '{"ok":1}' });
      }
      const path = new URL(u).pathname;
      if (u.startsWith(ORIGIN) && path.startsWith('/__dl/')) {
        if (path === '/__dl/hold') { v.seen.push({ kind: 'hold' }); return req.respond({ status: 204, body: '' }); }
        if (path === '/__dl/start') return req.respond({ status: 200, contentType: 'text/html', body: '<!doctype html><title>start</title>' });
        const passed = (await ctx.cookies()).some(c => c.name === '_bv' && c.value);
        if (!passed) {
          v.seen.push({ kind: 'challenge' });
          // Sec-Fetch-User: what the browser puts on a navigation it counts
          // to the visitor.  Interception does not show the header, so the
          // scene says which kind of visit it plays.
          const r = await fetch(BASE + '/challenge/?_orig=' + encodeURIComponent(u.slice(ORIGIN.length)), {
            headers: Object.assign({ 'Sec-Fetch-Dest': 'document', Accept: 'text/html', 'User-Agent': ua },
              v.byUser ? { 'Sec-Fetch-User': '?1' } : {}) });
          return req.respond({ status: 403, contentType: 'text/html; charset=utf-8',
            headers: { 'Cache-Control': 'no-store, no-cache, must-revalidate' }, body: await r.text() });
        }
        const asked = { kind: 'file', referer: req.headers().referer || '', at: Date.now() };
        // The mark is read as the request goes out: the page takes it back
        // within seconds, and an answer can take longer.  The request is on
        // the list once it is whole: the scenes read the mark from there.
        const mark = asked.mark = ((await ctx.cookies()).find(c => c.name === '_bvd') || {}).value || '';
        v.seen.push(asked);
        // What nginx adds to a file's answer for the mark its request
        // carried.
        const told = {};
        if (path.startsWith('/__dl/told/')) {
          if (/^[0-9a-z]{8}$/.test(mark)) told['Set-Cookie'] = '_bvd=a.' + mark + '; Path=/; Max-Age=20; SameSite=Lax';
          if (path === '/__dl/told/late') await sleep(LATE_MS);
        }
        if (path === '/__dl/slow' || path === '/__dl/quick') {
          if (path === '/__dl/slow') await sleep(SLOW_MS);
          return req.respond({ status: 200, contentType: 'text/html; charset=utf-8', headers: { 'Cache-Control': 'no-store' }, body:
            '<!doctype html><title>landed</title><body>landed<script>window.__landed = { ref: document.referrer };</script>' });
        }
        return req.respond({ status: 200, contentType: 'application/x-zip-compressed', headers: told, body: Buffer.from('PK\x05\x06' + '\0'.repeat(18), 'latin1') });
      }
      if (u.startsWith(ORIGIN + '/unmask/static/back.html')) v.seen.push({ kind: 'relay' });
      return req.continue();
    } catch (e) {
      v.errors.push('interception: ' + e);
      try { await req.continue(); } catch (_) {}
    }
  });
  return v;
}
const files = v => v.seen.filter(s => s.kind === 'file');
const relays = v => v.seen.filter(s => s.kind === 'relay').length;
const marked = async v => (await v.ctx.cookies()).filter(c => c.name === '_bvd').map(c => c.value);
const searches = v => v.seen.filter(s => s.kind === 'search').length;
// The looks of a page that was told: the word, once and last.  On a machine
// that stalled the clock's notice may have come first; nothing else may.
const toldOnce = v => v.looks.length >= 1 && v.looks.length <= 2 && v.looks[v.looks.length - 1].how === 'started' &&
  v.looks.filter(l => l.how === 'started').length === 1;
const startedLook = v => v.looks.find(l => l.how === 'started');
// What is on screen, on either page: the relay's spinner is a div that turns.
const state = page => page.evaluate(() => {
  const up = e => e.getClientRects().length > 0 && getComputedStyle(e).visibility !== 'hidden';
  return {
    path: location.pathname,
    text: (document.body ? document.body.innerText : '').replace(/​/g, '').replace(/\s+/g, ' ').trim(),
    back: !!document.getElementById('stayBack'), again: !!document.getElementById('stayAgain'),
    spinning: [...document.querySelectorAll('div')].filter(e =>
      (e.classList.contains('spinner') || (e.style.animation || '').includes('unmask-spin')) && up(e)).length,
    hl: history.length,
  };
}).catch(e => ({ error: String(e) }));
const j = o => JSON.stringify(o);

(async () => {
  // A machine with no pointing device says so to its pages (pointer: none),
  // and the pages step back by themselves only where the visitor has a
  // mouse: the browser is told it has one (4 = fine, 2 = can hover).
  const browser = await puppeteer.launch({
    executablePath: CHROME, headless: 'new',
    args: ['--no-sandbox', '--disable-gpu',
      '--blink-settings=primaryPointerType=4,availablePointerTypes=4,primaryHoverType=2,availableHoverTypes=2'],
    defaultViewport: { width: 1280, height: 800 },
  });

  // 1) A file by its name, linked from another site.
  let v = await open(browser);
  await v.page.goto(SEARCH);
  await v.page.click('#go');
  ok(await until(() => files(v).length === 1, 30000), 'zip: the file was never asked for: ' + j(v.seen));
  let st = await state(v.page);
  ok(st.path === ZIP && !st.again && st.spinning === 1, 'zip: not the loading look while the file is fetched: ' + j(st));
  ok(relays(v) === 0, 'zip: stepped back for a file: ' + j(v.seen));
  ok(await v.page.waitForSelector('#stayAgain', { timeout: 8000 }).then(() => true, () => false), 'zip: the page never said it was left on screen');
  st = await state(v.page);
  ok(st.path === ZIP && st.text.includes(STAYED) && st.back && st.again && st.spinning === 0, 'zip: the line, both links, no spinner: ' + j(st));
  ok(!/Loading/.test(st.text), 'zip: still says it is loading: ' + j(st.text));
  // "Open it again": the same address, the loading look again, and the same wait.
  await v.page.click('#stayAgain');
  ok(await until(() => files(v).length === 2, 8000), 'zip: "Open it again" fetched nothing: ' + j(v.seen));
  st = await state(v.page);
  ok(!st.again && !st.back && st.spinning === 1 && !st.text.includes(STAYED), 'zip: not the loading look after "Open it again": ' + j(st));
  ok(await v.page.waitForSelector('#stayBack', { timeout: 8000 }).then(() => true, () => false), 'zip: no second notice');
  st = await state(v.page);
  ok(st.again && st.spinning === 0 && (st.text.match(/Open it again/g) || []).length === 1, 'zip: the second notice: ' + j(st));
  // "Back to the previous page": the page that linked to the file.
  await v.page.click('#stayBack');
  ok(await until(() => v.page.url() === SEARCH, 8000), 'zip: the back link went to ' + v.page.url());
  ok(files(v).length === 2 && v.errors.length === 0, 'zip: ' + j(v.seen) + ' ' + v.errors.join(' | '));
  await v.ctx.close();

  // 2) A download behind an address without an extension: the step back, and
  //    the relay left on screen.
  v = await open(browser);
  await v.page.goto(SEARCH + '?to=/__dl/get');
  await v.page.click('#go');
  ok(await until(() => files(v).length === 1, 30000), 'relay: the file was never asked for: ' + j(v.seen));
  ok(relays(v) === 1 && files(v)[0].referer === SEARCH, 'relay: no step back with the referrer: ' + j(v.seen));
  st = await state(v.page);
  ok(st.path === '/unmask/static/back.html' && !st.again && st.spinning === 1, 'relay: not the loading look while the file is fetched: ' + j(st));
  ok(await v.page.waitForSelector('#stayAgain', { timeout: 12000 }).then(() => true, () => false), 'relay: never said it was left on screen');
  const waited = Date.now() - files(v)[0].at;
  // Five seconds on the relay's clock; the test's own starts a little later.
  ok(waited >= 3000, 'relay: said so after ' + waited + ' ms, before a slow page had its time');
  st = await state(v.page);
  // A slow page would still be on its way: the loading line and the spinner
  // stay, the notice and the links go under them.
  ok(st.path === '/unmask/static/back.html' && st.text.includes(STAYED) && st.back && st.again && st.spinning === 1 && /Loading/.test(st.text),
    'relay: the notice under the loading line, both links, the spinner still on: ' + j(st));
  const under = await v.page.evaluate(() => {
    const top = e => e.getBoundingClientRect().top, bottom = e => e.getBoundingClientRect().bottom;
    const note = document.getElementById('stayNote'), again = document.getElementById('stayAgain');
    const ref = [...document.body.querySelectorAll('div')].find(d => /^Ref ID/.test(d.textContent) && !d.querySelector('div'));
    const line = note && note.parentNode;
    return { role: line && line.getAttribute('role'), lineTop: line && top(line), noteTop: note && top(note),
      linksTop: again && top(again), linksBottom: again && bottom(again), refTop: ref && top(ref) };
  });
  ok(under.role === 'status' && under.lineTop < under.noteTop && under.noteTop < under.linksTop && under.linksBottom <= under.refTop,
    'relay: the notice is not under the loading line, or covers the line below: ' + j(under));
  // "Open it again" steps back once more, as the relay did the first time:
  // the request carries the referrer the visit came with.
  await v.page.click('#stayAgain');
  ok(await until(() => files(v).length === 2, 8000), 'relay: "Open it again" fetched nothing: ' + j(v.seen));
  ok(files(v).length === 2 && files(v)[1].referer === SEARCH, 'relay: "Open it again" lost the referrer: ' + j(v.seen));
  st = await state(v.page);
  ok(st.path === '/unmask/static/back.html' && !st.again && !st.back && st.spinning === 1 && !st.text.includes(STAYED),
    'relay: not the loading look after "Open it again": ' + j(st));
  ok(await v.page.waitForSelector('#stayAgain', { timeout: 12000 }).then(() => true, () => false), 'relay: no second notice');
  // A reload stays put: another step back would fetch the file again.  And
  // nothing is loading now: the notice takes the loading line's place.
  await v.page.reload({ waitUntil: 'load' });
  await sleep(500);
  st = await state(v.page);
  ok(st.path === '/unmask/static/back.html' && st.text.includes(STAYED) && st.again && st.back && st.spinning === 0 && !/Loading/.test(st.text),
    'relay: after a reload: ' + j(st));
  ok(files(v).length === 2, 'relay: a reload fetched the file again: ' + j(v.seen));
  // The back link passes the file's entry, which Back alone would fetch.
  await v.page.click('#stayBack');
  ok(await until(() => v.page.url() === SEARCH + '?to=/__dl/get', 8000), 'relay: the back link went to ' + v.page.url());
  ok(files(v).length === 2 && v.errors.length === 0, 'relay: ' + j(v.seen) + ' ' + v.errors.join(' | '));
  await v.ctx.close();

  // 2b) The same address reached with no referrer: the challenge page left
  //     the plain way and does as the relay did.
  v = await open(browser);
  await v.page.goto(ORIGIN + '/__dl/get').catch(() => {});
  ok(await until(() => files(v).length === 1, 30000), 'plain: the file was never asked for: ' + j(v.seen));
  ok(relays(v) === 0, 'plain: stepped back with no referrer to keep: ' + j(v.seen));
  ok(await v.page.waitForSelector('#stayAgain', { timeout: 12000 }).then(() => true, () => false), 'plain: never said it was left on screen');
  ok(Date.now() - files(v)[0].at >= 3000, 'plain: said so after ' + (Date.now() - files(v)[0].at) + ' ms, before a slow page had its time');
  st = await state(v.page);
  const noteIn = await v.page.evaluate(() => { const n = document.getElementById('stayNote'); return n && n.parentNode.id; });
  ok(st.path === '/__dl/get' && st.text.includes(STAYED) && /Loading/.test(st.text) && st.spinning === 1 && st.again && noteIn === 'msg',
    'plain: the notice under the loading line, the spinner still on: ' + j(st) + ' in ' + noteIn);
  await v.page.click('#stayAgain');
  ok(await until(() => files(v).length === 2, 8000), 'plain: "Open it again" fetched nothing: ' + j(v.seen));
  st = await state(v.page);
  ok(!st.again && !st.text.includes(STAYED) && /Loading/.test(st.text) && st.spinning === 1, 'plain: not the loading look after "Open it again": ' + j(st));
  ok(v.errors.length === 0, 'plain: ' + v.errors.join(' | '));
  await v.ctx.close();

  // 3) A tab of its own: nothing before the page, so no back link.
  v = await open(browser);
  await v.page.evaluate(u => location.replace(u), ORIGIN + ZIP).catch(() => {});
  ok(await v.page.waitForSelector('#stayAgain', { timeout: 30000 }).then(() => true, () => false), 'own tab: never said it was left on screen: ' + j(v.seen));
  st = await state(v.page);
  ok(st.hl === 1, 'own tab: the test did not open the page as the only entry: ' + j(st));
  ok(st.again && !st.back && st.text.includes(STAYED), 'own tab: a back link with nothing to go back to: ' + j(st));
  await v.ctx.close();

  // 4) A page that is only slow: the notice comes, the page still lands, and
  //    it is fetched once, with the referrer the step back keeps.
  v = await open(browser);
  await v.page.goto(SEARCH + '?to=/__dl/slow');
  await v.page.click('#go');
  ok(await until(() => files(v).length === 1, 30000), 'slow: the page was never asked for: ' + j(v.seen));
  ok(await until(() => v.said.length > 0, SLOW_MS - 300), 'slow: no notice while the page was on its way');
  ok(v.said.length > 0 && v.said[0] - files(v)[0].at >= 3000, 'slow: the notice came ' + (v.said[0] - files(v)[0].at) + ' ms in');
  ok(await v.page.waitForFunction(() => window.__landed, { timeout: 15000 }).then(() => true, () => false), 'slow: the page never landed: ' + j(await state(v.page)));
  const landed = await v.page.evaluate(() => window.__landed).catch(() => null);
  ok(landed && landed.ref === SEARCH && v.page.url() === ORIGIN + '/__dl/slow', 'slow: landed as ' + j(landed) + ' on ' + v.page.url());
  ok(files(v).length === 1 && relays(v) === 1, 'slow: ' + j(v.seen));
  // The mark the relay left with went with it.
  ok((await marked(v)).length === 0, 'slow: a mark is left in the jar: ' + j(await marked(v)));
  await v.ctx.close();

  // 5) After the CAPTCHA (the test page leaves through _test_redirect): the
  //    line goes under "Verified", as a status line, the links under it.
  v = await open(browser);
  await v.page.goto(BASE + '/test/force-captcha?_test_redirect=' + encodeURIComponent(ZIP), { waitUntil: 'networkidle0' });
  await v.page.click('#notRobot');
  ok(await until(() => files(v).length === 1, 15000), 'card: the file was never asked for: ' + j(v.seen));
  ok(await v.page.waitForSelector('#stayAgain', { timeout: 8000 }).then(() => true, () => false), 'card: never said it was left on screen');
  const card = await v.page.evaluate(() => {
    const q = id => document.getElementById(id);
    return { head: q('captchaBusyMsg').textContent, sub: q('captchaBusySub').textContent, role: q('captchaBusySub').getAttribute('role'),
      row: q('stayRow') && q('stayRow').parentNode.id, after: q('stayRow') && q('stayRow').previousElementSibling.id };
  });
  ok(/^✓/.test(card.head) && card.sub === STAYED && card.role === 'status' && card.row === 'captchaBusy' && card.after === 'captchaBusySub',
    'card: ' + j(card));
  st = await state(v.page);
  ok(st.spinning === 0 && st.again, 'card: ' + j(st));
  // Left open past the life of the page's token, it does not turn into the
  // "expired" card, whose button would fetch the file again.
  const late = await v.page.evaluate(() => {
    window.UNMASK.ct_valid_secs = 1;
    document.dispatchEvent(new Event('visibilitychange'));
    const e = document.getElementById('ctExpired'), s = document.getElementById('stayAgain');
    return { expired: !!e && e.style.display !== 'none', again: !!s && s.getClientRects().length > 0 };
  });
  ok(!late.expired && late.again, 'card: the token ran out and the notice went: ' + j(late));
  await v.ctx.close();

  // 6) The relay's own drawing of it, from a look handed to it: the line
  //    where the loading one was and as wide as the card allows, what stood
  //    below moved down, the card grown, the links in the type they are given.
  //    mark.stayed makes it say so at once; 1, as after leaving by address,
  //    so "Again" asks for the address rather than stepping back.
  v = await open(browser);
  await v.page.goto(ORIGIN + '/__dl/start');
  await v.page.goto(ORIGIN + '/__dl/start?2');
  await v.page.evaluate(() => sessionStorage.setItem('unmask_back', JSON.stringify({ to: '/__dl/hold', t: Date.now(), stayed: 1,
    stay: { msg: 'It stayed.', back: 'Go back', again: 'Again', st: {}, rt: { color: 'rgb(1, 2, 3)', fontSize: '20px', fontFamily: 'sans-serif' } },
    look: { bg: 'rgb(240, 240, 240)', bgi: 'none', title: 'Check', lang: 'en', dir: 'ltr', parts: [
      { k: 'box', x: 250, y: 150, w: 300, h: 200, c: 'rgb(255, 255, 255)', br: '12px', sh: 'none', bw: '0px', bs: 'none', bc: 'rgb(0, 0, 0)', pl: 30, pr: 30 },
      { k: 'spin', x: 380, y: 170, w: 40, h: 40, c: 'rgb(10, 20, 30)', r: 'rgb(40, 50, 60)', bw: '4px' },
      { k: 'text', x: 350, y: 226, w: 100, h: 20, t: 'Verified', st: { color: 'rgb(0, 100, 0)', fontSize: '14px', lineHeight: '20px', fontFamily: 'sans-serif' } },
      { k: 'text', x: 340, y: 256, w: 120, h: 20, s: 1, t: 'Connecting...', st: { color: 'rgb(7, 8, 9)', fontSize: '14px', lineHeight: '20px', fontFamily: 'sans-serif' } },
      { k: 'text', x: 300, y: 380, w: 200, h: 16, t: 'Ref ID: 1', st: { color: 'rgb(9, 9, 9)', fontSize: '12px', lineHeight: '16px', fontFamily: 'monospace' } },
    ] } })));
  await v.page.goto(ORIGIN + '/unmask/static/back.html');
  await sleep(400);
  const drew = await v.page.evaluate(() => {
    const divs = [...document.body.querySelectorAll('div')];
    const box = e => { const r = e.getBoundingClientRect(); return { x: r.left, y: r.top, w: r.width, h: r.height }; };
    const line = divs.find(d => d.firstChild && d.firstChild.nodeValue === 'It stayed.');
    const row = line && line.querySelector('div');
    const spin = divs.find(d => (d.style.animation || '').includes('unmask-spin'));
    const cardEl = divs.find(d => d.style.borderRadius === '12px');
    const ref = divs.find(d => d.textContent === 'Ref ID: 1'), head = divs.find(d => d.textContent === 'Verified');
    return { path: location.pathname, line: line && box(line), align: line && line.style.textAlign, role: line && line.getAttribute('role'),
      row: row && { color: getComputedStyle(row).color, size: getComputedStyle(row).fontSize },
      links: [...document.querySelectorAll('a')].map(a => a.id + '=' + a.textContent),
      spin: spin && getComputedStyle(spin).visibility, card: cardEl && box(cardEl), ref: ref && box(ref), head: head && box(head) };
  });
  const grow = drew.line ? Math.round(drew.line.h - 20) : 0;
  ok(drew.path === '/unmask/static/back.html' && !v.seen.some(s => s.kind === 'hold'), 'relay drawing: it left on its own: ' + j(v.seen) + ' ' + j(drew));
  ok(drew.line && drew.line.x === 280 && drew.line.y === 256 && drew.line.w === 240 && drew.align === 'center' && drew.role === 'status' && grow > 20,
    'relay drawing: the line is not on the card where the loading one was: ' + j(drew));
  ok(drew.links.join() === 'stayBack=Go back,stayAgain=Again' && drew.row && drew.row.color === 'rgb(1, 2, 3)' && drew.row.size === '18px',
    'relay drawing: the links: ' + j(drew));
  ok(drew.spin === 'hidden' && drew.head && drew.head.y === 226, 'relay drawing: the spinner turns, or the line above moved: ' + j(drew));
  ok(drew.card && drew.card.h === 200 + grow && drew.ref && drew.ref.y === 380 + grow, 'relay drawing: the card did not grow or the line below did not move: ' + j(drew));
  // "Again": the look it was handed, and the address asked for.
  await v.page.click('#stayAgain');
  ok(await until(() => v.seen.some(s => s.kind === 'hold'), 5000), 'relay drawing: "Again" asked for nothing: ' + j(v.seen));
  st = await state(v.page);
  ok(!st.again && st.spinning === 1 && st.text.includes('Connecting...'), 'relay drawing: not the loading look after "Again": ' + j(st));
  ok(v.errors.length === 0, 'relay drawing: ' + v.errors.join(' | '));
  await v.ctx.close();

  // 7) Told by nginx, after a step back: the relay says that the download
  //    started, without waiting for its clock, and goes on by itself to the
  //    page before the check.
  v = await open(browser);
  await v.page.goto(SEARCH + '?to=/__dl/told/get');
  await v.page.click('#go');
  ok(await until(() => files(v).length === 1, 30000), 'told: the file was never asked for: ' + j(v.seen));
  ok(relays(v) === 1 && files(v)[0].referer === SEARCH && /^[0-9a-z]{8}$/.test(files(v)[0].mark || ''),
    'told: the step back went out without its mark or its referrer: ' + j(v.seen));
  ok(await until(() => startedLook(v), 12000), 'told: the relay never said the download started: ' + j(v.looks));
  let look = startedLook(v) || {};
  ok(look.how === 'started' && look.path === '/unmask/static/back.html' && !look.loading && !look.clock && look.back && look.spinning === 0,
    'told: not the line alone, with both links and no spinner: ' + j(v.looks));
  ok(await until(() => v.page.url() === SEARCH + '?to=/__dl/told/get', 8000), 'told: did not go on to the page before the check: ' + v.page.url());
  ok(toldOnce(v) && files(v).length === 1, 'told: ' + j(v.looks) + ' ' + j(v.seen));
  ok((await marked(v)).length === 0, 'told: a cookie is left in the jar: ' + j(await marked(v)));
  ok(v.errors.length === 0, 'told: ' + v.errors.join(' | '));
  await v.ctx.close();

  // 8) The same for a file by its name: no relay, and the challenge page
  //    says so without waiting the two seconds its clock gives such an
  //    address.
  v = await open(browser);
  await v.page.goto(SEARCH + '?to=/__dl/told/notes.zip');
  await v.page.click('#go');
  ok(await until(() => files(v).length === 1, 30000), 'told zip: the file was never asked for: ' + j(v.seen));
  ok(relays(v) === 0 && /^[0-9a-z]{8}$/.test(files(v)[0].mark || ''), 'told zip: stepped back, or left without a mark: ' + j(v.seen));
  ok(await until(() => startedLook(v), 12000), 'told zip: the page never said the download started: ' + j(v.looks));
  look = startedLook(v) || {};
  ok(look.how === 'started' && look.path === '/__dl/told/notes.zip' && !look.loading && !look.clock && look.back && look.spinning === 0,
    'told zip: not the line alone, with both links and no spinner: ' + j(v.looks));
  ok(await until(() => v.page.url() === SEARCH + '?to=/__dl/told/notes.zip', 8000), 'told zip: did not go back to the linking page: ' + v.page.url());
  ok(toldOnce(v) && files(v).length === 1, 'told zip: ' + j(v.looks) + ' ' + j(v.seen));
  ok((await marked(v)).length === 0, 'told zip: a cookie is left in the jar: ' + j(await marked(v)));
  ok(v.errors.length === 0, 'told zip: ' + v.errors.join(' | '));
  await v.ctx.close();

  // 8b) The back link and the page's own step back, with the page before
  //     the check slow to come, so that whichever step is taken first is
  //     still on its way when the other would follow.  The browser counts a
  //     second step from the entry it is already going to, and would pass
  //     the page the visitor was on.  Clicked ahead of the page's own step,
  //     the back link calls that one off; clicked after it, neither link
  //     does anything ("Open it again" is a step as well, on the relay).
  //     Two entries stand before that page, so a step too many shows on
  //     either page (the relay's goes two back).
  for (const to of ['/__dl/told/notes.zip', '/__dl/told/get']) for (const when of ['before', 'during', 'again during']) {
    const name = 'told, link ' + when + ' the step (' + to + '): ';
    v = await open(browser);
    v.slowBack = 4000;
    await v.page.goto(ORIGIN + '/__dl/start');
    await v.page.goto(ORIGIN + '/__dl/start?second');
    await v.page.goto(SEARCH + '?to=' + to);
    await v.page.click('#go');
    ok(await until(() => startedLook(v), 30000), name + 'the page never said the download started: ' + j(v.seen));
    // Where the link is, asked now: the click must not wait on the page.
    const at = await v.page.evaluate(id => {
      const r = document.getElementById(id).getBoundingClientRect();
      return { x: r.left + r.width / 2, y: r.top + r.height / 2 };
    }, when === 'again during' ? 'stayAgain' : 'stayBack').catch(() => null);
    ok(at, name + 'no link to click');
    if (when !== 'before') ok(await until(() => searches(v) === 2, 8000), name + 'the page did not step back by itself: ' + j(v.seen));
    if (at) await v.page.mouse.click(at.x, at.y);
    ok(await until(() => v.page.url() === SEARCH + '?to=' + to, 12000), name + 'went to ' + v.page.url());
    await sleep(800);
    ok(v.page.url() === SEARCH + '?to=' + to, name + 'did not stay on the page before the check: ' + v.page.url());
    ok(searches(v) === 2 && files(v).length === 1 && v.errors.length === 0, name + j(v.seen) + ' ' + v.errors.join(' | '));
    await v.ctx.close();
  }

  // 9) A tab of its own: the line, no back link, and the page stays -- there
  //    is nothing to step back to.
  v = await open(browser);
  await v.page.evaluate(u => location.replace(u), ORIGIN + '/__dl/told/notes.zip').catch(() => {});
  ok(await until(() => v.looks.length > 0, 30000), 'told, own tab: the page never said the download started: ' + j(v.seen));
  await sleep(2500);
  st = await state(v.page);
  ok(st.hl === 1 && st.path === '/__dl/told/notes.zip', 'told, own tab: the page left: ' + j(st));
  ok(st.text.includes(STARTED) && !st.text.includes(STAYED) && st.again && !st.back && st.spinning === 0, 'told, own tab: ' + j(st));
  ok(v.looks.length === 1 && files(v).length === 1, 'told, own tab: ' + j(v.looks) + ' ' + j(v.seen));
  await v.ctx.close();

  // 10) Another tab's mark in the jar as the page leaves: the two requests
  //     can go out with either mark, so the page says what it was told and
  //     leaves the step to the visitor.
  v = await open(browser);
  await v.page.goto(SEARCH + '?to=/__dl/told/notes.zip');
  await v.page.setCookie({ name: '_bvd', value: 'zzzzzzzz', url: ORIGIN + '/' });
  await v.page.click('#go');
  ok(await until(() => v.looks.length > 0, 30000), 'told, two tabs: the page never said the download started: ' + j(v.seen));
  await sleep(2500);
  st = await state(v.page);
  ok(st.path === '/__dl/told/notes.zip' && st.text.includes(STARTED) && st.back && st.again, 'told, two tabs: stepped back by itself, or said nothing: ' + j(st));
  await v.page.click('#stayBack');
  ok(await until(() => v.page.url() === SEARCH + '?to=/__dl/told/notes.zip', 8000), 'told, two tabs: the back link went to ' + v.page.url());
  ok(files(v).length === 1 && v.errors.length === 0, 'told, two tabs: ' + j(v.seen) + ' ' + v.errors.join(' | '));
  await v.ctx.close();

  // 10b) A browser that is not a desktop Chromium (no userAgentData): the
  //      line and the links, and the step is the visitor's.  Its relay keeps
  //      the line over a reload and fetches nothing; "Open it again" steps
  //      back once more, and is told again.
  v = await open(browser, () => { Object.defineProperty(navigator, 'userAgentData', { get: () => undefined }); });
  await v.page.goto(SEARCH + '?to=/__dl/told/get');
  await v.page.click('#go');
  ok(await until(() => v.looks.length > 0, 30000), 'told, other browser: the relay never said the download started: ' + j(v.seen));
  await sleep(2500);
  st = await state(v.page);
  ok(st.path === '/unmask/static/back.html' && st.text.includes(STARTED) && !st.text.includes(STAYED) && st.back && st.again && st.spinning === 0,
    'told, other browser: stepped back by itself, or said nothing: ' + j(st));
  await v.page.reload({ waitUntil: 'load' });
  await sleep(500);
  st = await state(v.page);
  ok(st.path === '/unmask/static/back.html' && st.text.includes(STARTED) && !/Loading/.test(st.text) && st.back && st.again && st.spinning === 0,
    'told, other browser: after a reload: ' + j(st));
  ok(files(v).length === 1, 'told, other browser: a reload fetched the file again: ' + j(v.seen));
  await v.page.click('#stayAgain');
  ok(await until(() => files(v).length === 2, 8000), 'told, other browser: "Open it again" fetched nothing: ' + j(v.seen));
  ok(files(v)[1] && files(v)[1].referer === SEARCH && /^[0-9a-z]{8}$/.test(files(v)[1].mark || '') && files(v)[1].mark !== files(v)[0].mark,
    'told, other browser: "Open it again" lost the referrer, or went out with no mark of its own: ' + j(v.seen));
  ok(await until(async () => (await state(v.page)).text.includes(STARTED), 6000), 'told, other browser: not told the second time: ' + j(await state(v.page)));
  await v.page.click('#stayBack');
  ok(await until(() => v.page.url() === SEARCH + '?to=/__dl/told/get', 8000), 'told, other browser: the back link went to ' + v.page.url());
  ok(v.errors.length === 0, 'told, other browser: ' + v.errors.join(' | '));
  await v.ctx.close();

  // 10c) A Chromium on a tablet says "not mobile" as a desktop does, and
  //      names its platform: the step stays the visitor's there too.
  v = await open(browser, () => {
    Object.defineProperty(navigator, 'userAgentData', { get: () => ({ mobile: false, platform: 'Android', brands: [] }) });
  });
  await v.page.goto(SEARCH + '?to=/__dl/told/notes.zip');
  await v.page.click('#go');
  ok(await until(() => v.looks.length > 0, 30000), 'told, tablet: the page never said the download started: ' + j(v.seen));
  await sleep(2500);
  st = await state(v.page);
  ok(st.path === '/__dl/told/notes.zip' && st.text.includes(STARTED) && st.back && st.again, 'told, tablet: stepped back by itself, or said nothing: ' + j(st));
  ok(files(v).length === 1 && v.errors.length === 0, 'told, tablet: ' + j(v.seen) + ' ' + v.errors.join(' | '));
  await v.ctx.close();

  // 10d) One showing the desktop site names a desktop's platform as well.
  //      What it has is a touch screen and no mouse: the step stays the
  //      visitor's, on the relay as on the challenge page.
  for (const to of ['/__dl/told/notes.zip', '/__dl/told/get']) {
    const name = 'told, touch screen (' + to + '): ';
    v = await open(browser, null, { touch: true });
    await v.page.goto(SEARCH + '?to=' + to);
    await v.page.click('#go');
    ok(await until(() => startedLook(v), 30000), name + 'the page never said the download started: ' + j(v.seen));
    // Asked of the page that was told, while it is surely still there.
    const told = await v.page.evaluate(() => ({ fine: matchMedia('(hover: hover) and (pointer: fine)').matches,
      platform: navigator.userAgentData && navigator.userAgentData.platform, mobile: navigator.userAgentData && navigator.userAgentData.mobile })).catch(e => String(e));
    ok(told && told.fine === false && told.platform === 'Linux' && told.mobile === false, name + 'the test did not set the scene: ' + j(told));
    await sleep(2500);
    st = await state(v.page);
    ok(st.path === (to.endsWith('.zip') ? to : '/unmask/static/back.html') && st.text.includes(STARTED) && st.back && st.again,
      name + 'stepped back by itself, or said nothing: ' + j(st));
    ok(files(v).length === 1 && v.errors.length === 0, name + j(v.seen) + ' ' + v.errors.join(' | '));
    await v.ctx.close();
  }

  // 11) An answer that takes longer than the clock: the clock's notice
  //     first, under the loading line, then nginx's word in its place.
  v = await open(browser);
  await v.page.goto(SEARCH + '?to=/__dl/told/late');
  await v.page.click('#go');
  ok(await until(() => files(v).length === 1, 30000), 'told late: the file was never asked for: ' + j(v.seen));
  ok(await until(() => v.looks.some(l => l.how === 'started'), LATE_MS + 8000), 'told late: never said the download started: ' + j(v.looks));
  ok(v.looks.length === 2 && v.looks[0].how === 'slow' && v.looks[0].loading && v.looks[0].clock && v.looks[0].spinning === 1,
    'told late: no notice by the clock first, under the loading line: ' + j(v.looks));
  look = v.looks[1] || {};
  ok(look.how === 'started' && !look.loading && !look.clock && look.back && look.spinning === 0, 'told late: the word did not take the notice\'s place: ' + j(v.looks));
  ok(await until(() => v.page.url() === SEARCH + '?to=/__dl/told/late', 8000), 'told late: did not go on to the page before the check: ' + v.page.url());
  ok(files(v).length === 1 && v.errors.length === 0, 'told late: ' + j(v.seen) + ' ' + v.errors.join(' | '));
  await v.ctx.close();

  // 12) A visit the visitor did not start: the page before sent them on by
  //     itself, and would again when a step back loads it once more.  The
  //     line and the links, and the step is the visitor's -- on the relay,
  //     which has it from the challenge page, as well.
  for (const to of ['/__dl/told/notes.zip', '/__dl/told/get']) {
    const name = 'told, sent on by a page (' + to + '): ';
    v = await open(browser);
    v.byUser = false;
    await v.page.goto(SEARCH + '?to=' + to);
    await v.page.click('#go');
    ok(await until(() => startedLook(v), 30000), name + 'the page never said the download started: ' + j(v.seen));
    await sleep(2500);
    st = await state(v.page);
    ok(st.path === (to.endsWith('.zip') ? to : '/unmask/static/back.html') && st.text.includes(STARTED) && st.back && st.again && st.spinning === 0,
      name + 'stepped back by itself, or said nothing: ' + j(st));
    // A page that left has no link; what it did is said above.
    await v.page.click('#stayBack').catch(() => {});
    ok(await until(() => v.page.url() === SEARCH + '?to=' + to, 8000), name + 'the back link went to ' + v.page.url());
    ok(files(v).length === 1 && v.errors.length === 0, name + j(v.seen) + ' ' + v.errors.join(' | '));
    await v.ctx.close();
  }

  // 13) An ordinary pass: the page that was asked for comes, and the mark
  //     goes with the page that wrote it -- well before the three seconds
  //     that would take it anyway.  After a step back, and the plain way.
  for (const from of [SEARCH + '?to=/__dl/quick', '']) {
    const name = 'page (' + (from ? 'step back' : 'plain') + '): ';
    v = await open(browser);
    if (from) { await v.page.goto(from); await v.page.click('#go'); } else await v.page.goto(ORIGIN + '/__dl/quick').catch(() => {});
    ok(await v.page.waitForFunction(() => window.__landed, { timeout: 30000 }).then(() => true, () => false), name + 'the page never landed: ' + j(v.seen));
    const left = await marked(v), took = files(v).length ? Date.now() - files(v)[0].at : -1;
    ok(files(v).length === 1 && relays(v) === (from ? 1 : 0) && /^[0-9a-z]{8}$/.test(files(v)[0].mark || ''),
      name + 'not fetched once, with a mark: ' + j(v.seen));
    // Past that, the clock has taken the mark and the check says nothing.
    if (took >= 0 && took < 2500) ok(left.length === 0, name + 'a mark is left in the jar ' + took + ' ms in: ' + j(left));
    else console.log('note download-stay: ' + name + 'asked ' + took + ' ms in, too late to tell who took the mark');
    ok(v.said.length === 0 && v.looks.length === 0 && v.errors.length === 0, name + 'a notice on an ordinary pass: ' + j(v.looks) + ' ' + v.errors.join(' | '));
    await v.ctx.close();
  }

  await browser.close();
  if (fails.length) {
    console.error('FAIL download-stay:\n  ' + fails.join('\n  '));
    process.exit(1);
  }
  console.log('ok download-stay');
  process.exit(0);
})().catch(e => {
  // What had already failed says more than the step that then threw.
  console.error('ERROR download-stay: ' + (e.stack || e) + (fails.length ? '\n  after:\n  ' + fails.join('\n  ') : ''));
  process.exit(1);
});
