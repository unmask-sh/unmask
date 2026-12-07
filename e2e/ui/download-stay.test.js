// A pass whose address is a file (2026-12-07).  The browser hands the answer
// to its downloads and keeps on screen the page that asked for it: the
// challenge page, or the relay after a step back.  Both went on saying the
// site was loading, with a spinner, for as long as the tab stayed open, and a
// reload of the relay fetched the file again.  No event tells a page that its
// navigation ended as a download, so it goes by the clock (challenge.js
// showStayed, back.html).  Still here two seconds after leaving for an
// address that ends as a file's does, it stops the spinner and says what a
// file would have done; after five seconds for any other address it says so
// under the loading line, which stays with its spinner, since a slow page is
// still on its way.  Either way it offers the page before the check and the
// same address once more.
//
// The site is served here by request interception under <origin>/__dl/, as
// nginx would: the daemon's real challenge page until the pass cookie is set,
// then a zip (or, for /__dl/slow, a page that takes its time).  Checked:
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
//      allows, moves what stood below it down and lets the card grow.
//
// Driven by run.sh. Env: UI_E2E_BASE, CHROME_BIN.
const puppeteer = require('puppeteer-core');

const BASE = process.env.UI_E2E_BASE || 'http://127.0.0.1:9815/unmask';
const CHROME = process.env.CHROME_BIN || '/usr/bin/chromium-browser';
const ORIGIN = new URL(BASE).origin;
const SEARCH = 'http://search.test/';
const ZIP = '/__dl/book/notes.zip';
const STAYED = 'If this was a file, your download has started.';
// Longer than the relay's five seconds by a margin a loaded machine keeps.
const SLOW_MS = 8000;

const fails = [];
const ok = (c, m) => { if (!c) fails.push(m); };
const sleep = ms => new Promise(r => setTimeout(r, ms));
const until = async (f, ms) => {
  const end = Date.now() + ms;
  while (Date.now() < end) { if (await f()) return true; await sleep(50); }
  return false;
};
// A stuck navigation must not hold the whole run.
setTimeout(() => { console.error('ERROR download-stay: watchdog'); process.exit(1); }, 240000).unref();

// A page of a fresh context, wired as the site.
async function open(browser) {
  const ctx = await browser.createBrowserContext();
  const page = await ctx.newPage();
  // A plain Chrome name: the daemon sends a HeadlessChrome UA straight to the
  // CAPTCHA, and the proof-of-work is the path most passes take.
  const ua = (await browser.userAgent()).replace('HeadlessChrome', 'Chrome');
  await page.setUserAgent(ua);
  // The answer is still a download with nowhere to save it; nothing is written.
  const cdp = await page.createCDPSession();
  await cdp.send('Browser.setDownloadBehavior', { behavior: 'deny', browserContextId: ctx.id }).catch(() => {});
  const v = { ctx, page, seen: [], errors: [], said: [] };
  page.on('pageerror', e => v.errors.push(String(e)));
  // The notice, reported by the page itself: while a navigation is pending
  // (the slow page) the browser answers nothing the test asks the page.
  page.on('console', m => { if (m.text() === 'stay-notice') v.said.push(Date.now()); });
  await page.evaluateOnNewDocument(() => {
    const iv = setInterval(() => {
      if (!document.getElementById('stayAgain')) return;
      clearInterval(iv);
      console.log('stay-notice');
    }, 100);
  });
  await page.setRequestInterception(true);
  page.on('request', async req => {
    const u = req.url();
    try {
      if (u.startsWith(SEARCH)) {
        return req.respond({ status: 200, contentType: 'text/html; charset=utf-8',
          body: `<!doctype html><title>search</title><a id=go href="${ORIGIN}${new URL(u).searchParams.get('to') || ZIP}">result</a>` });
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
          const r = await fetch(BASE + '/challenge/?_orig=' + encodeURIComponent(u.slice(ORIGIN.length)), {
            headers: { 'Sec-Fetch-Dest': 'document', Accept: 'text/html', 'User-Agent': ua } });
          return req.respond({ status: 403, contentType: 'text/html; charset=utf-8',
            headers: { 'Cache-Control': 'no-store, no-cache, must-revalidate' }, body: await r.text() });
        }
        v.seen.push({ kind: 'file', referer: req.headers().referer || '', at: Date.now() });
        if (path === '/__dl/slow') {
          await sleep(SLOW_MS);
          return req.respond({ status: 200, contentType: 'text/html; charset=utf-8', headers: { 'Cache-Control': 'no-store' }, body:
            '<!doctype html><title>landed</title><body>landed<script>window.__landed = { ref: document.referrer };</script>' });
        }
        return req.respond({ status: 200, contentType: 'application/x-zip-compressed', body: Buffer.from('PK\x05\x06' + '\0'.repeat(18), 'latin1') });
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
  const browser = await puppeteer.launch({
    executablePath: CHROME, headless: 'new',
    args: ['--no-sandbox', '--disable-gpu'], defaultViewport: { width: 1280, height: 800 },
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
