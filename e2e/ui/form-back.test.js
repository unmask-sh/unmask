// A form that meets the challenge is challenged where it was sent.  A pass
// then says that the form has not gone out, with a link back to the page the
// form is on: the browser puts back what was typed, and the visitor sends it
// again, this time with the pass (challenge.js returnToForm).  Sending the
// visitor back to that page to pass there would not do: it may not be
// challenged itself (a location without protect.inc, a bypass path), and then
// the form comes back empty at every try.  Stepping back without a word would
// not either: the page looks as it did when the form was sent, and one that
// turned its button off against a second click comes back with the button off.
//
// The site is a server of this spec's own, in nginx's place: the form's pages
// and /send, which hands a request without the pass cookie to the daemon's
// challenge route, method and headers as they came, and answers one that has
// it by saying what arrived.  /unmask/ goes to the daemon; the beacons do not,
// every spec has one address and one budget.
//
// Checked:
//   1. the form is challenged at the first try; the pass says that it was not
//      sent, in the place of the loading line, no spinner, and waits; the link
//      leads back to the form with the text still there, and sent again it
//      arrives, text and all; nothing asks for /send with a GET;
//   2. a form that opens a tab of its own has no page to go back to there: the
//      form's page is opened in it, and can be sent from there;
//   3. so it is for a form in a frame, whose page around it stays where it is;
//      for a form another site sent, the address is opened, as it always was;
//   4. a challenge that comes back for the form sent again says so again;
//   5. a browser that has to answer the CAPTCHA is asked at once, not after two
//      reloads that would each open the address instead of the form, and is
//      told on the card, under "Verified";
//   6. a step back that leads nowhere does not leave the visitor waiting: the
//      form's page is opened after all;
//   7. a page that sends its form by itself is loaded again, and sends it: put
//      back as it was left it would only stand there.  Challenged once more, it
//      does not go round: the address is opened;
//   8. a page that turns its button off comes back with the button off, and a
//      reload, which the line names, brings it back to life;
//   9. where the challenge's script does not arrive, the page loads the form's
//      page, and the form sent from there gets a page that has the script.
//
// Driven by run.sh. Env: UI_E2E_BASE, CHROME_BIN.
const http = require('http');
const puppeteer = require('puppeteer-core');

const BASE = process.env.UI_E2E_BASE || 'http://127.0.0.1:9815/unmask';
const CHROME = process.env.CHROME_BIN || '/usr/bin/chromium-browser';
const DAEMON = new URL(BASE);

const fails = [];
const ok = (c, m) => { if (!c) fails.push(m); };
const sleep = ms => new Promise(r => setTimeout(r, ms));
const until = async (f, ms) => {
  const end = Date.now() + ms;
  while (Date.now() < end) { if (await f().catch(() => false)) return true; await sleep(50); }
  return false;
};
// A stuck navigation must not hold the whole run.
setTimeout(() => { console.error('ERROR form-back: watchdog'); process.exit(1); }, 360000).unref();

const form = (action, target) => `<form id=f method=post action="${action}"${target ? ` target="${target}"` : ''}>` +
  '<input id=n name=n><textarea id=m name=m></textarea><button id=go>send</button></form>';
const seen = [];
// noScript: the challenge's script is a file beside the page, as it is behind
// the module's nginx, and the file does not arrive; asked: how often it was.
let port = 0, noScript = false, asked = 0;
const UNSENT = 'Your form has not been sent yet.';

const site = http.createServer((q, a) => {
  const u = new URL(q.url, 'http://127.0.0.1');
  const page = (title, body) => { a.writeHead(200, { 'Content-Type': 'text/html; charset=utf-8' }); a.end(`<!doctype html><title>${title}</title>${body}`); };
  // To the daemon, as nginx's proxy hands a request on.
  const daemon = (path, headers) => {
    const p = http.request({ host: DAEMON.hostname, port: DAEMON.port, path, method: q.method, headers }, r => { a.writeHead(r.statusCode, r.headers); r.pipe(a); });
    p.on('error', e => { a.writeHead(502); a.end(String(e)); });
    q.pipe(p);
  };
  if (/^\/unmask\/api\/(debug|bvj)/.test(u.pathname)) { q.resume(); a.writeHead(204); return a.end(); }
  if (u.pathname === '/unmask/api/verify') { // the CAPTCHA's verdict is the spec's
    q.resume(); a.writeHead(200, { 'Content-Type': 'application/json', 'Set-Cookie': '_bv=canned; Path=/' }); return a.end('{"ok":1}');
  }
  if (noScript && /^\/unmask\/static\/challenge\.\w+\.js$/.test(u.pathname)) { asked++; a.writeHead(404); return a.end(); }
  if (u.pathname.startsWith('/unmask/')) return daemon(q.url, q.headers);
  if (u.pathname === '/form') return page('form', form('/send' + u.search, u.searchParams.get('target')));
  if (u.pathname === '/button-off') return page('button off', form('/send') + '<script>document.getElementById("f").addEventListener("submit", function(){ document.getElementById("go").disabled = true; })</script>');
  if (u.pathname === '/by-itself') return page('by itself', form('/send' + u.search) + '<script>setTimeout(function(){ document.getElementById("n").value = "auto"; document.getElementById("f").submit(); }, 300)</script>');
  if (u.pathname === '/framed') return page('framed', '<h1>around it</h1><iframe id=w src="/form"></iframe>');
  if (u.pathname !== '/send') { a.writeHead(404); return a.end(); }
  const times = seen.filter(s => s.kind === 'challenge').length;
  const passed = /(?:^|;\s*)_bv=[^;]/.test(q.headers.cookie || '') && times >= Number(u.searchParams.get('times') || 1);
  seen.push({ kind: passed ? 'site' : 'challenge', method: q.method });
  if (!passed) {
    return daemon('/unmask/challenge/?_orig=' + encodeURIComponent(q.url),
      Object.assign({}, q.headers, { 'X-Original-URI': q.url, 'X-Original-Host': '127.0.0.1' }, noScript ? { 'X-Unmask-Local-Port': '80' } : {}));
  }
  let body = '';
  q.on('data', c => { body += c; });
  q.on('end', () => page('arrived', `<p id=got>${q.method} ${new URLSearchParams(body).get('n') || '-'} ${new URLSearchParams(body).get('m') || '-'}</p>`));
});
// Another site than 127.0.0.1, with a form that is sent here.
const other = http.createServer((q, a) => {
  a.writeHead(200, { 'Content-Type': 'text/html; charset=utf-8' });
  a.end('<!doctype html><title>the other site</title>' + form(`http://127.0.0.1:${port}/send`));
});
const listen = s => new Promise(r => s.listen(0, '127.0.0.1', () => r(s.address().port)));

(async () => {
  port = await listen(site);
  const otherPort = await listen(other);
  const HERE = 'http://127.0.0.1:' + port;
  // A plain Chrome name for every tab, the ones a form opens included: the
  // daemon sends a HeadlessChrome straight to the CAPTCHA, and the proof of
  // work is the path most passes take.
  const probe = await puppeteer.launch({ executablePath: CHROME, headless: 'new', args: ['--no-sandbox', '--disable-gpu'] });
  const ua = (await probe.userAgent()).replace('HeadlessChrome', 'Chrome');
  await probe.close();
  const browser = await puppeteer.launch({
    executablePath: CHROME, headless: 'new',
    args: ['--no-sandbox', '--disable-gpu', '--user-agent=' + ua], defaultViewport: { width: 1280, height: 800 },
  });

  const errors = [];
  const visit = async (url, before) => {
    seen.length = 0;
    const ctx = await browser.createBrowserContext();
    const page = await ctx.newPage();
    page.on('pageerror', e => errors.push(String(e)));
    if (before) await page.evaluateOnNewDocument(before);
    await page.goto(url);
    return { ctx, page };
  };
  const fill = async (f, n, m) => { await f.type('#n', n); await f.type('#m', m); };
  const title = (f, want) => until(async () => (await f.title()) === want, 20000);
  const typed = f => f.evaluate(() => [document.getElementById('n').value, document.getElementById('m').value]);
  const got = f => f.$eval('#got', e => e.textContent);
  const requests = () => seen.map(s => s.kind + ' ' + s.method).join(', ');

  // What the challenge page says and offers once it is passed.
  const told = p => p.waitForFunction(w => (document.body.innerText || '').replace(/\s+/g, ' ').includes(w), { timeout: 20000 }, UNSENT).then(() => true, () => false);
  const look = p => p.evaluate(() => {
    const up = e => !!e && e.getClientRects().length > 0 && getComputedStyle(e).visibility !== 'hidden';
    return { text: (document.body.innerText || '').replace(/\s+/g, ' ').trim(), back: up(document.getElementById('stayBack')),
      again: !!document.getElementById('stayAgain'), spinning: [...document.querySelectorAll('.spinner, #powProgress')].filter(up).length };
  });
  const goBack = p => p.click('#stayBack').catch(e => { fails.push('no link back to the form: ' + e); });

  // 1) The form's page, not challenged itself.
  let v = await visit(HERE + '/form');
  await fill(v.page, 'Hanako', 'two lines');
  await v.page.click('#go');
  ok(await told(v.page), 'the form: the pass did not say that it was not sent, at ' + v.page.url() + ' (' + requests() + ')');
  let l = await look(v.page);
  ok(l.back && !l.again && l.spinning === 0 && !/Loading/.test(l.text), 'the form: what the page shows: ' + JSON.stringify(l));
  await sleep(1500);
  ok(new URL(v.page.url()).pathname === '/send', 'the form: the page did not wait for the visitor, but went to ' + v.page.url());
  await goBack(v.page);
  ok(await title(v.page, 'form'), 'the form: the link did not lead back to it, but to ' + v.page.url() + ' (' + requests() + ')');
  let text = await typed(v.page).catch(e => String(e));
  ok(JSON.stringify(text) === '["Hanako","two lines"]', 'the form: what was typed came back as ' + JSON.stringify(text));
  await v.page.click('#go');
  ok(await title(v.page, 'arrived') && (await got(v.page)) === 'POST Hanako two lines',
    'the form: sent again, it did not arrive as it was typed: ' + await got(v.page).catch(e => String(e)));
  ok(requests() === 'challenge POST, site POST', 'the form: the requests for its address were: ' + requests());
  await v.ctx.close();

  // 2) A form that opens a tab.
  v = await visit(HERE + '/form?target=_blank');
  await fill(v.page, 'a', 'b');
  const opened = new Promise(r => v.ctx.once('targetcreated', t => r(t.page())));
  await v.page.click('#go');
  const tab = await opened;
  ok(await title(tab, 'form') && tab.url() === HERE + '/form?target=_blank', 'a tab of its own: it did not open the form\'s page, but ' + tab.url());
  ok(requests() === 'challenge POST', 'a tab of its own: the requests were: ' + requests());
  ok(JSON.stringify(await typed(v.page)) === '["a","b"]', 'a tab of its own: the form lost what was typed');
  await v.ctx.close();

  // 3) Another site's form, and a form in a frame.
  v = await visit('http://localhost:' + otherPort + '/');
  await fill(v.page, 'a', 'b');
  await v.page.click('#go');
  ok(await title(v.page, 'arrived') && (await got(v.page)) === 'GET - -', 'another site: it did not open the address, but ' + v.page.url());
  ok(requests() === 'challenge POST, site GET', 'another site: the requests were: ' + requests());
  await v.ctx.close();

  v = await visit(HERE + '/framed');
  const frame = await (await v.page.waitForSelector('#w')).contentFrame();
  await frame.waitForSelector('#go');
  await fill(frame, 'a', 'b');
  await frame.click('#go');
  ok(await until(async () => seen.length === 1 && JSON.stringify(await typed(frame)) === '["",""]', 20000), 'in a frame: the form\'s page did not come back: ' + frame.url() + ' (' + requests() + ')');
  ok((await v.page.title()) === 'framed' && requests() === 'challenge POST', 'in a frame: the requests were: ' + requests());
  await fill(frame, 'c', 'd');
  await frame.click('#go');
  ok(await until(async () => (await got(frame)) === 'POST c d', 20000), 'in a frame: sent again, it did not arrive: ' + requests());
  await v.ctx.close();

  // 4) The challenge comes back for the form sent again.
  v = await visit(HERE + '/form?times=2');
  await fill(v.page, 'a', 'b');
  for (const nth of ['first', 'second']) {
    await v.page.click('#go');
    ok(await told(v.page), 'challenged twice: not told the ' + nth + ' time: ' + v.page.url() + ' (' + requests() + ')');
    await goBack(v.page);
    ok(await title(v.page, 'form'), 'challenged twice: no way back the ' + nth + ' time: ' + v.page.url());
  }
  await v.page.click('#go');
  ok(await title(v.page, 'arrived') && (await got(v.page)) === 'POST a b', 'challenged twice: the form did not arrive: ' + v.page.url());
  ok(requests() === 'challenge POST, challenge POST, site POST', 'challenged twice: the requests were: ' + requests());
  await v.ctx.close();

  // 5) A browser the page has doubts about.
  v = await visit(HERE + '/form?_test_bot=1');
  await fill(v.page, 'Hanako', 'c');
  await v.page.click('#go');
  ok(await v.page.waitForFunction(() => {
    const box = document.getElementById('notRobot');
    return !!box && box.getClientRects().length > 0;
  }, { timeout: 20000 }).then(() => true, () => false), 'with a CAPTCHA: it did not come: ' + requests());
  ok(requests() === 'challenge POST', 'with a CAPTCHA: the page was loaded again before it: ' + requests());
  await v.page.click('#notRobot').catch(() => {});
  ok(await told(v.page), 'with a CAPTCHA: the pass did not say that the form was not sent, at ' + v.page.url());
  l = await look(v.page);
  ok(l.back && !l.again && l.spinning === 0 && /Verified/.test(l.text) && !/Connecting/.test(l.text), 'with a CAPTCHA: what the card shows: ' + JSON.stringify(l));
  await goBack(v.page);
  ok(await title(v.page, 'form'), 'with a CAPTCHA: the link did not lead back to the form, but to ' + v.page.url());
  text = await typed(v.page).catch(e => String(e));
  ok(JSON.stringify(text) === '["Hanako","c"]', 'with a CAPTCHA: what was typed came back as ' + JSON.stringify(text));
  await v.ctx.close();

  // 6) A browser that cannot tell whether there is an entry to go back to, and
  //    has none.
  v = await visit(HERE + '/form', () => {
    Object.defineProperty(window, 'navigation', { value: undefined });
    History.prototype.back = () => { window.__back = (window.__back || 0) + 1; };
  });
  await fill(v.page, 'a', 'b');
  await v.page.click('#go');
  ok(await told(v.page), 'no way back: not told');
  await goBack(v.page);
  ok(await v.page.waitForFunction(() => window.__back === 1, { timeout: 20000 }).then(() => true, () => false), 'no way back: it was not tried');
  ok(await title(v.page, 'form'), 'no way back: the visitor is left at ' + v.page.url() + ' (' + requests() + ')');
  ok(requests() === 'challenge POST', 'no way back: the requests were: ' + requests());
  await v.ctx.close();

  // 7) A form no visitor sent.  The page is asked nothing before it has sent
  //    it: what is run in a page from here counts as the visitor's doing.
  v = await visit(HERE + '/by-itself');
  await until(async () => seen.length === 1, 10000);
  ok(await title(v.page, 'arrived') && (await got(v.page)) === 'POST auto -', 'by itself: the visitor is left at ' + v.page.url() + ' (' + requests() + ')');
  ok(requests() === 'challenge POST, site POST', 'by itself: the requests were: ' + requests());
  await v.ctx.close();

  v = await visit(HERE + '/by-itself?times=2');
  await until(async () => seen.length === 2, 20000);
  ok(await title(v.page, 'arrived') && (await got(v.page)) === 'GET - -', 'by itself, challenged twice: the visitor is left at ' + v.page.url() + ' (' + requests() + ')');
  ok(requests() === 'challenge POST, challenge POST, site GET', 'by itself, challenged twice: the requests were: ' + requests());
  await v.ctx.close();

  // 8) A page that turns its button off as the form is sent.
  v = await visit(HERE + '/button-off');
  await fill(v.page, 'a', 'b');
  await v.page.click('#go');
  ok(await told(v.page), 'button off: not told');
  l = await look(v.page);
  ok(/button does not respond, reload that page/.test(l.text), 'button off: the line does not say what to do: ' + l.text);
  await goBack(v.page);
  ok(await title(v.page, 'button off'), 'button off: no way back: ' + v.page.url());
  await v.page.reload();
  ok(await v.page.$eval('#go', e => !e.disabled), 'button off: a reload did not bring the button back');
  await fill(v.page, 'a', 'b');
  await v.page.click('#go');
  ok(await title(v.page, 'arrived') && /^POST /.test(await got(v.page)), 'button off: the form did not arrive after the reload: ' + v.page.url());
  await v.ctx.close();

  // 9) The challenge's script does not arrive.
  noScript = true;
  v = await visit(HERE + '/form');
  await fill(v.page, 'a', 'b');
  await v.page.click('#go');
  ok(await until(async () => seen.length === 1 && JSON.stringify(await typed(v.page)) === '["",""]', 20000), 'no script: the form\'s page did not come back: ' + v.page.url() + ' (' + requests() + ')');
  ok(asked === 1, 'no script: the file was asked for ' + asked + ' times');
  await fill(v.page, 'c', 'd');
  await v.page.click('#go');
  ok(await told(v.page), 'no script: the page that has it did not run: ' + v.page.url() + ' (' + requests() + ')');
  await goBack(v.page);
  ok(await title(v.page, 'form'), 'no script: no way back: ' + v.page.url());
  await v.page.click('#go');
  ok(await title(v.page, 'arrived') && (await got(v.page)) === 'POST c d', 'no script: the form did not arrive: ' + v.page.url());
  ok(requests() === 'challenge POST, challenge POST, site POST', 'no script: the requests were: ' + requests());
  noScript = false;
  await v.ctx.close();

  ok(errors.length === 0, 'errors on the pages: ' + errors.join(' | '));
  await browser.close();
  site.close(); other.close();
  if (fails.length) {
    for (const f of fails) console.error('FAIL: ' + f);
    process.exit(1);
  }
  console.log('ok: a challenged form is passed where it was sent, and sent again with what was typed');
  process.exit(0);
})().catch(e => { console.error(e); process.exit(1); });
