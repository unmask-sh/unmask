// A page of the site inside another site's page (an iframe) has no cookie jar
// there, so no pass can be kept and the challenge cannot be finished.  Nothing
// is wrong with the visitor's settings: the page says that it has to be opened
// directly, and gives a link that opens it in a tab of its own
// (challenge.js showCookieError).
//
// The site is a server of this spec's own, in nginx's place: /en/page answers a
// request that has the pass cookie and hands any other to the daemon's
// challenge route.  /unmask/ goes to the daemon; the beacons do not, every spec
// has one address and one budget.  The other site is the same machine under
// another name, localhost, which a browser takes for another site than
// 127.0.0.1.
//
// Checked:
//   1. in the other site's frame, the texts are the ones about the frame and
//      the link leads to the page itself; the tab it opens passes and gets the
//      page;
//   2. so it is one frame further down, in a frame of the site inside the
//      other site's page, and in a frame that has no origin of its own;
//   3. in a frame of the site itself the challenge passes where it is;
//   4. a page at the top of a browser without cookies still asks for cookies,
//      and has no such link.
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
setTimeout(() => { console.error('ERROR framed-page: watchdog'); process.exit(1); }, 240000).unref();

let port = 0, otherPort = 0;
const html = (a, title, body) => { a.writeHead(200, { 'Content-Type': 'text/html; charset=utf-8' }); a.end(`<!doctype html><title>${title}</title>${body}`); };
const frame = (src, more) => `<iframe id=w width=700 height=600 src="${src}" ${more || ''}></iframe>`;

const site = http.createServer((q, a) => {
  const u = new URL(q.url, 'http://127.0.0.1');
  const daemon = (path, headers) => {
    const p = http.request({ host: DAEMON.hostname, port: DAEMON.port, path, method: q.method, headers }, r => { a.writeHead(r.statusCode, r.headers); r.pipe(a); });
    p.on('error', e => { a.writeHead(502); a.end(String(e)); });
    q.pipe(p);
  };
  if (/^\/unmask\/api\/(debug|bvj)/.test(u.pathname)) { q.resume(); a.writeHead(204); return a.end(); }
  if (u.pathname.startsWith('/unmask/')) return daemon(q.url, q.headers);
  if (u.pathname === '/own') return html(a, 'own', frame('/en/page?own'));
  if (u.pathname === '/inside') return html(a, 'inside', frame('/en/page?deep'));
  if (u.pathname !== '/en/page') { a.writeHead(404); return a.end(); }
  if (/(?:^|;\s*)_bv=[^;]/.test(q.headers.cookie || '')) return html(a, 'arrived', '<p id=got>the page</p>');
  return daemon('/unmask/challenge/?_orig=' + encodeURIComponent(q.url),
    Object.assign({}, q.headers, { 'X-Original-URI': q.url, 'X-Original-Host': '127.0.0.1' }));
});
const other = http.createServer((q, a) => {
  const here = 'http://127.0.0.1:' + port;
  if (q.url === '/deep') return html(a, 'other', frame(here + '/inside'));
  if (q.url === '/sandbox') return html(a, 'other', frame(here + '/en/page?sandbox', 'sandbox="allow-scripts"'));
  return html(a, 'other', frame(here + '/en/page?framed#part'));
});
const listen = s => new Promise(r => s.listen(0, '127.0.0.1', () => r(s.address().port)));

(async () => {
  port = await listen(site);
  otherPort = await listen(other);
  const HERE = 'http://127.0.0.1:' + port, THERE = 'http://localhost:' + otherPort;
  // A plain Chrome name: the daemon sends a HeadlessChrome straight to the
  // CAPTCHA, and the proof of work is the path most passes take.
  const probe = await puppeteer.launch({ executablePath: CHROME, headless: 'new', args: ['--no-sandbox', '--disable-gpu'] });
  const ua = (await probe.userAgent()).replace('HeadlessChrome', 'Chrome');
  await probe.close();
  const browser = await puppeteer.launch({
    executablePath: CHROME, headless: 'new',
    args: ['--no-sandbox', '--disable-gpu', '--user-agent=' + ua], defaultViewport: { width: 1280, height: 800 },
  });

  const errors = [];
  const visit = async (url, before) => {
    const ctx = await browser.createBrowserContext();
    const page = await ctx.newPage();
    page.on('pageerror', e => errors.push(String(e)));
    if (before) await before(page);
    await page.goto(url);
    return { ctx, page };
  };
  const inFrame = async f => (await f.waitForSelector('#w')).contentFrame();
  // What the error screen shows, once it is there.
  const screen = async f => {
    await until(() => f.evaluate(() => document.getElementById('cookieErr').style.display === 'block'), 20000);
    return f.evaluate(() => {
      const box = document.getElementById('cookieErr'), a = box.querySelector('a');
      return {
        shown: box.getClientRects().length > 0,
        title: document.getElementById('cookieErrTitle').textContent,
        text: box.textContent,
        address: document.getElementById('cookieErrUrl').textContent,
        link: a && { href: a.href, target: a.target, rel: a.rel, text: a.textContent, seen: a.getClientRects().length > 0 },
      };
    }).catch(e => ({ shown: false, title: String(e), text: '', link: null }));
  };
  const saysOpen = (s, url, where) => {
    ok(s.shown && /open this page directly/i.test(s.title), where + ': the title is: ' + s.title);
    ok(!/cookie/i.test(s.text), where + ': it asks for cookies: ' + s.text);
    ok(s.link && s.link.seen && s.link.href === url && s.link.target === '_blank' && s.link.rel === 'noopener' && s.link.text === 'Open in a new tab',
      where + ': the link is ' + JSON.stringify(s.link));
    ok(s.address === url, where + ': the address shown is ' + s.address);
  };

  // 1) A page of the other site.
  let v = await visit(THERE + '/');
  let f = await inFrame(v.page);
  saysOpen(await screen(f), HERE + '/en/page?framed#part', 'in the other site');
  const opened = new Promise(r => v.ctx.once('targetcreated', t => r(t.page())));
  await f.click('#cookieErr a').catch(e => fails.push('in the other site: no link to click: ' + e.message));
  const tab = await Promise.race([opened, sleep(5000)]);
  ok(tab && await until(async () => (await tab.title()) === 'arrived', 20000) && tab.url() === HERE + '/en/page?framed#part',
    'in the other site: the link opened ' + (tab ? tab.url() : 'nothing'));
  await v.ctx.close();

  // 2) One frame further down, and a frame without an origin.
  v = await visit(THERE + '/deep');
  f = await inFrame(await inFrame(v.page));
  saysOpen(await screen(f), HERE + '/en/page?deep', 'two frames down');
  await v.ctx.close();
  v = await visit(THERE + '/sandbox');
  saysOpen(await screen(await inFrame(v.page)), HERE + '/en/page?sandbox', 'in a sandboxed frame');
  await v.ctx.close();

  // 3) The site's own page around it.
  v = await visit(HERE + '/own');
  f = await inFrame(v.page);
  ok(await until(async () => (await f.title()) === 'arrived', 20000), 'in the site\'s own frame: the challenge did not pass: ' + f.url());
  await v.ctx.close();

  // 4) No cookies at all, at the top.
  v = await visit(HERE + '/en/page?top', async page => {
    const cdp = await page.createCDPSession();
    await cdp.send('Emulation.setDocumentCookieDisabled', { disabled: true });
  });
  const top = await screen(v.page);
  ok(top.shown && /enable cookies/i.test(top.title) && !top.link, 'without cookies: the screen is ' + JSON.stringify(top));
  ok(top.address === HERE + '/en/page?top', 'without cookies: the address shown is ' + top.address);
  await v.ctx.close();

  ok(errors.length === 0, 'errors on the pages: ' + errors.join(' | '));
  await browser.close();
  site.close(); other.close();
  if (fails.length) {
    for (const m of fails) console.error('FAIL: ' + m);
    process.exit(1);
  }
  console.log('ok: inside another site the page says to open it directly, with a link that does');
  process.exit(0);
})().catch(e => { console.error(e); process.exit(1); });
