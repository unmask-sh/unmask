// A browser too old to parse challenge.js is told so, instead of being left
// on the spinner.
//
// challenge.js is written for browsers of 2017 and later (async functions).
// An older one fails to parse the inlined script and runs none of it -- not
// even the error listener -- so the visitor sat on "Verifying your access"
// with a turning spinner for as long as they cared to wait.  The page's ES5
// bootstrap now waits a few seconds for the mark challenge.js sets as its
// first statement (window.__unmaskStarted) and, not seeing it, replaces the
// line with a note in English and Japanese and stops the spinner.
//
// The parse failure is produced here by answering the document request with
// the daemon's own page, the first statement of the challenge script broken;
// a page whose script runs must never show the note.
//
// The same page in the "invisible" display style: the note was written into a
// box nobody could see, since what unveils it is the script that did not run.
// What is hidden there is everything on the page: the credit in the corner
// ("protected by unmask", where the operator shows it) stood by itself on the
// bare background.
//
// Nor is a slow line an old browser: while the page itself is still arriving,
// the script inside it may be what is on its way.
//
// The challenge page is not the admin, so this test does not log in; it
// drives /unmask/test/force-captcha, which run.sh enables on the throwaway
// instance.
//
// Driven by run.sh. Env: UI_E2E_BASE, CHROME_BIN.
const http = require('http');
const puppeteer = require('puppeteer-core');

const BASE = process.env.UI_E2E_BASE || 'http://127.0.0.1:9815/unmask';
const CHROME = process.env.CHROME_BIN || '/usr/bin/chromium-browser';
const PAGE = BASE + '/test/force-captcha';

const fails = [];
const ok = (c, m) => { if (!c) fails.push(m); };
const sleep = (ms) => new Promise(r => setTimeout(r, ms));

const state = () => ({
  msg: document.getElementById('msg') ? document.getElementById('msg').textContent : null,
  spinner: (() => { const s = document.getElementById('spinner'); return s ? getComputedStyle(s).display : null; })(),
  started: !!window.__unmaskStarted,
  ja: !!document.querySelector('p[lang="ja"]'),
  opacity: (() => { const b = document.querySelector('.box'); return b ? getComputedStyle(b).opacity : null; })(),
  credit: (() => { const c = document.querySelector('.unmask-credit'); return c ? getComputedStyle(c).opacity : null; })(),
  creditThere: (() => { const c = document.querySelector('.unmask-credit a'); return c ? getComputedStyle(c).visibility : null; })(),
});
// The credit is off on the throwaway instance, and the page comes without it.
const withCredit = (html) => html.replace('<div class="box"', '<aside class="unmask-credit"><a href="#">protected by unmask</a></aside><div class="box"');

(async () => {
  const browser = await puppeteer.launch({
    executablePath: CHROME, headless: 'new',
    args: ['--no-sandbox', '--disable-gpu'], defaultViewport: { width: 1280, height: 900 },
  });

  // 1. The script cannot be parsed: the note, both languages, no spinner, and
  //    in either display style it can be read.
  const broken = async (style) => {
    const at = `1 (${style})`;
    const page = await browser.newPage();
    await page.setRequestInterception(true);
    page.on('request', async (req) => {
      if (req.resourceType() === 'document' && req.url().indexOf('/test/force-captcha') >= 0) {
        try {
          const res = await fetch(req.url(), { headers: { 'User-Agent': await browser.userAgent() } });
          let html = await res.text();
          ok(html.indexOf('(async function(){') >= 0, at + ': the served page inlines the challenge script');
          html = html.replace('(async function(){', '(async function(){ ]');
          const set = /(\/\*__CHALLENGE_STYLE__\*\/)"\w+"/;
          ok(set.test(html), at + ': the served page says its display style');
          html = withCredit(html.replace(set, `$1"${style}"`));
          return req.respond({ status: res.status, contentType: 'text/html; charset=utf-8', body: html });
        } catch (e) {
          return req.abort('failed');
        }
      }
      return req.continue();
    });
    const errors = [];
    page.on('pageerror', e => errors.push(String(e)));
    await page.goto(PAGE, { waitUntil: 'domcontentloaded' });
    ok(errors.some(e => /SyntaxError/.test(e)), at + ': the broken script fails to parse, errors: ' + JSON.stringify(errors));
    let st = await page.evaluate(state);
    ok(!st.started, at + ': the challenge script did not run, got ' + JSON.stringify(st));
    ok(st.msg && st.msg.indexOf('Verifying') >= 0, at + ': before the guard fires the page shows the HTML\'s own line, got ' + JSON.stringify(st.msg));
    ok(st.opacity === (style === 'invisible' ? '0' : '1'), at + ': the box before the guard fires, got opacity=' + st.opacity);
    ok(st.credit === st.opacity, at + ': the credit goes with the box, got opacity=' + st.credit);
    ok(st.creditThere === (style === 'invisible' ? 'hidden' : 'visible'), at + ': the credit nobody sees can be clicked or tabbed to, got visibility=' + st.creditThere);
    await sleep(5800);
    st = await page.evaluate(state);
    ok(st.msg && st.msg.indexOf('cannot display this page') >= 0, at + ': the guard replaces the line, got ' + JSON.stringify(st.msg));
    ok(st.ja, at + ': the note is there in Japanese too');
    ok(st.spinner === 'none', at + ': the spinner is stopped, got display=' + JSON.stringify(st.spinner));
    ok(st.opacity === '1' && st.credit === '1' && st.creditThere === 'visible', at + ': the note can be read, got opacity=' + st.opacity + ', the credit ' + st.credit);
    await page.close();
  };
  await Promise.all([broken('visible'), broken('invisible')]);

  // 2. A page whose script runs: the mark is set at once and the note never
  //    comes.
  const page2 = await browser.newPage();
  await page2.goto(PAGE, { waitUntil: 'domcontentloaded' });
  let st = await page2.evaluate(state);
  ok(st.started, '2: the challenge script sets the mark as it starts, got ' + JSON.stringify(st));
  await sleep(5800);
  st = await page2.evaluate(state);
  ok(!(st.msg && st.msg.indexOf('cannot display') >= 0), '2: no note on a page whose script ran, got ' + JSON.stringify(st.msg));
  ok(!st.ja, '2: no Japanese note either');
  await page2.close();

  // 3. A page that takes its time: the script inside it comes 6.5 seconds
  //    after what is above it.  No note meanwhile, the invisible style stays
  //    invisible, and none is left once the script runs.
  const slow = async (style) => {
    const at = `3 (${style})`;
    const server = http.createServer(async (req, res) => {
      if (req.url.indexOf('/test/force-captcha') < 0) { res.statusCode = 404; return res.end(); }
      const from = await fetch(PAGE, { headers: { 'User-Agent': req.headers['user-agent'] } });
      const html = (await from.text()).replace(/(\/\*__CHALLENGE_STYLE__\*\/)"\w+"/, `$1"${style}"`);
      const cut = html.indexOf('(async function(){');
      ok(cut > 0, at + ': the served page inlines the challenge script');
      res.setHeader('Content-Type', 'text/html; charset=utf-8');
      res.write(html.slice(0, cut));
      await sleep(6500);
      res.end(html.slice(cut));
    });
    await new Promise(r => server.listen(0, '127.0.0.1', r));
    const page = await browser.newPage();
    const loaded = page.goto(`http://127.0.0.1:${server.address().port}/unmask/test/force-captcha`, { waitUntil: 'domcontentloaded' });
    await sleep(5800);
    let st = await page.evaluate(state);
    ok(!st.started, at + ': the script is still on its way, got ' + JSON.stringify(st));
    ok(st.msg && st.msg.indexOf('Verifying') >= 0 && !st.ja, at + ': no note while the page arrives, got ' + JSON.stringify(st));
    ok(st.opacity === (style === 'invisible' ? '0' : '1'), at + ': the box while the page arrives, got opacity=' + st.opacity);
    await loaded;
    await sleep(1500);
    st = await page.evaluate(state);
    ok(st.started && !st.ja && !(st.msg && st.msg.indexOf('cannot display') >= 0), at + ': the script runs and there is no note, got ' + JSON.stringify(st));
    await page.close();
    server.close();
  };
  await Promise.all([slow('visible'), slow('invisible')]);

  await browser.close();
  if (fails.length) {
    console.error('FAIL old-browser-guard:\n  ' + fails.join('\n  '));
    process.exit(1);
  }
  console.log('ok old-browser-guard');
})().catch(e => { console.error('ERROR old-browser-guard: ' + (e.stack || e)); process.exit(1); });
