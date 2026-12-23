// The language of the challenge page is one the visitor reads.
//
// The page took the first part of the address for a language where it looks
// like one: a site that keeps its languages in the path (/ja/..., /en/...) is
// read in the one the visitor is on.  /id/1234 and /it/news look the same,
// and there the page came up in Indonesian and in Italian for everybody.  The
// path counts now where the browser lists the language too; otherwise the page
// is in the first language of the browser's list that it speaks -- it knew
// only the first of them, and was English to someone who asked for Swedish
// and then German.
//
// The visitor's page is served here by request interception, as nginx serves
// the challenge in its place: the daemon's page, asked for with _orig.
//
// Driven by run.sh. Env: UI_E2E_BASE, CHROME_BIN.
const puppeteer = require('puppeteer-core');

const BASE = process.env.UI_E2E_BASE || 'http://127.0.0.1:9815/unmask';
const CHROME = process.env.CHROME_BIN || '/usr/bin/chromium-browser';
const ORIGIN = new URL(BASE).origin;

const fails = [];
let step = 'start';
const watchdog = setTimeout(() => {
  console.error('FAIL challenge-language: stuck at "' + step + '"' + (fails.length ? '\n  ' + fails.join('\n  ') : ''));
  process.exit(1);
}, 120000);

(async () => {
  const browser = await puppeteer.launch({
    executablePath: CHROME, headless: 'new',
    args: ['--no-sandbox', '--disable-gpu'], defaultViewport: { width: 1280, height: 800 },
  });
  const ua = (await browser.userAgent()).replace('HeadlessChrome', 'Chrome');
  for (const [path, languages, want] of [
    ['/id/1234', ['ja-JP', 'ja', 'en-US'], 'ja'],
    ['/it/news?x=1', ['ko-KR'], 'ko'],
    ['/en/news', ['ja-JP', 'en-US'], 'en'],
    ['/ja/news', ['en-US', 'ja'], 'ja'],
    ['/about', ['sv-SE', 'de-DE', 'en'], 'de'],
    ['/about', ['zh-Hant-HK', 'en'], 'zh-Hant'],
    ['/zh/about', ['zh-Hant-TW', 'en'], 'zh-Hant'],
    ['/id/1234', ['sv-SE'], 'en'],
  ]) {
    step = path + ' for ' + languages;
    const page = await browser.newPage();
    await page.setUserAgent(ua);
    await page.evaluateOnNewDocument(list => {
      Object.defineProperty(navigator, 'language', { get: () => list[0] });
      Object.defineProperty(navigator, 'languages', { get: () => list });
    }, languages);
    await page.setRequestInterception(true);
    page.on('request', async req => {
      const u = new URL(req.url());
      // The page's calls stay here: it is only looked at.
      if (u.pathname.indexOf('/unmask/api/') === 0) return req.abort();
      if (u.pathname.indexOf('/unmask/') === 0) return req.continue();
      const r = await fetch(BASE + '/challenge/?_orig=' + encodeURIComponent(u.pathname + u.search),
        { headers: { 'Sec-Fetch-Dest': 'document', Accept: 'text/html', 'User-Agent': ua } });
      return req.respond({ status: 403, contentType: 'text/html; charset=utf-8', body: await r.text() });
    });
    await page.goto(ORIGIN + path, { waitUntil: 'domcontentloaded' });
    const got = await page.evaluate(() => document.documentElement.lang);
    if (got !== want) fails.push(`${path} for a browser that asks for ${languages.join(', ')}: the page is in ${JSON.stringify(got)}, want ${want}`);
    await page.goto('about:blank');
  }
  step = 'close';
  await browser.close();
  clearTimeout(watchdog);
  if (fails.length) {
    console.error('FAIL challenge-language:\n  ' + fails.join('\n  '));
    process.exit(1);
  }
  console.log('ok challenge-language');
})().catch(e => { console.error('ERROR challenge-language: ' + (e.stack || e)); process.exit(1); });
