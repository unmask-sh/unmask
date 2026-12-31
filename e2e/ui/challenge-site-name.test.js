// The site name on the challenge page stands in the sentence without a gap.
//
// The Japanese and Chinese sentences have a space beside {site_name}, which
// sets off a name in Latin letters ("CodeZine を読み込んでいます").  A site that
// has set no name goes by "サイト", and a visitor read "サイト を読み込んでいます":
// a gap in the middle of a Japanese sentence, on the first screen of the site.
// A name in the sentence's own characters has none now, only a mark the line
// may break at (U+200B).
//
// Checked: the message of the three presets for no name, a Japanese and a
// Latin one, Chinese and Korean, a name with a "$&" in it (which a plain
// string replacement takes for the match), and that the samples on
// Settings > Theme read as the visitor's page does.
//
// Driven by run.sh. Env: UI_E2E_BASE, UI_E2E_USER, UI_E2E_PASS, CHROME_BIN.
const puppeteer = require('puppeteer-core');

const BASE = process.env.UI_E2E_BASE || 'http://127.0.0.1:9815/unmask';
const USER = process.env.UI_E2E_USER || 'ui-e2e';
const PASS = process.env.UI_E2E_PASS || '';
const CHROME = process.env.CHROME_BIN || '/usr/bin/chromium-browser';

const fails = [];
const ok = (c, m) => { if (!c) fails.push(m); };
const show = s => String(s).replace(/\u200b/g, '|');

(async () => {
  const browser = await puppeteer.launch({
    executablePath: CHROME, headless: 'new',
    args: ['--no-sandbox', '--disable-gpu'], defaultViewport: { width: 1360, height: 900 },
  });

  // The message of the PoW page for a language, a preset and a name.
  async function message(lang, preset, name) {
    const page = await browser.newPage();
    await page.setRequestInterception(true);
    page.on('request', q => (q.method() === 'POST' ? q.abort() : q.continue()));
    // The brand of the page's own data, and a proof too hard to finish while
    // the message is read (see challenge-linebreak.test.js).
    await page.evaluateOnNewDocument((copy_preset, site_name) => {
      let u;
      Object.defineProperty(window, 'UNMASK', {
        configurable: true,
        get() { return u; },
        set(v) {
          if (v && typeof v === 'object') {
            v.pow_difficulty = 30;
            v.brand = Object.assign({}, v.brand, { copy_preset, site_name });
          }
          u = v;
        },
      });
    }, preset, name);
    await page.goto(`${BASE}/test/force-pow?_preview_lang=${lang}`, { waitUntil: 'domcontentloaded' });
    await page.waitForFunction(() => {
      const m = document.getElementById('msg');
      return m && m.textContent.trim() !== '' && !m.textContent.includes('{site_name}');
    }, { timeout: 5000 });
    const s = await page.$eval('#msg', e => e.textContent.trim());
    await page.close();
    return s;
  }

  const want = [
    ['ja', 'friendly', '', 'サイト|を読み込んでいます。'],
    ['ja', 'neutral', '', 'サイト|へのアクセスを|確認しています。'],
    ['ja', 'minimal', '', 'サイト|に接続中…'],
    ['ja', 'friendly', '例の店', '例の店|を読み込んでいます。'],
    ['ja', 'friendly', 'Example', 'Example を読み込んでいます。'],
    ['ja', 'friendly', '例の Shop', '例の Shop を読み込んでいます。'],
    ['zh', 'friendly', '', '正在加载|本站，'],
    ['zh', 'neutral', '', '正在验证您对|本站|的访问，'],
    ['zh', 'neutral', 'Example', '正在验证您对 Example 的访问，'],
    ['ko', 'friendly', '', '이 사이트 로딩 중...'],
    ['en', 'friendly', '', 'Loading this site, just a moment...'],
    ['en', 'friendly', 'Cash$&Carry', 'Loading Cash$&Carry, just a moment...'],
  ];
  const seen = {};
  for (const [lang, preset, name, begins] of want) {
    const got = show(await message(lang, preset, name));
    if (lang === 'ja' && name === '') seen[preset] = got;
    ok(got.startsWith(begins), `${lang} ${preset} "${name}": "${got}", want it to begin "${begins}"`);
  }

  // The samples on the settings page, with the name's field empty and filled.
  const page = await browser.newPage();
  await page.goto(BASE + '/admin/login', { waitUntil: 'networkidle2' });
  await page.type('input[name="username"]', USER);
  await page.type('input[name="password"]', PASS);
  await Promise.all([
    page.waitForNavigation({ waitUntil: 'networkidle2' }),
    page.click('button[type="submit"], input[type="submit"]'),
  ]);
  await page.setCookie({ name: 'unmask_locale', value: 'ja', url: BASE + '/' });
  await page.goto(BASE + '/admin/settings/theme/', { waitUntil: 'networkidle2' });
  const samples = await page.evaluate(() => {
    const field = document.getElementById('branding-site-name');
    const read = () => Object.fromEntries([...document.querySelectorAll('#appearance-form .branding-preset-row')].map(r =>
      [r.querySelector('input[name="branding_copy_preset"]').value,
        r.querySelector('.branding-preset-sample').textContent.trim().replace(/^「|」$/g, '')]));
    const type = v => { field.value = v; field.dispatchEvent(new Event('input', { bubbles: true })); return read(); };
    return { lang: document.documentElement.lang, empty: type(''), latin: type('Example'), own: type('例の店') };
  });
  ok(/^ja/.test(samples.lang), `the settings page is in Japanese for this check, got "${samples.lang}"`);
  // The page's sentences have marks inside them that the samples do not.
  const plain = s => show(s).replace(/\|/g, '');
  for (const p of ['friendly', 'neutral', 'minimal']) {
    ok(plain(samples.empty[p]) === plain(seen[p]), `the ${p} sample "${show(samples.empty[p])}" reads as the visitor's page, "${seen[p]}"`);
    ok(!/サイト /.test(samples.empty[p]), `the ${p} sample has no gap behind the name: "${show(samples.empty[p])}"`);
    ok(/^Example /.test(samples.latin[p]), `the ${p} sample keeps the space beside a Latin name: "${show(samples.latin[p])}"`);
    ok(/^例の店\u200b/.test(samples.own[p]), `the ${p} sample has no gap behind a Japanese name: "${show(samples.own[p])}"`);
  }

  await browser.close();
  if (fails.length) {
    console.error('FAIL challenge-site-name:\n  ' + fails.join('\n  '));
    process.exit(1);
  }
  console.log('ok challenge-site-name');
})().catch(e => { console.error('ERROR challenge-site-name: ' + (e.stack || e)); process.exit(1); });
