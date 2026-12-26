// A tap on "I'm not a robot" is enough on a phone.
//
// After a tap the browser sends the mouse events of a page that knows no touch:
// one mousemove at the spot, then down, up and click.  Read as a mouse, that is
// a click with no movement before it, which is how a headless browser gives
// itself away -- so a visitor on a phone or a tablet got the arithmetic after
// the box every time.
//
// The other half of the rule: a browser driver that plays a phone sends the
// same events and still gets the arithmetic.  It reports one touch point where
// a phone reports five.
//
// Drives /unmask/test/force-captcha, which run.sh enables on the throwaway
// instance.  Driven by run.sh. Env: UI_E2E_BASE, CHROME_BIN.
const puppeteer = require('puppeteer-core');

const BASE = process.env.UI_E2E_BASE || 'http://127.0.0.1:9815/unmask';
const CHROME = process.env.CHROME_BIN || '/usr/bin/chromium-browser';
const PAGE = BASE + '/test/force-captcha';
const PHONE = {
  userAgent: 'Mozilla/5.0 (Linux; Android 14; Pixel 7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/159.0.0.0 Mobile Safari/537.36',
  viewport: { width: 412, height: 839, deviceScaleFactor: 2.625, isMobile: true, hasTouch: true },
};

const fails = [];
const ok = (c, m) => { if (!c) fails.push(m); };
const wait = ms => new Promise(r => setTimeout(r, ms));

// One visit: the page, a tap on the box, and what the daemon was sent and
// answered.  points: the touch points of the device (0 = as the driver left it).
async function visit(browser, points) {
  const ctx = await browser.createBrowserContext();
  const page = await ctx.newPage();
  await page.emulate(PHONE);
  if (points) {
    const cdp = await page.createCDPSession();
    await cdp.send('Emulation.setTouchEmulationEnabled', { enabled: true, maxTouchPoints: points });
  }
  const got = {};
  page.on('request', r => {
    if (r.method() === 'POST' && r.url().endsWith('/api/verify')) got.sig = JSON.parse(r.postData()).sig;
  });
  page.on('response', r => { if (r.url().endsWith('/api/verify')) got.status = r.status(); });
  await page.goto(PAGE, { waitUntil: 'networkidle0' });
  await page.waitForSelector('#notRobot');
  await wait(2500); // the daemon takes no tick within two seconds of the page (captcha.TokenMinAgeSeconds)
  await page.tap('#notRobot');
  for (let i = 0; i < 50 && got.status === undefined; i++) await wait(100);
  await wait(500);
  got.sum = await page.evaluate(() => {
    const m = document.getElementById('mathFallback');
    return !!(m && m.offsetParent !== null);
  }).catch(() => false); // the page has moved on: it asked for no sum
  await ctx.close();
  return got;
}

(async () => {
  const browser = await puppeteer.launch({ executablePath: CHROME, headless: 'new', args: ['--no-sandbox', '--disable-gpu'] });
  const [phone, driver] = await Promise.all([visit(browser, 5), visit(browser, 0)]);
  await browser.close();

  for (const [who, v, points] of [['the phone', phone, 5], ['the driver', driver, 1]]) {
    ok(v.sig && v.sig.hasTouchEvents && v.sig.hasMouseEvents && v.sig.mouseTrail.length === 1 && v.sig.maxTouchPoints === points,
      who + ': one tap followed by one mousemove, ' + points + ' touch point(s) (or this test tests nothing), got ' + JSON.stringify(v.sig));
  }
  ok(phone.status === 200, 'a tap on a phone passes, got HTTP ' + phone.status);
  ok(phone.sum === false, 'and leads to no sum');
  ok(driver.status === 403 && driver.sum === true, 'a driver playing a phone gets the arithmetic, got HTTP ' + driver.status + ', sum shown: ' + driver.sum);

  if (fails.length) {
    console.error('FAIL captcha-tap:\n  ' + fails.join('\n  '));
    process.exit(1);
  }
  console.log('ok captcha-tap');
})().catch(e => { console.error('ERROR captcha-tap: ' + (e.stack || e)); process.exit(1); });
