// The day-by-day charts name their days under the bars.  The bars are painted
// after the names, so a name that reaches above the axis lies under a bar and
// cannot be read: each has to stand below it, in the first drawing and in the
// one a click on the legend makes.  The harness has a single day of counters,
// so the test hands the page's own renderer five days on a canvas of its own.
//
// The picture is drawn once and squeezed or stretched with the window: the day
// a hover names, and marks, is the one whose bar is under the pointer then too.
//
// Env: UI_E2E_BASE, UI_E2E_USER, UI_E2E_PASS, CHROME_BIN, UI_E2E_SHOT_DIR.
const puppeteer = require('puppeteer-core');
const path = require('path');

const BASE = process.env.UI_E2E_BASE || 'http://127.0.0.1:9815/unmask';
const USER = process.env.UI_E2E_USER || 'ui-e2e';
const PASS = process.env.UI_E2E_PASS || '';
const CHROME = process.env.CHROME_BIN || '/usr/bin/chromium-browser';

const fails = [];
const ok = (cond, msg) => { if (!cond) fails.push(msg); };

(async () => {
  const browser = await puppeteer.launch({
    executablePath: CHROME, headless: 'new',
    args: ['--no-sandbox', '--disable-gpu'],
    defaultViewport: { width: 1400, height: 900 },
  });
  const page = await browser.newPage();
  page.on('pageerror', e => fails.push('script error: ' + e.message));

  await page.goto(BASE + '/admin/login', { waitUntil: 'networkidle2' });
  await page.type('input[name="username"]', USER);
  await page.type('input[name="password"]', PASS);
  await Promise.all([
    page.waitForNavigation({ waitUntil: 'networkidle2' }),
    page.click('button[type="submit"], input[type="submit"]'),
  ]);
  await page.goto(BASE + '/admin/stats/', { waitUntil: 'networkidle2' });

  await page.evaluate(() => {
    const wrap = document.createElement('div');
    wrap.style.cssText = 'width:640px;margin:5rem 1rem 1rem;background:#fff;position:relative;z-index:50';
    wrap.innerHTML = '<canvas id="zz-chart" height="280" style="width:100%"></canvas><div id="zz-legend"></div>';
    (document.querySelector('main') || document.body).prepend(wrap);
    const data = [];
    for (const d of ['12-01', '12-02', '12-03', '12-04', '12-05']) {
      for (const kind of [0, 1]) data.push({ date: '2026-' + d, kind, req: 40 + 20 * kind });
    }
    renderStackedBarChart({
      canvasId: 'zz-chart', legendId: 'zz-legend', data,
      KIND_LABEL: { 0: 'one', 1: 'two' }, KIND_COLOR: { 0: '#94a3b8', 1: '#dc2626' },
    });
  });
  // Painted pixels below the axis, around the foot of each of the five bars.
  const names = () => page.evaluate(() => {
    const c = document.getElementById('zz-chart');
    const scale = c.width / c.clientWidth, height = c.height / scale;
    const padL = 56, padR = 16, padB = 44; // renderStackedBarChart's
    const colW = (c.clientWidth - padL - padR) / 5, top = height - padB + 6;
    return [0, 1, 2, 3, 4].map(i => {
      const x = padL + (i + 0.5) * colW;
      const px = c.getContext('2d').getImageData((x - 24) * scale, top * scale, 36 * scale, (height - top) * scale).data;
      let painted = 0;
      for (let p = 3; p < px.length; p += 4) if (px[p]) painted++;
      return painted;
    });
  });
  const first = await names();
  ok(first.every(n => n > 30), 'every day is named below the axis: ' + first.join(','));
  if (process.env.UI_E2E_SHOT_DIR) {
    try { await (await page.$('#zz-chart')).screenshot({ path: path.join(process.env.UI_E2E_SHOT_DIR, 'stats-chart-dates.png') }); } catch (e) {}
  }
  await page.click('#zz-legend [data-kind="1"]');
  const second = await names();
  ok(second.join(',') === first.join(','), 'and is after a click on the legend: ' + second.join(',') + ', was ' + first.join(','));

  for (const width of [640, 400, 1000]) {
    for (const day of [0, 2, 4]) {
      const at = await page.evaluate((width, day) => {
        const c = document.getElementById('zz-chart');
        c.parentNode.style.width = width + 'px';
        const r = c.getBoundingClientRect(), k = r.width / 640; // drawn at 640
        return { x: r.left + (56 + (day + 0.5) * (640 - 56 - 16) / 5) * k, y: r.top + 150 };
      }, width, day);
      await page.mouse.move(at.x, at.y);
      const got = await page.evaluate(() => {
        const [pop, mark] = [...document.getElementById('zz-chart').parentNode.children].filter(e => e.style.position === 'absolute');
        const m = mark.getBoundingClientRect();
        return { shown: pop.style.display !== 'none', text: pop.textContent, middle: m.left + m.width / 2 };
      });
      const want = '2026-12-0' + (day + 1);
      ok(got.shown && got.text.startsWith(want), `at ${width}px the bar of ${want} names ${got.shown ? got.text.slice(0, 10) : 'nothing'}`);
      ok(Math.abs(got.middle - at.x) < 3, `at ${width}px the mark is ${Math.round(got.middle - at.x)}px off the bar of ${want}`);
    }
  }

  await page.evaluate(() => localStorage.removeItem('unmask:chart-hidden:zz-chart'));
  await browser.close();
  if (fails.length) {
    console.error('FAIL\n- ' + fails.join('\n- '));
    process.exit(1);
  }
  console.log('stats-chart-dates: OK');
})().catch(e => { console.error('ERROR', e.message); process.exit(1); });
