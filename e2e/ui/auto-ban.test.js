// BAN > Auto ban: the rules that ban by themselves, their settings, and what
// they found.
//
// What has to hold on the page: the rule is there and off on an install that
// set nothing, with its defaults as the fields' hints; saving it as "observe"
// comes back to the page with the banner, the mode marked, the number and
// what a client is counted by kept; a number the form cannot mean is refused
// by the daemon by name --
// with the browser's own check out of the way -- and nothing is stored; the
// page does not scroll sideways; and the tab strip marks the page.  (What a
// rule finds, and how it is listed, is the handlers' and the engine's Go
// tests: nothing here feeds the log, so the counters the other specs read
// stay as run.sh seeded them.)  The rule is switched off again at the end.
//
// Env: UI_E2E_BASE, UI_E2E_USER, UI_E2E_PASS, CHROME_BIN, UI_E2E_SHOT_DIR.
const puppeteer = require('puppeteer-core');

const BASE = process.env.UI_E2E_BASE || 'http://127.0.0.1:9815/unmask';
const USER = process.env.UI_E2E_USER || 'ui-e2e';
const PASS = process.env.UI_E2E_PASS || '';
const CHROME = process.env.CHROME_BIN || '/usr/bin/chromium-browser';
const SHOTS = process.env.UI_E2E_SHOT_DIR || '';

const fails = [];
const ok = (cond, msg) => { if (!cond) fails.push(msg); };

(async () => {
  const browser = await puppeteer.launch({
    executablePath: CHROME,
    headless: 'new',
    args: ['--no-sandbox', '--disable-gpu'],
    defaultViewport: { width: 1366, height: 900 },
  });
  const page = await browser.newPage();
  // A page that never settles ends the spec, not the suite's patience.
  setTimeout(() => { console.error('auto-ban: timed out'); process.exit(1); }, 120000).unref();

  await page.goto(BASE + '/admin/login', { waitUntil: 'networkidle2' });
  await page.type('input[name="username"]', USER);
  await page.type('input[name="password"]', PASS);
  await Promise.all([
    page.waitForNavigation({ waitUntil: 'networkidle2' }),
    page.click('button[type="submit"], input[type="submit"]'),
  ]);

  const state = () => page.evaluate(() => {
    const sec = document.querySelector('section.ab-rule[data-rule="probe_4xx"]');
    const val = n => { const e = sec && sec.querySelector('[name="' + n + '"]'); return e ? e.value : null; };
    const hint = n => { const e = sec && sec.querySelector('[name="' + n + '"]'); return e ? e.placeholder : null; };
    const mode = sec ? sec.querySelector('input[name="mode"]:checked') : null;
    return {
      there: !!sec,
      mode: sec ? sec.dataset.mode : null,
      checked: mode ? mode.value : null,
      badge: sec && sec.querySelector('.ab-mode') ? sec.querySelector('.ab-mode').textContent.trim() : '',
      paths: val('paths'), window: val('window_minutes'), ban: val('ban_minutes'), action: val('action'),
      key: val('key'),
      keys: sec ? Array.from(sec.querySelectorAll('select[name="key"] option')).map(o => o.value).join() : '',
      hints: [hint('paths'), hint('window_minutes'), hint('ban_minutes')].join(),
      stats: !!document.querySelector('#ab-stats-probe_4xx'),
      trips: !!document.querySelector('#ab-trips-probe_4xx'),
      okBanner: !!document.querySelector('.banner.ok'),
      badBanner: (document.querySelector('.banner.bad') || {}).textContent || '',
      tabActive: !!document.querySelector('.ban-tabs a.active[href$="/admin/auto-ban/"]'),
      tabs: document.querySelectorAll('.ban-tabs a').length,
      pageScrolls: document.documentElement.scrollWidth > document.documentElement.clientWidth + 1,
    };
  });
  // save sets the fields given and submits the rule's form; raw skips the
  // browser's own check of the numbers, so the daemon's is what answers.
  const save = async (fields, raw) => {
    await page.evaluate((fields, raw) => {
      const form = document.querySelector('section.ab-rule[data-rule="probe_4xx"] form');
      for (const [name, value] of Object.entries(fields)) {
        if (name === 'mode') {
          form.querySelector('input[name="mode"][value="' + value + '"]').checked = true;
        } else {
          form.querySelector('[name="' + name + '"]').value = value;
        }
      }
      if (raw) form.noValidate = true;
    }, fields, !!raw);
    await Promise.all([
      page.waitForNavigation({ waitUntil: 'networkidle2' }),
      page.click('section.ab-rule[data-rule="probe_4xx"] form button[type="submit"]'),
    ]);
  };

  const resp = await page.goto(BASE + '/admin/auto-ban/', { waitUntil: 'networkidle2' });
  ok(resp.status() === 200, `/admin/auto-ban/ status ${resp.status()}`);
  if (SHOTS) await page.screenshot({ path: SHOTS + '/auto-ban-off.png', fullPage: true });
  let st = await state();
  ok(st.there, 'the page has no block for the probe rule');
  ok(st.tabActive, 'the BAN tab strip does not mark "Auto ban" as the page');
  ok(st.tabs === 5, `the BAN tab strip has ${st.tabs} tabs, want 5`);
  ok(st.mode === 'off' && st.checked === 'off', `an install that set nothing shows the rule as ${st.mode} / ${st.checked}, want off`);
  ok(st.paths === '' && st.window === '' && st.ban === '' && st.hints === '10,5,10',
     `the fields of an unset rule: values "${st.paths}" "${st.window}" "${st.ban}", hints ${st.hints}; want empty with 10,5,10`);
  ok(st.action === 'deny', `the action of an unset rule is ${st.action}, want deny`);
  // What a client is counted by: the address and the fingerprint together
  // unless set otherwise, the address alone the one other choice -- there is
  // no fingerprint-alone one.
  ok(st.key === 'ip+ja4' && st.keys === 'ip+ja4,ip', `an unset rule counts by "${st.key}" of [${st.keys}], want ip+ja4 of [ip+ja4,ip]`);
  ok(!st.stats && !st.trips, 'a rule that is off shows counts or a list');
  ok(!st.pageScrolls, 'the page scrolls sideways at 1366 wide');

  // Observe, with a number of its own, by the address alone.
  await save({ mode: 'observe', paths: '12', key: 'ip' });
  st = await state();
  if (SHOTS) await page.screenshot({ path: SHOTS + '/auto-ban-observe.png', fullPage: true });
  ok(st.okBanner, 'no "saved" banner after the save');
  ok(st.mode === 'observe' && st.checked === 'observe' && st.paths === '12' && st.key === 'ip', `after saving observe / 12 / ip: ${JSON.stringify(st)}`);
  ok(st.badge.length > 0, 'the rule\'s block does not say its mode beside its name');
  ok(st.stats, 'a rule that runs shows no counts');
  ok(!st.pageScrolls, 'the page scrolls sideways at 1366 wide with the rule running');

  // A number below the least the rule takes: refused by name, nothing stored.
  await save({ mode: 'ban', paths: '2' }, true);
  st = await state();
  ok(/paths must be a whole number from 3 to 500/.test(st.badBanner), `a number out of range is answered with "${st.badBanner}"`);
  ok(st.mode === 'observe' && st.paths === '12' && st.key === 'ip', `a refused save changed the rule: ${JSON.stringify(st)}`);

  // Off again, with the number taken out and the default key: the rule is
  // as it was found.
  await save({ mode: 'off', paths: '', key: 'ip+ja4' });
  st = await state();
  ok(st.mode === 'off' && st.paths === '' && st.key === 'ip+ja4' && !st.stats, `switched off again: ${JSON.stringify(st)}`);

  await browser.close();
  if (fails.length) {
    for (const f of fails) console.error('FAIL auto-ban: ' + f);
    process.exit(1);
  }
  console.log('ok auto-ban');
})().catch(e => { console.error(e); process.exit(2); });
