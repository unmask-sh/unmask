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
// The rules the daemon feeds itself (probe_api, pass_no_page, pass_rate) are
// blocks of the same page, each with a number and a window of its own: they
// are there and off with their seeds as hints, one of them is saved and
// comes back as saved, a number out of its range is refused by name, and
// the page with every block on it still does not scroll sideways.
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
  const saveRule = async (rule, fields, raw) => {
    await page.evaluate((rule, fields, raw) => {
      const form = document.querySelector('section.ab-rule[data-rule="' + rule + '"] form');
      for (const [name, value] of Object.entries(fields)) {
        if (name === 'mode') {
          form.querySelector('input[name="mode"][value="' + value + '"]').checked = true;
        } else {
          form.querySelector('[name="' + name + '"]').value = value;
        }
      }
      if (raw) form.noValidate = true;
    }, rule, fields, !!raw);
    await Promise.all([
      page.waitForNavigation({ waitUntil: 'networkidle2' }),
      page.click('section.ab-rule[data-rule="' + rule + '"] form button[type="submit"]'),
    ]);
  };
  const save = (fields, raw) => saveRule('probe_4xx', fields, raw);
  // The block of a rule that counts to a number within a window.
  const countState = rule => page.evaluate(rule => {
    const sec = document.querySelector('section.ab-rule[data-rule="' + rule + '"]');
    const el = n => sec && sec.querySelector('[name="' + n + '"]');
    const mode = sec ? sec.querySelector('input[name="mode"]:checked') : null;
    const ids = Array.from(document.querySelectorAll('[id]')).map(e => e.id);
    return {
      there: !!sec,
      mode: sec ? sec.dataset.mode : null,
      checked: mode ? mode.value : null,
      name: sec && sec.querySelector('h2') ? sec.querySelector('h2').textContent.trim() : '',
      count: el('count') ? el('count').value : null,
      window: el('window_minutes') ? el('window_minutes').value : null,
      hints: [el('count') ? el('count').placeholder : '', el('window_minutes') ? el('window_minutes').placeholder : ''].join(),
      ownFields: !!el('paths') || !!el('count_named_crawlers'),
      stats: !!document.querySelector('#ab-stats-' + rule),
      badBanner: (document.querySelector('.banner.bad') || {}).textContent || '',
      // Every label points at a field of its own block: an id used twice on
      // the page would send a click on one block's label to another's field.
      dupIds: ids.filter((id, i) => ids.indexOf(id) !== i).join(),
      pageScrolls: document.documentElement.scrollWidth > document.documentElement.clientWidth + 1,
    };
  }, rule);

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

  // The rules the daemon feeds: there, off, each with the seeds of its own.
  const seeds = { probe_api: '10,5', pass_no_page: '5,10', pass_rate: '30,30' };
  for (const [rule, hints] of Object.entries(seeds)) {
    const cs = await countState(rule);
    ok(cs.there, `the page has no block for ${rule}`);
    ok(cs.name.length > 0 && !/autoban\./.test(cs.name), `the block of ${rule} is named "${cs.name}"`);
    ok(cs.mode === 'off' && cs.checked === 'off', `an install that set nothing shows ${rule} as ${cs.mode} / ${cs.checked}, want off`);
    ok(cs.count === '' && cs.window === '' && cs.hints === hints, `the fields of an unset ${rule}: "${cs.count}" "${cs.window}", hints ${cs.hints}; want empty with ${hints}`);
    ok(!cs.ownFields, `the block of ${rule} carries the probe rule's own fields`);
    ok(!cs.stats, `${rule} is off and shows counts`);
    ok(cs.dupIds === '', `ids used more than once on the page: ${cs.dupIds}`);
  }
  // One of them saved, shown as saved, and no other block moved.
  await saveRule('pass_rate', { mode: 'observe', count: '40', window_minutes: '15' });
  let cs = await countState('pass_rate');
  if (SHOTS) await page.screenshot({ path: SHOTS + '/auto-ban-count-rule.png', fullPage: true });
  ok(cs.mode === 'observe' && cs.checked === 'observe' && cs.count === '40' && cs.window === '15' && cs.stats,
     `after saving pass_rate as observe / 40 / 15: ${JSON.stringify(cs)}`);
  ok(!cs.pageScrolls, 'the page scrolls sideways at 1366 wide with a counting rule running');
  st = await state();
  ok(st.mode === 'off' && st.paths === '', `saving pass_rate moved the probe rule: ${JSON.stringify(st)}`);
  for (const rule of ['probe_api', 'pass_no_page']) {
    const other = await countState(rule);
    ok(other.mode === 'off' && other.count === '', `saving pass_rate moved ${rule}: ${JSON.stringify(other)}`);
  }
  // A number past the most the rule takes: refused by name, nothing stored.
  await saveRule('pass_rate', { mode: 'ban', count: '501' }, true);
  cs = await countState('pass_rate');
  ok(/count must be a whole number from 3 to 500/.test(cs.badBanner), `a count out of range is answered with "${cs.badBanner}"`);
  ok(cs.mode === 'observe' && cs.count === '40', `a refused save changed pass_rate: ${JSON.stringify(cs)}`);
  await saveRule('pass_rate', { mode: 'off', count: '', window_minutes: '' });
  cs = await countState('pass_rate');
  ok(cs.mode === 'off' && cs.count === '' && cs.window === '' && !cs.stats, `pass_rate switched off again: ${JSON.stringify(cs)}`);

  await browser.close();
  if (fails.length) {
    for (const f of fails) console.error('FAIL auto-ban: ' + f);
    process.exit(1);
  }
  console.log('ok auto-ban');
})().catch(e => { console.error(e); process.exit(2); });
