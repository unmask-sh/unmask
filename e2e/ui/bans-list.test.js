// BAN > the list, with more bans than a page of it holds: a trap on a path of
// the site's own fills it in an afternoon, and that is when it is opened.
//
// It comes in pages, the newest first; the field and the source narrow it, and
// the pager keeps that; a ban lifted from the middle of it leads back to the
// same place.  What it is narrowed to is lifted in one press, after a question
// that says how many, and the other bans stay.
//
// The bans are this check's own and it takes them out again.
//
// Env: UI_E2E_BASE, UI_E2E_USER, UI_E2E_PASS, UI_E2E_OUT, CHROME_BIN,
// UI_E2E_SHOT_DIR.
const puppeteer = require('puppeteer-core');
const path = require('path');
const { spawnSync } = require('child_process');

const BASE = process.env.UI_E2E_BASE || 'http://127.0.0.1:9815/unmask';
const USER = process.env.UI_E2E_USER || 'ui-e2e';
const PASS = process.env.UI_E2E_PASS || '';
const CHROME = process.env.CHROME_BIN || '/usr/bin/chromium-browser';
const SHOTS = process.env.UI_E2E_SHOT_DIR || '';
const DB = path.join(path.dirname(process.env.UI_E2E_OUT || '/tmp/x/out'), 'data', 'unmask.sqlite');

const REASON = 'custom: /ui-e2e-list';
const MANY = 230, PAGE = 200;

const fails = [];
const ok = (cond, msg) => { if (!cond) fails.push(msg); };

function db(py, ...args) {
  const r = spawnSync('python3', ['-I', '-c', py, DB, ...args], { encoding: 'utf8' });
  return r.status === 0 ? '' : (r.stderr || 'python failed');
}
const seed = () => db(`
import sqlite3, sys, time
c = sqlite3.connect(sys.argv[1], timeout=10)
now = int(time.time())
for n in range(int(sys.argv[3])):
    c.execute("""INSERT INTO unmask_ban (ip, ja4, source, reason, banned_at, expires_at, banned_by, action, scope)
        VALUES (?, 't13d_uilist', 'honeypot', ?, ?, 0, '', '', 'ip_ja4')""", ("198.19.%d.%d" % (n // 250, n % 250), sys.argv[2], now - 60 - n))
c.commit()
`, REASON, String(MANY));
const unseed = () => db(`
import sqlite3, sys
c = sqlite3.connect(sys.argv[1], timeout=10)
c.execute("DELETE FROM unmask_ban WHERE reason = ?", (sys.argv[2],))
c.commit()
`, REASON);

(async () => {
  const browser = await puppeteer.launch({
    executablePath: CHROME, headless: 'new',
    args: ['--no-sandbox', '--disable-gpu'], defaultViewport: { width: 1366, height: 900 },
  });
  const page = await browser.newPage();
  const errors = [];
  page.on('pageerror', e => errors.push(String(e)));
  const shot = async name => { if (SHOTS) await page.screenshot({ path: `${SHOTS}/bans-list-${name}.png` }); };

  await page.goto(BASE + '/admin/login', { waitUntil: 'networkidle2' });
  await page.type('input[name="username"]', USER);
  await page.type('input[name="password"]', PASS);
  await Promise.all([page.waitForNavigation({ waitUntil: 'networkidle2' }), page.click('button[type="submit"]')]);

  const seen = () => page.evaluate(reason => {
    const rows = Array.from(document.querySelectorAll('table.bans tbody tr')).filter(r => r.querySelector('.ipclick'));
    return {
      rows: rows.length, first: rows.length ? rows[0].querySelector('.ipclick').dataset.ip : '',
      others: rows.filter(r => !r.textContent.includes(reason)).length,
      count: document.querySelector('.bcd-card h2').textContent.match(/\(([^)]*)\)/)[1],
      pages: document.querySelectorAll('.pager').length, q: (document.querySelector('.filter-bar input[name="q"]') || {}).value,
      wide: document.documentElement.scrollWidth - document.documentElement.clientWidth,
      at: location.search,
    };
  }, REASON);
  const go = act => Promise.all([page.waitForNavigation({ waitUntil: 'networkidle2' }), act()]);
  const answer = async yes => {
    await page.waitForSelector('dialog.ux-dialog[open]', { timeout: 5000 });
    const said = await page.$eval('dialog.ux-dialog[open]', d => d.textContent.replace(/\s+/g, ' ').trim());
    await page.click('dialog.ux-dialog[open] .ux-dialog-btn' + (yes ? '.danger' : ':not(.primary):not(.danger)'));
    return said;
  };

  await page.goto(BASE + '/admin/bans/', { waitUntil: 'networkidle2' });
  const before = await seen();
  ok(before.rows > 0 && before.pages === 0 && before.wide <= 0, 'the list before: ' + JSON.stringify(before));

  const refused = seed();
  ok(!refused, 'seeding: ' + refused);
  try {
    await page.goto(BASE + '/admin/bans/', { waitUntil: 'networkidle2' });
    const all = await seen();
    ok(all.rows === PAGE && all.pages === 2 && all.count === String(before.rows + MANY) && all.wide <= 0, 'the first page of the list: ' + JSON.stringify(all));
    await shot('all');

    // Narrowed by a part of the reason, with Enter.
    await page.type('.filter-bar input[name="q"]', '/ui-e2e-list');
    await go(() => page.keyboard.press('Enter'));
    const some = await seen();
    ok(some.rows === PAGE && some.others === 0 && some.first === '198.19.0.0' && some.count === `${MANY} / ${before.rows + MANY}` && some.q === '/ui-e2e-list' && some.wide <= 0,
      'the list, narrowed: ' + JSON.stringify(some));
    await shot('narrowed');
    await go(() => page.click('.pager a[rel="next"]'));
    const second = await seen();
    ok(second.rows === MANY - PAGE && second.others === 0 && second.q === '/ui-e2e-list', 'its second page: ' + JSON.stringify(second));

    // One ban lifted from there: the same place in the list, one row less.
    await page.click('table.bans .row-actions .ib-danger');
    await go(() => answer(true));
    const less = await seen();
    ok(less.rows === MANY - PAGE - 1 && less.others === 0 && /page=2/.test(less.at) && /saved=1/.test(less.at), 'after a lift on the second page: ' + JSON.stringify(less));

    // All of them, from there: asked first, and none is lifted by "Cancel".
    await page.click('.lift-many');
    const asked = await answer(false);
    ok(asked.includes(String(MANY - 1)), 'the question before many are lifted: ' + asked);
    await page.goto(BASE + '/admin/bans/?q=' + encodeURIComponent('/ui-e2e-list'), { waitUntil: 'networkidle2' });
    ok((await seen()).count === `${MANY - 1} / ${before.rows + MANY - 1}`, 'cancelled, and yet: ' + JSON.stringify(await seen()));
    await page.click('.lift-many');
    await page.waitForSelector('dialog.ux-dialog[open]', { timeout: 5000 });
    await shot('question');
    await go(() => answer(true));
    const none = await seen(), said = await page.$eval('.banner.ok', b => b.textContent);
    ok(none.rows === 0 && none.count === `0 / ${before.rows}` && said.includes(String(MANY - 1)) && !(await page.$('.lift-many')), 'after the lift: ' + said + ' ' + JSON.stringify(none));
    await shot('lifted');

    // The others are there as before, and not to be lifted together.
    await go(() => page.click('.filter-bar a.reset'));
    const after = await seen();
    ok(after.rows === before.rows && after.count === before.count && after.others === before.rows && !(await page.$('.lift-many')), 'the list after: ' + JSON.stringify([before, after]));
  } finally {
    const left = unseed();
    ok(!left, 'taking the bans out: ' + left);
  }

  ok(!errors.length, 'script errors: ' + errors.join(' | '));
  await browser.close();
  if (fails.length) {
    console.error('bans-list: FAIL\n  - ' + fails.join('\n  - '));
    process.exit(1);
  }
  console.log('bans-list: OK');
})().catch(e => { console.error('bans-list: FAIL (exception)', e, '\n  - ' + fails.join('\n  - ')); process.exit(1); });
