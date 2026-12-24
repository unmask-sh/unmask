// The rate-limit ranking on the stats page: a path's cell opens a popover with
// the address and the query strings that path was most often asked with.
//
// Both are what a client wrote.  The path is the request line's, the queries
// too, and a client that is not a browser sends "<" and quotes in them as they
// are.  The popover is filled through innerHTML, so the check here is that it
// shows them as text: a path and a query that carry markup put no element in
// the popover and no attribute on its link or its copy button, hovered or
// pinned.
//
// The page had a second block that built the same breakdown for the same
// cells without escaping either value.  It never ran -- it skipped every cell
// the block checked here handles, which was every cell -- and is gone; this is
// the one place the breakdown is drawn.
//
// Its copy button is pressed as on a page opened over http, where the browser
// hands out no navigator.clipboard: the address is copied all the same.
//
// The rows are this check's own, on the declared site, and it takes them out
// again.  The page is read for that site (?site=): for every site at once it
// draws the rate-limit cards only once the hourly aggregate has counted a
// rate-limited request, which rows written a moment ago are not in.
//
// Env: UI_E2E_BASE, UI_E2E_USER, UI_E2E_PASS, UI_E2E_OUT, CHROME_BIN.
const puppeteer = require('puppeteer-core');
const path = require('path');
const { spawnSync } = require('child_process');

const BASE = process.env.UI_E2E_BASE || 'http://127.0.0.1:9815/unmask';
const USER = process.env.UI_E2E_USER || 'ui-e2e';
const PASS = process.env.UI_E2E_PASS || '';
const CHROME = process.env.CHROME_BIN || '/usr/bin/chromium-browser';
const DB = path.join(path.dirname(process.env.UI_E2E_OUT || '/tmp/x/out'), 'data', 'unmask.sqlite');

const SITE = 'ui-e2e.example';
const UA = 'UI-E2E-rlpop';
// No space in either: a request line ends at the first one.
const PATH = '/rl-pop/"><img/src=x/onerror=window.__rlp=1>/\'x\'';
const Q_TOP = 'q="><img/src=x/onerror=window.__rlq=1>&n=\'1\'';
const Q_NEXT = 'plain=1';
const URL_FULL = 'https://' + SITE + PATH;

const fails = [];
const ok = (cond, msg) => { if (!cond) fails.push(msg); };

function db(py, ...args) {
  const r = spawnSync('python3', ['-I', '-c', py, DB, ...args], { encoding: 'utf8' });
  return r.status === 0 ? '' : (r.stderr || 'python failed');
}

// Three rate-limited serves of the one path: two with the query that carries
// markup, one with a plain one.
function seed() {
  return db(`
import json, sqlite3, sys
c = sqlite3.connect(sys.argv[1], timeout=10)
site, ua, p = sys.argv[2], sys.argv[3], sys.argv[4]
for n, q in enumerate([sys.argv[5], sys.argv[5], sys.argv[6]]):
    c.execute("""INSERT INTO unmask_event
        (site,host,scheme,port,ip_address,user_agent,ja4,ja4_verdict,ja4_verdict_id,
         phase,flags,reload_count,cookie_bv,cookie_br,payload_json,date_created)
        VALUES (?,'','https',443,x'cb00710b',?,'t13d_rlpop','',0,'serve',0,0,'','',?,
                datetime('now', '-' || ? || ' seconds'))""",
        (site, ua, json.dumps({"bt": "uiRLPop", "rl": 1, "orig_path": p + "?" + q}, separators=(",", ":")), 30 + n))
c.commit()
`, SITE, UA, PATH, Q_TOP, Q_NEXT);
}

function unseed() {
  return db(`
import sqlite3, sys
c = sqlite3.connect(sys.argv[1], timeout=10)
c.execute("DELETE FROM unmask_event WHERE user_agent = ?", (sys.argv[2],))
c.commit()
`, UA);
}

// What a popover holds, as the browser parsed it.
function read(root) {
  const text = (sel) => Array.from(root.querySelectorAll(sel)).map(e => e.textContent);
  const link = root.querySelector('a.cellpop-btn');
  const copy = root.querySelector('button.cellpop-copy');
  return {
    val: text('.cellpop-val'),
    queries: text('.cellpop-q code'),
    counts: text('.cellpop-q span'),
    n: text('.cellpop-note b'),
    href: link ? link.getAttribute('href') : null,
    linkAttrs: link ? link.getAttributeNames().sort().join(' ') : null,
    copyURL: copy ? copy.getAttribute('data-url') : null,
    copyAttrs: copy ? copy.getAttributeNames().sort().join(' ') : null,
    // Nothing the popover draws by itself is one of these.
    foreign: root.querySelectorAll('img, svg, script, iframe, object, embed, style, link, form, input').length,
  };
}

function check(got, where) {
  ok(got.val.length === 1 && got.val[0] === URL_FULL, `${where}: the address reads ${JSON.stringify(got.val)}, want ${JSON.stringify(URL_FULL)}`);
  ok(JSON.stringify(got.queries) === JSON.stringify(['?' + Q_TOP, '?' + Q_NEXT]),
    `${where}: the queries read ${JSON.stringify(got.queries)}`);
  ok(JSON.stringify(got.counts) === JSON.stringify(['2', '1']), `${where}: the counts read ${JSON.stringify(got.counts)}`);
  ok(JSON.stringify(got.n) === JSON.stringify(['2']), `${where}: the number of queries reads ${JSON.stringify(got.n)}`);
  ok(got.href === URL_FULL, `${where}: the link goes to ${JSON.stringify(got.href)}`);
  ok(got.linkAttrs === 'class href rel target', `${where}: the link carries the attributes "${got.linkAttrs}"`);
  ok(got.copyURL === URL_FULL, `${where}: the copy button holds ${JSON.stringify(got.copyURL)}`);
  ok(got.copyAttrs === 'class data-url type', `${where}: the copy button carries the attributes "${got.copyAttrs}"`);
  ok(got.foreign === 0, `${where}: the popover holds ${got.foreign} element(s) the page does not draw`);
}

(async () => {
  let err = seed();
  if (err) { console.error('ERROR seeding: ' + err); process.exit(1); }
  const browser = await puppeteer.launch({
    executablePath: CHROME, headless: 'new',
    args: ['--no-sandbox', '--disable-gpu'],
    defaultViewport: { width: 1500, height: 900 },
  });
  try {
    const page = await browser.newPage();
    const errors = [];
    page.on('pageerror', e => errors.push(e.message));

    await page.goto(BASE + '/admin/login', { waitUntil: 'networkidle2' });
    await page.type('input[name="username"]', USER);
    await page.type('input[name="password"]', PASS);
    await Promise.all([
      page.waitForNavigation({ waitUntil: 'networkidle2' }),
      page.click('button[type="submit"], input[type="submit"]'),
    ]);
    const resp = await page.goto(BASE + '/admin/stats/?range=24h&site=' + SITE, { waitUntil: 'networkidle2' });
    ok(resp.status() === 200, `/admin/stats/?site=${SITE} status ${resp.status()}`);

    const found = await page.evaluate((p) => {
      const el = Array.from(document.querySelectorAll('td.cellpop.url')).find(c => c.dataset.path === p);
      if (!el) return null;
      el.setAttribute('data-e2e-rl', '1');
      el.scrollIntoView({ block: 'center' });
      return { text: el.textContent.trim(), children: el.children.length, count: el.nextElementSibling.textContent.trim() };
    }, PATH);
    if (!found) {
      ok(false, 'the seeded path is not in the rate-limit ranking -- the seed, the range or the card changed');
    } else {
      ok(found.text === PATH && found.children === 0, `the cell reads ${JSON.stringify(found.text)} with ${found.children} element(s) inside`);
      ok(found.count === '3', `the path's count reads ${found.count}, want 3`);

      // Hovered: the page's one popover, filled for this cell.
      await page.hover('td[data-e2e-rl]');
      let shown = true;
      try {
        await page.waitForFunction(() => {
          const p = document.getElementById('cell-popover');
          return p && getComputedStyle(p).display !== 'none' && p.querySelector('.cellpop-q');
        }, { timeout: 4000 });
      } catch (e) { shown = false; }
      ok(shown, 'hovering the path did not open a popover with its queries');
      if (shown) check(await page.evaluate(`(${read})(document.getElementById('cell-popover'))`), 'hovered');

      // Pinned: a copy of its own, built from the same markup.
      await page.click('td[data-e2e-rl]');
      let pinned = true;
      try {
        await page.waitForFunction(() => {
          const c = document.querySelector('.popover-clone');
          return c && c.querySelector('.cellpop-q');
        }, { timeout: 4000 });
      } catch (e) { pinned = false; }
      ok(pinned, 'clicking the path did not pin a popover with its queries');
      if (pinned) check(await page.evaluate(`(${read})(document.querySelector('.popover-clone .popover-body'))`), 'pinned');

      const copied = await page.evaluate(() => {
        Object.defineProperty(navigator, 'clipboard', { value: undefined, configurable: true });
        let text = null;
        document.execCommand = cmd => { if (cmd === 'copy') text = document.activeElement.value; return true; };
        const button = document.querySelector('.popover-clone .cellpop-copy');
        if (!button) return { text: 'no button' };
        const before = button.textContent;
        button.click();
        return { text, before, after: button.textContent };
      });
      ok(copied.text === URL_FULL, `the copy button copied ${JSON.stringify(copied.text)}`);
      ok(copied.after && copied.after !== copied.before, `the copy button still reads "${copied.after}"`);

      const ran = await page.evaluate(() => ({ p: typeof window.__rlp, q: typeof window.__rlq }));
      ok(ran.p === 'undefined' && ran.q === 'undefined', `a script in the path or the query ran (${JSON.stringify(ran)})`);
    }
    ok(errors.length === 0, 'the page raised: ' + errors.join(' | '));
  } finally {
    await browser.close();
    err = unseed();
  }
  if (err) fails.push('the seeded rows were not taken out: ' + err);
  if (fails.length) {
    console.error('FAIL\n- ' + fails.join('\n- '));
    process.exit(1);
  }
  console.log('rl-path-popover: OK');
})().catch(e => { unseed(); console.error('ERROR', e.message); process.exit(1); });
