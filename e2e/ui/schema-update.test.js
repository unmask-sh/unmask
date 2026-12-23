// The notice about a database update the daemon left for the operator, in a
// real browser: it is on the page, under the header; the button starts the
// update; the page says when it has finished; dismissed, it stays away.
//
// The daemon applies migrations before it listens, so it leaves an index build
// over a large events table unapplied and announces it instead -- on every
// admin page, which is this notice.  What the server renders and what the API
// answers is covered by the Go tests (internal/handlers/schema_update_test.go);
// here it is the part only a browser runs: the script that moves the notice
// into place, the confirm, the request, the reload, the elapsed time, and
// the dismissal kept in localStorage.
//
// Unlike the other tests in this directory this one brings its own daemon.
// The shared one (run.sh) serves a fully migrated database, where there is
// nothing to announce -- and an update running on it would hold the write lock
// the other tests' saves need.  The binary is the one run.sh built or was
// given: UNMASK_BIN, or "unmask" next to UI_E2E_OUT.
const puppeteer = require('puppeteer-core');
const { execFileSync, spawn } = require('child_process');
const fs = require('fs');
const net = require('net');
const os = require('os');
const path = require('path');

const CHROME = process.env.CHROME_BIN || '/usr/bin/chromium-browser';
const BIN = process.env.UNMASK_BIN || path.join(process.env.UI_E2E_OUT || '', '..', 'unmask');
// Rows in the events table.  Enough that the build is still running when the
// page reloads after the click, on CI's machines too (400,000 built there in
// under the two seconds the reload takes, and the running state went
// unchecked); where it is not, the checks of the running state are skipped and
// the rest still holds.
const ROWS = parseInt(process.env.UI_E2E_SCHEMA_ROWS || '1500000', 10);
const PASS = 'Schema-ui-e2e-' + Math.random().toString(36).slice(2, 10) + 'Aa1';

const fails = [];
const ok = (c, m) => { if (!c) fails.push(m); };
const sleep = ms => new Promise(r => setTimeout(r, ms));

function freePort() {
  return new Promise((resolve, reject) => {
    const s = net.createServer();
    s.on('error', reject);
    s.listen(0, '127.0.0.1', () => { const p = s.address().port; s.close(() => resolve(p)); });
  });
}

async function waitFor(what, ms, fn) {
  const end = Date.now() + ms;
  for (;;) {
    const v = await fn();
    if (v) return v;
    if (Date.now() > end) throw new Error('timed out waiting for ' + what);
    await sleep(200);
  }
}

(async () => {
  if (!fs.existsSync(BIN)) throw new Error(`no unmask binary at ${BIN} (set UNMASK_BIN)`);
  // The host's Python rewrites the database below, so its SQLite must parse
  // the schema the migrations write: the stats card indexes use ->> (3.38).
  const pySQLite = execFileSync('python3', ['-c', 'import sqlite3; print(sqlite3.sqlite_version)']).toString().trim();
  const [maj, min] = pySQLite.split('.').map(Number);
  if (maj < 3 || (maj === 3 && min < 38)) {
    console.log(`SKIP schema-update: the host's python3 has SQLite ${pySQLite}, older than 3.38`);
    process.exit(0);
  }
  const work = fs.mkdtempSync(path.join(os.tmpdir(), 'unmask-ui-schema-'));
  // The ban file's directory, which the daemon is kept from writing (below);
  // made writable again before the directory goes.
  const banDir = path.join(work, 'ban');
  const removeWork = () => {
    try { fs.chmodSync(banDir, 0o755); } catch (e) { /* not made yet */ }
    fs.rmSync(work, { recursive: true, force: true });
  };
  // Whatever way this ends, the temporary directory goes, and so does the
  // daemon with every process it started (its process group: the run of
  // `unmask migrate` the button starts is its child).
  let daemonPgid = 0;
  process.on('exit', () => {
    if (daemonPgid) { try { process.kill(-daemonPgid, 'SIGKILL'); } catch (e) { /* gone */ } }
    try { removeWork(); } catch (e) { /* best effort */ }
  });
  const port = await freePort();
  const BASE = `http://127.0.0.1:${port}/unmask`;
  const cfg = path.join(work, 'config.yml');
  const dbPath = path.join(work, 'unmask.sqlite');
  fs.mkdirSync(path.join(work, 'nginx-out'));
  // The bypass list's notice, up for the whole run: an older list beside the
  // ban file, in a directory the daemon cannot write, so its render cannot
  // put the new one there.  That notice comes under every notice already
  // under the header -- this test's own included, which belongs right under
  // it.  (It once came between the two.)
  fs.mkdirSync(banDir);
  fs.writeFileSync(path.join(banDir, 'bypass-ip.txt'), '# an older list\n198.51.100.0/24\n');
  fs.chmodSync(banDir, 0o555);
  // The hub URLs point at a dead local port, as in run.sh: a throwaway daemon
  // must not register with, or pull from, the production hub.
  fs.writeFileSync(cfg, `db:
  driver: sqlite
  sqlite_path: ${dbPath}
  # A millisecond: whatever the table's size, its index is one to leave.
  schema_update_defer_seconds: 0.001
secret:
  bv_secret: "ui-e2e-schema-secret-1"
  captcha_secret_base: "ui-e2e-schema-secret-2"
server:
  bind: 127.0.0.1
  port: ${port}
  base_path: /unmask
nginx_log:
  socket_path: ${work}/log.sock
nginx:
  output_dir: ${work}/nginx-out
  honeypot:
    ban_file_path: ${banDir}/banned.txt
  sync_hub_url: "http://127.0.0.1:9/bypass-iprange-all.json"
  browser_majors_hub_url: "http://127.0.0.1:9/browser-majors.json"
community_bans:
  register_url: "http://127.0.0.1:9/register"
  submit_url: "http://127.0.0.1:9/submit"
  feed_url: "http://127.0.0.1:9/list.json"
  aggregate_url: "http://127.0.0.1:9/aggregate"
`);
  const env = Object.assign({}, process.env, { UNMASK_NO_PRIVDROP: '1' });
  const cli = (...args) => execFileSync(BIN, [...args, '-config', cfg], { env, encoding: 'utf8' });
  cli('migrate');
  execFileSync(BIN, ['user', 'create', 'schema-su', '-role', 'superadmin', '-password', PASS, '-config', cfg], { env });
  execFileSync(BIN, ['user', 'create', 'schema-viewer', '-role', 'viewer', '-password', PASS, '-config', cfg], { env });
  // The database of an install upgraded across the index migration: the index
  // gone, its migrations unrecorded.  The table is filled with its indexes off
  // and they are put back afterwards, which is what keeps this quick.  The rows
  // are one to five days old: inside the retention window, so no prune runs
  // over them, and outside the pages' default 24 hours, whose cards would
  // otherwise read them raw -- the aggregate has not seen rows put in behind
  // its back, and the stats page answers 500 when its funnel card times out.
  execFileSync('python3', ['-c', `
import sqlite3, sys
c = sqlite3.connect(sys.argv[1], isolation_level=None)
idx = c.execute("SELECT name, sql FROM sqlite_master WHERE type='index' AND tbl_name='unmask_event' AND sql IS NOT NULL").fetchall()
for name, _ in idx:
    c.execute('DROP INDEX "%s"' % name)
c.execute("""WITH RECURSIVE n(i) AS (SELECT 1 UNION ALL SELECT i+1 FROM n WHERE i < ?)
INSERT INTO unmask_event (site, host, scheme, port, ip_address, user_agent, ja4, ja4_verdict, phase, payload_json, date_created)
SELECT 'ui-e2e.example', '', 'https', 443, x'c6336407', 'UI-E2E-schema/1.0',
       't13d' || printf('%04d', i % 977) || 'h2_uie2e0000000_uie2e0000000', 'ok',
       CASE i % 10 WHEN 0 THEN 'load' WHEN 1 THEN 'bv_pow_only' ELSE 'serve' END,
       '{"bt":"uischema' || i || '","orig_path":"/articles/' || i || '/","pad":"xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx"}',
       strftime('%Y-%m-%d %H:%M:%f', 'now', '-1 day', '-' || (i % 345600) || ' seconds') FROM n""", (int(sys.argv[2]),))
for name, sql in idx:
    if name != 'idx_unmask_event_ja4_phase':
        c.execute(sql)
c.execute("DELETE FROM schema_migrations WHERE version IN (32, 33)")
c.execute("DELETE FROM unmask_maint_state WHERE name IN ('schema_update', 'schema_rate')")
c.execute("PRAGMA wal_checkpoint(TRUNCATE)")
`, dbPath, String(ROWS)]);
  ok(/waits for you/.test(cli('migrate', '-status')), 'the seeded database does not have an update waiting');

  const log = fs.openSync(path.join(work, 'serve.log'), 'w');
  const daemon = spawn(BIN, ['serve', '-config', cfg], { env, stdio: ['ignore', log, log], detached: true });
  daemonPgid = daemon.pid;
  let browser;
  const finish = async (code) => {
    if (browser) await browser.close().catch(() => {});
    // The daemon stops a run it started before it exits; the group is
    // signalled all the same, for a run it could not stop.
    try { process.kill(-daemon.pid, 'SIGTERM'); } catch (e) { daemon.kill('SIGTERM'); }
    await sleep(500);
    if (code !== 0) {
      // What the daemon and the run said, where a failing CI job shows it:
      // the artifacts of a run on someone else's machine cannot be opened.
      try {
        const tail = fs.readFileSync(path.join(work, 'serve.log'), 'utf8').split('\n')
          .filter(l => /schema|migrate|db:|panic|fatal/i.test(l)).slice(-30);
        console.error('--- the daemon\'s log (schema update lines) ---\n' + tail.join('\n'));
        console.error('--- unmask migrate -status ---\n' + cli('migrate', '-status'));
      } catch (e) { /* best effort */ }
    }
    if (code !== 0 && process.env.UI_E2E_OUT) {
      // Kept where run.sh collects the artifacts of a failing test.
      try { fs.copyFileSync(path.join(work, 'serve.log'), path.join(process.env.UI_E2E_OUT, 'schema-update-serve.log')); } catch (e) { /* best effort */ }
    }
    removeWork();
    process.exit(code);
  };

  try {
    await waitFor('the daemon', 30000, async () => {
      if (daemon.exitCode !== null) throw new Error('the daemon exited at startup');
      try { const r = await fetch(BASE + '/healthz'); return r.status === 200; } catch (e) { return false; }
    });

    browser = await puppeteer.launch({
      executablePath: CHROME, headless: 'new', args: ['--no-sandbox', '--disable-gpu'],
    });
    const errors = [];
    const login = async (user, lang, width) => {
      const ctx = await browser.createBrowserContext();
      const p = await ctx.newPage();
      await p.setViewport({ width, height: 900 });
      p.on('pageerror', e => errors.push(`${user}: ${e.message}`));
      await p.setCookie({ name: 'unmask_locale', value: lang, url: BASE + '/' },
        { name: 'unmask_tz', value: 'Asia/Tokyo', url: BASE + '/' });
      await p.goto(BASE + '/admin/login', { waitUntil: 'networkidle2' });
      await p.type('input[name="username"]', user);
      await p.type('input[name="password"]', PASS);
      await Promise.all([
        p.waitForNavigation({ waitUntil: 'networkidle2' }),
        p.click('button[type="submit"], input[type="submit"]'),
      ]);
      return p;
    };
    const notice = p => p.evaluate(() => {
      const el = document.getElementById('schup');
      if (!el || el.hidden) return null;
      const r = el.getBoundingClientRect();
      const h = document.querySelector('header').getBoundingClientRect();
      return {
        state: el.getAttribute('data-state'),
        text: el.querySelector('.schup-msg').innerText.replace(/\s+/g, ' ').trim(),
        buttons: Array.from(el.querySelectorAll('button')).map(b => b.id),
        gap: Math.round(r.top - h.bottom),
        inHeader: !!el.closest('header'),
        width: Math.round(r.width), pageWidth: document.documentElement.clientWidth,
        overflowX: document.documentElement.scrollWidth > document.documentElement.clientWidth,
        rawKey: /schema_update\.[a-z_]+/.test(el.innerText),
        bottom: Math.round(r.bottom),
        bar: (() => {
          const b = document.getElementById('bwnote');
          if (!b || b.hidden) return null;
          const br = b.getBoundingClientRect();
          return { top: Math.round(br.top), inHeader: !!b.closest('header'), width: Math.round(br.width),
            rawKey: /bypass_write_notice\.[a-z_]+/.test(b.innerText) };
        })(),
      };
    });

    // ---- waiting: on every page, under the header, across the page ----------
    const su = await login('schema-su', 'en', 1280);
    for (const pagePath of ['/admin/', '/admin/hunt/', '/admin/stats/', '/admin/settings/', '/admin/bans/']) {
      await su.goto(BASE + pagePath, { waitUntil: 'networkidle2' });
      const n = await notice(su);
      if (!n) { ok(false, `${pagePath}: the notice is not on the page`); continue; }
      ok(n.state === 'pending', `${pagePath}: state ${n.state}, want pending`);
      ok(!n.inHeader && n.gap === 0, `${pagePath}: the notice belongs directly under the header (gap ${n.gap}px, inside the header: ${n.inHeader})`);
      ok(n.width === n.pageWidth, `${pagePath}: the notice is ${n.width}px wide on a ${n.pageWidth}px page`);
      ok(!n.overflowX, `${pagePath}: the page scrolls sideways with the notice on it`);
      ok(!n.rawKey, `${pagePath}: a raw translation key is shown: ${n.text}`);
      ok(n.buttons.join() === 'schup-run', `${pagePath}: buttons ${JSON.stringify(n.buttons)}, want the run button alone`);
      ok(/A database update is waiting \(expected to take .+\)\./.test(n.text), `${pagePath}: the notice does not say how long: ${n.text}`);
      const b = n.bar;
      ok(b, `${pagePath}: the bypass list's notice is not on the page`);
      ok(b && !b.inHeader && b.top >= n.bottom, `${pagePath}: the bypass list's notice belongs under the schema notice (its top ${b && b.top}px, the schema notice's bottom ${n.bottom}px)`);
      ok(b && b.width === n.pageWidth && !b.rawKey, `${pagePath}: the bypass list's notice is ${b && b.width}px wide on a ${n.pageWidth}px page, or shows a raw key`);
    }
    const vw = await login('schema-viewer', 'ja', 1280);
    const nv = await notice(vw);
    ok(nv && nv.state === 'pending', 'viewer: the notice is for everyone who signs in');
    ok(nv && nv.buttons.length === 0, `viewer: buttons ${JSON.stringify(nv && nv.buttons)}; starting the update is the superadmin's`);
    ok(nv && /データベースの更新があります/.test(nv.text) && /superadmin/.test(nv.text), `viewer (ja): ${nv && nv.text}`);

    // ---- the button --------------------------------------------------------
    await su.goto(BASE + '/admin/', { waitUntil: 'networkidle2' });
    // The button asks in a modal of the notice's own, not with the
    // browser's confirm().
    let asked = '';
    su.once('dialog', d => { asked = d.message(); d.dismiss(); });
    await su.click('#schup-run');
    await su.waitForSelector('#schup-run-dialog[open]', { timeout: 5000 });
    const question = await su.$eval('#schup-run-h', e => e.textContent.trim());
    ok(!asked, `the click opened the browser's own dialog: ${JSON.stringify(asked)}`);
    ok(/Start the database update\?/.test(question), `the modal asks ${JSON.stringify(question)}; it must confirm first`);
    const clicked = Date.now();
    await Promise.all([
      su.waitForNavigation({ waitUntil: 'networkidle2', timeout: 60000 }),   // the script reloads the page
      su.click('#schup-run-dialog [data-ok]'),
    ]);
    let n = await notice(su);
    ok(n && (n.state === 'running' || n.state === 'done'),
      `after the click the notice says ${n ? n.state + ': ' + n.text : 'nothing (it is not on the page)'}`);
    const sawRunning = !!(n && n.state === 'running');
    let banPlaced = false;
    if (sawRunning) {
      ok(n.buttons.join() === 'schup-cancel', `running: buttons ${JSON.stringify(n.buttons)}, want cancel alone`);
      const e1 = await su.$eval('#schup-elapsed', e => e.textContent);
      await sleep(2200);
      const e2 = await su.$eval('#schup-elapsed', e => e.textContent).catch(() => null);
      ok(/^\d+:\d\d elapsed$/.test(e1), `running: elapsed reads ${JSON.stringify(e1)}`);
      // What the run is doing and what waits meanwhile (2026-10-06: the
      // notice said only "updating" for twenty minutes).  The stage may not be
      // on record yet in the first moment; once it is, it names the build or
      // what follows it.  The held events line is there from the start.
      const lines = await su.evaluate(() => {
        const t = id => { const e = document.getElementById(id); return e ? (e.hidden ? '' : e.textContent.trim()) : null; };
        return { stage: t('schup-stage'), held: t('schup-held') };
      }).catch(() => null);
      if (lines) {
        ok(lines.stage === '' || /^(Building \d{4}_[a-z0-9_]+ \(\d+ of \d+\)\.|The index is built)/.test(lines.stage),
          `running: the stage line reads ${JSON.stringify(lines.stage)}`);
        ok(lines.held === null || /^[\d,]+ events held (\(the limit is [\d,]+(; .+ to go at this rate)?\)|, close to the limit of [\d,]+: .+)\.$/.test(lines.held),
          `running: the held events line reads ${JSON.stringify(lines.held)}`);
      }
      // Gone means the page has reloaded into "done" meanwhile, which is fine.
      ok(e2 === null || e2 !== e1, `running: the elapsed time stands still at ${e1}`);
      // Anyone else sees it running too, without a button.
      await vw.goto(BASE + '/admin/', { waitUntil: 'networkidle2' });
      const r = await notice(vw);
      ok(r && (r.state !== 'running' || r.buttons.length === 0), `viewer, running: buttons ${JSON.stringify(r && r.buttons)}`);
      // A change made meanwhile is answered at once, with the reason.
      const held = await su.evaluate(async base => {
        const t0 = Date.now();
        const r = await fetch(base + '/admin/api/notify/test', { method: 'POST', credentials: 'same-origin' });
        return { status: r.status, body: await r.text(), ms: Date.now() - t0 };
      }, BASE);
      if (held.status === 503) {
        ok(/schema_update_running/.test(held.body), `a change during the update: body ${held.body}`);
        ok(held.ms < 2000, `a change during the update took ${held.ms}ms to be refused`);
      }
      // The run may end at any moment on a quick runner: what is asserted
      // about "during the update" is asserted only when the daemon still
      // reports the run going after the check.
      const stateNow = () => su.evaluate(async base => {
        const r = await fetch(base + '/admin/api/schema-update', { credentials: 'same-origin' });
        return r.ok ? (await r.json()).state : null;
      }, BASE);
      // A ban placed meanwhile goes through: in force, and listed as a row
      // to come.  The page's own form, with its token.
      const placed = await su.evaluate(async base => {
        const page = await fetch(base + '/admin/bans/', { credentials: 'same-origin' }).then(r => r.text());
        const m = page.match(/name="_csrf" value="([^"]+)"/);
        if (!m) return { err: 'no token on the bans page' };
        const body = new URLSearchParams({ _csrf: m[1], op: 'add', ip: '203.0.113.99', scope: 'ip_only', reason: 'placed during the update' });
        const t0 = Date.now();
        const r = await fetch(base + '/admin/bans/save', { method: 'POST', credentials: 'same-origin', body });
        const list = await fetch(base + '/admin/bans/', { credentials: 'same-origin' }).then(x => x.text());
        return { status: r.status, url: r.url, ms: Date.now() - t0, listed: list.includes('203.0.113.99'), badge: /to be written/.test(list) };
      }, BASE);
      const stillAfterBan = await stateNow();
      banPlaced = !placed.err && placed.listed;
      ok(banPlaced, `a ban placed during the update: ${JSON.stringify(placed)}`);
      if (stillAfterBan === 'running') {
        ok(placed.badge, `a ban placed during the update is not listed as one to be written: ${JSON.stringify(placed)}`);
      } else {
        console.log('   (the build finished around the ban: the "to be written" badge not asserted)');
      }
      ok(placed.ms < 3000, `placing a ban during the update took ${placed.ms}ms; it must not wait for the lock`);
      // The dashboard answers at once and says its section is waiting: its
      // reads must not stand in line behind the build's.
      const dash = await su.evaluate(async base => {
        const t0 = Date.now();
        const r = await fetch(base + '/admin/', { credentials: 'same-origin' });
        const html = await r.text();
        return { status: r.status, ms: Date.now() - t0, held: html.includes('id="day-held"') };
      }, BASE);
      const stillAfterDash = await stateNow();
      ok(dash.status === 200, `the dashboard during the update: ${JSON.stringify(dash)}`);
      if (stillAfterDash === 'running') {
        ok(dash.held, `the dashboard during the update does not say its section is waiting: ${JSON.stringify(dash)}`);
      } else {
        console.log('   (the build finished around the dashboard check: the waiting note not asserted)');
      }
      ok(dash.ms < 5000, `the dashboard during the update took ${dash.ms}ms`);
      // The status poll answers at once too.
      const st = await su.evaluate(async base => {
        const t0 = Date.now();
        const r = await fetch(base + '/admin/api/schema-update', { credentials: 'same-origin' });
        const v = await r.json();
        return { status: r.status, ms: Date.now() - t0, state: v.state };
      }, BASE);
      ok(st.status === 200 && (st.state === 'running' || st.state === 'done'), `the status poll during the update: ${JSON.stringify(st)}`);
      ok(st.ms < 2000, `the status poll took ${st.ms}ms`);
    } else {
      console.log(`   (the build finished before the page reloaded, ${Date.now() - clicked}ms after the click: running state not observed)`);
    }

    // ---- finished: the page says so by itself ------------------------------
    // Not a bare wait for "done": a run that failed, or a notice that went
    // away without a word, would sit out the whole timeout and say nothing
    // of what the page showed instead.
    let gone = 0;
    await waitFor('the notice to say the update finished', 180000, async () => {
      const cur = await notice(su).catch(() => undefined);   // undefined: the page is reloading
      if (cur === undefined) return false;
      if (cur && cur.state === 'done') return true;
      if (cur && cur.state === 'failed') throw new Error('the update failed: ' + cur.text);
      if (cur === null && ++gone > 20) throw new Error('the notice went away without saying that the update finished');
      return false;
    });
    n = await notice(su);
    ok(n && /The database update finished \(.+\)\./.test(n.text), `done: ${n && n.text}`);
    ok(n && n.buttons.join() === 'schup-dismiss', `done: buttons ${JSON.stringify(n && n.buttons)}`);
    ok(/up to date/.test(cli('migrate', '-status')), 'the update the page reports as finished is still pending');
    if (banPlaced) {
      // The ban placed during the update is a row now, and still in force.
      const after = await su.evaluate(async base => {
        const list = await fetch(base + '/admin/bans/', { credentials: 'same-origin' }).then(r => r.text());
        return { listed: list.includes('203.0.113.99'), badge: /to be written/.test(list) };
      }, BASE);
      ok(after.listed && !after.badge, `the ban placed during the update, afterwards: ${JSON.stringify(after)}`);
    }

    // ---- dismissed: it stays away, in this browser -------------------------
    await su.click('#schup-dismiss');
    ok((await notice(su)) === null, 'the dismissed notice is still shown');
    await su.goto(BASE + '/admin/hunt/', { waitUntil: 'networkidle2' });
    ok((await notice(su)) === null, 'the dismissed notice is back on the next page');
    await vw.goto(BASE + '/admin/', { waitUntil: 'networkidle2' });
    const other = await notice(vw);
    ok(other && other.state === 'done', 'another browser, which did not dismiss it, should still be told the update finished');

    // ---- a change this version needs, which the start could not make -------
    // For want of a right, or of room: the daemon goes on without it, and
    // pages fail over what is missing.  The notice is another one then: what
    // is wrong, the button, and the command for a shell, whose copy button
    // keeps its own look (it once took on the notice's: an empty box with the
    // glyph beside it).
    execFileSync('python3', ['-c', `
import sqlite3, sys
c = sqlite3.connect(sys.argv[1], isolation_level=None, timeout=20)
c.execute("DELETE FROM schema_migrations WHERE version = 56")
`, dbPath]);
    const stateIs = (want, ms) => waitFor(`the notice to be ${want}`, ms, () => su.evaluate(async base => {
      const r = await fetch(base + '/admin/api/schema-update', { credentials: 'same-origin' });   // a poll has the daemon look
      return r.ok ? (await r.json()).state : '';
    }, BASE).then(s => s === want, () => false));
    await stateIs('pending', 20000);
    await su.goto(BASE + '/admin/', { waitUntil: 'networkidle2' });
    n = await notice(su);
    ok(n && n.state === 'pending' && /A database change this version needs is not applied yet\./.test(n.text) && !n.rawKey && !n.overflowX,
      `a change that is missing: ${JSON.stringify(n)}`);
    const cmd = await su.evaluate(() => {
      const b = document.querySelector('#schup code.cmd .cmd-copy');
      if (!b) return null;
      const box = b.getBoundingClientRect(), g = b.querySelector('.cmd-copy-glyph').getBoundingClientRect();
      return { text: b.parentNode.firstChild.textContent, border: getComputedStyle(b).borderTopWidth,
        inside: g.left >= box.left - 1 && g.right <= box.right + 1 };
    });
    ok(cmd && cmd.text === 'sudo unmask migrate' && cmd.border === '0px' && cmd.inside, `its command: ${JSON.stringify(cmd)}`);
    await vw.goto(BASE + '/admin/', { waitUntil: 'networkidle2' });
    const vn = await notice(vw);
    ok(vn && vn.buttons.length === 0 && /この版に必要なデータベースの更新/.test(vn.text), `a change that is missing, viewer: ${JSON.stringify(vn)}`);
    await su.click('#schup-run');
    await su.waitForSelector('#schup-run-dialog[open]', { timeout: 5000 });
    await su.click('#schup-run-dialog [data-ok]');
    await stateIs('done', 60000);
    ok(/up to date/.test(cli('migrate', '-status')), 'the change the button applied is still pending');

    ok(errors.length === 0, 'script errors: ' + errors.join(' | '));
    // This daemon is the test's own: run.sh's look at the suite's log for
    // what the browser refused under the admin's policy does not reach it.
    const refused = fs.readFileSync(path.join(work, 'serve.log'), 'utf8').split('\n').filter(l => l.includes('admin csp violation:'));
    ok(refused.length === 0, 'the browser reported Content-Security-Policy violations:\n  ' + refused.join('\n  '));
    if (fails.length) { console.error('FAIL\n- ' + fails.join('\n- ')); await finish(1); }
    console.log(`schema-update: OK (${ROWS} rows; running state ${sawRunning ? 'observed' : 'not observed'})`);
    await finish(0);
  } catch (e) {
    console.error('ERROR', e.message);
    if (fails.length) console.error('before that:\n- ' + fails.join('\n- '));
    await finish(1);
  }
})().catch(e => { console.error('ERROR', e.message); process.exit(1); });
