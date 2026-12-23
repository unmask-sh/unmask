// The dialogs of the hunt log's rankings, and two things of its event table.
//
//  - A UA rule: the field, the choice under it and the reading say the same as
//    the dialog opens; "matches in this ranking" counts what the rule will
//    match, whatever the case (a browser's UA, full of parentheses, counted
//    none); a reading the UA does not match is said and holds the button; and
//    Enter in a field adds the rule, where it called it off.
//  - A ban whose row was drawn again while its dialog was open is sent.
//  - The session's times are in the zone of the date column beside it, and
//    "copy URL" copies on an address without https as well.
//
// Env: UI_E2E_BASE, UI_E2E_USER, UI_E2E_PASS, CHROME_BIN.
const puppeteer = require('puppeteer-core');

const BASE = process.env.UI_E2E_BASE || 'http://127.0.0.1:9815/unmask';
const USER = process.env.UI_E2E_USER || 'ui-e2e';
const PASS = process.env.UI_E2E_PASS || '';
const CHROME = process.env.CHROME_BIN || '/usr/bin/chromium-browser';
const ZONE = 'Pacific/Kiritimati'; // fourteen hours ahead of the machine's UTC

const fails = [];
const ok = (c, m) => { if (!c) fails.push(m); };
const sleep = ms => new Promise(r => setTimeout(r, ms));

(async () => {
  const browser = await puppeteer.launch({
    executablePath: CHROME, headless: 'new',
    args: ['--no-sandbox', '--disable-gpu'], defaultViewport: { width: 1500, height: 900 },
  });
  const page = await browser.newPage();
  const errors = [];
  page.on('pageerror', e => errors.push(String(e)));
  // A browser on http://<some address>: no clipboard.
  await page.evaluateOnNewDocument(() => {
    Object.defineProperty(navigator, 'clipboard', { value: undefined, configurable: true });
    Document.prototype.execCommand = function(what){ if (what === 'copy') window.__copied = document.body.lastElementChild.value; return true; };
  });

  // The rules and bans asked for are noted, and answered in place of the
  // daemon: the other scenarios count on the rankings as they are.
  const asked = [];
  await page.setRequestInterception(true);
  page.on('request', r => {
    if (/\/admin\/hunt\/action/.test(r.url())) {
      asked.push(Object.fromEntries(new URLSearchParams(r.postData() || '')));
      r.respond({ status: 200, contentType: 'text/html', body: '<title>held</title>held' });
      return;
    }
    r.continue();
  });

  await page.goto(BASE + '/admin/login', { waitUntil: 'networkidle2' });
  await page.type('input[name="username"]', USER);
  await page.type('input[name="password"]', PASS);
  await Promise.all([page.waitForNavigation({ waitUntil: 'networkidle2' }), page.click('button[type="submit"]')]);
  const hunt = q => page.goto(BASE + '/admin/hunt/?range=24h' + (q || ''), { waitUntil: 'networkidle2' });

  // Opens the dialog of the first UA row that has a name of its own, or of the
  // first that only claims to be a browser.
  const openUA = named => page.evaluate(named => {
    const f = Array.from(document.querySelectorAll('.rank-card-ua form.js-ua-form')).find(f => named ? f.dataset.token : !f.dataset.token && /\(/.test(f.dataset.ua));
    if (!f) return null;
    f.querySelector('button').click();
    return { ua: f.dataset.ua, token: f.dataset.token };
  }, named);
  const shown = () => page.evaluate(() => {
    const on = n => (document.querySelector(`input[name="${n}"]:checked`) || {}).value;
    const [hit, of] = (document.getElementById('ua-dialog-match').textContent.match(/(\d+) \/ (\d+)/) || []).slice(1).map(Number);
    return {
      open: document.getElementById('ua-dialog').open, pattern: document.getElementById('ua-dialog-pattern').value,
      choice: on('ua-dialog-src'), mode: on('ua-dialog-mode'), hit, of,
      err: !document.getElementById('ua-dialog-err').hidden, held: document.getElementById('ua-dialog-ok').disabled,
    };
  });

  await hunt();
  const named = await openUA(true);
  ok(!!named, 'no UA with a name in the ranking; the seed changed');
  if (named) {
    const s = await shown();
    ok(s.pattern === named.token && s.choice === 'token' && s.mode === 'contains' && s.hit >= 1 && !s.err, 'the dialog of ' + JSON.stringify(named) + ' opens as ' + JSON.stringify(s));
    // nginx does not mind case, and neither does the count.
    await page.evaluate(() => {
      const f = document.getElementById('ua-dialog-pattern');
      f.value = f.value === f.value.toUpperCase() ? f.value.toLowerCase() : f.value.toUpperCase();
      f.dispatchEvent(new Event('input', { bubbles: true }));
    });
    const other = await shown();
    ok(other.pattern !== s.pattern && other.hit === s.hit && !other.err && !other.held, 'in the other case the pattern counts ' + JSON.stringify(other) + ', not ' + JSON.stringify(s));
    // The close event comes with the browser's next frame.  Opened again
    // before that, the dialog takes it for its own and forgets its row.
    await page.evaluate(() => new Promise(done => {
      const d = document.getElementById('ua-dialog');
      d.addEventListener('close', done, { once: true });
      d.close('cancel');
    }));
  }
  const browserUA = await openUA(false);
  ok(!!browserUA, "no browser's UA in the ranking; the seed changed");
  if (browserUA) {
    let s = await shown();
    ok(s.pattern === browserUA.ua && s.mode === 'exact' && s.hit >= 1 && s.hit <= s.of && !s.err, 'the dialog of ' + JSON.stringify(browserUA) + ' opens as ' + JSON.stringify(s));
    await page.click('input[name="ua-dialog-mode"][value="regex"]');
    s = await shown();
    ok(s.err && s.held, 'read as a pattern the UA does not match, and the dialog says ' + JSON.stringify(s));
    await page.focus('#ua-dialog-title');
    await page.keyboard.press('Enter');
    await sleep(200);
    ok((await shown()).open && !asked.length, 'Enter sent or closed a dialog that holds its button');
    await page.click('input[name="ua-dialog-mode"][value="exact"]');
    await page.focus('#ua-dialog-title');
    s = await shown();
    await Promise.all([page.waitForNavigation({ waitUntil: 'networkidle2', timeout: 10000 }), page.keyboard.press('Enter')]).catch(e => ok(false, 'Enter in a field of the dialog added no rule: ' + e.message + '; before it ' + JSON.stringify(s)));
    ok(asked.length === 1 && asked[0].op === 'ua_blacklist' && asked[0].pattern === 'exact:' + browserUA.ua, 'the rule added with Enter: ' + JSON.stringify(asked));
  }

  // The row goes while the dialog is open.
  await hunt();
  asked.length = 0;
  const ip = await page.evaluate(() => { const f = document.querySelector('.rank-card-ip form.js-ban-form'); f.querySelector('button').click(); return f.dataset.ip; });
  await page.waitForSelector('#ban-dialog[open]', { timeout: 5000 });
  await page.evaluate(ip => document.querySelector(`.rank-card-ip form.js-ban-form[data-ip="${ip}"]`).closest('tr, li, .rank-row').remove(), ip);
  await Promise.all([page.waitForNavigation({ waitUntil: 'networkidle2', timeout: 10000 }), page.click('#ban-dialog-ok')]).catch(e => ok(false, 'a ban whose row is gone was not sent: ' + e.message));
  ok(asked.length === 1 && asked[0].op === 'ban' && asked[0].ip === ip && !!asked[0]._csrf, `the ban of ${ip}: ` + JSON.stringify(asked));

  // The session's times against the row's own.
  await page.goto(BASE + '/admin/profile/', { waitUntil: 'networkidle2' });
  await page.evaluate(z => { localStorage.setItem('unmask:tz', z); document.cookie = 'unmask_tz=' + encodeURIComponent(z) + '; path=/'; }, ZONE);
  await hunt('&ua=UI-E2E-race');
  const times = await page.evaluate(async zone => {
    const row = Array.from(document.querySelectorAll('table.events tbody tr[data-bt="uiRace"]')).find(r => r.style.display !== 'none');
    const chain = row && row.querySelector('.session-chain');
    if (!chain) return null;
    chain.dispatchEvent(new MouseEvent('mouseenter', { bubbles: true }));
    await new Promise(r => setTimeout(r, 500));
    const secs = t => { const m = /(\d+):(\d+):(\d+)/.exec(t); return m ? m[1] * 3600 + m[2] * 60 + +m[3] : NaN; };
    const at = new Date(+row.querySelector('time[data-ts]').dataset.ts * 1000);
    const want = secs(new Intl.DateTimeFormat('ja', { timeZone: zone, hour: '2-digit', minute: '2-digit', second: '2-digit', hourCycle: 'h23' }).format(at));
    const lines = Array.from(document.querySelectorAll('.session-line .ts-mono')).map(e => e.textContent);
    return { want, lines, off: lines.map(t => Math.abs(secs(t) - want)).map(d => Math.min(d, 86400 - d)) };
  }, ZONE);
  ok(times && times.lines.length > 1 && times.off.every(d => d < 600), 'the times of a session in the zone picked: ' + JSON.stringify(times));
  ok(times && times.lines.every(t => /^\d\d:\d\d:\d\d\.\d{3}$/.test(t)), 'the form of a time: ' + JSON.stringify(times));

  // "Copy URL" of the page column.
  await hunt();
  await page.evaluate(() => document.querySelector('table.events td.url.cellpop').click());
  await page.waitForSelector('.cellpop-copy', { timeout: 5000 });
  const copied = await page.evaluate(async () => {
    const all = document.querySelectorAll('.cellpop-copy'), b = all[all.length - 1], was = b.textContent;
    b.click();
    return { url: b.dataset.url, copied: window.__copied, says: b.textContent !== was };
  });
  ok(copied.url && copied.copied === copied.url && copied.says, '"copy URL" without a clipboard: ' + JSON.stringify(copied));

  ok(!errors.length, 'script errors: ' + errors.join(' | '));
  await browser.close();
  if (fails.length) {
    console.error('FAIL\n- ' + fails.join('\n- '));
    process.exit(1);
  }
  console.log('hunt-rule-dialog: OK');
})().catch(e => { console.error('hunt-rule-dialog: FAIL (exception)', e, '\n  - ' + fails.join('\n  - ')); process.exit(1); });
