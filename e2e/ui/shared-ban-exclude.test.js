// A shared ban the operator excludes, or resumes, is in effect from nginx's
// next reload.  The page says so when the click went through -- the "saved"
// banner with the reload command -- and not when the server refused it, which
// puts the button back.  The row's colour goes with the button: green is a ban
// in force here.
//
// The harness's daemon reaches no hub, so its list is empty: the row's button
// goes onto the page here, as the template writes it.  What the server does
// with the click, and the button in the page it renders, is
// TestExcludedSharedBanWaitsForTheReloadOnly.
//
// Driven by run.sh. Env: UI_E2E_BASE, UI_E2E_USER, UI_E2E_PASS, CHROME_BIN.
const puppeteer = require('puppeteer-core');

const BASE = process.env.UI_E2E_BASE || 'http://127.0.0.1:9815/unmask';
const USER = process.env.UI_E2E_USER || 'ui-e2e';
const PASS = process.env.UI_E2E_PASS || '';
const CHROME = process.env.CHROME_BIN || '/usr/bin/chromium-browser';

const fails = [];
const ok = (cond, msg) => { if (!cond) fails.push(msg); };

(async () => {
  const browser = await puppeteer.launch({
    executablePath: CHROME, headless: 'new',
    args: ['--no-sandbox', '--disable-gpu'], defaultViewport: { width: 1360, height: 900 },
  });
  try {
    const page = await browser.newPage();
    page.on('dialog', async d => { fails.push(`a browser ${d.type()} opened: ${d.message()}`); await d.dismiss(); });
    page.on('pageerror', e => fails.push('page error: ' + e));

    await page.goto(BASE + '/admin/login', { waitUntil: 'networkidle2' });
    await page.type('input[name="username"]', USER);
    await page.type('input[name="password"]', PASS);
    await Promise.all([
      page.waitForNavigation({ waitUntil: 'networkidle2' }),
      page.click('button[type="submit"], input[type="submit"]'),
    ]);

    let refuse = false;
    await page.setRequestInterception(true);
    page.on('request', r => {
      if (refuse && r.url().endsWith('/admin/community-bans/mute-toggle')) {
        r.respond({ status: 500, contentType: 'text/plain', body: 'refused by the test' });
        return;
      }
      r.continue();
    });

    await page.goto(BASE + '/admin/community-bans/', { waitUntil: 'load' });
    const mode = await page.$eval('#subscribe-mode-sel', s => s.value);
    ok(mode === 'fetch_apply', `the harness's list is applied by default, now ${mode}`);
    const state = () => page.evaluate(() => {
      const b = document.getElementById('saved-reload');
      const btn = document.getElementById('ui-e2e-row');
      return {
        shown: !!b && b.getBoundingClientRect().height > 0,
        text: b ? b.textContent : '',
        colour: b ? getComputedStyle(b).backgroundColor : '',
        action: btn ? btn.dataset.muteAction : '', off: btn ? btn.disabled : true,
        badge: btn ? btn.textContent : '',
        row: btn ? btn.closest('tr').className.replace('feed-row ', '') : '',
      };
    });
    await page.evaluate(() => {
      const b = document.createElement('button');
      b.type = 'button';
      b.id = 'ui-e2e-row';
      b.className = 'mute-toggle-btn-badge enforced-badge';
      b.dataset.muteKey = 'ip_only:203.0.113.9';
      b.dataset.muteAction = 'mute';
      b.dataset.info = 'enforced';
      b.dataset.infoAfter = 'excluded';
      b.setAttribute('aria-label', 'exclude');
      b.dataset.ariaAfter = 'resume';
      b.textContent = '✓';
      const table = document.createElement('table');
      table.className = 'feed';
      table.innerHTML = '<tbody><tr class="feed-row row-enforced" data-enforceable="1"><td></td></tr></tbody>';
      table.querySelector('td').appendChild(b);
      document.querySelector('.bcd-card').appendChild(table);
    });
    let s = await state();
    ok(!s.shown, 'the banner shows before anything was saved');

    // Refused: the admin's own dialog, the button as it was, no banner.
    refuse = true;
    await page.click('#ui-e2e-row');
    await page.waitForSelector('dialog.ux-dialog[open]', { timeout: 10000 });
    s = await state();
    ok(!s.shown, 'a refused click shows the "saved" banner');
    ok(s.action === 'mute', `a refused click leaves the button on "${s.action}"`);
    ok(s.row === 'row-enforced', `a refused click leaves the row drawn as "${s.row}"`);
    await page.keyboard.press('Escape');
    await page.waitForFunction(() => !document.querySelector('dialog.ux-dialog[open]'), { timeout: 10000 });

    // Taken: the banner, styled, with the command.
    refuse = false;
    for (const [action, next, row, badge] of [['mute', 'unmute', 'row-reports', '❗'], ['unmute', 'mute', 'row-enforced', '✓']]) {
      await page.evaluate(() => { document.getElementById('saved-reload').style.display = 'none'; });
      await page.click('#ui-e2e-row');
      await page.waitForFunction(() => {
        const b = document.getElementById('saved-reload');
        return b && b.getBoundingClientRect().height > 0;
      }, { timeout: 10000 }).catch(() => fails.push(`${action}: no banner after the click went through`));
      s = await state();
      ok(/nginx -t && sudo nginx -s reload/.test(s.text), `${action}: the banner names no command: ${s.text}`);
      ok(s.colour === 'rgb(220, 252, 231)', `${action}: the banner is drawn in ${s.colour}`);
      ok(s.action === next && !s.off, `${action}: the button is on "${s.action}"${s.off ? ', disabled' : ''}`);
      ok(s.row === row && s.badge === badge, `${action}: the row is drawn as "${s.row}" with ${s.badge}`);
    }

    // The exclusion taken off a row that is not applied here anyway: the ban
    // does not come into force, and neither the badge nor the colour says so.
    await page.evaluate(() => {
      const btn = document.getElementById('ui-e2e-row'), tr = btn.closest('tr');
      tr.className = 'feed-row row-reports';
      delete tr.dataset.enforceable;
      btn.className = 'mute-toggle-btn-badge muted-badge';
      btn.dataset.muteAction = 'unmute';
      btn.textContent = '❗';
      document.getElementById('saved-reload').style.display = 'none';
    });
    await page.click('#ui-e2e-row');
    await page.waitForFunction(() => !document.getElementById('ui-e2e-row').disabled, { timeout: 10000 });
    s = await state();
    ok(s.row === 'row-reports' && s.badge === '—', `a row that is not applied is drawn as "${s.row}" with ${s.badge} once it is no longer excluded`);
  } finally {
    await browser.close();
  }
  if (fails.length) {
    console.error('shared-ban-exclude: FAIL');
    for (const f of fails) console.error('  - ' + f);
    process.exit(1);
  }
  console.log('shared-ban-exclude: OK');
})().catch(e => { console.error('ERROR', e.message); process.exit(1); });
