// A save the daemon refuses leaves the page as it is: what was typed stays in
// its fields, whichever tab it is (they came back drawn from the saved
// settings), and the row at fault is open with the reason under it.  On the
// network tab the boxes that are no list stay ticked as well; a pattern's
// field does not show the marker the save folds into it; a host id with a
// character it cannot have is said so at the field; a session that has ended
// does not take the form away.
//
// Driven by run.sh (throwaway admin). Env: UI_E2E_BASE, UI_E2E_USER,
// UI_E2E_PASS, CHROME_BIN.
const puppeteer = require('puppeteer-core');

const BASE = process.env.UI_E2E_BASE || 'http://127.0.0.1:9815/unmask';
const USER = process.env.UI_E2E_USER || 'ui-e2e';
const PASS = process.env.UI_E2E_PASS || '';
const CHROME = process.env.CHROME_BIN || '/usr/bin/chromium-browser';

const fails = [];
const ok = (c, m) => { if (!c) fails.push(m); };

(async () => {
  const browser = await puppeteer.launch({
    executablePath: CHROME, headless: 'new',
    args: ['--no-sandbox', '--disable-gpu'], defaultViewport: { width: 1360, height: 900 },
  });
  const page = await browser.newPage();
  const errors = [];
  page.on('pageerror', e => errors.push(String(e)));
  let loads = 0;
  page.on('load', () => { loads++; });

  await page.goto(BASE + '/admin/login', { waitUntil: 'networkidle2' });
  await page.type('input[name="username"]', USER);
  await page.type('input[name="password"]', PASS);
  await Promise.all([page.waitForNavigation({ waitUntil: 'networkidle2' }), page.click('button[type="submit"]')]);

  const saveBtn = section => `form[action*="section=${section}"] button[type="submit"]`;
  const open = async tab => { await page.goto(`${BASE}/admin/settings/${tab}/`, { waitUntil: 'networkidle2' }); loads = 0; };
  // Save, and read what the dialog says.
  const refused = async section => {
    await page.evaluate(sel => { const b = document.querySelectorAll(sel); b[b.length - 1].click(); }, saveBtn(section));
    await page.waitForSelector('dialog[open]', { timeout: 10000 });
    const text = await page.$eval('dialog[open]', d => d.textContent.replace(/\s+/g, ' '));
    await page.evaluate(() => { const b = Array.from(document.querySelectorAll('dialog[open] button')).filter(x => x.offsetParent); b[b.length - 1].click(); });
    await page.waitForFunction(() => !document.querySelector('dialog[open]'), { timeout: 5000 });
    ok(loads === 0, `${section}: the page was loaded again`);
    ok(await page.evaluate(sel => { const b = document.querySelector(sel); return !b.disabled && !b.classList.contains('ux-busy'); }, saveBtn(section)), `${section}: the save button is still held`);
    return text;
  };
  const addRow = (list, value) => page.evaluate(async (list, value) => {
    document.querySelector(`.rule-add-bottom[data-target-list="${list}"]`).click();
    await new Promise(r => setTimeout(r, 80));
    const all = document.querySelectorAll(`.rule-list[data-rule-name="${list}"] > .rule-row input[name="${list}"]`);
    all[all.length - 1].value = value;
    return all.length;
  }, list, value);

  // 1) The network tab: a box ticked, an address typed right, one typed wrong.
  await open('network');
  ok(await page.evaluate(() => { const b = document.querySelector('input[name="trusted_lb_preset"][value="gcp"]'); const was = b.checked; b.checked = true; return !was; }), 'the load balancer was on already');
  await addRow('metrics_allow_from', '198.51.100.7');
  const rows = await addRow('metrics_allow_from', '198.51.100.777');
  const said = await refused('network');
  ok(said.includes('198.51.100.777'), 'the reason does not name the address: ' + said);
  const net = await page.evaluate(() => {
    const list = document.querySelector('.rule-list[data-rule-name="metrics_allow_from"]');
    const bad = list.querySelectorAll('.rule-row-error');
    return {
      box: document.querySelector('input[name="trusted_lb_preset"][value="gcp"]').checked,
      values: Array.from(list.querySelectorAll(':scope > .rule-row input[name="metrics_allow_from"]')).map(i => i.value),
      bad: Array.from(bad).map(r => r.querySelector('input[name="metrics_allow_from"]').value),
      open: bad.length === 1 && bad[0].classList.contains('editing'),
      why: bad.length === 1 && bad[0].nextElementSibling ? bad[0].nextElementSibling.textContent : '',
    };
  });
  ok(net.box, 'the box just ticked is off');
  ok(net.values.length === rows && net.values.includes('198.51.100.7'), 'the list lost a row: ' + JSON.stringify(net.values));
  ok(net.bad.length === 1 && net.bad[0] === '198.51.100.777' && net.open && net.why.includes('198.51.100.777'), 'the row at fault is not the one marked: ' + JSON.stringify(net));
  // Put right, it goes through, and nothing of the refusal is left.
  await page.evaluate(() => { document.querySelector('.rule-row-error input[name="metrics_allow_from"]').value = '198.51.100.77'; });
  await Promise.all([page.waitForNavigation({ waitUntil: 'networkidle2' }), page.evaluate(sel => document.querySelector(sel).click(), saveBtn('network'))]);
  const landed = await page.evaluate(() => ({
    url: location.search, box: document.querySelector('input[name="trusted_lb_preset"][value="gcp"]').checked,
    values: Array.from(document.querySelectorAll('.rule-list[data-rule-name="metrics_allow_from"] > .rule-row input[name="metrics_allow_from"]')).map(i => i.value),
    marks: document.querySelectorAll('.rule-err, .rule-row-error').length, bad: !!document.querySelector('.banner.bad'),
  }));
  ok(/saved=1/.test(landed.url) && landed.box && landed.values.includes('198.51.100.7') && landed.values.includes('198.51.100.77') && !landed.marks && !landed.bad, 'the form put right was not saved as shown: ' + JSON.stringify(landed));

  // 2) A rate-limit zone whose path does not compile.
  await open('rate-limit');
  await page.evaluate(() => {
    window.rlAddZone();
    const all = document.querySelectorAll('#zones-tbody tr.zone-row'), tr = all[all.length - 1];
    const set = (s, v) => { tr.querySelector('[name$="_' + s + '"]').value = v; };
    set('name', 'refusedzone'); set('paths', '^/api/('); set('rpm', '7'); set('burst', '2');
  });
  ok((await refused('rate_limit')).includes('refusedzone'), 'the reason does not name the zone');
  const zone = await page.evaluate(() => { const all = document.querySelectorAll('#zones-tbody tr.zone-row'), tr = all[all.length - 1]; const v = s => (tr.querySelector('[name$="_' + s + '"]') || {}).value; return [v('name'), v('paths'), v('rpm'), v('burst')]; });
  ok(JSON.stringify(zone) === JSON.stringify(['refusedzone', '^/api/(', '7', '2']), 'the zone is not as it was typed: ' + JSON.stringify(zone));
  // Folded before the save, it is open again.
  await page.evaluate(() => { const all = document.querySelectorAll('#zones-tbody tr.zone-row'); all[all.length - 1].querySelector('.z-ok').click(); });
  await refused('rate_limit');
  ok(await page.evaluate(() => { const all = document.querySelectorAll('#zones-tbody tr.zone-row'); return all[all.length - 1].classList.contains('editing'); }), 'the zone at fault is not open');

  // A figure out of range in a folded row: the browser stops the save, and
  // has to have a field to point at.  It did nothing at all.
  await open('rate-limit');
  await page.evaluate(() => {
    window.rlAddZone();
    const all = document.querySelectorAll('#zones-tbody tr.zone-row'), tr = all[all.length - 1];
    const set = (s, v) => { tr.querySelector('[name$="_' + s + '"]').value = v; };
    set('name', 'zerozone'); set('paths', '^/api/'); set('rpm', '0'); set('burst', '2');
    tr.querySelector('.z-ok').click();
  });
  await page.evaluate(sel => { const b = document.querySelectorAll(sel); b[b.length - 1].click(); }, saveBtn('rate_limit'));
  const zero = await page.evaluate(() => { const all = document.querySelectorAll('#zones-tbody tr.zone-row'), tr = all[all.length - 1]; return { open: tr.classList.contains('editing'), at: (document.activeElement || {}).name || '', dialog: !!document.querySelector('dialog[open]') }; });
  ok(zero.open && /_rpm$/.test(zero.at) && !zero.dialog, 'a zone with 0 requests a minute, folded: ' + JSON.stringify(zero));

  // The same in a card that is not the one picked: the field is named.
  await open('performance');
  const cache = await page.evaluate(() => {
    const pick = v => { const r = Array.from(document.querySelectorAll('input[name="perf_profile"]')).find(v); r.checked = true; r.dispatchEvent(new Event('change', { bubbles: true })); };
    const c = document.getElementById('perf-cache');
    pick(r => { r.checked = true; r.dispatchEvent(new Event('change', { bubbles: true })); return c.getClientRects().length > 0; });
    c.value = '999999';
    pick(r => { r.checked = true; r.dispatchEvent(new Event('change', { bubbles: true })); return c.getClientRects().length === 0; });
    return c.getClientRects().length;
  });
  if (cache === 0) {
    const said = await refused('performance');
    ok(/2048/.test(said), 'the field out of range is not named: ' + said);
  } else ok(false, 'the custom card does not fold its fields away: the check has nothing to look at');

  // 3) A pattern's field shows the pattern, not what was sent for it.  The
  // chip says "contains", the row before it cannot be saved.
  await open('ua-filter');
  await addRow('white_extra', 'keep-this-one');
  const chip = await page.evaluate(() => { const all = document.querySelectorAll('.rule-list[data-rule-name="white_extra"] > .rule-row .rule-pat-mode'); return all[all.length - 1].dataset.mode; });
  await page.evaluate(async () => {
    document.querySelector('.rule-add-bottom[data-target-list="white_extra"]').click();
    await new Promise(r => setTimeout(r, 80));
    const all = document.querySelectorAll('.rule-list[data-rule-name="white_extra"] > .rule-row'), row = all[all.length - 1], b = row.querySelector('.rule-pat-mode');
    while (b.dataset.mode !== 'regex') b.click();
    row.querySelector('input[name="white_extra"]').value = 'broken(';
  });
  ok((await refused('ua-filter')).includes('broken('), 'the reason does not name the pattern');
  const pats = await page.evaluate(() => Array.from(document.querySelectorAll('.rule-list[data-rule-name="white_extra"] > .rule-row')).slice(-2).map(r => [r.querySelector('input[name="white_extra"]').value, r.querySelector('.rule-pat-mode').dataset.mode, r.classList.contains('rule-row-error')]));
  ok(JSON.stringify(pats) === JSON.stringify([['keep-this-one', chip, false], ['broken(', 'regex', true]]), 'the patterns are not as they were typed: ' + JSON.stringify(pats));

  // 4) The host id's rule holds at the field, before the save: the browser
  // had dropped the pattern as one it could not read.
  await open('sites');
  const hostID = async v => {
    await page.click('input[name="host_id_mode"][value="custom"]');
    await page.$eval('#host-id-input', i => { i.value = ''; });
    await page.type('#host-id-input', v);
    return page.$eval('#host-id-input', i => ({ valid: i.checkValidity(), msg: i.dataset.invalidMsg, note: (i.nextElementSibling || {}).textContent || '' }));
  };
  const saveSites = () => page.evaluate(sel => document.querySelector(sel).click(), saveBtn('sites'));
  const wrong = await hostID('web 1');
  ok(!wrong.valid && wrong.msg && wrong.note === wrong.msg, 'a host id with a space in it: ' + JSON.stringify(wrong));
  await saveSites();
  await new Promise(r => setTimeout(r, 400));
  ok(loads === 0 && await page.evaluate(() => (document.activeElement || {}).id === 'host-id-input'), 'the save went out with a host id that cannot be one');
  // A space at the end, as a paste brings one, is no reason to refuse it.
  const right = await hostID('ui-e2e.host_1 ');
  ok(right.valid && right.note !== right.msg, 'a host id with a space behind it: ' + JSON.stringify(right));
  await Promise.all([page.waitForNavigation({ waitUntil: 'networkidle2' }), saveSites()]);
  const host = await page.evaluate(() => ({ url: location.search, value: document.getElementById('host-id-input').value }));
  ok(/saved=1/.test(host.url) && host.value === 'ui-e2e.host_1', 'the host id was not saved without its space: ' + JSON.stringify(host));
  // Back to the hostname, which the tests after this one go by.
  await page.click('input[name="host_id_mode"][value="hostname"]');
  await Promise.all([page.waitForNavigation({ waitUntil: 'networkidle2' }), saveSites()]);
  ok(await page.evaluate(() => !document.getElementById('host-id-input').value), 'the host id is still set');

  // 5) The session ends while a form is open: the form is still there.
  await open('retention');
  await page.evaluate(() => { const i = document.querySelector('form[action*="section=retention"] input[type="number"]:not([disabled])'); i.value = '123'; i.id = i.id || 'typed-here'; window.__typed = i; });
  for (const c of await page.cookies()) if (/session/.test(c.name)) await page.deleteCookie(c);
  const out = await refused('retention');
  ok(out.length > 40, 'nothing says that the session has ended: ' + out);
  ok(await page.evaluate(() => window.__typed.value === '123' && window.__typed.isConnected), 'the figure typed is gone');

  ok(errors.length === 0, 'page error(s): ' + errors.join(' | '));
  await browser.close();
  if (fails.length) { console.log('save-refused: FAIL'); fails.forEach(f => console.log('  - ' + f)); process.exit(1); }
  console.log('save-refused: OK');
})().catch(e => { console.log('save-refused: FAIL (exception)', e); fails.forEach(f => console.log('  - ' + f)); process.exit(1); });
