// The settings pages while something on them is being changed: a row added
// with "+" has a marker of its own, an edit keeps the day the row was added,
// a host's override goes off after a delete that was called off, the previews
// of a host are that host's, a help box over a dialog closes alone, a list of
// hostnames that would close this page says so, and what would load the page
// again asks first where it would lose changes -- and only there.
//
// Driven by run.sh (throwaway admin). Env: UI_E2E_BASE, UI_E2E_USER,
// UI_E2E_PASS, CHROME_BIN.
const fs = require('fs');
const os = require('os');
const path = require('path');
const puppeteer = require('puppeteer-core');

const BASE = process.env.UI_E2E_BASE || 'http://127.0.0.1:9815/unmask';
const USER = process.env.UI_E2E_USER || 'ui-e2e';
const PASS = process.env.UI_E2E_PASS || '';
const CHROME = process.env.CHROME_BIN || '/usr/bin/chromium-browser';
const SITE = 'ui-e2e.example'; // the one site run.sh declares
const ADDED = '1700000000';

const fails = [];
const ok = (c, m) => { if (!c) fails.push(m); };
const sleep = ms => new Promise(r => setTimeout(r, ms));

(async () => {
  const browser = await puppeteer.launch({
    executablePath: CHROME, headless: 'new',
    args: ['--no-sandbox', '--disable-gpu'], defaultViewport: { width: 1360, height: 900 },
  });
  const page = await browser.newPage();
  const errors = [];
  page.on('pageerror', e => errors.push(String(e)));

  // Requests named here are noted and answered in place of the daemon: what
  // they would change is another scenario's.
  const held = [];
  let hold = null;
  await page.setRequestInterception(true);
  page.on('request', r => {
    if (hold && hold.test(r.url())) {
      held.push({ method: r.method(), url: r.url().replace(BASE, ''), body: r.postData() || '' });
      r.respond({ status: 200, contentType: 'text/html', body: '<title>held</title>held' });
      return;
    }
    r.continue();
  });

  await page.goto(BASE + '/admin/login', { waitUntil: 'networkidle2' });
  await page.type('input[name="username"]', USER);
  await page.type('input[name="password"]', PASS);
  await Promise.all([page.waitForNavigation({ waitUntil: 'networkidle2' }), page.click('button[type="submit"]')]);

  const open = where => page.goto(`${BASE}/admin/settings/${where}`, { waitUntil: 'networkidle2' });
  const save = async section => {
    await Promise.all([
      page.waitForNavigation({ waitUntil: 'networkidle2' }),
      page.evaluate(s => { const b = document.querySelectorAll(`form[action*="${s}"] button[type="submit"]:not([formaction])`); b[b.length - 1].click(); }, section),
    ]);
    return page.evaluate(() => ({ url: location.search, bad: (document.querySelector('.banner.bad') || {}).textContent || '' }));
  };
  const dialogText = async () => {
    await page.waitForSelector('dialog[open]', { timeout: 10000 });
    return page.$eval('dialog[open]', d => d.textContent.replace(/\s+/g, ' ').trim());
  };
  // The dialog's buttons in order: cancel first where there are two.
  const answer = async yes => {
    await page.evaluate(yes => { const b = Array.from(document.querySelectorAll('dialog[open] button')).filter(x => x.offsetParent); (yes ? b[b.length - 1] : b[0]).click(); }, yes);
    await page.waitForFunction(() => !document.querySelector('dialog[open]'), { timeout: 5000 });
  };

  // 1) Rows of a list.  The first "+" row's marker is turned; the second
  //    starts as a new row does, and turns as well.
  await open('ua-filter/');
  const chips = await page.evaluate(async () => {
    const add = document.querySelector('.rule-add-bottom[data-target-list="white_extra"]');
    const last = () => { const a = document.querySelectorAll('.rule-list[data-rule-name="white_extra"] > .rule-row'); return a[a.length - 1].querySelector('.rule-pat-mode'); };
    const wait = () => new Promise(r => setTimeout(r, 80));
    add.click(); await wait();
    const first = last(), start = first.dataset.mode;
    first.click(); const turned = first.dataset.mode;
    add.click(); await wait();
    const second = last(), fresh = second.dataset.mode;
    second.click();
    return { start, turned, fresh, secondTurned: second.dataset.mode, same: first === second };
  });
  ok(!chips.same && chips.turned !== chips.start && chips.fresh === chips.start && chips.secondTurned === chips.turned, 'the markers of two rows just added: ' + JSON.stringify(chips));

  // The day a row was added, through an edit with the check mark and through
  // one saved with the row still open.
  await open('ua-filter/');
  await page.evaluate(async added => {
    document.querySelector('.rule-add-bottom[data-target-list="white_extra"]').click();
    await new Promise(r => setTimeout(r, 80));
    const all = document.querySelectorAll('.rule-list[data-rule-name="white_extra"] > .rule-row'), row = all[all.length - 1];
    row.querySelector('input[name="white_extra"]').value = 'edits-row-one';
    row.querySelector('input[name="white_extra_created_at"]').value = added;
  }, ADDED);
  let landed = await save('section=ua-filter');
  ok(/saved=1/.test(landed.url), 'the row was not saved: ' + JSON.stringify(landed));
  const row = () => page.evaluate(() => {
    const r = Array.from(document.querySelectorAll('.rule-list[data-rule-name="white_extra"] > .rule-row')).find(x => /edits-row/.test(x.querySelector('input[name="white_extra"]').value));
    return r && { value: r.querySelector('input[name="white_extra"]').value, added: r.querySelector('input[name="white_extra_created_at"]').value, edited: +r.querySelector('input[name="white_extra_updated_at"]').value };
  });
  let was = await row();
  ok(was && was.added === ADDED, 'the day it was added, after the first save: ' + JSON.stringify(was));
  for (const c of [{ to: 'edits-row-two', check: true }, { to: 'edits-row-three', check: false }]) {
    const from = Math.floor(Date.now() / 1000);
    await page.evaluate(c => {
      const r = Array.from(document.querySelectorAll('.rule-list[data-rule-name="white_extra"] > .rule-row')).find(x => /edits-row/.test(x.querySelector('input[name="white_extra"]').value));
      r.querySelector('.rule-edit').click();
      const i = r.querySelector('input[name="white_extra"]');
      i.value = c.to; i.dispatchEvent(new Event('input', { bubbles: true }));
      if (c.check) r.querySelector('.rule-save').click();
    }, c);
    landed = await save('section=ua-filter');
    const now = await row();
    ok(/saved=1/.test(landed.url) && now && now.value === c.to && now.added === ADDED && now.edited >= from, `edited ${c.check ? 'with the check mark' : 'and saved with the row open'}: ` + JSON.stringify(now));
  }

  // 2) A crawler group's dialog, with a help box over it: Escape closes the
  //    box, the next one the dialog.
  const cat = await page.evaluate(() => { const m = Array.from(document.querySelectorAll('.upstream-modal')).find(x => x.querySelector('.upstream-rv-hint .info-tip')); return m && m.dataset.cat; });
  ok(!!cat, 'no crawler group with a help box in its dialog');
  if (cat) {
    await page.evaluate(cat => document.querySelector(`.upstream-detail-btn[data-cat="${cat}"]`).click(), cat);
    await sleep(100);
    await page.click(`.upstream-modal[data-cat="${cat}"] .upstream-rv-hint .info-tip`);
    await page.waitForSelector('.popover-clone', { timeout: 5000 });
    const shown = () => page.evaluate(cat => ({ box: document.querySelectorAll('.popover-clone').length, dialog: document.querySelector(`.upstream-modal[data-cat="${cat}"]`).style.display }), cat);
    await page.keyboard.press('Escape');
    await sleep(100);
    let at = await shown();
    ok(at.box === 0 && at.dialog === 'flex', 'Escape with a help box over the dialog: ' + JSON.stringify(at));
    await page.keyboard.press('Escape');
    await sleep(100);
    at = await shown();
    ok(at.dialog === 'none', 'the next Escape does not close the dialog: ' + JSON.stringify(at));
  }

  // 3) A host's own settings: the delete is called off, the override goes off.
  for (const [tab, form] of [['challenge', '/challenge/site/save'], ['theme', '/branding/site/save']]) {
    await open(`${tab}/?scope=${SITE}`);
    await page.evaluate(() => { const c = document.querySelector('input[name="use_site_override"]'); if (!c.checked) c.click(); });
    landed = await save(form);
    ok(/saved=1/.test(landed.url), `${tab}: the host's own settings were not saved: ` + JSON.stringify(landed));
    await open(`${tab}/?scope=${SITE}`);
    await page.click('button.scope-delete');
    await dialogText();
    await answer(false);
    await page.evaluate(() => { const c = document.querySelector('input[name="use_site_override"]'); if (c.checked) c.click(); });
    landed = await save(form);
    ok(/saved=1/.test(landed.url) && !landed.bad, `${tab}: turning the override off after a delete called off: ` + JSON.stringify(landed));
  }

  // 4) The previews of a host's refused pages and of its challenge.
  await open(`theme/?scope=${SITE}`);
  await page.evaluate(() => { const c = document.querySelector('input[name="use_site_override"]'); if (!c.checked) c.click(); });
  const frames = await page.evaluate(async () => {
    const out = {};
    for (const kind of ['rate', 'ban']) {
      const g = document.querySelector(`.deny-design-group[data-deny-kind="${kind}"]`), s = g.querySelector('select[data-deny-preset]');
      s.value = ''; s.dispatchEvent(new Event('change', { bubbles: true }));
      await new Promise(r => setTimeout(r, 500));
      const card = g.querySelector('.deny-theme-card[data-deny-theme="light"]');
      out[kind] = { src: card.querySelector('iframe').getAttribute('src'), link: card.querySelector('.deny-theme-preview-link').getAttribute('href') };
    }
    out.page = document.querySelector('#appearance-form .preview-link').href;
    return out;
  });
  for (const kind of ['rate', 'ban']) {
    ok(frames[kind].src === frames[kind].link && frames[kind].src.includes('site=' + SITE) && frames[kind].src.includes('preset=inherit') && frames[kind].src.includes('_preview_custom_light_bg=none'), `the ${kind} preview of a host: ` + JSON.stringify(frames[kind]));
  }
  // The challenge itself, which is served with a 403.
  const preview = await browser.newPage();
  const status = (await preview.goto(frames.page, { waitUntil: 'domcontentloaded' })).status();
  ok(frames.page.includes(SITE) && status === 403 && await preview.$('#powProgress'), 'the preview link of a host: ' + JSON.stringify([frames.page, status, preview.url()]));
  await preview.close();

  // A file that is no logo: the reason, and the pick taken back.
  const bad = path.join(fs.mkdtempSync(path.join(os.tmpdir(), 'ui-e2e-logo.')), 'logo.txt');
  fs.writeFileSync(bad, 'not an image');
  await (await page.$('#branding-logo-file')).uploadFile(bad);
  const why = await dialogText();
  ok(why.length > 20, 'a refused logo is not explained: ' + why);
  await answer(true);
  ok(await page.evaluate(() => document.getElementById('branding-logo-file').files.length === 0), 'the refused logo is still picked');
  fs.rmSync(path.dirname(bad), { recursive: true });

  // 5) What the page asks for has not come to what is on the screen.
  await open('asn/');
  await page.evaluate(async () => {
    document.querySelector('.rule-add-bottom[data-target-list="asn_number"]').click();
    await new Promise(r => setTimeout(r, 80));
    const all = document.querySelectorAll('.rule-list[data-rule-name="asn_number"] > .rule-row input[name="asn_number"]');
    all[all.length - 1].focus();
  });
  await page.keyboard.type('example');
  await page.waitForSelector('.asn-suggest-empty', { visible: true, timeout: 10000 });
  const none = await page.$eval('.asn-suggest-empty', e => e.textContent);
  ok(/database|DB/.test(none), 'no AS database, and the suggestions say: ' + none);

  await open('ai-advisor/');
  hold = /\/admin\/api\/ai-models/;
  const models = await page.evaluate(async () => {
    const p = document.getElementById('ai_provider'), other = Array.from(p.options).find(o => o.value && o.value !== p.value);
    p.value = other.value; p.dispatchEvent(new Event('change', { bubbles: true }));
    document.getElementById('ai_model_fetch').click();
    await new Promise(r => setTimeout(r, 300));
    return document.getElementById('ai_model_status').textContent;
  });
  ok(held.length === 0 && models.length > 20, 'the models of a provider that is not saved: ' + JSON.stringify([models, held]));

  // 6) A change on the page, and a button that loads it again.
  hold = /\/admin\/api\/(sites|hosts)\//;
  held.length = 0;
  await open('sites/');
  const button = '.js-host-toggle, .js-site-promote';
  ok(!!(await page.$(button)), 'the sites tab has no button that takes effect at once');
  await page.evaluate(async () => {
    document.querySelector('.rule-add-bottom[data-target-list="site_defined"]').click();
    await new Promise(r => setTimeout(r, 80));
    const all = document.querySelectorAll('.rule-list[data-rule-name="site_defined"] > .rule-row input[name="site_defined"]');
    all[all.length - 1].value = 'not-saved-yet.example';
  });
  await page.evaluate(b => document.querySelector(b).click(), button);
  const asks = await dialogText();
  await answer(false);
  await sleep(200);
  const stays = await page.evaluate(() => Array.from(document.querySelectorAll('input[name="site_defined"]')).some(i => i.value === 'not-saved-yet.example') && !document.querySelector('.js-host-toggle:disabled, .js-site-promote:disabled'));
  ok(asks.length > 40 && held.length === 0 && stays, 'the question before the page is loaded again: ' + JSON.stringify([asks, held, stays]));
  // Nothing changed: nothing is asked.
  await open('sites/');
  await Promise.all([page.waitForNavigation({ waitUntil: 'networkidle2' }), page.evaluate(b => document.querySelector(b).click(), button)]);
  ok(held.length === 1 && held[0].method === 'POST', 'the button on a page without changes: ' + JSON.stringify(held));

  // The automatic ban page: a rule's save with a change in another rule.
  hold = /\/admin\/auto-ban\/save/;
  held.length = 0;
  await page.goto(BASE + '/admin/auto-ban/', { waitUntil: 'networkidle2' });
  const forms = await page.evaluate(() => {
    const f = document.querySelectorAll('.ab-form');
    if (f.length < 2) return f.length;
    f[0].querySelector('input[name="ban_minutes"]').value = '77';
    f[1].querySelector('input[name="ban_minutes"]').value = '88';
    f[1].querySelector('button[type="submit"]').click();
    return f.length;
  });
  ok(forms >= 2, 'the automatic ban page has fewer than two rules: ' + forms);
  ok((await dialogText()).length > 40, 'saving a rule beside a changed one asks nothing');
  await answer(false);
  await sleep(200);
  ok(held.length === 0 && await page.evaluate(() => { const f = document.querySelectorAll('.ab-form'); return f[0].querySelector('input[name="ban_minutes"]').value === '77' && f[1].querySelector('input[name="ban_minutes"]').value === '88'; }), 'the save called off was sent, or a figure is gone: ' + JSON.stringify(held));
  await page.evaluate(() => document.querySelectorAll('.ab-form')[1].querySelector('button[type="submit"]').click());
  await dialogText();
  await Promise.all([page.waitForNavigation({ waitUntil: 'networkidle2' }), answer(true)]);
  ok(held.length === 1 && /ban_minutes=88/.test(held[0].body), 'the save gone through with: ' + JSON.stringify(held));
  // A single change saves without a question.
  held.length = 0;
  await page.goto(BASE + '/admin/auto-ban/', { waitUntil: 'networkidle2' });
  await Promise.all([
    page.waitForNavigation({ waitUntil: 'networkidle2' }),
    page.evaluate(() => { const f = document.querySelectorAll('.ab-form')[1]; f.querySelector('input[name="ban_minutes"]').value = '99'; f.querySelector('button[type="submit"]').click(); }),
  ]);
  ok(held.length === 1 && /ban_minutes=99/.test(held[0].body), 'a rule saved by itself: ' + JSON.stringify(held));
  hold = null;

  // 7) The gateway's list of hostnames, while it is typed: a list without the
  //    name this page is open under says what saving it would do.  Only for a
  //    page that came through the gateway, which nginx says in a header: the
  //    daemon's own port is not the list's to close.
  await open('gateway/');
  ok(!(await page.$('[data-gw-own-name]')), 'the daemon\'s own port has no name for the gateway to refuse');
  await page.setExtraHTTPHeaders({ 'X-Unmask-Local-Port': '443' });
  await open('gateway/');
  const warned = list => page.evaluate(names => {
    const f = document.getElementById('gateway-form'), t = f.querySelector('textarea[name="hostnames"]');
    f.querySelector('input[name="hostnames_mode"][value="custom"]').click();
    t.value = names;
    t.dispatchEvent(new Event('input', { bubbles: true }));
    const w = f.querySelector('[data-gw-own-name]');
    return w.offsetParent !== null && w.textContent.includes(location.hostname);
  }, list);
  for (const [list, want] of [['', false], ['shop.example', true], ['shop.example\n127.0.0.1', false], ['127.0.0.1, shop.example', false],
    ['*.0.0.1', false], ['.0.0.1', false], ['127.0.*', false], ['*.example 27.0.0.1 127.0.0.10', true]]) {
    ok(await warned(list) === want, `the list ${JSON.stringify(list)}: a warning about this page's own name ${want ? 'is missing' : 'shows'}`);
  }
  ok(await page.evaluate(() => {
    document.querySelector('input[name="hostnames_mode"][value="all"]').click();
    return document.querySelector('[data-gw-own-name]').offsetParent === null;
  }), 'any hostname: the warning about this page\'s own name shows');
  await page.setExtraHTTPHeaders({});

  // 8) No page takes itself for changed: nobody touched these.
  for (const tab of ['network/', 'bypass-ips/', 'retention/', 'sites/', 'ua-filter/', 'rate-limit/', 'theme/', 'challenge/', 'performance/', 'notifications/', 'gateway/']) {
    await open(tab);
    await sleep(400);
    ok(await page.evaluate(() => unmaskDialog.editsBeside(null) === null), tab + ' says that it has changes, and nobody made any');
  }

  // Put back what the other scenarios do not expect.
  await open('ua-filter/');
  await page.evaluate(() => { Array.from(document.querySelectorAll('.rule-list[data-rule-name="white_extra"] > .rule-row')).filter(x => /edits-row/.test(x.querySelector('input[name="white_extra"]').value)).forEach(x => x.remove()); });
  landed = await save('section=ua-filter');
  ok(/saved=1/.test(landed.url), 'the row was not taken away again: ' + JSON.stringify(landed));
  for (const tab of ['challenge', 'theme']) {
    await open(`${tab}/?scope=${SITE}`);
    if (!(await page.$('button.scope-delete'))) continue;
    await page.click('button.scope-delete');
    await dialogText();
    await Promise.all([page.waitForNavigation({ waitUntil: 'networkidle2' }), answer(true)]);
  }

  ok(errors.length === 0, 'page error(s): ' + errors.join(' | '));
  await browser.close();
  if (fails.length) { console.log('settings-edits: FAIL'); fails.forEach(f => console.log('  - ' + f)); process.exit(1); }
  console.log('settings-edits: OK');
})().catch(e => { console.log('settings-edits: FAIL (exception)', e); fails.forEach(f => console.log('  - ' + f)); process.exit(1); });
