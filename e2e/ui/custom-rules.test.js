// The custom-rules tab: a rule is a name, condition lines (kind + values +
// memo; all must hold), one action and an optional rate limit with its own
// over-limit answer.  A new rule is made from the page's template, lines
// are added and removed, the rule is saved and comes back on reload with
// the same values; a bad line keeps the page on the tab with the error
// naming the rule and the line; a draft from the hunt or the assistant
// arrives filled in and unsaved.
//
// Env: UI_E2E_BASE, UI_E2E_USER, UI_E2E_PASS, CHROME_BIN.
const puppeteer = require('puppeteer-core');

const BASE = process.env.UI_E2E_BASE || 'http://127.0.0.1:9815/unmask';
const USER = process.env.UI_E2E_USER || 'ui-e2e';
const PASS = process.env.UI_E2E_PASS || '';
const CHROME = process.env.CHROME_BIN || '/usr/bin/chromium-browser';

const fails = [];
const ok = (cond, msg) => { if (!cond) fails.push(msg); };
const sleep = ms => new Promise(r => setTimeout(r, ms));

(async () => {
  const browser = await puppeteer.launch({
    executablePath: CHROME,
    headless: 'new',
    args: ['--no-sandbox', '--disable-gpu'],
    defaultViewport: { width: 1400, height: 900 },
  });
  const page = await browser.newPage();
  const errors = [];
  page.on('pageerror', e => errors.push(String(e)));

  await page.goto(BASE + '/admin/login', { waitUntil: 'networkidle2' });
  await page.type('input[name="username"]', USER);
  await page.type('input[name="password"]', PASS);
  await Promise.all([
    page.waitForNavigation({ waitUntil: 'networkidle2' }),
    page.click('button[type="submit"], input[type="submit"]'),
  ]);

  let resp = await page.goto(BASE + '/admin/settings/custom-rules/', { waitUntil: 'networkidle2' });
  ok(resp.status() === 200, `/admin/settings/custom-rules/ status ${resp.status()}`);
  const before = await page.evaluate(() => ({
    rows: document.querySelectorAll('#cr-list [data-cr]').length,
    empty: !!document.getElementById('cr-empty'),
    add: !!document.getElementById('cr-add'),
    addText: (document.getElementById('cr-add') || {}).textContent || '',
  }));
  ok(before.add && /新規ルール|New rule/.test(before.addText), 'the new-rule button is missing or misnamed: ' + before.addText);
  ok(before.rows === 0 && before.empty, `a fresh install shows ${before.rows} rules (empty note: ${before.empty})`);

  // A new rule: one empty line to start, keyed new1; fill the name and the
  // first line (JA4), add an ASN line and a UA line, remove a spare line.
  await page.click('#cr-add');
  const added = await page.evaluate(() => {
    const card = document.querySelector('#cr-list [data-cr]');
    return {
      rows: document.querySelectorAll('#cr-list [data-cr]').length,
      key: card ? card.dataset.key : '', keyField: card ? card.querySelector('[name="cr_key"]').value : '',
      lines: card ? card.querySelectorAll('[data-cond]').length : 0,
      lineName: card ? (card.querySelector('[data-cond] select') || {}).name : '',
      actName: card ? (card.querySelector('input[name="cr_action"]') || {}).name : '',
      boxes: card ? card.querySelectorAll('fieldset.cr-box').length : 0,
      focused: document.activeElement && document.activeElement.name,
      empty: !!document.getElementById('cr-empty'),
    };
  });
  ok(added.rows === 1 && !added.empty, `after the new rule: ${added.rows} rows, empty note ${added.empty}`);
  ok(added.key === 'new1' && added.keyField === 'new1' && added.lineName === 'cc_new1_kind' && added.actName === 'cr_action', 'the new card is not keyed new1: ' + JSON.stringify(added));
  ok(added.lines === 1 && added.boxes === 2 && added.focused === 'cr_label', 'the new card is not one line in two boxes with the name focused: ' + JSON.stringify(added));
  await page.type('#cr-list [data-cr] input[name="cr_label"]', 'ui e2e scraper');
  await page.select('#cr-list [data-cr] [data-cond]:nth-child(1) select', 'ja4');
  const ph = await page.evaluate(() => document.querySelector('#cr-list [data-cr] [data-cond]:nth-child(1) .cc-values').placeholder);
  ok(/t13d/.test(ph), 'the values placeholder did not follow the kind: ' + ph);
  await page.type('#cr-list [data-cr] [data-cond]:nth-child(1) .cc-values', 'T13D1516H2_8daaf6152771_b0da82dd1658, t13d*');
  await page.type('#cr-list [data-cr] [data-cond]:nth-child(1) .cc-memo', 'seen in the hunt');
  await page.click('#cr-list [data-cr] .cc-add');
  await page.select('#cr-list [data-cr] [data-cond]:nth-child(2) select', 'asn');
  await page.type('#cr-list [data-cr] [data-cond]:nth-child(2) .cc-values', 'AS4134, 16509');
  await page.click('#cr-list [data-cr] .cc-add');
  await page.select('#cr-list [data-cr] [data-cond]:nth-child(3) select', 'ua');
  await page.type('#cr-list [data-cr] [data-cond]:nth-child(3) .cc-values', 'python-requests|scrapy');
  await page.click('#cr-list [data-cr] .cc-add');
  const four = await page.evaluate(() => document.querySelectorAll('#cr-list [data-cr] [data-cond]').length);
  ok(four === 4, `after three adds: ${four} lines`);
  await page.click('#cr-list [data-cr] [data-cond]:nth-child(4) .cc-del');
  const three = await page.evaluate(() => document.querySelectorAll('#cr-list [data-cr] [data-cond]').length);
  ok(three === 3, `after removing the spare line: ${three} lines`);

  // One action on a match; beside it the rate limit with its own answer.
  const shape = await page.evaluate(() => ({
    actOptions: document.querySelectorAll('#cr-list [data-cr] select.cr-act option').length,
    rateOptions: document.querySelectorAll('#cr-list [data-cr] select.cr-ract option').length,
    rateOff: document.querySelector('#cr-list [data-cr] .cr-rate').classList.contains('off'),
  }));
  ok(shape.actOptions === 4 && shape.rateOptions === 5 && shape.rateOff, 'the action box is not a select of four and one of five: ' + JSON.stringify(shape));
  // The answer on a match is a tick with its select beside it: off, the
  // select is greyed and the rule posts "monitor" (nothing on a match);
  // on again, the select's answer.  A new rule starts ticked at CAPTCHA.
  const actState = () => page.evaluate(() => { const c = document.querySelector('#cr-list [data-cr]'); const sel = c.querySelector('select.cr-act'); return { ticked: c.querySelector('.cr-act-cb').checked, disabled: sel.disabled, shown: sel.offsetParent !== null, sel: sel.value, posted: c.querySelector('input[name="cr_action"]').value, off: c.querySelector('.cr-apply').classList.contains('off') }; });
  const act0 = await actState();
  ok(act0.ticked && !act0.disabled && act0.shown && act0.sel === 'captcha_only' && act0.posted === 'captcha_only', 'a new rule does not start ticked at CAPTCHA: ' + JSON.stringify(act0));
  await page.click('#cr-list [data-cr] .cr-act-cb');
  const act1 = await actState();
  ok(!act1.ticked && act1.disabled && act1.shown && act1.posted === 'monitor' && act1.off, 'unticking the answer did not grey its select and post monitor: ' + JSON.stringify(act1));
  await page.click('#cr-list [data-cr] .cr-act-cb');
  const act2 = await actState();
  ok(act2.ticked && !act2.disabled && act2.posted === 'captcha_only' && !act2.off, 'ticking the answer back did not restore it: ' + JSON.stringify(act2));
  // The rate limit is off until its box is ticked, and off means the
  // figure and the answers are out of sight -- an empty figure beside
  // an answer read as a limit that merely lacked a number.  Ticking
  // shows a figure to edit, unticking clears it.
  const rateSel = '#cr-list [data-cr] .cr-rate-n';
  const rateState = () => page.evaluate(sel => { const n = document.querySelector(sel); const c = n.closest('[data-cr]'); return { shown: n.offsetParent !== null, enabled: !n.disabled, value: n.value, posted: c.querySelector('input[name="cr_rate"]').value, off: n.closest('.cr-rate').classList.contains('off'), ticked: n.closest('.cr-rate').querySelector('.cr-rate-cb').checked }; }, rateSel);
  const offState = await rateState();
  ok(offState.shown && !offState.enabled && offState.value === '' && offState.posted === '' && !offState.ticked, 'the rate figure is not greyed and empty while the rate limit is off: ' + JSON.stringify(offState));
  await page.click('#cr-list [data-cr] .cr-rate-cb');
  const onState = await rateState();
  ok(onState.enabled && onState.value === '60' && onState.posted === '60' && !onState.off && onState.ticked, 'ticking the rate limit did not give a figure to edit: ' + JSON.stringify(onState));
  await page.click('#cr-list [data-cr] .cr-rate-cb');
  const backOff = await rateState();
  ok(!backOff.enabled && backOff.posted === '' && backOff.off, 'unticking the rate limit still posts a figure: ' + JSON.stringify(backOff));
  await page.click('#cr-list [data-cr] .cr-rate-cb');
  // Select-all by keyboard: a triple-click does not select a number field's text.
  await page.focus(rateSel);
  await page.keyboard.down('Control'); await page.keyboard.press('KeyA'); await page.keyboard.up('Control');
  await page.type(rateSel, '30');
  await page.select('#cr-list [data-cr] select.cr-ract', 'deny');
  const chosen = await page.evaluate(() => ({ act: document.querySelector('#cr-list [data-cr] input[name="cr_action"]').value, ract: document.querySelector('#cr-list [data-cr] input[name="cr_rate_action"]').value, rateOff: document.querySelector('#cr-list [data-cr] .cr-rate').classList.contains('off') }));
  ok(chosen.act === 'captcha_only' && chosen.ract === 'deny' && !chosen.rateOff, 'the selects did not take the choices: ' + JSON.stringify(chosen));
  // "Confirm" folds the form into a row of the list that says what was set;
  // "edit" opens it again.  Nothing is saved by either.
  await page.click('#cr-list [data-cr] .cr-done');
  const folded = await page.evaluate(() => {
    const c = document.querySelector('#cr-list [data-cr]');
    return {
      editing: c.classList.contains('editing'),
      formShown: c.querySelector('.cr-edit-body').offsetParent !== null,
      name: c.querySelector('.cr-v-name').textContent.trim(),
      conds: Array.from(c.querySelectorAll('.cr-pill-cond')).map(p => p.textContent.trim()),
      act: c.querySelector('.cr-pill-act').textContent.trim(),
      rate: c.querySelector('.cr-pill-rate').hidden ? '' : c.querySelector('.cr-pill-rate').textContent.trim(),
    };
  });
  ok(!folded.editing && !folded.formShown, 'confirm did not fold the form: ' + JSON.stringify(folded));
  // (as typed: the save is what normalises the case and the AS prefix)
  ok(folded.name === 'ui e2e scraper' && folded.conds.length === 3 && /^JA4 t13d1516h2_8daaf6152771_b0da82dd1658, t13d\*$/i.test(folded.conds[0]) && /^ASN (AS)?4134, 16509$/.test(folded.conds[1]) && /^UA python-requests\|scrapy$/.test(folded.conds[2]),
     'the row does not say the name and the lines: ' + JSON.stringify(folded));
  ok(/CAPTCHA/.test(folded.act) && /30/.test(folded.rate) && /429/.test(folded.rate), 'the row does not say the answer and the rate: ' + JSON.stringify(folded));
  await page.click('#cr-list [data-cr] .cr-edit');
  const reopened = await page.evaluate(() => { const c = document.querySelector('#cr-list [data-cr]'); return c.classList.contains('editing') && c.querySelector('.cr-edit-body').offsetParent !== null; });
  ok(reopened, 'edit did not open the form again');
  await Promise.all([
    page.waitForNavigation({ waitUntil: 'networkidle2' }),
    page.click('form[action$="section=custom-rules"] button[type="submit"]'),
  ]);
  ok(page.url().indexOf('/admin/settings/custom-rules/') >= 0, `after save the page is ${page.url()}`);
  const saved = await page.evaluate(() => {
    const row = document.querySelector('#cr-list [data-cr]');
    if (!row) return { missing: true };
    const v = n => (row.querySelector('[name="' + n + '"]') || {}).value;
    const lines = Array.from(row.querySelectorAll('[data-cond]')).map(l => ({ kind: l.querySelector('select').value, values: l.querySelector('.cc-values').value, memo: l.querySelector('.cc-memo').value }));
    return {
      id: v('cr_id'), key: v('cr_key'), label: v('cr_label'), action: v('cr_action'), rate: v('cr_rate'), rateAction: v('cr_rate_action'), enabled: v('cr_enabled'),
      lines, rows: document.querySelectorAll('#cr-list [data-cr]').length,
      checked: row.querySelector('select.cr-act').value,
      rateChecked: row.querySelector('select.cr-ract').value,
      rateTicked: row.querySelector('.cr-rate-cb').checked && !row.querySelector('.cr-rate').classList.contains('off'),
      folded: !row.classList.contains('editing') && row.querySelector('.cr-edit-body').offsetParent === null,
      rowText: row.querySelector('.cr-view').textContent.replace(/\s+/g, ' ').trim(),
      hits: (row.querySelector('.cr-hits') || {}).textContent || '',
    };
  });
  ok(!saved.missing && saved.rows === 1, `after save: ${saved.rows} rows`);
  if (!saved.missing) {
    ok(/^cr[0-9a-z]+$/.test(saved.id) && saved.key === saved.id, `the saved rule has no id or its key differs (${saved.id} / ${saved.key})`);
    ok(saved.label === 'ui e2e scraper', `label came back as ${saved.label}`);
    ok(saved.lines.length === 3 && saved.lines[0].kind === 'ja4' && saved.lines[0].values === 't13d1516h2_8daaf6152771_b0da82dd1658, t13d*' && saved.lines[0].memo === 'seen in the hunt' &&
       saved.lines[1].kind === 'asn' && saved.lines[1].values === '4134, 16509' && saved.lines[2].kind === 'ua' && saved.lines[2].values === 'python-requests|scrapy',
       'the lines came back differently: ' + JSON.stringify(saved.lines));
    ok(saved.action === 'captcha_only' && saved.rate === '30' && saved.rateAction === 'deny' && saved.enabled === '1', `action/rate/over/enabled came back as ${saved.action}/${saved.rate}/${saved.rateAction}/${saved.enabled}`);
    ok(saved.checked === 'captcha_only' && saved.rateChecked === 'deny', 'the selects do not show the saved choices: ' + JSON.stringify({ checked: saved.checked, rateChecked: saved.rateChecked }));
    ok(saved.rateTicked, 'the saved rate limit comes back unticked');
    ok(saved.folded && /ui e2e scraper/.test(saved.rowText) && /JA4/.test(saved.rowText) && /CAPTCHA/.test(saved.rowText) && /30/.test(saved.rowText), 'a saved rule does not come back as a folded row: ' + JSON.stringify({ folded: saved.folded, rowText: saved.rowText }));
    ok(saved.hits.length > 0, 'the hit count cell is empty');
  }

  // refusedSave: a save that is refused is answered in a dialog, the page
  // staying; what it says.
  const refusedSave = async () => {
    await page.click('form[action$="section=custom-rules"] button[type="submit"]');
    await page.waitForSelector('dialog[open]', { timeout: 10000 });
    const text = await page.$eval('dialog[open]', d => d.textContent);
    await page.evaluate(() => { const b = Array.from(document.querySelectorAll('dialog[open] button')).filter(x => x.offsetParent); b[b.length - 1].click(); });
    await page.waitForFunction(() => !document.querySelector('dialog[open]'), { timeout: 5000 });
    return text;
  };

  // A rule with neither tick would do nothing, and the save refuses it.
  if (!saved.missing) {
    await page.click('#cr-list [data-cr] .cr-edit');
    await page.click('#cr-list [data-cr] .cr-act-cb');
    await page.click('#cr-list [data-cr] .cr-rate-cb');
    await page.click('#cr-list [data-cr] .cr-done');
    const why = await refusedSave();
    const neither = await page.evaluate(() => ({ rows: document.querySelectorAll('#cr-list [data-cr]').length, open: document.querySelector('#cr-list [data-cr]').classList.contains('editing') }));
    ok(neither.rows === 1 && /nothing to do/.test(why), 'a rule with neither tick was not refused: ' + why + ' ' + JSON.stringify(neither));
    // The rule's form is open again, since the message is about its fields.
    ok(neither.open, 'the refused rule is not open');
    await page.click('#cr-list [data-cr] .cr-act-cb');
    await page.click('#cr-list [data-cr] .cr-rate-cb');
  }

  // A bad line is refused: the error names the rule and the line, what was
  // typed is still there, and the stored values are untouched.
  await page.evaluate(() => { document.querySelector('#cr-list [data-cr] [data-cond]:nth-child(1) .cc-values').value = 'not a ja4!'; });
  const badLine = await refusedSave();
  const first = () => page.evaluate(() => ({
    rows: document.querySelectorAll('#cr-list [data-cr]').length,
    values: (document.querySelector('#cr-list [data-cr] [data-cond]:nth-child(1) .cc-values') || {}).value,
  }));
  const typed = await first();
  ok(typed.rows === 1 && typed.values === 'not a ja4!', 'after a refused save: ' + JSON.stringify(typed));
  await page.reload({ waitUntil: 'networkidle2' });
  const stored = await first();
  ok(stored.rows === 1, `after a refused save: ${stored.rows} rows`);
  ok(stored.values === 't13d1516h2_8daaf6152771_b0da82dd1658, t13d*', `a refused save changed the stored rule (${stored.values})`);
  // (a list field splits on spaces too, so the value named is the first
  // token that fails: "ja4!")
  ok(/rule 1 \(ui e2e scraper\): condition 1 \(ja4\)/.test(badLine) && /"ja4!" is not a JA4 fingerprint/.test(badLine), 'the error does not name the rule, the line and the bad value: ' + JSON.stringify(badLine));

  // Removing the card and saving removes the rule.
  await page.click('#cr-list [data-cr] .cr-remove');
  await Promise.all([
    page.waitForNavigation({ waitUntil: 'networkidle2' }),
    page.click('form[action$="section=custom-rules"] button[type="submit"]'),
  ]);
  const gone = await page.evaluate(() => document.querySelectorAll('#cr-list [data-cr]').length);
  ok(gone === 0, `after removing: ${gone} rows`);

  // A draft from the hunt or the assistant: the lines are there, filled and
  // keyed "draft", the name focused, unsaved until the operator saves it.
  // ("monitor" -- nothing on a match -- is only valid beside a rate limit)
  const draftURL = '/admin/settings/custom-rules/?new=1&label=hunt%3A%20AS4134&c=asn%3A4134&c=ua%3Ascrapy&action=monitor&rate=60';
  resp = await page.goto(BASE + draftURL, { waitUntil: 'networkidle2' });
  ok(resp.status() === 200, `draft status ${resp.status()}`);
  const draft = await page.evaluate(() => {
    const d = document.getElementById('cr-draft');
    if (!d) return { missing: true };
    const v = n => (d.querySelector('[name="' + n + '"]') || {}).value;
    const lines = Array.from(d.querySelectorAll('[data-cond]')).map(l => ({ kind: l.querySelector('select').value, values: l.querySelector('.cc-values').value, name: l.querySelector('select').name }));
    return { id: v('cr_id'), key: v('cr_key'), label: v('cr_label'), action: v('cr_action'), lines, focused: document.activeElement && document.activeElement.name, rows: document.querySelectorAll('#cr-list [data-cr]').length };
  });
  ok(!draft.missing, 'the draft card is missing');
  if (!draft.missing) {
    ok(draft.id === '' && draft.key === 'draft' && draft.label === 'hunt: AS4134' && draft.action === 'monitor', `draft fields: ${JSON.stringify(draft)}`);
    ok(draft.lines.length === 2 && draft.lines[0].kind === 'asn' && draft.lines[0].values === '4134' && draft.lines[1].kind === 'ua' && draft.lines[1].values === 'scrapy' && draft.lines[0].name === 'cc_draft_kind', 'the draft lines: ' + JSON.stringify(draft.lines));
    ok(draft.focused === 'cr_label' && draft.rows === 1, `focus / rows on the draft: ${draft.focused} / ${draft.rows}`);
  }
  await page.goto(BASE + '/admin/settings/custom-rules/', { waitUntil: 'networkidle2' });
  const unsaved = await page.evaluate(() => document.querySelectorAll('#cr-list [data-cr]').length);
  ok(unsaved === 0, `viewing a draft saved ${unsaved} rule(s)`);
  // Saving the draft keeps it, and a draft line removed before saving stays removed.
  await page.goto(BASE + draftURL, { waitUntil: 'networkidle2' });
  await page.click('#cr-draft [data-cond]:nth-child(2) .cc-del');
  await Promise.all([
    page.waitForNavigation({ waitUntil: 'networkidle2' }),
    page.click('form[action$="section=custom-rules"] button[type="submit"]'),
  ]);
  const kept = await page.evaluate(() => {
    const row = document.querySelector('#cr-list [data-cr]');
    return { rows: document.querySelectorAll('#cr-list [data-cr]').length, id: row ? row.querySelector('[name="cr_id"]').value : '', lines: row ? row.querySelectorAll('[data-cond]').length : 0, draft: !!document.getElementById('cr-draft') };
  });
  ok(kept.rows === 1 && /^cr[0-9a-z]+$/.test(kept.id) && kept.lines === 1 && !kept.draft, `after saving the draft: ${JSON.stringify(kept)}`);
  await page.click('#cr-list [data-cr] .cr-remove');
  await Promise.all([
    page.waitForNavigation({ waitUntil: 'networkidle2' }),
    page.click('form[action$="section=custom-rules"] button[type="submit"]'),
  ]);

  ok(errors.length === 0, 'page errors: ' + errors.join(' | '));
  await browser.close();
  if (fails.length) {
    console.error('FAIL\n- ' + fails.join('\n- '));
    process.exit(1);
  }
  console.log('custom-rules: OK');
})().catch(e => { console.error('ERROR', e.message); process.exit(1); });
