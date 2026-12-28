// A custom rule's hosting line: the companies are ticked in a list that opens
// under the line, and the field beside it, which is what is posted, holds
// their ids.  What is typed there ticks the list; a word that is no company
// stays, for the save to refuse; "every company" stands alone and gives the
// ticks back when it is taken off.  The folded row reads the companies' names.
//
// The list of rules is empty before and after (custom-rules.test.js starts it
// so).
//
// Env: UI_E2E_BASE, UI_E2E_USER, UI_E2E_PASS, CHROME_BIN.
const puppeteer = require('puppeteer-core');

const BASE = process.env.UI_E2E_BASE || 'http://127.0.0.1:9815/unmask';
const USER = process.env.UI_E2E_USER || 'ui-e2e';
const PASS = process.env.UI_E2E_PASS || '';
const CHROME = process.env.CHROME_BIN || '/usr/bin/chromium-browser';

const fails = [];
const ok = (cond, msg) => { if (!cond) fails.push(msg); };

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
  await page.goto(BASE + '/admin/settings/custom-rules/', { waitUntil: 'networkidle2' });

  const CARD = '#cr-list [data-cr]', LINE = CARD + ' [data-cond]';
  const state = () => page.evaluate(sel => {
    const line = document.querySelector(sel), box = line.querySelector('.cc-hosting'), pick = line.querySelector('.cc-pick');
    const ticks = box ? Array.from(box.querySelectorAll('.cc-h-list input')) : [];
    return {
      field: line.querySelector('.cc-values').value,
      button: pick.offsetParent !== null, expanded: pick.getAttribute('aria-expanded'),
      open: !!box && box.offsetParent !== null, companies: ticks.length,
      ticked: ticks.filter(t => t.checked).map(t => t.value), greyed: ticks.filter(t => t.disabled).length,
      any: !!box && box.querySelector('.cc-h-any input').checked,
      named: box ? box.querySelectorAll('[name]').length : 0,
      // The list is a row of its own under the line, inside the card.
      under: !!box && box.getBoundingClientRect().top >= line.querySelector('.cc-values').getBoundingClientRect().bottom,
      inside: !!box && box.getBoundingClientRect().right <= line.closest('[data-cr]').getBoundingClientRect().right,
    };
  }, LINE);
  const tick = id => page.click(`${LINE} .cc-hosting input[value="${id}"]`);
  const is = (s, field, ticked) => s.field === field && s.ticked.join() === ticked;

  await page.click('#cr-add');
  let s = await state();
  ok(!s.button && !s.open, 'an address line offers the list of companies: ' + JSON.stringify(s));
  await page.type(CARD + ' input[name="cr_label"]', 'ui e2e hosting');

  // Choosing the kind opens the list.
  await page.select(LINE + ' select', 'hosting');
  s = await state();
  ok(s.button && s.expanded === 'true' && s.open && s.under && s.inside && s.companies > 20 && s.named === 0 && is(s, '', ''),
     'choosing the kind does not open the list under the line, or the list is posted: ' + JSON.stringify(s));

  // Ticks write the ids, in the list's order whatever the order of the clicks.
  await tick('sakura'); await tick('amazon');
  s = await state();
  ok(is(s, 'amazon, sakura', 'amazon,sakura'), 'two ticks: ' + JSON.stringify(s));

  // Typing ticks: a brand, a name with a blank in it, a word that is nobody.
  await page.focus(LINE + ' .cc-values');
  await page.keyboard.press('End');
  await page.keyboard.type(', Alibaba Cloud, conoha, nobody');
  s = await state();
  ok(is(s, 'amazon, sakura, Alibaba Cloud, conoha, nobody', 'amazon,alibaba,sakura,gmo'), 'typed names do not tick the list: ' + JSON.stringify(s));
  await tick('amazon');
  s = await state();
  ok(is(s, 'alibaba, sakura, gmo, nobody', 'alibaba,sakura,gmo'), 'a tick taken off, beside a word that is nobody: ' + JSON.stringify(s));

  // Every company: alone in the field, and the ticks come back without it.
  await tick('any');
  s = await state();
  ok(s.field === 'any, nobody' && s.any && s.greyed === s.companies, 'every company: ' + JSON.stringify(s));
  await tick('any');
  s = await state();
  ok(is(s, 'alibaba, sakura, gmo, nobody', 'alibaba,sakura,gmo') && !s.any && s.greyed === 0, 'every company taken off again: ' + JSON.stringify(s));

  // The button closes the list and opens it with the field's companies ticked.
  await page.click(LINE + ' .cc-pick');
  s = await state();
  ok(!s.open && s.expanded === 'false' && s.field === 'alibaba, sakura, gmo, nobody', 'the button does not close the list: ' + JSON.stringify(s));
  await page.click(LINE + ' .cc-pick');
  s = await state();
  ok(s.open && s.ticked.join() === 'alibaba,sakura,gmo', 'the button does not open the list as it was: ' + JSON.stringify(s));

  // A word that is no company is refused by the save, by name.
  await page.click('form[action$="section=custom-rules"] button[type="submit"]');
  await page.waitForSelector('dialog[open]', { timeout: 10000 });
  const why = await page.$eval('dialog[open]', d => d.textContent);
  ok(/rule 1 \(ui e2e hosting\): condition 1 \(hosting\)/.test(why) && /"nobody" is not a hosting company on the list/.test(why), 'the refusal does not name the word: ' + why);
  await page.evaluate(() => { const b = Array.from(document.querySelectorAll('dialog[open] button')).filter(x => x.offsetParent); b[b.length - 1].click(); });
  await page.waitForFunction(() => !document.querySelector('dialog[open]'), { timeout: 5000 });

  // The folded row reads the names; the saved one too.
  await page.$eval(LINE + ' .cc-values', f => { f.value = 'alibaba, ConoHa'; f.dispatchEvent(new Event('input', { bubbles: true })); });
  await page.click(CARD + ' .cr-done');
  const pill = () => page.$eval(CARD + ' .cr-pill-cond', p => p.textContent.trim());
  ok(/^(Hosting|ホスティング) Alibaba Cloud, GMO Internet \/ ConoHa$/.test(await pill()), 'the folded row reads: ' + await pill());
  ok(await page.$eval(CARD + ' .cr-pill-rate', p => p.offsetParent === null), 'a rule without a rate limit has an empty pill for one');
  const save = () => Promise.all([
    page.waitForNavigation({ waitUntil: 'networkidle2' }),
    page.click('form[action$="section=custom-rules"] button[type="submit"]'),
  ]);
  await save();
  s = await state();
  ok(s.field === 'alibaba, gmo' && !s.open && /^(Hosting|ホスティング) Alibaba Cloud, GMO Internet \/ ConoHa$/.test(await pill()), 'the saved rule: ' + JSON.stringify(s) + ' ' + await pill());

  // Another kind takes the list away with its button.
  await page.click(CARD + ' .cr-edit');
  await page.click(LINE + ' .cc-pick');
  s = await state();
  ok(s.open && s.ticked.join() === 'alibaba,gmo', 'the saved rule opened: ' + JSON.stringify(s));
  await page.select(LINE + ' select', 'country');
  s = await state();
  ok(!s.open && !s.button, 'a country line keeps the list of companies: ' + JSON.stringify(s));

  await page.click(CARD + ' .cr-remove');
  await save();
  const gone = await page.evaluate(sel => document.querySelectorAll(sel).length, CARD);
  ok(gone === 0, `after removing: ${gone} rules`);

  ok(errors.length === 0, 'page errors: ' + errors.join(' | '));
  await browser.close();
  if (fails.length) {
    console.error('FAIL\n- ' + fails.join('\n- '));
    process.exit(1);
  }
  console.log('custom-rule-hosting: OK');
})().catch(e => { console.error('ERROR', e.message); process.exit(1); });
