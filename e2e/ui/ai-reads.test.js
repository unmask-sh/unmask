// "Read by AI": how often an AI read a page, for what, and whom it sent.
//
// What has to hold on the page: the way in from the AI / crawler traffic card;
// the figures agree with one another wherever the page says them again (the
// tiles, the legend, the days, the companies, the pages); a forger's requests
// are in none of them; the chart is one bar a day, says a day's figures to a
// pointer and to the arrow keys, and gives way to a table; a company opens
// onto its crawlers and closes again; a list shows the rest of itself and
// takes it back; a path is readable, a long one is clipped in its cell with
// the whole of it a click away; the columns after it stay in sight; and
// nothing makes the page scroll sideways, on a phone either.
//
// run.sh seeds the rows (ai-reads.ui-e2e.example and one page of a second site).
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

// Every figure the page says, by where it says it.
const figures = () => {
  const num = el => el ? parseInt(el.textContent.replace(/[^\d]/g, ''), 10) || 0 : -1;
  const sum = list => Array.from(list).reduce((a, el) => a + num(el), 0);
  const all = sel => document.querySelectorAll(sel);
  const tile = name => num(document.querySelector(`#ai-tiles [data-tile="${name}"] .value`));
  const before = name => Array.from(all(`#ai-tiles [data-tile="${name}"] .sub`)).pop().textContent;
  return {
    reads: tile('reads'), pages: tile('pages'), people: tile('people'), spoofed: tile('spoofed'),
    readsBefore: before('reads'),
    legend: sum(all('#ai-legend b')),
    days: sum(all('#ai-days tbody td:last-child')),
    dayRows: all('#ai-days tbody tr').length,
    companies: sum(all('#ai-companies tr[data-company] .ai-count b')),
    companyPeople: sum(all('#ai-companies tr[data-company] td:nth-child(5)')),
    crawlers: sum(all('#ai-companies tr.ai-sub tbody td:nth-child(3)')),
    pageReads: sum(all('#ai-pages tbody .ai-count b')),
    pageRows: all('#ai-pages tbody tr').length,
    visitRows: all('#ai-visits tbody tr').length,
    how: num(document.querySelector('#ai-how tr[data-how="page"] .ai-count b')),
    spoofs: sum(all('#ai-spoofs tbody td:nth-child(2)')),
  };
};
const sideways = () => document.documentElement.scrollWidth - document.documentElement.clientWidth;

(async () => {
  const browser = await puppeteer.launch({
    executablePath: CHROME,
    headless: 'new',
    args: ['--no-sandbox', '--disable-gpu'],
    defaultViewport: { width: 1366, height: 900 },
  });
  const page = await browser.newPage();
  page.on('pageerror', e => fails.push('script error: ' + e.message));

  await page.goto(BASE + '/admin/login', { waitUntil: 'networkidle2' });
  await page.type('input[name="username"]', USER);
  await page.type('input[name="password"]', PASS);
  await Promise.all([
    page.waitForNavigation({ waitUntil: 'networkidle2' }),
    page.click('button[type="submit"], input[type="submit"]'),
  ]);

  // The way in: the card's heading, on the statistics page.
  await page.goto(BASE + '/admin/stats/', { waitUntil: 'networkidle2' });
  const link = await page.$('.ai-traffic-card h2 .ai-reads-link');
  ok(link, 'the AI / crawler traffic card has no link to the page');
  if (link) {
    await Promise.all([
      page.waitForNavigation({ waitUntil: 'networkidle2' }),
      link.evaluate(a => a.click()),
    ]);
  }
  ok(/\/admin\/ai-reads\/$/.test(page.url()), `the card's link leads to ${page.url()}`);
  if (SHOTS) await page.screenshot({ path: SHOTS + '/ai-reads.png', fullPage: true });

  const f = await page.evaluate(figures);
  ok(f.reads === 50, `${f.reads} reads in 30 days, want 50 (a forger's 7 are not among them)`);
  ok(f.pages === 22, `${f.pages} pages, want 22`);
  ok(f.people === 12, `${f.people} people, want 12`);
  ok(f.spoofed === 37, `${f.spoofed} requests of a forger, want 37`);
  ok(/28/.test(f.readsBefore) && /\+79%/.test(f.readsBefore), `against the period before: "${f.readsBefore}", want 28 and +79%`);
  for (const k of ['legend', 'days', 'companies', 'crawlers', 'pageReads', 'how']) {
    ok(f[k] === f.reads, `${k} add up to ${f[k]}, and the page says ${f.reads} reads`);
  }
  ok(f.companyPeople === f.people, `the companies sent ${f.companyPeople} people, and the page says ${f.people}`);
  ok(f.spoofs === f.spoofed, `the forgers' rows add up to ${f.spoofs}, and the page says ${f.spoofed}`);
  ok(f.pageRows === f.pages, `${f.pageRows} pages in the list, and the page says ${f.pages}`);
  ok(f.dayRows === 30, `${f.dayRows} days in the table, want 30`);
  ok(f.visitRows === 12, `${f.visitRows} people in the list, want 12`);

  const st = await page.evaluate(() => {
    const cell = (path) => Array.from(document.querySelectorAll('#ai-pages .path')).find(e => e.textContent.includes(path));
    const long = Array.from(document.querySelectorAll('#ai-pages .path')).find(e => e.textContent.startsWith('/a-very-long-segment'));
    return {
      nav: (document.querySelector('.unmask-header .nav a.active') || {}).pathname || '',
      active: (document.querySelector('#ai-range a.active') || {}).textContent || '',
      first: document.querySelector('#ai-companies tr[data-company]').dataset.company,
      shares: document.querySelectorAll('tr[data-company="OpenAI"] .ai-count .fill i').length,
      readable: !!cell('ガイド'),
      longClipped: long ? long.scrollWidth > long.clientWidth + 1 : null,
      longFull: long ? long.dataset.fullValue.length : 0,
      sites: Array.from(new Set(Array.from(document.querySelectorAll('#ai-pages .cp-site')).map(e => e.textContent))).length,
      times: Array.from(document.querySelectorAll('#ai-pages time.js-datetime')).slice(0, 3).map(t => t.textContent.trim()),
      ident: Array.from(document.querySelectorAll('tr.ai-sub tr[data-crawler="Claude-User"] td')).map(t => t.textContent.trim())[4],
    };
  });
  ok(/\/admin\/stats\/$/.test(st.nav), `the menu marks ${st.nav}, want the statistics`);
  ok(/30/.test(st.active), `the page opens with "${st.active}", want 30 days`);
  ok(st.first === 'OpenAI', `the first company is ${st.first}, want the one that read most`);
  ok(st.shares === 2, `the bar of a company with two purposes has ${st.shares} parts`);
  ok(st.readable, 'a percent-encoded path is not shown in its letters');
  ok(st.longClipped === true && st.longFull > 150, `the long path: clipped ${st.longClipped}, ${st.longFull} characters kept`);
  ok(st.sites === 2, `the list names ${st.sites} sites, want both`);
  ok(st.times.length === 3 && st.times.every(t => /\d/.test(t)), `the times are not filled in: ${JSON.stringify(st.times)}`);
  ok(/1/.test(st.ident) && /2/.test(st.ident) && /Claude Code/.test(st.ident), `whose reads they are: "${st.ident}"`);

  // The chart: a bar a day with a read, its figures under the pointer and
  // under the arrow keys.
  const chart = await page.evaluate(() => {
    const svg = document.querySelector('#ai-chart svg');
    return svg ? { bands: svg.querySelectorAll('.band').length, bars: svg.querySelectorAll('path').length,
                   peak: (svg.querySelector('text.peak') || {}).textContent, aria: svg.getAttribute('aria-label') } : null;
  });
  ok(chart && chart.bands === 30, `the chart has ${chart && chart.bands} days, want 30`);
  ok(chart && chart.bars === 5, `the chart has ${chart && chart.bars} bars, want 5 (one a day and purpose)`);
  ok(chart && chart.peak === '20', `the highest bar says ${chart && chart.peak}, want 20`);
  ok(chart && /50/.test(chart.aria) && /20/.test(chart.aria), `the chart's name: ${chart && chart.aria}`);
  const tip = () => page.evaluate(() => {
    const t = document.getElementById('ai-tip');
    return t && t.style.display === 'block' ? t.textContent : '';
  });
  // The day of so many reads, by its place on the chart.  Yesterday's 20 are
  // the day before that when midnight fell between the seeding and here.
  const dayOf = reads => page.evaluate(n => JSON.parse(document.getElementById('ai-chart-data').textContent).days
    .findIndex(d => (d.n || []).reduce((a, b) => a + b, 0) === n), reads);
  const over = async (day) => {
    const at = await page.evaluate(i => {
      const b = document.querySelectorAll('#ai-chart .band')[i];
      b.scrollIntoView({ block: 'center' });
      const r = b.getBoundingClientRect();
      return { x: r.x + r.width / 2, y: r.y + r.height / 2 };
    }, day);
    await page.mouse.move(at.x, at.y);
  };
  const yesterday = await dayOf(20);
  ok(yesterday === 28 || yesterday === 27, `the 20 reads are on day ${yesterday} of 30, want yesterday`);
  await over(yesterday);
  ok(/20/.test(await tip()), `the pointer over yesterday says "${await tip()}", want its 20 reads`);
  if (SHOTS) await page.screenshot({ path: SHOTS + '/ai-reads-tip.png' });
  await page.mouse.move(5, 5);
  ok(await tip() === '', 'the figures stay when the pointer has left');
  await page.evaluate(() => document.querySelector('#ai-chart svg').focus());
  for (let i = 30; i > yesterday; i--) await page.keyboard.press('ArrowLeft'); // the first one stops on today
  ok(/20/.test(await tip()), `the arrow keys, from today to the left: "${await tip()}", want yesterday's 20 reads`);
  await page.keyboard.press('Escape');
  ok(await tip() === '', 'Escape does not put the figures away');

  // The same days as a table, and back.
  await page.click('#ai-as-table');
  const asTable = await page.evaluate(() => ({ table: !document.getElementById('ai-days').hidden, chart: !document.getElementById('ai-chart').hidden,
    pressed: document.getElementById('ai-as-table').getAttribute('aria-pressed'), newest: document.querySelector('#ai-days tbody tr').dataset.day }));
  ok(asTable.table && !asTable.chart && asTable.pressed === 'true', `the table does not take the chart's place: ${JSON.stringify(asTable)}`);
  ok(asTable.newest > '2026', `the newest day is not first: ${asTable.newest}`);
  await page.click('#ai-as-table');
  ok(await page.evaluate(() => document.getElementById('ai-days').hidden && !document.getElementById('ai-chart').hidden && !!document.querySelector('#ai-chart svg')),
     'the chart does not come back');

  // A company opens onto its crawlers.
  const row = name => page.evaluate(n => {
    const b = document.querySelector(`tr[data-company="${n}"] button.ai-co`);
    return b ? { said: b.getAttribute('aria-expanded'), open: !document.getElementById(b.getAttribute('aria-controls')).hidden } : null;
  }, name);
  const opened = await row('OpenAI'), closed = await row('Anthropic');
  ok(opened && opened.open && opened.said === 'true', `the first company is not open: ${JSON.stringify(opened)}`);
  ok(closed && !closed.open && closed.said === 'false', `the second company is open before being asked for: ${JSON.stringify(closed)}`);
  await page.click('tr[data-company="Anthropic"] button.ai-co');
  const now = await row('Anthropic');
  ok(now && now.open && now.said === 'true', `a company does not open: ${JSON.stringify(now)}`);
  await page.click('tr[data-company="Anthropic"] button.ai-co');
  ok(!(await row('Anthropic')).open, 'a company does not close again');

  // A list shows the rest of itself, and takes it back.
  const shown = sel => page.evaluate(s => Array.from(document.querySelectorAll(s + ' tbody tr')).filter(tr => tr.getClientRects().length).length, sel);
  for (const [sel, some, every] of [['#ai-pages', 15, 22], ['#ai-visits', 10, 12]]) {
    const btn = `button.js-more[aria-controls="${sel.slice(1)}"]`;
    ok(await shown(sel) === some, `${sel} opens with ${await shown(sel)} rows, want ${some}`);
    ok(new RegExp(String(every - some)).test(await page.$eval(btn, b => b.textContent)), `${sel}: the button does not say how many more there are`);
    await page.click(btn);
    ok(await shown(sel) === every, `${sel} shows ${await shown(sel)} rows when asked for the rest, want ${every}`);
    await page.click(btn);
    ok(await shown(sel) === some, `${sel} does not take the rest back`);
  }

  // The whole of a long path is a click away, with a link to open it and a
  // button to copy it.
  await page.evaluate(() => {
    const e = Array.from(document.querySelectorAll('#ai-pages .path')).find(x => x.textContent.startsWith('/a-very-long-segment'));
    e.scrollIntoView({ block: 'center' });
    e.click();
  });
  const pinned = await page.waitForFunction(() => {
    const p = Array.from(document.querySelectorAll('.cellpop-pop')).find(x => x.getClientRects().length && /a-very-long-segment/.test(x.textContent));
    const a = p && p.querySelector('a');
    return p && { url: a ? a.href : '', copy: !!p.querySelector('.cellpop-copy') };
  }, { timeout: 5000 }).then(h => h.jsonValue()).catch(() => null);
  ok(pinned && /^https:\/\/a-rather-long-subdomain[^/]*\/a-very-long-segment/.test(pinned.url) && pinned.url.length > 200 && pinned.copy,
     `a click on the long path does not give the whole address: ${JSON.stringify(pinned)}`);
  ok(await page.evaluate(sideways) <= 0, 'the page scrolls sideways at 1366 wide');
  // Two sites in the lists, one with a long name and a long path: these give
  // way, and every column is in sight.
  for (const sel of ['#ai-pages', '#ai-visits', '#ai-companies']) {
    const hidden = await page.evaluate(s => { const e = document.querySelector(s); return e.scrollWidth - e.clientWidth; }, sel);
    ok(hidden <= 1, `${sel} hides ${hidden} px of its columns at 1366 wide`);
  }

  // The other periods, and a phone.
  await page.goto(BASE + '/admin/ai-reads/?days=7', { waitUntil: 'networkidle2' });
  const week = await page.evaluate(figures);
  ok(week.reads === 50 && week.dayRows === 7 && week.days === 50, `a week: ${week.reads} reads over ${week.dayRows} days that add up to ${week.days}`);
  await page.goto(BASE + '/admin/ai-reads/?days=90', { waitUntil: 'networkidle2' });
  const quarter = await page.evaluate(() => ({ since: !!document.getElementById('ai-since'), none: document.querySelectorAll('#ai-chart .band.none').length }));
  ok(quarter.since && quarter.none >= 8, `90 days, of which 80 are on record: said ${quarter.since}, ${quarter.none} days marked`);
  await over(await dayOf(1));
  const single = await page.evaluate(() => (document.querySelector('#ai-tip .d span:last-child') || {}).textContent);
  ok(/^1 (read|回)$/.test(single), `a day with one read says "${single}", want "1 read"`);
  await page.setViewport({ width: 390, height: 844 });
  await page.goto(BASE + '/admin/ai-reads/', { waitUntil: 'networkidle2' });
  if (SHOTS) await page.screenshot({ path: SHOTS + '/ai-reads-390.png', fullPage: true });
  ok(await page.evaluate(sideways) <= 0, `the page scrolls ${await page.evaluate(sideways)} px sideways on a phone`);
  ok(await page.evaluate(() => { const s = document.querySelector('#ai-chart svg').getBoundingClientRect(); return s.width > 250 && s.right <= innerWidth; }), 'the chart does not fit a phone');

  await browser.close();
  if (fails.length) {
    console.log('FAIL ai-reads');
    for (const f of fails) console.log('  - ' + f);
    process.exit(1);
  }
  console.log('ok ai-reads');
})().catch(e => { console.error(e); process.exit(2); });
