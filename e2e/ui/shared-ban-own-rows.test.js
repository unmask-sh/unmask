// What this install sent to the hub is its own whichever name is on it: each
// report, comment and vote keeps the name it was written under, and the name
// can change.  The shared-ban list used to go by the name and lost the delete
// buttons with it.  The settings list all three with the entry each is on, so
// they can be taken back once that entry has left the list.
//
// The harness's daemon reaches no hub: a row goes onto the page here, as the
// template writes it, and the test answers for the hub.
//
// Driven by run.sh. Env: UI_E2E_BASE, UI_E2E_USER, UI_E2E_PASS, CHROME_BIN.
const puppeteer = require('puppeteer-core');

const BASE = process.env.UI_E2E_BASE || 'http://127.0.0.1:9815/unmask';
const USER = process.env.UI_E2E_USER || 'ui-e2e';
const PASS = process.env.UI_E2E_PASS || '';
const CHROME = process.env.CHROME_BIN || '/usr/bin/chromium-browser';

const fails = [];
const ok = (cond, msg) => { if (!cond) fails.push(msg); };

const NAME = 'new-otter', OLD = 'old-otter';
const IP = '203.0.113.1', GONE = '203.0.113.2', JA4 = 't13d1516h2_8daaf6152771_02713d6af862';
const at = 1750000000;
const report = (id, hn) => ({ id, hn, submitted_at: at, reason: 'reason ' + id, comment: 'word ' + id });
const note = (id, hn) => ({ id, hn, text: 'text ' + id, created_at: at });
const vote = (id, hn, kind) => ({ id, hn, kind, created_at: at });
// What the hub has on IP: rows of another install, one of them under the very
// name this one goes by now, and this install's, under the name before.
const entry = {
  representative_submission_id: 1,
  submissions: [report(1, 'other'), report(2, OLD), report(3, NAME)],
  comments: [note(11, 'other'), note(12, OLD), note(13, NAME)],
  likers: [vote(21, 'other', 'like'), vote(22, OLD, 'like')], bads: [],
};
const on = (ip, row) => Object.assign({ ip, ja4: ip === GONE ? JA4 : '' }, row);

(async () => {
  const browser = await puppeteer.launch({
    executablePath: CHROME, headless: 'new',
    args: ['--no-sandbox', '--disable-gpu'], defaultViewport: { width: 1360, height: 900 },
  });
  const page = await browser.newPage();
  page.on('pageerror', e => fails.push('page error: ' + e));
  // The name, saved in the settings as an operator saves it.
  const setName = async name => {
    await page.goto(BASE + '/admin/settings/community-bans/', { waitUntil: 'load' });
    await page.$eval('#f-hn_override', (el, v) => { el.value = v; }, name);
    await Promise.all([
      page.waitForNavigation({ waitUntil: 'load' }),
      page.$eval('#f-hn_override', el => el.form.requestSubmit()),
    ]);
    const now = await page.$eval('#f-hn_override', el => el.value);
    ok(now === name, `the settings keep the name ${JSON.stringify(now)}, not ${JSON.stringify(name)}`);
  };
  try {
    await page.goto(BASE + '/admin/login', { waitUntil: 'networkidle2' });
    await page.type('input[name="username"]', USER);
    await page.type('input[name="password"]', PASS);
    await Promise.all([
      page.waitForNavigation({ waitUntil: 'networkidle2' }),
      page.click('button[type="submit"], input[type="submit"]'),
    ]);
    await setName(NAME);

    let hubKnows = true, gone = false;
    const asked = [], deleted = [];
    await page.setRequestInterception(true);
    page.on('request', r => {
      const u = new URL(r.url()), api = u.pathname.split('/admin/api/community-bans/')[1];
      const json = body => r.respond({ status: 200, contentType: 'application/json', body: JSON.stringify(body) });
      if (api === undefined) { r.continue(); return; }
      if (r.method() === 'DELETE') { deleted.push(api); gone = true; r.respond({ status: 204 }); return; }
      if (api === 'detail') { json(entry); return; }
      if (api === 'me/submissions') {
        asked.push(u.search);
        if (!hubKnows) { r.respond({ status: 502, contentType: 'text/plain', body: 'hub unreachable' }); return; }
        json({
          hn: NAME,
          submissions: [on(IP, report(2, OLD))],
          comments: [on(IP, note(12, OLD)), on(GONE, note(14, OLD))],
          votes: [on(IP, vote(22, OLD, 'like'))].concat(gone ? [] : [on(GONE, vote(23, OLD, 'bad'))]),
        });
        return;
      }
      r.continue();
    });

    // ---- the list: one balloon for each kind of row -------------------------
    const list = async () => {
      await page.goto(BASE + '/admin/community-bans/', { waitUntil: 'load' });
      await page.evaluate(ip => {
        const table = document.createElement('table');
        table.className = 'feed';
        table.style.margin = '3rem 0 40rem';
        table.innerHTML = `<tbody><tr class="feed-row" data-ip="${ip}" data-ja4=""><td>${ip}</td>` +
          '<td class="votes-td"><span class="votes-cell"><span class="reports-badge">📍 3</span> <span class="like">👍 2</span> <span class="cmt-count">💬 3</span></span></td>' +
          '<td class="feed-comments">word</td></tr></tbody>';
        document.querySelector('.bcd-card').append(table);
      }, IP);
    };
    const balloon = async (kind, what) => {
      await page.evaluate(what => {
        const el = document.querySelector('tr.feed-row ' + what), r = el.getBoundingClientRect();
        el.dispatchEvent(new MouseEvent('click', { bubbles: true, cancelable: true, clientX: r.left + 4, clientY: r.top + 4 }));
      }, what);
      const sel = `.popover-clone[data-popover="${kind}"] .popover-body`;
      if (!await page.waitForSelector(sel, { timeout: 10000 }).catch(() => null)) { fails.push(`no balloon opened on ${what}`); return null; }
      return page.$eval(sel, b => ({
        own: [...b.querySelectorAll('li')].filter(li => li.querySelector('.self-mark')).map(li => li.querySelector('.hn').textContent),
        del: [...b.querySelectorAll('.delete-x')].map(x => x.dataset.deleteKind + ' ' + x.dataset.deleteId),
        voted: [...b.querySelectorAll('[data-my-vote-id]')].map(x => x.dataset.voteKind + ' ' + x.dataset.myVoteId),
        active: [...b.querySelectorAll('.vote-btn.active')].map(x => x.dataset.voteKind),
      }));
    };
    const same = (got, want, what) => ok(JSON.stringify(got) === JSON.stringify(want), `${what}: ${JSON.stringify(got)}, want ${JSON.stringify(want)}`);

    await list();
    same(await balloon('reports', '.reports-badge'), { own: [OLD], del: ['submission 2'], voted: [], active: [] }, 'the reports');
    same(await balloon('comment', '.cmt-count'), { own: [OLD], del: ['comment 12'], voted: [], active: [] }, 'the comments');
    same(await balloon('vote', '.votes-cell .like'), { own: [], del: [], voted: ['like 22'], active: ['like'] }, 'the votes');
    ok(asked.length === 3 && asked.every(q => q === '?ip=' + IP), `the hub was asked for this install's rows with ${JSON.stringify(asked)}`);

    // A hub that does not say which are ours leaves the name to go by.
    hubKnows = false;
    await list();
    same(await balloon('reports', '.reports-badge'), { own: [NAME], del: ['submission 3'], voted: [], active: [] }, 'the reports, by the name');
    same(await balloon('vote', '.votes-cell .like'), { own: [], del: [], voted: [], active: [] }, 'the votes, by the name');
    hubKnows = true;

    // ---- the settings: all three, with the entry each is on -----------------
    await page.goto(BASE + '/admin/settings/community-bans/', { waitUntil: 'load' });
    await page.click('#my-data-card > summary');
    await page.waitForSelector('#my-data-body .my-data-del', { timeout: 10000 }).catch(() => fails.push('the settings list nothing'));
    const rows = () => page.$$eval('#my-data-body tbody tr', trs => trs.map(tr => {
      const td = [...tr.cells].map(c => c.textContent), b = tr.querySelector('.my-data-del');
      return b ? [b.dataset.kind, td[0], td[1], td[2]].join(' | ') : td.join('');
    }));
    const listed = await rows();
    same(listed.slice(0, 3), [`submission | ${IP} |  | reason 2`, `comment | ${IP} |  | text 12`, `comment | ${GONE} | ${JA4} | text 14`], 'the reports and comments in the settings');
    ok(listed.length === 5 && listed[3].startsWith(`vote | ${IP} |  | 👍`) && listed[4].startsWith(`vote | ${GONE} | ${JA4} | 👎`), `the votes in the settings: ${JSON.stringify(listed.slice(3))}`);
    const times = await page.$$eval('#my-data-body time', ts => ts.map(t => t.textContent));
    ok(times.length === 5 && times.every(t => /^2025/.test(t)), `the times in the settings: ${JSON.stringify(times)}`);
    ok(/^· 5 /.test(await page.$eval('#my-data-count', e => e.textContent)), 'the count in the heading: ' + await page.$eval('#my-data-count', e => e.textContent));

    // The vote on an entry that has left the list is taken back from here.
    await page.evaluate(() => [...document.querySelectorAll('#my-data-body .my-data-del')].pop().click());
    const dialog = await page.waitForSelector('dialog.ux-dialog[open]', { timeout: 10000 }).catch(() => null);
    if (!dialog) fails.push('the delete does not ask');
    else {
      const asks = await dialog.$eval('h3', h => h.textContent);
      ok(asks.includes(GONE) && asks.includes(JA4), `the question does not name the entry: ${asks}`);
      await dialog.$eval('.ux-dialog-btn.danger', b => b.click());
      await page.waitForFunction(() => document.querySelectorAll('#my-data-body tbody tr').length === 4 && !document.querySelector('#my-data-body').textContent.includes('👎'), { timeout: 10000 })
        .catch(async () => fails.push(`after the delete the settings list ${JSON.stringify(await rows())}`));
      same(deleted, ['vote/23'], 'what was deleted');
    }
    page.removeAllListeners('request');
    await page.setRequestInterception(false);
  } finally {
    await setName('').catch(e => fails.push('the name was not taken back: ' + e.message));
    await browser.close();
  }
  if (fails.length) {
    console.error('shared-ban-own-rows: FAIL');
    for (const f of fails) console.error('  - ' + f);
    process.exit(1);
  }
  console.log('shared-ban-own-rows: OK');
})().catch(e => { console.error('ERROR', e.message); process.exit(1); });
