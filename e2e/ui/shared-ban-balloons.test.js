// The balloons of the shared-ban list: who reported a row, its comments, its
// votes, opened by a click on the row and kept open side by side.  The times
// in them are in the zone the operator picked, like the list's own.
//
// The harness's daemon reaches no hub, so its list is empty: two rows go onto
// the page here, as the template writes them, and the test answers for the
// hub.
//
// Driven by run.sh. Env: UI_E2E_BASE, UI_E2E_USER, UI_E2E_PASS, CHROME_BIN.
const puppeteer = require('puppeteer-core');

const BASE = process.env.UI_E2E_BASE || 'http://127.0.0.1:9815/unmask';
const USER = process.env.UI_E2E_USER || 'ui-e2e';
const PASS = process.env.UI_E2E_PASS || '';
const CHROME = process.env.CHROME_BIN || '/usr/bin/chromium-browser';

const fails = [];
const ok = (cond, msg) => { if (!cond) fails.push(msg); };

const A = '203.0.113.1', B = '203.0.113.2';
const detail = ip => ({
  representative_submission_id: 1, likers: [], bads: [],
  submissions: [{ id: 1, hn: 'reporter', submitted_at: 1750000000, reason: 'r', comment: 'report on ' + ip }],
  comments: [{ id: 2, hn: 'other', text: 'comment on ' + ip, created_at: 1750000000 }],
});

(async () => {
  const browser = await puppeteer.launch({
    executablePath: CHROME, headless: 'new',
    args: ['--no-sandbox', '--disable-gpu'], defaultViewport: { width: 1360, height: 900 },
  });
  try {
    const page = await browser.newPage();
    page.on('pageerror', e => fails.push('page error: ' + e));
    await page.emulateTimezone('Asia/Tokyo');

    await page.goto(BASE + '/admin/login', { waitUntil: 'networkidle2' });
    await page.type('input[name="username"]', USER);
    await page.type('input[name="password"]', PASS);
    await Promise.all([
      page.waitForNavigation({ waitUntil: 'networkidle2' }),
      page.click('button[type="submit"], input[type="submit"]'),
    ]);

    await page.setRequestInterception(true);
    page.on('request', r => {
      const u = new URL(r.url());
      if (u.pathname.endsWith('/admin/api/community-bans/detail')) {
        r.respond({ status: 200, contentType: 'application/json', body: JSON.stringify(detail(u.searchParams.get('ip'))) });
        return;
      }
      r.continue();
    });

    await page.evaluate(() => localStorage.setItem('unmask:tz', 'America/New_York'));
    await page.goto(BASE + '/admin/community-bans/', { waitUntil: 'load' });
    await page.evaluate(ips => {
      const table = document.createElement('table');
      table.className = 'feed';
      table.style.margin = '3rem 0 40rem';
      table.innerHTML = '<tbody>' + ips.map(ip =>
        `<tr class="feed-row" data-ip="${ip}" data-ja4=""><td>${ip}</td>` +
        '<td class="votes-td"><span class="votes-cell"><span class="reports-badge">📍 1</span> <span class="like">👍 0</span> <span class="cmt-count">💬 1</span></span></td>' +
        '<td class="feed-comments">report</td></tr>').join('') + '</tbody>';
      document.querySelector('.bcd-card').append(table);
    }, [A, B]);

    // Opened from the element itself: a balloon may lie over the next row.
    const press = (ip, what) => page.evaluate((ip, what) => {
      const el = document.querySelector(`tr.feed-row[data-ip="${ip}"] ${what}`), r = el.getBoundingClientRect();
      el.dispatchEvent(new MouseEvent('click', { bubbles: true, cancelable: true, clientX: r.left + 4, clientY: r.top + 4 }));
    }, ip, what);
    const open = () => page.evaluate(() => [...document.querySelectorAll('.popover-clone[data-popover="comment"] .popover-body')].map(b => b.textContent));
    const until = async (n, what) => {
      await page.waitForFunction(n => document.querySelectorAll('.popover-clone[data-popover="comment"]').length === n, { timeout: 10000 }, n)
        .catch(async () => fails.push(`${what}: ${(await open()).length} balloons are open, want ${n}`));
    };

    await press(A, '.cmt-count'); await until(1, 'the first row');
    const text = (await open())[0] || '';
    ok(text.includes('comment on ' + A), `the first row's balloon says ${text}`);
    // 1750000000 is 11:06:40 in New York and 00:06:40 of the next day in Tokyo.
    ok(text.includes('2025/06/15 11:06:40'), `the time is not in the zone that was picked: ${text}`);

    // B's is opened and closed again: A's is A's still.  A comment sent from
    // it counts on A's row and A's comments are read again.
    await press(B, '.cmt-count'); await until(2, 'the second row');
    await press(B, '.cmt-count'); await until(1, 'the second row again');
    await page.evaluate(() => {
      const body = document.querySelector('.popover-clone[data-popover="comment"] .popover-body');
      body.insertAdjacentHTML('beforeend', '<form class="detail-comment-form" data-rep-id="1"><textarea name="text">hello</textarea><button type="submit">post</button></form>');
      window.zzPosted = 0;
      const send = window.fetch;
      window.fetch = (url, o) => {
        if (!String(url).endsWith('/community-bans/comment')) return send(url, o);
        window.zzPosted++;
        return Promise.resolve(new Response('{}', { status: 200 }));
      };
      body.querySelector('form.detail-comment-form').requestSubmit();
    });
    await page.waitForFunction(() => window.zzPosted === 1 && !document.querySelector('.popover-clone form'), { timeout: 10000 })
      .catch(() => fails.push('the comment was not sent, or its balloon not read again'));
    const after = (await open())[0] || '';
    ok(after.includes('comment on ' + A) && !after.includes(B), `after a comment from the first row's balloon it says ${after}`);

    // The comments column beside it is a balloon of its own: the first one,
    // with what is being typed in it, stays.
    await press(A, 'td.feed-comments'); await until(2, "the first row's comments column");
    ok((await open()).some(b => b.includes('report on ' + A)), 'the comments column shows no reporter comment');
    await page.evaluate(() => localStorage.removeItem('unmask:tz'));
  } finally {
    await browser.close();
  }
  if (fails.length) {
    console.error('shared-ban-balloons: FAIL');
    for (const f of fails) console.error('  - ' + f);
    process.exit(1);
  }
  console.log('shared-ban-balloons: OK');
})().catch(e => { console.error('ERROR', e.message); process.exit(1); });
