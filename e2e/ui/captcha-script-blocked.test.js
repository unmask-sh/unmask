// An outside CAPTCHA whose script does not arrive -- an extension or a filter
// blocks it, its address cannot be reached from where the visitor is, the line
// is slow -- ends like a widget that failed: the card says so and offers a
// reload, and the daemon is told, once.
//
// Nobody was told.  The page's watch began when the provider's script called
// back, which a script that never arrives does not do: the card kept its
// spinner for as long as the visitor cared to wait, and the statistics showed
// an outside CAPTCHA without a single failure.
//
//   - a script that fails to load: at once;
//   - one that has not called back in ten seconds, or is not the script (a
//     filter's page in its place): after those ten seconds.  Should it arrive
//     after all, the widget takes the message's place -- a slow line is no
//     reason to be sent round again;
//   - reCAPTCHA v3 shows nothing of its own, so its token is waited for in the
//     same way;
//   - what stops the challenge script itself (a browser without something it
//     needs) was not heard of either: the script is one async function, and
//     what it threw was a rejected promise that nobody listened to.  Now the
//     visitor reads the same text with a reload, and the daemon is told, once;
//     what other scripts on the page throw away is not reported as ours.
//
// No provider is contacted: the test answers for the provider's script and for
// the daemon's verify.  The pages are the site previews of provider-retry.
// A second of the page is a tenth of one here (setTimeout is sped up).
//
// Driven by run.sh. Env: UI_E2E_BASE, CHROME_BIN.
const puppeteer = require('puppeteer-core');

const BASE = process.env.UI_E2E_BASE || 'http://127.0.0.1:9815/unmask';
const CHROME = process.env.CHROME_BIN || '/usr/bin/chromium-browser';
const pageOf = (name) => BASE + '/test/site/' + name + '.ui-e2e.example/?_force=captcha';

const fails = [];
const ok = (c, m) => { if (!c) fails.push(m); };
const sleep = (ms) => new Promise(r => setTimeout(r, ms));
// A test that hangs is a failed test, not a stuck run.
setTimeout(() => { console.error('ERROR captcha-script-blocked: timed out'); process.exit(1); }, 120000).unref();

// The providers' scripts as far as the page uses them.  A widget that `errs`
// calls the page's error callback, again and again as a real one may.
const widget = (api, cb, errs) => `
  window.__w = { renders: 0 };
  window.${api} = {
    render: function (el, opts) {
      window.__w.renders++;
      if (${!!errs}) { var n = 0, iv = setInterval(function () { opts['error-callback']('300030'); if (++n > 4) clearInterval(iv); }, 60); return 'w'; }
      el.style.height = '65px'; el.textContent = '[widget]';
      return 'w';
    },
    reset: function () {}
  };
  window.${cb}();`;
// Its token comes when the test says so (window.__token).
const recaptcha = `
  window.__w = { renders: 0 };
  window.grecaptcha = {
    ready: function (f) { f(); },
    execute: function () { window.__w.renders++; return new Promise(function (give) { window.__token = give; }); }
  };
  window._unmaskRecaptchaCb();`;
const scripts = {
  turnstile: widget('turnstile', '_unmaskTurnstileCb'),
  hcaptcha: widget('hcaptcha', '_unmaskHcaptchaCb'),
  recaptcha,
};

(async () => {
  const browser = await puppeteer.launch({
    executablePath: CHROME, headless: 'new',
    args: ['--no-sandbox', '--disable-gpu'], defaultViewport: { width: 1280, height: 900 },
  });

  // open: a page of its own, whose provider's script is answered by `script`
  // (a function of the request).  Beacons are read here and go no further: the
  // address's budget for them is shared with every other spec.
  const open = async (url, script, before) => {
    const page = await browser.newPage();
    const seen = { page, errors: [], tokens: [], held: [] };
    await page.evaluateOnNewDocument(() => {
      Object.defineProperty(navigator, 'sendBeacon', { value: undefined });
      const st = window.setTimeout;
      window.setTimeout = function (f, ms) { return st.call(window, f, (ms || 0) / 10); };
    });
    if (before) await page.evaluateOnNewDocument(before);
    await page.setRequestInterception(true);
    page.on('request', (req) => {
      const u = req.url();
      if (/^https:\/\/(challenges\.cloudflare\.com|js\.hcaptcha\.com|www\.google\.com)\//.test(u)) return script(req, seen);
      if (req.method() === 'POST' && /\/debug$/.test(u)) {
        const b = JSON.parse(req.postData() || '{}');
        if (b.phase === 'error') seen.errors.push(b);
        return req.abort('failed');
      }
      // The verify is left without an answer: what the card shows until it
      // comes is what these checks look at.
      if (req.method() === 'POST' && /\/verify$/.test(u)) { seen.tokens.push(JSON.parse(req.postData() || '{}').provider_token); return undefined; }
      return req.continue();
    });
    await page.goto(url, { waitUntil: 'domcontentloaded' });
    seen.state = () => page.evaluate(() => {
      const shown = (id) => { const e = document.getElementById(id); return !!e && e.getClientRects().length > 0; };
      const ext = document.getElementById('extCaptcha');
      return {
        message: shown('ctExpired') ? document.getElementById('ctExpiredMsg').textContent : '',
        button: shown('ctExpiredReload') ? document.getElementById('ctExpiredReload').textContent : '',
        widget: shown('extCaptcha') && ext.textContent.indexOf('[widget]') >= 0,
        spinners: Array.prototype.filter.call(document.querySelectorAll('.spinner'), (s) => s.getClientRects().length > 0).length,
        renders: window.__w ? window.__w.renders : 0,
      };
    });
    // until: the state once `f` holds, or as it is after three seconds.
    seen.until = async (f) => {
      let s = await seen.state();
      for (let i = 0; i < 60 && !f(s); i++) { await sleep(50); s = await seen.state(); }
      return s;
    };
    // told: the reports, once the first is here and a second has had its time.
    // The message is on the page a moment before the report is on its way.
    seen.told = async () => {
      for (let i = 0; i < 60 && !seen.errors.length; i++) await sleep(50);
      await sleep(400);
      return seen.errors;
    };
    return seen;
  };
  const kinds = (p) => JSON.stringify(p.errors.map((b) => [b.kind, b.provider, b.error_msg]));
  const answer = (body) => (req) => req.respond({ status: 200, contentType: 'application/javascript', body });
  const offersReload = (s) => s.message.indexOf('(E-WIDGET)') > 0 && s.button.trim() !== '' && s.spinners === 0;

  for (const name of ['turnstile', 'hcaptcha', 'recaptcha']) {
    // --- blocked -----------------------------------------------------------
    let p = await open(pageOf(name), (req) => req.abort('blockedbyclient'));
    let s = await p.until((x) => x.message);
    ok(offersReload(s), name + ', blocked: the card says so and offers the reload, got ' + JSON.stringify(s));
    await p.told();
    await sleep(1100); // the ten seconds of the watch, which is off by now
    ok(p.errors.length === 1 && p.errors[0].kind === 'ext_script_err' && p.errors[0].provider === name && p.errors[0].error_msg === name + ': ext_script_err',
       name + ', blocked: the daemon is told once, got ' + kinds(p));
    await p.page.close();

    // --- slow: nothing yet after four seconds, the message after ten, and
    //     the widget in its place when the script arrives after all ---------
    p = await open(pageOf(name), (req, seen) => { seen.held.push(req); });
    await sleep(400);
    s = await p.state();
    ok(!s.message && s.spinners === 1 && p.errors.length === 0, name + ', slow: the card waits, got ' + JSON.stringify(s) + ' ' + kinds(p));
    s = await p.until((x) => x.message);
    ok(offersReload(s), name + ', slow: the card says so after ten seconds and offers the reload, got ' + JSON.stringify(s));
    ok(p.held.length === 1, name + ', slow: the script is still on its way, got ' + p.held.length);
    await p.told();
    ok(p.errors.length === 1 && p.errors[0].kind === 'ext_script_timeout' && p.errors[0].provider === name,
       name + ', slow: the daemon is told once, got ' + kinds(p));
    if (p.held.length) await answer(scripts[name])(p.held[0]);
    if (name === 'recaptcha') {
      s = await p.until((x) => x.renders === 1 && !x.message);
      ok(s.renders === 1 && !s.message && s.spinners === 1, name + ', slow: the script that came late is used, got ' + JSON.stringify(s));
    } else {
      s = await p.until((x) => x.widget && x.spinners === 0);
      ok(s.widget && !s.message && s.spinners === 0, name + ', slow: the widget takes the place of the message, got ' + JSON.stringify(s));
    }
    await p.page.close();

    // --- something else in the script's place ------------------------------
    p = await open(pageOf(name), answer('"not allowed here";'));
    s = await p.until((x) => x.message);
    ok(offersReload(s), name + ', another file in its place: the card says so, got ' + JSON.stringify(s));
    await p.told();
    ok(p.errors.length === 1 && p.errors[0].kind === 'ext_script_timeout', name + ', another file in its place: the daemon is told once, got ' + kinds(p));
    await p.page.close();
  }

  // The button loads the page again, and with the script there this time the
  // widget comes.
  let let_ = false;
  let p = await open(pageOf('turnstile'), (req) => (let_ ? answer(scripts.turnstile)(req) : req.abort('failed')));
  let s = await p.until((x) => x.message);
  let_ = true;
  if (s.button) {
    await Promise.all([p.page.waitForNavigation({ waitUntil: 'domcontentloaded' }), p.page.click('#ctExpiredReload')]);
    s = await p.until((x) => x.widget);
  }
  ok(s.widget && !s.message, 'the reload brings the widget, got ' + JSON.stringify(s));
  await p.page.close();

  // --- a widget there in time is left alone ---------------------------------
  p = await open(pageOf('turnstile'), answer(scripts.turnstile));
  await sleep(2500);
  s = await p.state();
  ok(s.widget && !s.message && p.errors.length === 0, 'a widget that is there: nothing is said, got ' + JSON.stringify(s) + ' ' + kinds(p));
  await p.page.close();

  // --- reCAPTCHA's token ------------------------------------------------------
  p = await open(pageOf('recaptcha'), answer(recaptcha));
  s = await p.until((x) => x.renders === 1);
  ok(!s.message && s.spinners === 1, 'recaptcha: the card waits for the token, got ' + JSON.stringify(s));
  s = await p.until((x) => x.message);
  await p.told();
  ok(offersReload(s) && p.errors.length === 1 && p.errors[0].kind === 'ext_exec_timeout',
     'recaptcha, no token: the card offers the reload and the daemon is told once, got ' + JSON.stringify(s) + ' ' + kinds(p));
  await p.page.evaluate(() => window.__token('tok-late'));
  s = await p.until((x) => !x.message);
  for (let i = 0; i < 40 && !p.tokens.length; i++) await sleep(50);
  ok(!s.message && p.tokens.join() === 'tok-late', 'recaptcha: a token that came late is used, got ' + JSON.stringify([s, p.tokens]));
  await p.page.close();

  // --- a widget that reports its failure again and again ----------------------
  p = await open(pageOf('turnstile'), answer(widget('turnstile', '_unmaskTurnstileCb', true)));
  s = await p.until((x) => x.message);
  await sleep(1500);
  ok(offersReload(s) && p.errors.length === 1 && p.errors[0].kind === 'ext_error_cb',
     'a widget that keeps failing: the daemon is told once, got ' + JSON.stringify(s) + ' ' + kinds(p));
  await p.page.close();

  // --- the challenge script stops ---------------------------------------------
  // A browser with neither workers nor Math.clz32: the proof of work throws.
  p = await open(BASE + '/test/force-pow', (req) => req.abort('failed'), () => {
    Object.defineProperty(window, 'Worker', { value: undefined });
    Object.defineProperty(Math, 'clz32', { value: undefined });
  });
  s = await p.until((x) => x.message);
  ok(s.message.indexOf('(E-JS)') > 0 && s.button.trim() !== '' && s.spinners === 0,
     'a script that stopped: the page says so and offers the reload, got ' + JSON.stringify(s));
  await p.told();
  ok(p.errors.length === 1 && p.errors[0].kind === 'js_stopped' && /clz32/.test(p.errors[0].error_msg || '') && p.errors[0].error_lineno > 1,
     'a script that stopped: the daemon is told once, what and where, got ' + kinds(p));
  await p.page.close();

  // --- what other scripts throw away -------------------------------------------
  p = await open(BASE + '/test/force-captcha', (req) => req.abort('failed'));
  await p.page.evaluate(() => { Promise.reject(new Error('somebody else\'s')); });
  await sleep(800);
  s = await p.state();
  ok(!s.message && p.errors.length === 0, 'another script\'s rejected promise is no failure of this page, got ' + JSON.stringify(s) + ' ' + kinds(p));
  await p.page.close();

  await browser.close();
  if (fails.length) {
    console.error('FAIL captcha-script-blocked:\n  ' + fails.join('\n  '));
    process.exit(1);
  }
  console.log('ok captcha-script-blocked');
})().catch(e => { console.error('ERROR captcha-script-blocked: ' + (e.stack || e)); process.exit(1); });
