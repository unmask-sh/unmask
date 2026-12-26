#!/usr/bin/env python3
# A visitor of a herd from a cloud (scenario 89) in a real browser: the proof of
# work, the CAPTCHA behind it, and in.  The scenario's curl half solves both for
# itself; this runs challenge.js on the one page whose proof of work is no pass.
# The box is ticked by a script, so its score is short of the pass mark and the
# arithmetic follows, as in captcha_math_flow.py.
import os
import re
import sys
import time

from playwright.sync_api import sync_playwright

BASE = os.environ.get("BASE_URL", "https://localhost:8443")
PATH = "/list"
IP = "198.51.100.246"  # on the network the scenario's herd comes from
UA = ("Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 "
      "(KHTML, like Gecko) Chrome/158.0.8989.89 Safari/537.36")
# An ordinary browser: a headless one is sent to the CAPTCHA without the proof
# of work (browser_flow.py).
STEALTH = (
    "Object.defineProperty(navigator,'webdriver',{get:()=>false});"
    "Object.defineProperty(navigator,'plugins',{get:()=>[1,2,3]});"
)


def fail(msg):
    print("FAIL: " + msg)
    sys.exit(1)


with sync_playwright() as p:
    browser = p.chromium.launch()
    ctx = browser.new_context(bypass_csp=True, ignore_https_errors=True, user_agent=UA,
                              extra_http_headers={"X-Forwarded-For": IP})
    ctx.add_init_script(STEALTH)
    page = ctx.new_page()

    resp = page.goto(BASE + PATH, wait_until="domcontentloaded")
    served = time.time()
    said = page.evaluate("() => window.UNMASK && [UNMASK.force_reason, UNMASK.challenge_mode].join(' ')")
    if not resp or resp.status != 403 or said != "cloud_herd pow_then_captcha":
        fail("expected the page of a herd (403), got %s %r" % (resp.status if resp else None, said))

    # The proof of work, and then the box: nothing is in the jar yet.
    try:
        page.wait_for_selector("#notRobot", state="visible", timeout=60000)
    except Exception:
        fail("the CAPTCHA did not follow the proof of work")
    if "_bv=" in page.evaluate("() => document.cookie"):
        fail("the proof of work left a pass before the CAPTCHA")
    time.sleep(max(0, 2.5 - (time.time() - served)))  # captcha.TokenMinAgeSeconds
    page.check("#notRobot")
    try:
        page.wait_for_function(
            "() => { var q=document.getElementById('mathQ');"
            " return q && q.offsetParent !== null && /\\d+\\s*\\+\\s*\\d+/.test(q.textContent); }",
            timeout=20000)
    except Exception:
        fail("the arithmetic did not appear")
    m = re.search(r"(\d+)\s*\+\s*(\d+)", page.text_content("#mathQ") or "")
    if not m:
        fail("could not parse the arithmetic")
    page.fill("#answerInput", str(int(m.group(1)) + int(m.group(2))))
    page.click("#submitBtn")
    try:
        page.wait_for_function("() => document.cookie.indexOf('_bv=') !== -1", timeout=15000)
    except Exception:
        fail("the CAPTCHA behind the proof of work gave no pass")
    after = ctx.request.get(BASE + PATH)
    if after.status != 200:
        fail("%s returned %d with the pass" % (PATH, after.status))

    print("PASS: a real browser got through the page of a herd (200)")
    browser.close()
