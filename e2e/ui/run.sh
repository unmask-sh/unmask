#!/bin/bash
# Browser-level UI checks against a throwaway admin instance.
#
# Boots the admin binary with a fresh SQLite in a temp dir, seeds the
# access-log counters the composition card reads, creates a login, then runs
# every *.test.js in this directory under node + puppeteer-core against it.
# Nothing here touches an existing install: own config, own DB, own port.
#
# usage:
#   ./run.sh                       # builds the binary from ../../admin
#   UNMASK_BIN=/path/to/unmask ./run.sh
#   CHROME_BIN=/usr/bin/google-chrome ./run.sh
#   UI_E2E_FONTS=ci ./run.sh       # draw with the CI runner's fonts (see below)
#
# Requirements: go (unless UNMASK_BIN is set), node + node_modules (npm ci),
# python3 whose sqlite3 module loads SQLite 3.38 or newer (seeding; see the
# check below), and a Chromium/Chrome binary.
#
# UI_E2E_FONTS=ci: the browser draws the pages with whatever fonts the machine
# resolves the stylesheets' stacks to, and a developer's machine and the CI
# runner do not resolve them alike.  A check that measures a box or compares
# pictures can pass under one set and fail under the other: wider letters, a
# shorter line box, a rounded corner that rasterises a shade off.  This mode
# gives the browser the runner's answers -- sans-serif to Liberation Sans,
# system-ui to DejaVu Sans, monospace to DejaVu Sans Mono, slight hinting, an
# English locale -- so such a check can be tried here before it is pushed.
# It needs those three families installed (fonts-liberation, fonts-dejavu).

set -eu
DIR="$(cd "$(dirname "$0")" && pwd)"
REPO="$(cd "$DIR/../.." && pwd)"

# ---- toolchain discovery -------------------------------------------------
CHROME_BIN="${CHROME_BIN:-}"
if [ -z "$CHROME_BIN" ]; then
    for c in chromium-browser chromium google-chrome google-chrome-stable; do
        if command -v "$c" >/dev/null 2>&1; then CHROME_BIN="$(command -v "$c")"; break; fi
    done
fi
[ -n "$CHROME_BIN" ] || { echo "FAIL: no Chromium/Chrome found (set CHROME_BIN)"; exit 99; }
[ -d "$DIR/node_modules/puppeteer-core" ] || { echo "FAIL: run 'npm ci' in e2e/ui first"; exit 99; }

# The seeding below goes through python3's sqlite3 module, hence through the
# libsqlite3 the interpreter loads.  Since migration 0037 the schema carries
# the ->> operator (partial indexes on payload_json), which SQLite older than
# 3.38 cannot parse: every seed would fail with "malformed database schema",
# the first one only after the binary was built and the daemon had migrated.
# Checked up front, with the way out.
python3 - <<'PY' || exit 99
import sqlite3, sys
if sqlite3.sqlite_version_info < (3, 38, 0):
    sys.stderr.write(
        "FAIL: python3's sqlite3 module loads SQLite %s; the seeding needs 3.38 or newer\n"
        "      (the schema uses the ->> operator since migration 0037).  Point\n"
        "      LD_LIBRARY_PATH at a newer libsqlite3.so.0 -- one built from sqlite.org's\n"
        "      amalgamation does -- and run again.\n" % sqlite3.sqlite_version)
    sys.exit(1)
PY

WORK="$(mktemp -d)"
SERVE_PID=""
cleanup() {
    [ -n "$SERVE_PID" ] && kill "$SERVE_PID" 2>/dev/null || true
    rm -rf "$WORK"
}
trap cleanup EXIT

# ---- binary --------------------------------------------------------------
BIN="${UNMASK_BIN:-}"
if [ -z "$BIN" ]; then
    echo "== building admin binary"
    (cd "$REPO/admin" && CGO_ENABLED=0 go build -o "$WORK/unmask" ./cmd/unmask)
    BIN="$WORK/unmask"
fi

# ---- fonts ---------------------------------------------------------------
# Only the browser gets these (through node, below): the daemon and the
# seeding do not draw anything.
NODE_ENV=()
case "${UI_E2E_FONTS:-}" in
"") ;;
ci)
    command -v fc-match >/dev/null 2>&1 || { echo "FAIL: UI_E2E_FONTS=ci needs fontconfig (fc-match)"; exit 99; }
    mkdir -p "$WORK/fontconfig-cache"
    cat > "$WORK/fonts.conf" <<EOF
<?xml version="1.0"?>
<!DOCTYPE fontconfig SYSTEM "urn:fontconfig:fonts.dtd">
<fontconfig>
  <dir>/usr/share/fonts</dir>
  <dir>/usr/local/share/fonts</dir>
  <cachedir>$WORK/fontconfig-cache</cachedir>
  <!-- Chrome asks for Arial where a stack ends in sans-serif; the runner has
       the metric-compatible Liberation family in its place. -->
  <alias binding="same"><family>Arial</family><accept><family>Liberation Sans</family></accept></alias>
  <alias binding="same"><family>Helvetica</family><accept><family>Liberation Sans</family></accept></alias>
  <alias binding="same"><family>Times New Roman</family><accept><family>Liberation Serif</family></accept></alias>
  <alias binding="same"><family>Courier New</family><accept><family>Liberation Mono</family></accept></alias>
  <!-- Strong, so the machine's locale cannot outrank them with a font that
       covers its language. -->
  <alias binding="strong"><family>sans-serif</family><prefer><family>DejaVu Sans</family></prefer></alias>
  <alias binding="strong"><family>sans</family><prefer><family>DejaVu Sans</family></prefer></alias>
  <alias binding="strong"><family>monospace</family><prefer><family>DejaVu Sans Mono</family></prefer></alias>
  <alias binding="strong"><family>serif</family><prefer><family>DejaVu Serif</family></prefer></alias>
  <!-- A family that is not installed falls back, weakly, to sans-serif: the
       browser sees the name does not match and goes on down the stack. -->
  <match target="pattern">
    <test qual="all" name="family" compare="not_eq"><string>sans-serif</string></test>
    <test qual="all" name="family" compare="not_eq"><string>serif</string></test>
    <test qual="all" name="family" compare="not_eq"><string>monospace</string></test>
    <edit name="family" mode="append_last"><string>sans-serif</string></edit>
  </match>
  <!-- Slight hinting keeps glyph advances fractional, as on the runner; full
       hinting rounds each to a whole pixel and every width comes out wider. -->
  <match target="font">
    <edit name="antialias" mode="assign"><bool>true</bool></edit>
    <edit name="hinting" mode="assign"><bool>true</bool></edit>
    <edit name="hintstyle" mode="assign"><const>hintslight</const></edit>
    <edit name="rgba" mode="assign"><const>none</const></edit>
  </match>
</fontconfig>
EOF
    NODE_ENV=(FONTCONFIG_FILE="$WORK/fonts.conf" LC_ALL=C.UTF-8 LANG=C.UTF-8)
    for want in "sans-serif=DejaVu Sans" "Arial=Liberation Sans" "monospace=DejaVu Sans Mono"; do
        got="$(env "${NODE_ENV[@]}" fc-match -f '%{family}' "${want%%=*}" 2>/dev/null || true)"
        [ "$got" = "${want#*=}" ] || { echo "FAIL: UI_E2E_FONTS=ci: ${want%%=*} resolves to '${got}', not '${want#*=}' -- is that family installed?"; exit 99; }
    done
    echo "== fonts: the CI runner's (Liberation Sans / DejaVu Sans / DejaVu Sans Mono)"
    ;;
*)  echo "FAIL: UI_E2E_FONTS='${UI_E2E_FONTS}' is not known (the only set is 'ci')"; exit 99 ;;
esac

# ---- throwaway instance --------------------------------------------------
PORT="$(python3 -c 'import socket; s=socket.socket(); s.bind(("127.0.0.1",0)); print(s.getsockname()[1]); s.close()')"
PASS="ui-e2e-$(head -c 9 /dev/urandom | base64 | tr -dc 'a-zA-Z0-9' | head -c 12)Aa1"
mkdir -p "$WORK/data" "$WORK/nginx-out" "$WORK/out"
cat > "$WORK/config.yml" <<EOF
db:
  driver: sqlite
  sqlite_path: $WORK/data/unmask.sqlite
secret:
  bv_secret: "ui-e2e-throwaway-secret-1"
  captcha_secret_base: "ui-e2e-throwaway-secret-2"
  admin_secret: "ui-e2e-throwaway-secret-3"
server:
  bind: 127.0.0.1
  port: $PORT
  base_path: /unmask
# Defined mode with exactly one declared site: the shape where a badge gated on
# the site picker's length can never appear, which is what site-badge.test.js
# covers.
sites:
  mode: defined
  defined:
    - ui-e2e.example
nginx_log:
  socket_path: $WORK/log.sock
nginx:
  output_dir: $WORK/nginx-out
  # The flow an nginx older than 1.17.6 gets, whatever nginx this machine has:
  # the one in which a challenge comes before a rate limit's deny, and the
  # rate-limit tab says so (rate-limit-zones.test.js).
  rate_compose_mode: never
  # The host's nginx.conf is not this instance's.  Left at the default, a
  # machine that runs unmask for real hands the daemon its own: the daemon
  # reads which module that nginx loads, and takes every line a spec feeds
  # the log socket for an nginx still on an older module -- "restart nginx"
  # where reload-notice.test.js waits for "reload", and a notice that no line
  # clears.  A path of this run's own, which nothing writes, is what the CI
  # runner has: no nginx to read.
  conf_path: $WORK/nginx.conf
  # The other two feeds the daemon pulls on its own, pointed away from
  # production like the hub URLs below: left unset, every CI run fetched the
  # bypass-IP document and the browser baselines from unmask.sh.
  sync_hub_url: "http://127.0.0.1:9/bypass-iprange-all.json"
  browser_majors_hub_url: "http://127.0.0.1:9/browser-majors.json"
# Every hub URL points at a dead local port, the same as the docker suite's
# config.yml.  Anything this file leaves out takes the shipped default, and
# subscribe is ON by default -- so without this the throwaway daemon registers
# with the production hub at unmask.sh on every run, and the hub's registry
# fills with nodes that existed for the length of a CI job.
community_bans:
  register_url: "http://127.0.0.1:9/register"
  submit_url: "http://127.0.0.1:9/submit"
  feed_url: "http://127.0.0.1:9/list.json"
  aggregate_url: "http://127.0.0.1:9/aggregate"
# The challenge page's own entry points (/unmask/test/force-pow, force-captcha).
# Off unless asked for; captcha-checkbox-restore.test.js drives the CAPTCHA one,
# challenge-linebreak.test.js both.
challenge:
  default:
    public_test_pages: true
  # Three sites whose CAPTCHA is an outside provider's widget, one each, for
  # provider-retry.test.js, which opens their previews (/test/site/<site>/).
  # The spec answers the provider's script and the daemon's verify itself, so
  # these keys are sent nowhere.  The sites are not declared under sites:
  # above -- that list stays at one for site-badge.test.js.
  sites:
    turnstile.ui-e2e.example:
      captcha:
        provider: turnstile
        turnstile_site_key: "ui-e2e-turnstile-site-key"
        turnstile_secret_key: "ui-e2e-turnstile-secret-key"
    hcaptcha.ui-e2e.example:
      captcha:
        provider: hcaptcha
        hcaptcha_site_key: "ui-e2e-hcaptcha-site-key"
        hcaptcha_secret_key: "ui-e2e-hcaptcha-secret-key"
    recaptcha.ui-e2e.example:
      captcha:
        provider: recaptcha
        recaptcha_site_key: "ui-e2e-recaptcha-site-key"
        recaptcha_secret_key: "ui-e2e-recaptcha-secret-key"
# The daemon refuses its own connections to loopback since 0.1.54 (webhooks,
# feeds, AI endpoints), and the tests stand their dead hooks on 127.0.0.1:
# notify-test-error.test.js posts the webhook test at a port on this host.
outbound:
  allow_loopback: true
# No GeoIP database for a daemon that lives for one test run.  Left at the
# default, it found none on the managed path at every start and went to fetch
# one -- a download from the mirror per run, here and in CI, written (or, for
# want of /var/lib/unmask, not written) to a path no test reads.
ipgeo:
  auto_fetch: false
  auto_update: false
  auto_update_asn: false
EOF

"$BIN" migrate -config "$WORK/config.yml" >/dev/null
"$BIN" user create ui-e2e -role superadmin -password "$PASS" -config "$WORK/config.yml" >/dev/null

# nginx's configuration on disk, with the render id its log format carries
# (rv=): what the reload notice compares the access log against.
# reload-notice.test.js feeds the log socket a line from before that
# configuration and expects the notice on every page.
"$BIN" render-nginx -config "$WORK/config.yml" >/dev/null 2>"$WORK/render.log" \
    || { echo "FAIL: render-nginx"; cat "$WORK/render.log"; exit 99; }

# Counters behind the composition card: every segment non-zero so all five
# chips render, plus rebind/passthrough/part_refused so the breakdown popover
# has its conditional rows.
python3 - "$WORK/data/unmask.sqlite" <<'PY'
import sqlite3, sys, time
c = sqlite3.connect(sys.argv[1])
c.execute("""CREATE TABLE IF NOT EXISTS unmask_cookie_minute (
    bucket_min INTEGER NOT NULL, site TEXT NOT NULL, kind TEXT NOT NULL, cnt INTEGER NOT NULL)""")
m = int(time.time()) // 60 - 5
for kind, n in [("total", 100000), ("bypass_pass", 20000), ("crawler_pass", 8000),
                ("challenge_served", 25000), ("pow", 30000), ("captcha", 2000),
                ("rebind", 1500), ("passthrough", 300), ("part_refused", 400)]:
    c.execute("INSERT INTO unmask_cookie_minute (bucket_min, site, kind, cnt) VALUES (?,?,?,?)",
              (m, "", kind, n))

# One hunt session for the collapse check: the rate-limit zone and the
# LB-misconfiguration warning are recorded on the SERVE (where they are
# detected), and two more phases follow -- so the row the collapse picks as the
# representative is the last one, which carries neither.  The abandon row
# carries the returned badge and a reload count for the same reason.
c.execute("""CREATE TABLE IF NOT EXISTS unmask_event (
    id INTEGER PRIMARY KEY AUTOINCREMENT, site TEXT NOT NULL DEFAULT '',
    host TEXT NOT NULL DEFAULT '', scheme TEXT NOT NULL DEFAULT '',
    port INTEGER NOT NULL DEFAULT 0, ip_address BLOB NOT NULL,
    user_agent TEXT, ja4 TEXT, ja4_verdict TEXT, ja4_verdict_id INTEGER,
    phase TEXT NOT NULL, flags INTEGER NOT NULL DEFAULT 0,
    reload_count INTEGER NOT NULL DEFAULT 0, cookie_bv TEXT, cookie_br TEXT,
    payload_json TEXT, date_created DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP)""")
# (the rate-limit zone and the LB warning are surfaced on phase=check only --
#  rows the forward-auth check wrote, which a database from before 0.1.62 still
#  holds -- so the session starts there: check -> serve -> load -> abandon.)
# Distinct timestamps: the collapse orders the chain by time, and rows sharing
# one second leave the representative pick ambiguous.
for phase, payload, reloads, ago in [
        ("check", '{"bt":"uiCollapse","action":"block","rl_zone":"perip",'
                  '"lb_warning":"X-Client-JA4 from an untrusted peer"}', 0, 40),
        ("serve", '{"bt":"uiCollapse","force_reason":"rate_limit"}', 0, 39),
        ("load", '{"bt":"uiCollapse"}', 0, 35),
        ("abandon", '{"bt":"uiCollapse","abandon_phase":"pow"}', 2, 20),
        # They left this attempt and got in on the next one: a pass from the
        # same address 10s later.  It has to be a pass -- another challenge
        # being served is what a looping bot produces, and counting that was
        # the bug.  Outside the beacon token, since it is a separate session.
        ("bv_pow_only", '{"bt":"uiCollapseRetry"}', 0, 10)]:
    c.execute("""INSERT INTO unmask_event
        (site,host,scheme,port,ip_address,user_agent,ja4,ja4_verdict,ja4_verdict_id,
         phase,flags,reload_count,cookie_bv,cookie_br,payload_json,date_created)
        VALUES ('','','',0,x'7f000001','UI-E2E','','',0,?,0,?,'','',?,
                datetime('now', '-' || ? || ' seconds'))""",
        (phase, reloads, payload, ago))
# A record for a Host nobody declared: in defined mode the site picker lists
# only declared sites, so a badge gated on the picker's length never appears --
# exactly the install where the operator most needs to know which Host a row
# came from.
c.execute("""INSERT INTO unmask_event
    (site,host,scheme,port,ip_address,user_agent,ja4,ja4_verdict,ja4_verdict_id,
     phase,flags,reload_count,cookie_bv,cookie_br,payload_json,date_created)
    VALUES ('203.0.113.77','','https',443,x'7f000002','UI-E2E-ghost','','',0,
            'serve',0,0,'','','{"bt":"uiGhost","orig_path":"/vpnsvc/connect.cgi"}',
            datetime('now','-15 seconds'))""")
# A session whose beacons arrived out of order.  pow_pass and captcha are
# emitted by the same JS tick, sent as separate requests microseconds apart and
# stamped on arrival, so which lands first is a race -- observed in production
# as captcha .574 / pow_pass .576.  Seeded with those timestamps inverted so the
# chain has to put them back in the order the visitor walked.
# Sub-second precision matters: the inversion is 2 MILLISECONDS, and the hunt
# rows carry ts_ms.  sqlite's datetime() truncates to the second, so the stamps
# are written with explicit millis the way the server records them.
import datetime as _dt
import json
_base = _dt.datetime.utcnow() - _dt.timedelta(seconds=30)
def _at(offset_ms):
    return (_base + _dt.timedelta(milliseconds=offset_ms)).strftime("%Y-%m-%d %H:%M:%S.") + \
           "%03d" % ((_base + _dt.timedelta(milliseconds=offset_ms)).microsecond // 1000)
# The pair that matters carries the SAME elapsed_ms: pow_pass and the CAPTCHA
# it hands off to leave in one JS tick, so the browser's own millisecond clock
# cannot separate them either.  Only seq can -- and the arrival times are
# inverted, exactly as observed in production.
#
# (phase, seq, elapsed_ms, arrival offset ms)
for phase, seq, el, off in [
        ("serve",               None, None, 0),
        ("load",                0,    500,  507),
        ("captcha",             2,    725,  725),   # arrived FIRST
        ("pow_pass",            1,    725,  727),   # sent first, arrived second
        ("bv_pow_then_captcha", 3,    900,  900)]:
    pl = {"bt": "uiRace"}
    if phase == "serve":
        pl["force_reason"] = "ua_target"
        pl["ch_mode"] = "pow_then_captcha"
    if seq is not None:
        pl["seq"] = seq
        pl["elapsed_ms"] = el
    # separators matter: the server's payload readers are hand-rolled and
    # match what JSON.stringify emits, which has no space after the colon.
    if phase == "pow_pass":
        pl["next"] = "captcha"
    if phase == "captcha":
        # The chain's own second leg -- not an escalation.
        pl["cap_reason"] = "pow_then_captcha"
    c.execute("""INSERT INTO unmask_event
        (site,host,scheme,port,ip_address,user_agent,ja4,ja4_verdict,ja4_verdict_id,
         phase,flags,reload_count,cookie_bv,cookie_br,payload_json,date_created)
        VALUES ('','','https',443,x'7f000004','UI-E2E-race','t13d_race','',0,?,0,0,'','',?,?)""",
        (phase, json.dumps(pl, separators=(',', ':')), _at(off)))

# A second session where the phase order alone cannot be the answer: a CAPTCHA
# shown, failed, and shown again.  Every beacon here arrives in the order it
# was sent -- nothing is racing -- but the two captcha rows carry the same
# phase and therefore the same weight, so ordering by weight puts them
# side by side and buries the verify_ng that happened between them.  The page
# is the only party that can say which captcha came after the failure, and it
# says so with seq.
for phase, seq, el, off in [
        ("serve",           None, None, 0),
        ("load",            0,    500,  505),
        ("captcha",         1,    1000, 1005),
        ("verify_ng",       2,    3000, 3005),
        ("captcha",         3,    3200, 3205),   # a second attempt, after the failure
        ("bv_captcha_only", 4,    5000, 5005)]:
    pl = {"bt": "uiRetry"}
    if phase == "serve":
        pl["force_reason"] = "rate_limit"
        pl["ch_mode"] = "captcha_only"
    if seq is not None:
        pl["seq"] = seq
        pl["elapsed_ms"] = el
    c.execute("""INSERT INTO unmask_event
        (site,host,scheme,port,ip_address,user_agent,ja4,ja4_verdict,ja4_verdict_id,
         phase,flags,reload_count,cookie_bv,cookie_br,payload_json,date_created)
        VALUES ('','','https',443,x'7f000005','UI-E2E-retry','t13d_retry','',0,?,0,0,'','',?,?)""",
        (phase, json.dumps(pl, separators=(',', ':')), _at(off)))
c.commit()

# A ban whose reason is a whole request line.  The honeypot writes the path
# that tripped it, and a shell-injection probe's path is hundreds of
# percent-encoded characters -- in an auto-layout table that one row decides
# how wide the reason column is for every other row.
c.execute("""INSERT OR REPLACE INTO unmask_ban
    (ip, ja4, source, reason, banned_at, expires_at, banned_by, action, scope)
    VALUES ('203.0.113.77','t13d_uiban','honeypot',?,strftime('%s','now'),0,'','','ip_ja4')""",
    ("hit example.test/cgi-bin/test?cmd=%3B+echo+GSCAN_BEGIN%3B+echo+%22%3D%3D%3Did%3D%3D%3D%22%3B"
     "id%3Becho+%22%3D%3D%3Dhost%3D%3D%3D%22%3Bhostname%3Becho+%22%3D%3D%3Dpwd%3D%3D%3D"
     "%22%3Bpwd%3Becho+%22%3D%3D%3Dwhoami%3D%3D%3D%22%3Bwhoami",))
# ...and a short one, which must NOT get a popover: an affordance on a value
# that is fully visible teaches the operator to click things that do nothing.
c.execute("""INSERT OR REPLACE INTO unmask_ban
    (ip, ja4, source, reason, banned_at, expires_at, banned_by, action, scope)
    VALUES ('203.0.113.78','t13d_uiban2','manual','scraper',strftime('%s','now'),0,'ui-e2e','','ip_ja4')""")
c.commit()

# A pow_only serve whose client tripped the bot-flag threshold after a retry
# and got walked into a CAPTCHA the server never offered.  This IS a departure
# from what was served, and the only case the session lead should announce.
for phase, seq, el, off, extra in [
        ("serve",     None, None, 0,    {"force_reason": "none", "ch_mode": "pow_only"}),
        ("load",      0,    500,  505,  {}),
        ("captcha",   1,    900,  905,  {"cap_reason": "flags_retry"}),
        ("verify_ng", 2,    4000, 4005, {})]:
    pl = {"bt": "uiEsc"}
    pl.update(extra)
    if seq is not None:
        pl["seq"] = seq
        pl["elapsed_ms"] = el
    c.execute("""INSERT INTO unmask_event
        (site,host,scheme,port,ip_address,user_agent,ja4,ja4_verdict,ja4_verdict_id,
         phase,flags,reload_count,cookie_bv,cookie_br,payload_json,date_created)
        VALUES ('','','https',443,x'7f000006','UI-E2E-esc','t13d_esc','',0,?,3,2,'','',?,?)""",
        (phase, json.dumps(pl, separators=(',', ':')), _at(off)))
c.commit()

# A CAPTCHA pass whose orig_path is a scanner probe hundreds of characters
# long -- the stats page's "recent passes" table shows the path, and one such
# row used to stretch the column to the path's full length.
c.execute("""INSERT INTO unmask_event
    (site,host,scheme,port,ip_address,user_agent,ja4,ja4_verdict,ja4_verdict_id,
     phase,flags,reload_count,cookie_bv,cookie_br,payload_json,date_created)
    VALUES ('uiStatsSite','uistats.example','https',443,x'7f000007','UI-E2E-longpath','t13d_lp','',0,
            'bv_captcha_only',0,0,'','',?, datetime('now','-5 minutes'))""",
    (json.dumps({"bt":"uiLongPath","force_reason":"asn",
                 "orig_path":"/en/calendar/22" + "78"*40 + "326/" + "78"*33}, separators=(',',':')),))
c.commit()

# PoW cookie-reuse ranking rows, with UA lengths spanning the interesting
# range: hugely clipped, barely clipped, and short.  The popover must appear on
# every row whose UA the column cannot show whole.
c.execute("""CREATE TABLE IF NOT EXISTS unmask_cookie_ip_minute (
    bucket_min INTEGER NOT NULL, site VARCHAR(64) NOT NULL, ip BLOB NOT NULL,
    kind VARCHAR(16) NOT NULL DEFAULT 'captcha', ja4 VARCHAR(40) NOT NULL DEFAULT '',
    ua VARCHAR(255) NOT NULL DEFAULT '', cnt INTEGER NOT NULL DEFAULT 0,
    last_seen DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
    PRIMARY KEY (bucket_min, site, ip, kind))""")
import time as _time
_bm = int(_time.time()) // 60 - 2
_long = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/151.0.0.0 Safari/537.36 Edg/151.0.0.0"
_uas = [(bytes([10,1,1,n]), _long + " row%02d" % n, 1000 - n*10) for n in range(1, 14)]
_uas.append((bytes([10,1,1,14]), "Go-http-client/1.1", 500))
# Two rows that do NOT summarise (no browser/platform token, no bot word), so
# the cell holds the raw string: the huge one clips at any viewport (the
# popover-reach and marker tests need a genuinely clipped cell), the medium one
# fits a 2400px window and clips at 900 (the reflow-race test squeezes it).
# The summarised rows above never clip -- their marker rides data-full-value.
# cnt puts them in the visible top-10 of the ranking -- rows 11+ hide behind
# "show more" (display:none), and a hidden cell measures as unclipped.
_uas.append((bytes([10,1,1,15]), "UI-E2E rawua " + "padding "*36, 995))
_uas.append((bytes([10,1,1,16]), "UI-E2E rawua " + "padding "*12, 985))
for ipb, ua, cnt in _uas:
    c.execute("""INSERT OR REPLACE INTO unmask_cookie_ip_minute
        (bucket_min, site, ip, kind, ja4, ua, cnt, last_seen)
        VALUES (?, 'default', ?, 'pow', 't13d_reuse', ?, ?, datetime('now'))""",
        (_bm, ipb, ua, cnt))
c.commit()

# A row on the DECLARED site (ui-e2e.example).  Not a ghost, and the install
# has exactly one site -- the case the badge used to hide entirely.  The badge
# now shows whenever a row carries a site, so this row must have one too.
c.execute("""INSERT INTO unmask_event
    (site,host,scheme,port,ip_address,user_agent,ja4,ja4_verdict,ja4_verdict_id,
     phase,flags,reload_count,cookie_bv,cookie_br,payload_json,date_created)
    VALUES ('ui-e2e.example','ui-e2e.example','https',443,x'7f000008','UI-E2E-declared','','',0,
            'serve',0,0,'','','{"force_reason":"none"}', datetime('now','-3 minutes'))""")
c.commit()

# A row whose UA is far too long for the column: the cellpop popover only
# exists for values the cell cannot show, so without a clipped cell there is
# nothing to test.  Long enough that it is truncated at any plausible width.
c.execute("""INSERT INTO unmask_event
    (site,host,scheme,port,ip_address,user_agent,ja4,ja4_verdict,ja4_verdict_id,
     phase,flags,reload_count,cookie_bv,cookie_br,payload_json,date_created)
    VALUES ('','','https',443,x'7f000003',
            'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/151.0.0.0 Safari/537.36 UI-E2E-longua-padding-so-the-cell-must-truncate-no-matter-how-wide-the-viewport-is',
            't13d1516h2_8daaf6152771_02713d6af862','ok',0,
            'serve',0,0,'','','{"bt":"uiCellpop"}',
            datetime('now','-10 seconds'))""")
c.commit()
# advisor seed: one public address hammering the challenge and raking scanner
# paths, so /admin/advisor/ has a candidate row (the engine skips loopback and
# private addresses, which every other seed uses).  Serves with no JS-side
# phase = challenge_hammering; three scanner paths = scanner_paths; and enough
# of them to pass the contained cost floor (thousands a window -- a contained
# client short of it stays at score 3, hidden by default) -> score 6.
# Declared site, no host -> no ghost badge, so the lone-popover predicate
# (badge in the date cell) does not pick these rows up.  The payload carries
# the requested path as orig_path, the way the module writes it; one path is
# long enough to clip in the sample-paths column (the popover is for clipped
# values only) and the newest three rows cover indexes 2, 1, 0.
LONG = "/wp-content/plugins/wp-file-manager/lib/php/connector.minimal.php?cmd=upload&target=l1_Lw&ui-e2e-long-path-to-clip=1"
for n in range(3000):
    path = ["/.env", LONG, "/.git/config", "/wp-config.php.bak"][n % 4]
    c.execute("""INSERT INTO unmask_event
        (site,host,scheme,port,ip_address,user_agent,ja4,ja4_verdict,ja4_verdict_id,
         phase,flags,reload_count,cookie_bv,cookie_br,payload_json,date_created)
        VALUES ('ui-e2e.example','','https',443,x'cb00711a','UI-E2E-hammer/1.0 (+scanner)','t13d_hammer','',0,
                'serve',0,0,'','',?, datetime('now', '-' || ? || ' seconds'))""",
        (json.dumps({"bt": "uiAdvisor", "ch_mode": "pow_then_captcha", "force_reason": "header", "orig_path": path, "rl": 0}, separators=(',', ':')), 60 + n))
# ranking-expand seed: twelve distinct public addresses, one serve each, two
# hours ago, so the hunt IP ranking has more than the ten rows a card shows
# before "show all" (hunt-rank-expand.test.js).  One request each keeps them
# below the advisor seed's hammer, so the ranking's first row -- the BAN
# button advisor.test.js clicks -- does not move.
for n in range(12):
    c.execute("""INSERT INTO unmask_event
        (site,host,scheme,port,ip_address,user_agent,ja4,ja4_verdict,ja4_verdict_id,
         phase,flags,reload_count,cookie_bv,cookie_br,payload_json,date_created)
        VALUES ('ui-e2e.example','','https',443,?,'UI-E2E-rank/1.0','t13d_rank','',0,
                'serve',0,0,'','','{"bt":"uiRank","ch_mode":"pow_then_captcha"}', datetime('now', '-2 hours', '-' || ? || ' seconds'))""",
        (bytes([203, 0, 113, 101 + n]), n))
c.commit()

# The old-browser mark (ua-old.test.js): a Chrome release from 2021, an
# Internet Explorer, and a Chrome numbered past any baseline the binary will
# ever ship with -- so the three read the same whatever today's release is.
for bt, ua in [
        ("uiOldChrome", "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/91.0.4472.124 Safari/537.36"),
        ("uiOldIE", "Mozilla/5.0 (Windows NT 10.0; WOW64; Trident/7.0; rv:11.0) like Gecko"),
        ("uiNewChrome", "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/999.0.0.0 Safari/537.36")]:
    c.execute("""INSERT INTO unmask_event
        (site,host,scheme,port,ip_address,user_agent,ja4,ja4_verdict,ja4_verdict_id,
         phase,flags,reload_count,cookie_bv,cookie_br,payload_json,date_created)
        VALUES ('','','https',443,x'7f000001',?,'t13d_uaold','',0,
                'serve',0,0,'','',?, datetime('now','-50 seconds'))""",
        (ua, json.dumps({"bt": bt}, separators=(',', ':'))))
c.commit()

# The same pair on the stats page (ua-old.test.js): the CAPTCHA cookie-reuse
# ranking, which nothing else seeds -- the PoW ranking's visible top ten is
# what the popover tests lean on, and stays as it is.
for ipb, ua, cnt in [
        (bytes([10, 1, 2, 1]), "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/91.0.4472.124 Safari/537.36", 300),
        (bytes([10, 1, 2, 2]), "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/999.0.0.0 Safari/537.36", 200)]:
    c.execute("""INSERT OR REPLACE INTO unmask_cookie_ip_minute
        (bucket_min, site, ip, kind, ja4, ua, cnt, last_seen)
        VALUES (?, 'default', ?, 'captcha', 't13d_uaold', ?, ?, datetime('now'))""",
        (_bm, ipb, ua, cnt))
c.commit()

# Four sessions for the referer lookup (referer-on-click.test.js).  Where a
# visitor came from is recorded on the serve and on nothing after it, so a view
# filtered to the passes shows these sessions as one bare row each -- the shape
# in which the referer used to read "-" for everybody.
#   served  the serve recorded a referer, with an "&" in it: the writer stores
#           that as \u0026, and it has to come back as the character
#   direct  the serve is there and recorded none ("-" is then the truth)
#   nohead  a pass whose serve is not in this database -- what a fleet behind
#           a load balancer records when the serve landed on another node
#   rebind  a silent rebind: a session of one row, which records the referer
#           itself because there is no serve to carry it
# The tokens are in the beacon token's own alphabet (lowercase base36 and
# dots); the lookup endpoint refuses anything else, which is why the camelCase
# tokens above never reach it.  Ten minutes back and on their own addresses, so
# no other test's row selection moves.
_ref_base = _dt.datetime.utcnow() - _dt.timedelta(minutes=10)
def _ref_at(offset_ms):
    t = _ref_base + _dt.timedelta(milliseconds=offset_ms)
    return t.strftime("%Y-%m-%d %H:%M:%S.") + "%03d" % (t.microsecond // 1000)
for ipb, bt, chain in [
        (bytes([127, 0, 0, 21]), "uiref.served.0001aaaa", [
            ("serve",       0,    {"force_reason": "none", "ch_mode": "pow_only",
                                   "referer": "https://www.example.com/search?q=unmask&hl=ja"}),
            ("load",        510,  {"seq": 0, "elapsed_ms": 500}),
            ("bv_pow_only", 1210, {"seq": 1, "elapsed_ms": 1200})]),
        (bytes([127, 0, 0, 22]), "uiref.direct.0002bbbb", [
            ("serve",       0,    {"force_reason": "none", "ch_mode": "pow_only"}),
            ("load",        510,  {"seq": 0, "elapsed_ms": 500}),
            ("bv_pow_only", 1210, {"seq": 1, "elapsed_ms": 1200})]),
        (bytes([127, 0, 0, 23]), "uiref.nohead.0003cccc", [
            ("bv_pow_only", 1210, {"seq": 1, "elapsed_ms": 1200})]),
        (bytes([127, 0, 0, 24]), "uiref.rebind.0004dddd", [
            ("bv_rebind",   0,    {"reason": "match",
                                   "referer": "https://github.com/unmask-sh/unmask"})])]:
    for phase, off, extra in chain:
        pl = {"bt": bt}
        pl.update(extra)
        # The replace reproduces what the daemon's serializer writes for "&";
        # Python's leaves the character as it is.
        body = json.dumps(pl, separators=(',', ':')).replace("&", "\\u0026")
        c.execute("""INSERT INTO unmask_event
            (site,host,scheme,port,ip_address,user_agent,ja4,ja4_verdict,ja4_verdict_id,
             phase,flags,reload_count,cookie_bv,cookie_br,payload_json,date_created)
            VALUES ('','','https',443,?,'UI-E2E-referer','t13d_ref','',0,?,0,0,'','',?,?)""",
            (ipb, phase, body, _ref_at(off)))
# A reason badge with an entry behind it: a serve under a UA-filter preset
# (the hunt's badge) and a CAPTCHA pass under it (the stats page's pass list).
# force-badge-popover.test.js hovers both.  A preset, not a custom rule: the
# preset's name comes from the shipped list, while the custom-rules tab's
# tests own that list and start it empty.  Its own address (the test filters
# the hunt to it) and two minutes back, so no other test's row selection
# moves.
for phase, ago in [("serve", 120), ("bv_captcha_only", 100)]:
    c.execute("""INSERT INTO unmask_event
        (site,host,scheme,port,ip_address,user_agent,ja4,ja4_verdict,ja4_verdict_id,
         phase,flags,reload_count,cookie_bv,cookie_br,payload_json,date_created)
        VALUES ('','','https',443,x'7f00002a','UI-E2E-frnote','','',0,?,0,0,'','',
                '{"bt":"uiFrNote","force_reason":"ua_target","force_rule":"preset:empty","orig_path":"/frnote"}',
                datetime('now', '-' || ? || ' seconds'))""", (phase, ago))
c.commit()

# What the site answered without a challenge (let-through.test.js): three
# grounds with addresses behind them, one address of which was shown a
# challenge, and the pass cookie's count.  Addresses of their own (10.9.x, and
# one IPv6 address, whose BAN dialog has a choice the others' have not), in the
# current hour.  One of them is on a second site as well, a host with a long
# name: the same address on two sites is two rows, told apart by the site each
# names.  The two in monitor mode are for the BAN dialog's collateral check
# (bans-edit.test.js): the ground has no total, so the page's block is empty.
_lh = int(_time.time()) // 3600
_lsite = "a-rather-long-subdomain-for-the-clip-check.shop.ui-e2e.example"
for site, reason, detail, cnt in [("default", "cookie", "captcha", 4000), ("default", "name", "ExampleBot", 61),
                                  (_lsite, "name", "ExampleBot", 5),
                                  ("default", "path", "list:partner API", 10), ("default", "none", "", 2)]:
    c.execute("""INSERT OR REPLACE INTO unmask_let_hourly (bucket_hour, site, reason, detail, cnt, ips)
        VALUES (?, ?, ?, ?, ?, NULL)""", (_lh, site, reason, detail, cnt))
for site, reason, detail, ipb, cnt, path in [
        ("default", "name", "ExampleBot", bytes([10, 9, 0, 1]), 60, "/news/latest"),
        (_lsite, "name", "ExampleBot", bytes([10, 9, 0, 1]), 5, "/shop/items"),
        ("default", "name", "ExampleBot", bytes([10, 9, 0, 2]), 1, "/news/older"),
        ("default", "path", "list:partner API", bytes([10, 9, 0, 3]), 7,
         "/api/v1/items/" + "a-very-long-segment-" * 8),
        ("default", "path", "list:partner API",
         bytes([0x20, 0x01, 0x0d, 0xb8, 0, 9, 0, 1, 0, 0, 0, 0, 0, 0, 0, 5]), 3, "/api/v1/items/7"),
        ("default", "nogate", "", bytes([10, 9, 0, 5]), 3, "/img/logo.png"),
        (_lsite, "watch", "", bytes([10, 9, 0, 6]), 4, "/shop/items"),
        (_lsite, "watch", "", bytes([10, 9, 0, 7]), 2, "/shop/items"),
        ("default", "none", "", bytes([10, 9, 0, 4]), 2, "/admin/")]:
    c.execute("""INSERT OR REPLACE INTO unmask_let_ip_hourly
        (bucket_hour, site, reason, detail, ip, cnt, first_seen, last_seen, ja4, ua, path)
        VALUES (?, ?, ?, ?, ?, ?, datetime('now', '-20 minutes'), datetime('now', '-2 minutes'), 't13d_let',
                'Mozilla/5.0 (compatible; ExampleBot/2.1; +https://example.test/bot) UI-E2E-let', ?)""",
        (_lh, site, reason, detail, ipb, cnt, path))
c.execute("""INSERT INTO unmask_event
    (site,host,scheme,port,ip_address,user_agent,ja4,ja4_verdict,ja4_verdict_id,
     phase,flags,reload_count,cookie_bv,cookie_br,payload_json,date_created)
    VALUES ('','','https',443,?,'UI-E2E-let','','',0,'serve',0,0,'','','{"bt":"uiLet"}',
            datetime('now', '-10 minutes'))""", (bytes([10, 9, 0, 2]),))
c.commit()

# What AI read, and whom it sent (ai-reads.test.js): two companies' crawlers
# and one read from its user's own computer, a forger, the same page on two
# sites, more pages than the list opens with, a path of percent-encoded
# letters and one far too long for its cell, the period before, and a day
# with a single read before that.  Rows at a whole number of days before now,
# so that they are that many days ago in any time zone the browser is in.
_now = int(_time.time())
_ai_site, _ai_other = "ai-reads.ui-e2e.example", "a-rather-long-subdomain-for-the-clip-check.shop.ui-e2e.example"
_ai_hourly, _ai_daily = {}, {}
def _ai_read(days, site, crawler, ident, path, n, **other):
    at = _now - days * 86400 - 60
    row = _ai_hourly.setdefault((at // 3600, site, crawler, ident), {"page_reads": 0, "last_read": 0})
    row["page_reads"] += n
    row["last_read"] = at if n else row["last_read"]
    for k, v in other.items():
        row[k] = row.get(k, 0) + v
    if n and ident != "spoof":
        _ai_daily[(at // 86400, site, path, crawler)] = (n, "%d:%d" % (at % 86400 // 3600, n), at)
_ai_read(1, _ai_site, "GPTBot", "range", "/guide/", 20, robots=6, files=9, held=2)
_ai_read(2, _ai_site, "OAI-SearchBot", "range", "/", 4)
_ai_read(3, _ai_site, "Claude-User", "own", "/%E3%82%AC%E3%82%A4%E3%83%89/", 2)
_ai_read(3, _ai_site, "Claude-User", "range", "/guide/", 1)
_ai_read(4, _ai_other, "Diffbot", "claim", "/" + "a-very-long-segment-" * 9, 5)
for _i in range(18):
    _ai_read(5, _ai_site, "GPTBot", "range", "/news/%02d" % _i, 1)
_ai_read(6, _ai_site, "GPTBot", "spoof", "", 7, held=30)
_ai_read(40, _ai_site, "GPTBot", "range", "/guide/", 25)
_ai_read(40, _ai_site, "Bytespider", "claim", "/old", 3)
_ai_read(70, _ai_site, "GPTBot", "range", "/guide/", 1)
for _k, _r in _ai_hourly.items():
    _cols = list(_r)
    c.execute("INSERT INTO unmask_ai_read_hourly (bucket_hour, site, crawler, ident, %s) VALUES (?,?,?,?%s)"
              % (", ".join(_cols), ",?" * len(_cols)), _k + tuple(_r[x] for x in _cols))
for _k, _r in _ai_daily.items():
    c.execute("INSERT INTO unmask_ai_page_daily (bucket_day, site, path, crawler, cnt, hours, last_read) VALUES (?,?,?,?,?,?,?)", _k + _r)
for _i in range(12):
    _at = _now - (_i + 1) * 86400
    c.execute("INSERT INTO unmask_ai_visit_hourly (bucket_hour, site, service, visitor, cnt, seen_at, path) VALUES (?,?,?,?,1,?,?)",
              (_at // 3600, _ai_site, "chatgpt" if _i % 3 else "copilot", "%016x" % (_i + 1), _at, "/guide/"))
c.execute("INSERT OR REPLACE INTO unmask_maint_state (name, value, updated_at) VALUES ('ai_reads', ?, ?)",
          (json.dumps({"since": _now - 80 * 86400}), _now))
c.commit()
PY

"$BIN" serve -config "$WORK/config.yml" > "$WORK/serve.log" 2>&1 &
SERVE_PID=$!
for i in $(seq 1 30); do
    if curl -s -o /dev/null -w '%{http_code}' "http://127.0.0.1:$PORT/unmask/healthz" | grep -q '^200$'; then
        break
    fi
    kill -0 "$SERVE_PID" 2>/dev/null || { echo "FAIL: admin died at startup"; tail -20 "$WORK/serve.log"; exit 99; }
    sleep 1
done

# ---- run the tests -------------------------------------------------------
export UI_E2E_BASE="http://127.0.0.1:$PORT/unmask"
export UI_E2E_USER="ui-e2e"
export UI_E2E_PASS="$PASS"
export UI_E2E_OUT="$WORK/out"
export UI_E2E_CONFIG="$WORK/config.yml"
export CHROME_BIN

fail=0
# UI_E2E_ONLY=<substring> runs just the matching test(s) -- these are slow and
# each one drives a real browser, so debugging one check should not mean sitting
# through the other seventeen.
for t in "$DIR"/*.test.js; do
    if [ -n "${UI_E2E_ONLY:-}" ]; then
        case "$(basename "$t")" in *"$UI_E2E_ONLY"*) ;; *) continue ;; esac
    fi
    echo "== $(basename "$t")"
    if ! env ${NODE_ENV[@]+"${NODE_ENV[@]}"} node "$t"; then
        fail=$((fail + 1))
        # Keep the artifacts of a failing run out of the trap's rm.
        KEEP="$(mktemp -d /tmp/unmask-ui-e2e.XXXXXX)"
        cp -r "$WORK/out" "$WORK/serve.log" "$KEEP/" 2>/dev/null || true
        echo "   artifacts: $KEEP"
    fi
done

# ---- the Content-Security-Policy gate --------------------------------------
# Every admin page the tests opened came under the enforced script policy,
# and the browser posted what it refused to the daemon, which logged a line
# per report (handlers/csp_report.go).  A refusal is a script or an inline
# handler that silently did not run, so one fails the run, whichever test
# opened the page: the line names the page, the directive, where in the page,
# and how the refused script begins.  The post itself counts too (the
# daemon's access-log line), for a report it refused and wrote no line for.
if grep -Eq 'admin csp violation:| POST [^ ]*/admin/csp-report ' "$WORK/serve.log"; then
    fail=$((fail + 1))
    echo "FAIL: the browser reported Content-Security-Policy violations on admin pages:"
    grep 'admin csp violation:' "$WORK/serve.log" | sed 's/^/   /' | head -40
    grep -E ' POST [^ ]*/admin/csp-report ' "$WORK/serve.log" | grep -v ' 204 ' | sed 's/^/   /' | head -10
    KEEP="$(mktemp -d /tmp/unmask-ui-e2e.XXXXXX)"
    cp "$WORK/serve.log" "$KEEP/" 2>/dev/null || true
    echo "   artifacts: $KEEP"
fi

[ "$fail" -eq 0 ] && echo "ui e2e: all green"
exit "$fail"
