#!/bin/bash
# 67: custom rules on the nginx-module path: a real nginx loads a render that
# carries rules, and each rule answers the way it is set.
#
# A rule is rendered into nginx's own configuration -- a map (or a geo block)
# per condition line, a map that ANDs the lines, a first-match chain into
# $unmask_cr_id, the hard-deny composite, and a limit_req zone per throttling
# rule.  The Go tests read that text; this is the one place nginx itself loads
# it and answers requests with it.
#
# The rules, top to bottom (first match wins):
#   cre2edeny    path ^/cr-e2e/deny/   AND ua e2e-cr-deny                 -> deny
#   cre2ecap     path ^/cr-e2e/captcha/ AND ua e2e-cr-captcha AND host    -> CAPTCHA
#   cre2efirst   path ^/cr-e2e/order/                                     -> PoW
#   cre2esecond  path ^/cr-e2e/order/                                     -> deny (never: the first wins)
#   cre2erate    ip 198.51.100.170 AND path ^/cr-e2e/rate/  -> judgement unchanged, 2/min, over it deny
#   cre2eoff     disabled, path ^/cr-e2e/off/                             -> deny (never: not rendered)
#
# And what cre2efirst's proof of work is worth beside the rest: a check of the
# browser that wants a CAPTCHA still gets one, and the site's own posture, which
# ends in one for whatever is no browser, does not ask for it where the rule
# decides.
#
# Flow: add the rules to config.yml, restart the daemon (its start renders
# http.inc / protect.inc into the shared volume), reload nginx -- no new
# [emerg] -- then ask.  Afterwards the original config goes back the same way.
#
# Needs the docker e2e stack (it restarts the daemon and reloads nginx).
set -u
DIR="$(cd "$(dirname "$0")/.." && pwd)"
# shellcheck source=../lib/env.sh
. "$DIR/lib/env.sh"
# shellcheck source=../lib/assert.sh
. "$DIR/lib/assert.sh"
# shellcheck source=../lib/stack.sh
. "$DIR/lib/stack.sh"

COMPOSE="${COMPOSE:-$DIR/docker/docker-compose.yml}"
if ! command -v docker >/dev/null 2>&1 || \
   [ -z "$(docker compose -f "$COMPOSE" ps -q unmask 2>/dev/null)" ] || \
   [ -z "$(docker compose -f "$COMPOSE" ps -q nginx 2>/dev/null)" ]; then
    log_skip "67-custom-rules-native needs the docker e2e stack (unmask + nginx containers) — skipped"
    exit 0
fi
if ! command -v python3 >/dev/null 2>&1; then
    log_skip "67-custom-rules-native needs python3 to edit the fixture — skipped"
    exit 0
fi

# RFC 5737 addresses of this scenario's own.
IP=198.51.100.168
IP_RATE=198.51.100.170
IP_RATE_OTHER=198.51.100.171
# Two of one network (docker-compose.yml: the ASN stand-in), to roam between.
IP_FROM=198.51.100.172
IP_TO=198.51.100.173
UA_STALE='Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/100.0.0.0 Safari/537.36'
UA_NO_BROWSER='e2e-cr-roamer/1.0'
CFG=/etc/unmask/config.yml
WORK="$(mktemp -d)"
trap 'rm -rf "$WORK"' EXIT

healthz() {
    curl -sk -o /dev/null -w '%{http_code}' --max-time 3 "${BASE_URL}/unmask/healthz"
}
wait_healthz_200() {
    local i
    for i in $(seq 1 60); do
        [ "$(healthz)" = 200 ] && return 0
        sleep 1
    done
    return 1
}
# get <path> <client ip> [ua]: prints the status; the body is left in $WORK/body.
get() {
    curl -sk -A "${3:-$UA_BROWSER}" -H "X-Forwarded-For: $2" -o "$WORK/body" \
        -w '%{http_code}' --max-time 10 "${BASE_URL}$1"
}
# switch_config <file>: install it as the daemon's config, restart the daemon
# (its start re-renders the includes), reload nginx so it reads the render.
switch_config() {
    local c
    c=$(docker compose -f "$COMPOSE" ps -q unmask)
    docker cp "$1" "$c:$CFG" >/dev/null 2>&1 || { log "docker cp into the unmask container failed"; return 1; }
    stack_restart "$COMPOSE" || return 1
    wait_healthz_200 || { log "daemon did not come back (healthz $(healthz))"; return 1; }
    stack_reload "$COMPOSE"
}
# solve_page: the _bv entry of the proof of work the page in $WORK/body asks for.
solve_page() {
    python3 "$DIR/lib/powsolve.py" "$(injected POW_SEED)" "$(injected ISSUED_AT)" "$(injected POW_DIFFICULTY)"
}
injected() { # <placeholder>: what the page in $WORK/body carries for it
    grep -oE "/\*__$1__\*/\"?[0-9a-z_]+" "$WORK/body" | head -1 | sed -E 's|.*\*/"?||'
}
# solve_captcha <path> <client ip> <ua>: the _bv entry of the CAPTCHA that page
# asks for, its proof of work solved on the way.
solve_captcha() {
    local pct new sum token ct
    pct=$(captcha_page_ct "${BASE_URL}$1" -A "$3" -H "X-Forwarded-For: $2")
    [ -n "$pct" ] || return 0
    new=$(curl -sk -A "$3" -H "X-Forwarded-For: $2" "${BASE_URL}/unmask/api/captcha/new?ct=$pct")
    sum=$(( $(printf '%s' "$new" | sed -nE 's/.*"a":([0-9]+).*/\1/p') + $(printf '%s' "$new" | sed -nE 's/.*"b":([0-9]+).*/\1/p') ))
    token=$(printf '%s' "$new" | sed -nE 's/.*"token":"([^"]+)".*/\1/p')
    ct=$(printf '%s' "$new" | sed -nE 's/.*"ct":"([^"]+)".*/\1/p')
    curl -sk -A "$3" -H "X-Forwarded-For: $2" -c "$WORK/jar" -H 'Content-Type: application/json' -o /dev/null \
        -d "{\"iv\":2,\"dt\":3000,\"token\":\"$token\",\"answer\":\"$sum\",\"ct\":\"$ct\",\"pow\":\"$(captcha_page_pow "$pct")\"}" \
        "${BASE_URL}/unmask/api/verify"
    awk '$6 == "_bv" {print $7}' "$WORK/jar"
}
# ask_with <path> <client ip> <ua> <cookies> [curl option]...: status and
# Location of the answer.
ask_with() {
    local path="$1" ip="$2" ua="$3" cookies="$4"
    shift 4
    curl -sk -A "$ua" -H "X-Forwarded-For: $ip" -H "Cookie: $cookies" -o "$WORK/body" -c "$WORK/jar" \
        -w '%{http_code} %{redirect_url}' --max-time 10 "$@" "${BASE_URL}$path"
}
nginx_emerg_count() {
    docker compose -f "$COMPOSE" exec -T nginx sh -c 'grep -c "\[emerg\]" /var/log/nginx/error.log 2>/dev/null || true' | tr -d '\r'
}

C=$(docker compose -f "$COMPOSE" ps -q unmask)
docker cp "$C:$CFG" "$WORK/orig.yml" >/dev/null 2>&1 || { log_fail "could not read the daemon's config.yml"; exit 1; }
python3 - "$WORK/orig.yml" "$WORK/rules.yml" <<'PY'
import sys
rules = '''  custom_rules:
    - id: cre2edeny
      enabled: true
      conditions:
        - kind: path
          values: ["^/cr-e2e/deny/"]
        - kind: ua
          values: ["e2e-cr-deny"]
      action: deny
    - id: cre2ecap
      enabled: true
      conditions:
        - kind: path
          values: ["^/cr-e2e/captcha/"]
        - kind: ua
          values: ["e2e-cr-captcha"]
        - kind: host
          values: ["localhost"]
      action: captcha_only
    - id: cre2efirst
      enabled: true
      conditions:
        - kind: path
          values: ["^/cr-e2e/order/"]
      action: pow_only
    - id: cre2esecond
      enabled: true
      conditions:
        - kind: path
          values: ["^/cr-e2e/order/"]
      action: deny
    - id: cre2erate
      enabled: true
      conditions:
        - kind: ip
          values: ["198.51.100.170"]
        - kind: path
          values: ["^/cr-e2e/rate/"]
      action: monitor
      rate_per_min: 2
      rate_action: deny
    - id: cre2eoff
      enabled: false
      conditions:
        - kind: path
          values: ["^/cr-e2e/off/"]
      action: deny
'''
src = open(sys.argv[1]).read().splitlines(keepends=True)
out, done = [], False
for line in src:
    out.append(line)
    if not done and line.rstrip("\n") == "nginx:":
        out.append(rules)
        done = True
assert done, "the nginx: block was not found in the fixture"
text = "".join(out)
posture = "  unknown_ua_action:    pass\n"
assert text.count(posture) == 1, "the unknown_ua_action line was not found in the fixture"
open(sys.argv[2], "w").write(text.replace(posture, posture.replace("pass", "pow_then_captcha")))
PY

fails=0
emerg_before=$(nginx_emerg_count)
if ! switch_config "$WORK/rules.yml"; then
    log_fail "could not switch the stack to the custom rules"
    exit 1
fi
# A render nginx refused would leave the old configuration running and every
# check below reading the previous behaviour; name it when it happens.
emerg_after=$(nginx_emerg_count)
assert_eq "$emerg_before" "$emerg_after" "custom rules: nginx reloaded into the render (no new [emerg] in its error log)" || fails=$((fails+1))
inc=$(docker compose -f "$COMPOSE" exec -T nginx sh -c 'grep -c "\"cre2e[a-z]*\";" /etc/unmask/http.inc; grep -c "crrate_" /etc/unmask/protect.inc' 2>/dev/null | tr -d '\r' | tr '\n' ' ')
case "$inc" in
    "0 "*|*" 0 ") log_fail "custom rules: not in the render (rule ids in http.inc, zone in protect.inc: $inc)"; fails=$((fails+1)) ;;
    *) log_pass "custom rules: rendered (rule ids in http.inc, the throttle zone in protect.inc)" ;;
esac
if docker compose -f "$COMPOSE" exec -T nginx sh -c 'grep -q cre2eoff /etc/unmask/http.inc' 2>/dev/null; then
    log_fail "custom rules: the disabled rule was rendered"
    fails=$((fails+1))
fi

# deny: both lines hold -> the blocked answer, named for the rule.  A request
# that is not a page navigation (Sec-Fetch-Dest: empty, as fetch() sends) gets
# it as JSON, which carries the reason the event was recorded under.
code=$(get /cr-e2e/deny/x "$IP" "$UA_BROWSER e2e-cr-deny")
assert_eq 403 "$code" "deny rule: path + UA -> 403" || fails=$((fails+1))
if grep -q '__CHMODE__' "$WORK/body"; then
    log_fail "deny rule: a challenge page came back instead of the blocked page"
    fails=$((fails+1))
fi
code=$(curl -sk -A "$UA_BROWSER e2e-cr-deny" -H "X-Forwarded-For: $IP" -H 'Sec-Fetch-Dest: empty' \
    -o "$WORK/body" -w '%{http_code}' --max-time 10 "${BASE_URL}/cr-e2e/deny/x")
if [ "$code" = 403 ] && grep -q '"error":"blocked"' "$WORK/body" && grep -q '"reason":"custom_rule"' "$WORK/body"; then
    log_pass "deny rule: the blocked answer, recorded as custom_rule"
else
    log_fail "deny rule: want the blocked JSON with reason custom_rule, got: $(head -c 300 "$WORK/body")"
    fails=$((fails+1))
fi
# AND: the path alone is not the rule.
code=$(get /cr-e2e/deny/x "$IP")
assert_eq 200 "$code" "deny rule: the path without the UA line passes (lines are ANDed)" || fails=$((fails+1))

# CAPTCHA: three lines (path, UA, host) -> the challenge page in CAPTCHA mode,
# its force reason the rule's.
code=$(get /cr-e2e/captcha/x "$IP" "$UA_BROWSER e2e-cr-captcha")
assert_eq 403 "$code" "CAPTCHA rule: path + UA + host -> challenged (403)" || fails=$((fails+1))
if grep -q '/\*__CHMODE__\*/"captcha_only"' "$WORK/body" && grep -q '/\*__CAPTCHA_FORCE__\*/"custom_rule"' "$WORK/body"; then
    log_pass "CAPTCHA rule: the page is in CAPTCHA mode, forced by custom_rule"
else
    log_fail "CAPTCHA rule: want captcha_only forced by custom_rule, got $(grep -oE '/\*__CHMODE__\*/"[a-z_]*"|/\*__CAPTCHA_FORCE__\*/"[a-z_]*"' "$WORK/body" | tr '\n' ' ')"
    fails=$((fails+1))
fi

# First match: two rules on the same path, PoW above deny -> PoW.
code=$(get /cr-e2e/order/x "$IP")
assert_eq 403 "$code" "order: the first rule (PoW) answers, not the deny below it" || fails=$((fails+1))
if grep -q '/\*__CHMODE__\*/"pow_only"' "$WORK/body"; then
    log_pass "order: the challenge is the first rule's PoW"
else
    log_fail "order: want a pow_only challenge from the first rule, got: $(head -c 300 "$WORK/body")"
    fails=$((fails+1))
fi

# The rule asks for the proof of work alone, and the stale-browser tier
# (config.yml: captcha_only) for its CAPTCHA.  The page ran the rule's, and the
# tier refused the pass it made, over and over.
code=$(get /cr-e2e/order/x "$IP" "$UA_STALE")
assert_eq 403 "$code" "a stale browser under the PoW rule: challenged" || fails=$((fails+1))
assert_eq pow_then_captcha "$(injected CHMODE)" "a stale browser under the PoW rule: the page ends in the CAPTCHA the tier asks for" || fails=$((fails+1))
code=$(ask_with /cr-e2e/order/x "$IP" "$UA_STALE" "_bv=$(solve_page)")
assert_eq "403 " "$code" "a stale browser under the PoW rule: the proof of work alone is not enough" || fails=$((fails+1))
code=$(ask_with /cr-e2e/order/x "$IP" "$UA_STALE" "_bv=$(solve_captcha /cr-e2e/order/x "$IP" "$UA_STALE")")
assert_eq "200 " "$code" "a stale browser under the PoW rule: the CAPTCHA opens the page" || fails=$((fails+1))

# A pass made for the rule goes with its holder to another address, though the
# posture for what is no browser ends in a CAPTCHA: the rule decided, not the
# posture.  Where no rule does, the posture asks.
code=$(get /cr-e2e/order/x "$IP_FROM" "$UA_NO_BROWSER")
assert_eq "403 pow_only" "$code $(injected CHMODE)" "no browser under the PoW rule: the rule's page, not the posture's" || fails=$((fails+1))
bv=$(solve_page)
code=$(ask_with /cr-e2e/order/x "$IP_FROM" "$UA_NO_BROWSER" "_bv=$bv")
assert_eq "200 " "$code" "no browser under the PoW rule: the proof of work opens the page" || fails=$((fails+1))
bvj=$(curl -sk -D - -o /dev/null -X POST -A "$UA_NO_BROWSER" -H "X-Forwarded-For: $IP_FROM" -H "Cookie: _bv=$bv" \
    -H 'Content-Type: application/json' "${BASE_URL}/unmask/api/bvj" | sed -n 's/^[Ss]et-[Cc]ookie: _bvj=\([^;]*\).*/\1/p' | head -1)
[ -n "$bvj" ] || { log_fail "/api/bvj returned no _bvj for the rule's proof of work"; fails=$((fails+1)); }
code=$(ask_with /cr-e2e/other/x "$IP_TO" "$UA_NO_BROWSER" "_bv=$bv; _bvj=$bvj")
assert_eq "403 pow_then_captcha" "${code% } $(injected CHMODE)" "from another address, where the posture decides: its CAPTCHA" || fails=$((fails+1))
code=$(ask_with /cr-e2e/order/x "$IP_TO" "$UA_NO_BROWSER" "_bv=$bv; _bvj=$bvj")
assert_eq "307 ${BASE_URL}/cr-e2e/order/x" "$code" "from another address, under the PoW rule: sent on without a page" || fails=$((fails+1))
# A form posted from the open page goes the same way, and so does what that page
# asks for: a picture was refused under a rule.
code=$(ask_with /cr-e2e/order/x "$IP_TO" "$UA_NO_BROWSER" "_bv=$bv; _bvj=$bvj" \
    --data n=1 -H 'Sec-Fetch-Dest: document' -H 'Sec-Fetch-Mode: navigate')
assert_eq "307 ${BASE_URL}/cr-e2e/order/x" "$code" "from another address, under the PoW rule: a form is sent on as well" || fails=$((fails+1))
code=$(ask_with /cr-e2e/order/x "$IP_TO" "$UA_NO_BROWSER" "_bv=$bv; _bvj=$bvj" \
    -H 'Sec-Fetch-Dest: image' -H 'Sec-Fetch-Mode: no-cors')
assert_eq "307 ${BASE_URL}/cr-e2e/order/x" "$code" "from another address, under the PoW rule: and a picture of the page" || fails=$((fails+1))
bv=$(awk '$6 == "_bv" {print $7}' "$WORK/jar")
code=$(ask_with /cr-e2e/order/x "$IP_TO" "$UA_NO_BROWSER" "_bv=$bv; _bvj=$bvj")
assert_eq "200 " "$code" "from another address, under the PoW rule: the pass handed over opens the page" || fails=$((fails+1))
# A form that meets the challenge under a rule: the page leads back to it, with
# what was typed.  It led on to the form's address.
code=$(ask_with /cr-e2e/order/x "$IP_TO" "$UA_NO_BROWSER" "" \
    --data n=1 -H 'Sec-Fetch-Dest: document' -H 'Sec-Fetch-Mode: navigate' -e "${BASE_URL}/cr-e2e/order/form")
assert_eq "403 1" "${code% } $(sed -n 's,.*form_back: /\*__FORM_BACK__\*/\([01]\).*,\1,p' "$WORK/body")" "under the PoW rule: a form without a pass gets the page that leads back to it" || fails=$((fails+1))

# Disabled: not rendered, so not answered.
code=$(get /cr-e2e/off/x "$IP")
assert_eq 200 "$code" "disabled rule: no answer of its own (200)" || fails=$((fails+1))

# Throttle: the rule changes no judgement (a known browser passes), counts the
# address while it matches, and over 2/min (burst 2) answers its own deny with
# the rate answer's status.
codes=""
for _ in 1 2 3 4 5 6; do
    codes="$codes $(get /cr-e2e/rate/x "$IP_RATE")"
done
codes=${codes# }
first=${codes%% *}
assert_eq 200 "$first" "throttle rule: the first request passes (the rule changes no judgement)" || fails=$((fails+1))
case " $codes " in
    *" 429 "*) log_pass "throttle rule: over the limit -> 429 ($codes)" ;;
    *) log_fail "throttle rule: never limited in 6 requests at 2/min ($codes)"; fails=$((fails+1)) ;;
esac
# The last answer is over the limit: the rule's deny, not a challenge page.
if grep -q '__CHMODE__' "$WORK/body"; then
    log_fail "throttle rule: over the limit the rule says deny, but a challenge page came back"
    fails=$((fails+1))
fi
# The ip line: another address on the same path is not this rule's.
other=""
for _ in 1 2 3 4 5 6; do other="$other $(get /cr-e2e/rate/x "$IP_RATE_OTHER")"; done
case " $other " in
    *" 429 "*) log_fail "throttle rule: an address the ip line does not list was limited ($other)"; fails=$((fails+1)) ;;
    *) log_pass "throttle rule: another address on the same path is not counted ($other)" ;;
esac

if ! switch_config "$WORK/orig.yml"; then
    log_fail "could not switch the stack back to its own config"
    exit 1
fi
code=$(get /cr-e2e/deny/x "$IP" "$UA_BROWSER e2e-cr-deny")
assert_eq 200 "$code" "rules gone again: the deny rule's request passes" || fails=$((fails+1))

[ "$fails" -eq 0 ]
