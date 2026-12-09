#!/bin/bash
# 83: a honeypot rule's own action, on the nginx-module path.
#
# A trap trip serves the honeypot section's chain (honeypot.default_action,
# which inherits pow_then_captcha when unset), unless the rule that matched
# names an action of its own: the operator can turn one trap to captcha_only
# -- a bot that solves the proof of work still meets a CAPTCHA there --
# without touching the others.  nginx says only THAT a trap matched
# ($serve_bot_challenge, sent as X-Honeypot-Hit); the serve finds which rule
# from the URI the visitor asked for and serves that rule's chain
# (serve_chain.go, nginxconf.ResolveHoneypotAction).  The page names the
# chain (__CHMODE__), the reason (__CAPTCHA_FORCE__) and the rule
# (__FORCE_RULE__).
#
# config.yml fixture: a custom honeypot URL "^/pp-captcha-trap/" with
# action: captcha_only; the WordPress preset (/wp-login.php) names none.
#
#   - the rule with its own action -> 403, captcha_only, reason honeypot, that rule
#   - a trap that names none       -> 403, the inherited pow_then_captcha
#
# Whatever the chain, a trip also bans the client; that is the access-log
# reader's, and nginx cannot reach the reader's socket in this harness except
# while scenario 49 runs.  The addresses are this scenario's own all the same:
# no other scenario sends from them or lists them for a bypass or a ban.
set -u
DIR="$(cd "$(dirname "$0")/.." && pwd)"
# shellcheck source=../lib/env.sh
. "$DIR/lib/env.sh"
# shellcheck source=../lib/assert.sh
. "$DIR/lib/assert.sh"

IP_RULE=192.0.2.61
IP_PRESET=192.0.2.62
# The custom URL's title in config.yml: the entry the serve names for it.
RULE_TITLE="scenario 83 per-rule action override (captcha_only)"

WORK="$(mktemp -d)"
cleanup() { local rc=$?; rm -rf "$WORK"; [ "$rc" -eq 0 ] && [ "${_E2E_FAILS:-0}" -gt 0 ] && exit 1; exit "$rc"; }
trap cleanup EXIT

# trip <path> <ip>: the status; the page is left in $WORK/body.
trip() {
    curl -sk -A "$UA_BROWSER" -H "X-Forwarded-For: $2" -o "$WORK/body" \
        -w '%{http_code}' --max-time 10 "${BASE_URL}$1"
}
# marker <name>: the value the page carries after /*__<name>__*/.
marker() {
    grep -oE "/\\*__$1__\\*/\"[^\"]*\"" "$WORK/body" | head -1 | sed -E 's/.*"([^"]*)"$/\1/'
}

# 1. The trap whose rule names captcha_only.
code=$(trip /pp-captcha-trap/x "$IP_RULE")
assert_eq 403 "$code" "a trap whose rule names captcha_only: challenged (403)"
assert_eq captcha_only "$(marker CHMODE)" "... the page is the rule's chain"
assert_eq honeypot "$(marker CAPTCHA_FORCE)" "... the reason is the trap"
assert_eq "$RULE_TITLE" "$(marker FORCE_RULE)" "... and the rule is the one that matched"

# 2. A trap that names no action: the section's chain, inherited.  The rule
#    above did not leak into the others.
code=$(trip /wp-login.php "$IP_PRESET")
assert_eq 403 "$code" "a trap that names no action: challenged (403)"
assert_eq pow_then_captcha "$(marker CHMODE)" "... the page is the inherited chain, not the other rule's"
assert_eq honeypot "$(marker CAPTCHA_FORCE)" "... the reason is the trap"

exit 0
