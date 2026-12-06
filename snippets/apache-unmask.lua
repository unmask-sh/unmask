-- unmask auth handler for Apache 2.4+ mod_lua.
--
-- DEPRECATED.  unmask 0.1.61 is the last release that carries forward-auth
-- mode: see the note at the top of apache-forward-auth.conf, and UPGRADING.md.
--
-- Flow:
--   client → Apache → handle_request(r)
--                   ├→ HTTP GET to unmask /api/check (via luasocket)
--                   └→ branch on status / X-Unmask-Action:
--                       pass      → apache2.DECLINED  (= forward as usual)
--                       challenge → 302 to /unmask/challenge/
--                       block     → 302 to /unmask/_ban/ (branded "blocked" page)
--
-- Requires the `lua-socket` package (RHEL: EPEL `lua-socket` /
-- Debian: `lua-socket`).  mod_lua itself has no HTTP client and no subrequest
-- API, so the outbound call to unmask goes through luasocket.
--
-- Installation:
--   Put `LuaHookAccessChecker /etc/httpd/unmask.lua handle_request` in
--   /etc/httpd/conf.d/unmask.conf, and drop this file at /etc/httpd/unmask.lua.

local http  = require("socket.http")
local ltn12 = require("ltn12")

-- unmask /api/check URL.  Rewrite the host:port if admin does not run
-- on the same host (= server.port in /etc/unmask/config.yml).
local UNMASK_API = "http://127.0.0.1:9477/unmask/api/check"

-- Hard cap the admin round-trip so a stalled admin cannot pile up Apache
-- workers.  On timeout the handler fails open (= forwards as usual).
http.TIMEOUT = 2

-- /unmask/* is proxied straight to unmask (challenge page / static
-- assets / verify API).  Never run the auth check on it, or the challenge
-- page itself would be challenged.
local function should_skip(uri)
    return uri:match("^/unmask/") ~= nil
end

function handle_request(r)
    -- Apache runs the access checker again on every internally redirected or
    -- sub-request: ErrorDocument, DirectoryIndex, mod_negotiation.  Those are
    -- not visits.  One client GET that 404s reaches this hook twice -- once for
    -- the URI the visitor asked for and once for the error document's own URI
    -- -- so on a bot-probed host the majority of recorded events were Apache's
    -- own plumbing, each costing a second round-trip to the daemon.  nginx's
    -- auth_request fires only on the main request, which is why this stayed
    -- invisible until unmask ran behind Apache.
    --
    -- Compared against false, not negated: on a mod_lua that does not expose
    -- the field this reads nil, and `not nil` would skip every request and
    -- silently disable unmask.  Unknown means "judge it", as before.
    if r.is_initial_req == false then
        return apache2.DECLINED
    end

    if should_skip(r.uri) then
        return apache2.DECLINED
    end

    -- Forward the original request context to unmask as headers.
    -- Apache mode cannot supply a JA4 (no TLS handshake access); every other
    -- axis (UA filter / honeypot / BAN / CAPTCHA / protected paths / search
    -- rescue / rate_limit) works from these.
    local ok, code, headers = http.request{
        url    = UNMASK_API,
        method = "GET",
        headers = {
            ["X-Original-URI"]  = r.unparsed_uri or r.uri,
            ["X-Original-IP"]   = r.useragent_ip or "",
            ["X-Original-UA"]   = r.headers_in["User-Agent"] or "",
            ["X-Original-Host"] = r.headers_in["Host"] or r.hostname or "",
            -- The client's method: the bypass-path presets for fetched files
            -- pass GET / HEAD / OPTIONS only.
            ["X-Original-Method"] = r.method or "",
            ["Cookie"]          = r.headers_in["Cookie"] or "",
            -- Client JA4 (forward-auth mode). Apache cannot read the TLS
            -- handshake, so this carries a value only when a JA4-aware layer
            -- (LB / CDN) in front of Apache set the X-Client-JA4 request header.
            -- ANTI-SPOOF: r.headers_in is whatever the client sent, so a
            -- directly-reachable Apache would let a client forge this -- but the
            -- daemon honors the JA4 ONLY when X-Unmask-Conn-Peer (below) is a
            -- trusted LB, so a forged JA4 from a non-LB peer is dropped
            -- server-side (the same trusted_lb list the nginx gate uses).
            ["X-Client-JA4"]    = r.headers_in["X-Client-JA4"] or "",
            -- Real connecting peer = the LB / CDN when Apache sits behind one,
            -- exposed by apache-forward-auth.conf's RewriteRule from
            -- %{CONN_REMOTE_ADDR} (mod_remoteip does NOT rewrite it). The daemon
            -- gates the forwarded JA4 on this being a trusted LB.
            ["X-Unmask-Conn-Peer"] = r.subprocess_env["UNMASK_CONN_PEER"] or "",
        },
        -- The verdict is carried by the status code + headers; the response
        -- body is not needed, so it is discarded.
        sink = ltn12.sink.null(),
    }

    -- ok is nil when admin is unreachable or times out → fail open.
    if not ok then
        r:info("[unmask] admin unreachable, failing open: " .. tostring(code))
        return apache2.DECLINED
    end

    -- luasocket lowercases response header keys.
    local action = string.lower(headers and headers["x-unmask-action"] or "")

    if code == 200 or action == "pass" then
        return apache2.DECLINED -- forward as usual
    end
    if code == 403 or action == "block" then
        r:err("[unmask] block: " .. (headers["x-unmask-reason"] or ""))
        -- Serve the branded, localized "blocked" page the same way the
        -- challenge is served in this mode: redirect to the unmask-hosted page.
        -- /unmask/_ban returns it with a 403 (the same page native + nginx
        -- forward-auth render).  This is the persistent-block surface (ban /
        -- geo / honeypot); a rate-limit deny lands here too in pure Apache mode
        -- (no nginx limit_req in front), shown as "blocked".
        r.headers_out["Location"] = "/unmask/_ban/"
        return 302
    end
    if code == 401 or action == "challenge" then
        -- Redirect to the challenge HTML served by unmask.  Carry the URI the
        -- visitor originally tried as _orig: the daemon resolves a protected
        -- path's per-path screen (pow / captcha / strict) from it, and the
        -- hunt page shows it as the original URL.
        --
        -- _return is where the visitor goes once the challenge is passed.
        -- nginx serves the challenge at the page's own address and the page
        -- loads again in its place; here the browser is at /unmask/challenge/,
        -- and without _return a pass landed on the site's top page, whatever
        -- had been asked for.  For a GET only: what a form was posted to is
        -- not a page to load.
        local orig = r:escape(r.unparsed_uri or r.uri or "/")
        local loc = "/unmask/challenge/?_orig=" .. orig
        if r.method == "GET" then
            loc = loc .. "&_return=" .. orig
        end
        r.headers_out["Location"] = loc
        return 302
    end
    -- unknown → fail open.
    return apache2.DECLINED
end
