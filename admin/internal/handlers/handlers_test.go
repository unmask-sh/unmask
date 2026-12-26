package handlers

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/unmask-sh/unmask/admin/internal/cookies"
	"github.com/unmask-sh/unmask/admin/internal/db"
	"github.com/unmask-sh/unmask/admin/internal/settings"
)

// newTestHandler builds a Handler backed by a temporary sqlite file.
// Inlines CREATE TABLE so the schema lives in a single file.
func newTestHandler(t *testing.T) *Handler {
	t.Helper()
	dir := dbTempDir(t)
	dbcfg := settings.DB{
		Driver:     "sqlite",
		SQLitePath: filepath.Join(dir, "test.sqlite"),
	}
	conn, err := db.Open(dbcfg)
	if err != nil {
		t.Fatalf("db open: %v", err)
	}
	t.Cleanup(func() { conn.Close() })
	// idx_unmask_event_date, idx_unmask_event_ip_date and
	// idx_unmask_event_ja4_phase mirror the
	// migrations: the advisor engine names them in INDEXED BY hints, so a
	// schema without them fails those queries.
	const schema = `
        CREATE TABLE unmask_event (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            site VARCHAR(64) NOT NULL DEFAULT 'default',
            host VARCHAR(64),
            ip_address BLOB NOT NULL,
            user_agent VARCHAR(255),
            ja4 VARCHAR(40),
            ja4_verdict VARCHAR(40),
            ja4_verdict_id INTEGER,
            phase VARCHAR(16) NOT NULL,
            flags INTEGER NOT NULL DEFAULT 0,
            reload_count INTEGER NOT NULL DEFAULT 0,
            cookie_bv VARCHAR(80),
            cookie_br VARCHAR(8),
            payload_json TEXT,
            ref_id TEXT,
            scheme VARCHAR(8) NOT NULL DEFAULT '',
            port INTEGER NOT NULL DEFAULT 0,
            date_created DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP);
        CREATE INDEX idx_e_phase ON unmask_event(phase, date_created);
        CREATE INDEX idx_unmask_event_ip_date ON unmask_event(ip_address, date_created);
        CREATE INDEX idx_unmask_event_ja4_phase ON unmask_event(ja4, phase, date_created);
        CREATE INDEX idx_e_site ON unmask_event(site, date_created);
        CREATE INDEX idx_unmask_event_date ON unmask_event(date_created);
        CREATE TABLE unmask_advisor_dismiss (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            target_type TEXT NOT NULL,
            target TEXT NOT NULL,
            dismissed_by TEXT NOT NULL DEFAULT '',
            dismissed_at INTEGER NOT NULL,
            UNIQUE(target_type, target)
        );
        CREATE TABLE unmask_advisor_result (
            key_hash TEXT PRIMARY KEY,
            result_key TEXT NOT NULL,
            ran_at INTEGER NOT NULL,
            model TEXT NOT NULL,
            payload TEXT NOT NULL,
            err TEXT NOT NULL DEFAULT ''
        );
        CREATE TABLE unmask_maint_state (
            name TEXT PRIMARY KEY,
            value TEXT NOT NULL,
            updated_at INTEGER NOT NULL
        );
        CREATE TABLE unmask_advisor_run (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            ran_at INTEGER NOT NULL,
            result_key TEXT NOT NULL,
            model TEXT NOT NULL,
            reviewed INTEGER NOT NULL DEFAULT 0,
            kept INTEGER NOT NULL DEFAULT 0,
            in_tokens INTEGER NOT NULL DEFAULT 0,
            out_tokens INTEGER NOT NULL DEFAULT 0,
            err TEXT NOT NULL DEFAULT '',
            cache_read_tokens INTEGER NOT NULL DEFAULT 0,
            cache_write_tokens INTEGER NOT NULL DEFAULT 0
        );
        CREATE INDEX idx_unmask_advisor_run_ran_at ON unmask_advisor_run (ran_at);
        CREATE TABLE unmask_aggregate_state (
            name TEXT PRIMARY KEY,
            last_id INTEGER NOT NULL DEFAULT 0,
            updated_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
        );
    `
	for _, stmt := range strings.Split(schema, ";") {
		if strings.TrimSpace(stmt) == "" {
			continue
		}
		if _, err := conn.Exec(stmt); err != nil {
			t.Fatalf("schema: %v\n%s", err, stmt)
		}
	}
	// The handle read the index list when it was opened, before this schema
	// existed; the hints are only written for indexes it knows to be there.
	if err := conn.RefreshIndexes(context.Background()); err != nil {
		t.Fatalf("index list: %v", err)
	}
	s := settings.Settings{
		Secret: settings.Secret{
			BVSecret:          "test-secret",
			AdminSecret:       "test-admin-secret",
			CaptchaSecretBase: "test-base",
		},
		Challenge: settings.ChallengeConfig{
			Default: settings.ChallengeValues{
				PowCookieValidSeconds: 86400 * 7,
				DebugRateLimitPer5Min: 100,
				CaptchaProvider: settings.Captcha{
					Provider:              "builtin",
					BuiltinScoreThreshold: 0.5,
				},
			},
		},
	}
	h := &Handler{DB: conn}
	h.SetSettings(s)
	return h
}

// dbTempDir is t.TempDir for a directory that holds a database the test's
// requests write to.  A request that records an event does it through
// events.InsertAsync, which -- with no flusher running, as in a test --
// writes from a goroutine nobody waits for.  One still writing when the test
// ends can make SQLite put its -wal back while the directory is being
// removed, and t.TempDir's own cleanup then fails the test on "directory not
// empty" though every check in it passed (CI, TestReuseCapOnTheRateRoute,
// 2026-10-01 and 2026-10-03).  This cleanup runs after the database is
// closed (it is registered before it), gives such a write a moment, and
// removes the directory again.  Once it is gone, a late write has nowhere
// to create a file.
func dbTempDir(t *testing.T) string {
	t.Helper()
	dir, err := os.MkdirTemp("", "unmask-handlers-test-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		for i := 0; ; i++ {
			err := os.RemoveAll(dir)
			if err == nil {
				return
			}
			if i == 40 {
				t.Logf("left %s behind: %v", dir, err)
				return
			}
			time.Sleep(50 * time.Millisecond)
		}
	})
	return dir
}

// VerifyJSON: high score → 200 ok=1 + Set-Cookie _bv.
func TestVerifyJSON_BehavioralPass(t *testing.T) {
	h := newTestHandler(t)
	// ct = the server-issued proof-of-load token, signed with CaptchaSecretBase
	// (= "test-base" in newTestHandler).  Required since the behavioral path
	// rejects a blind POST with no/invalid ct.
	ct := agedCT("test-base", "1.2.3.4")
	body := `{"token":"x","ct":"` + ct + `","sig":{"hasMouseEvents":true,"clickAt":3000,"mouseTrail":[[10,10,1],[40,33,80],[70,55,160],[100,77,240],[130,99,320]],"windowSize":[1280,800]}}`
	req := httptest.NewRequest(http.MethodPost, "/unmask/api/verify", strings.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("X-Real-IP", "1.2.3.4")
	req.Header.Set("X-Client-JA4", "t13d1517h2_aaa_bbb")
	rr := httptest.NewRecorder()
	h.VerifyJSON(rr, req)

	if rr.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d body=%s", rr.Code, rr.Body.String())
	}
	cookies := rr.Result().Cookies()
	var bv string
	for _, c := range cookies {
		if c.Name == "_bv" {
			bv = c.Value
		}
	}
	if bv == "" {
		t.Fatal("expected _bv cookie, none set")
	}
	if !strings.HasSuffix(bv, ".captcha") {
		t.Errorf("cookie kind suffix mismatch: %q", bv)
	}

	// JSON ok=1
	var resp map[string]any
	if err := json.Unmarshal(rr.Body.Bytes(), &resp); err != nil {
		t.Fatalf("json: %v", err)
	}
	if resp["ok"].(float64) != 1 {
		t.Errorf("ok != 1: %v", resp)
	}
}

// The threshold the visitor is judged at is the site's, and the default where
// the file names none: a cursor that reaches the box in three steps (0.7) is
// asked the arithmetic at the default, and passes on an install that has kept
// the 0.5 of an earlier version.
func TestVerifyJSON_ThresholdOfTheSettings(t *testing.T) {
	for _, c := range []struct {
		threshold float64
		want      int
	}{{0, http.StatusForbidden}, {settings.DefaultBuiltinScoreThreshold, http.StatusForbidden}, {0.5, http.StatusOK}} {
		h := newTestHandler(t)
		h.updateSettingsInMemory(func(s *settings.Settings) {
			s.Challenge.Default.CaptchaProvider.BuiltinScoreThreshold = c.threshold
		})
		body := `{"token":"x","ct":"` + agedCT("test-base", "1.2.3.4") + `","sig":{"hasMouseEvents":true,"clickAt":3000,"mouseTrail":[[10,10,1],[40,33,80],[70,55,160]],"windowSize":[1280,800]}}`
		req := httptest.NewRequest(http.MethodPost, "/unmask/api/verify", strings.NewReader(body))
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("X-Real-IP", "1.2.3.4")
		rr := httptest.NewRecorder()
		h.VerifyJSON(rr, req)
		if rr.Code != c.want || c.want == http.StatusForbidden && !strings.Contains(rr.Body.String(), "low_score") {
			t.Errorf("threshold %v: %d %s, want %d", c.threshold, rr.Code, rr.Body, c.want)
		}
	}
}

// TestVerifyJSON_BehavioralForgedCt locks the #2 fix: a behavioral submit whose
// signal scores high but whose proof-of-load token (ct) is missing/forged is
// rejected with no cookie, so a bot can't clear the CAPTCHA with a blind POST.
func TestVerifyJSON_BehavioralForgedCt(t *testing.T) {
	h := newTestHandler(t)
	body := `{"token":"x","ct":"99999.deadbeefdeadbeef","sig":{"hasMouseEvents":true,"clickAt":3000,"mouseTrail":[[10,10,1],[40,33,80],[70,55,160],[100,77,240],[130,99,320]],"windowSize":[1280,800]}}`
	req := httptest.NewRequest(http.MethodPost, "/unmask/api/verify", strings.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("X-Real-IP", "1.2.3.4")
	rr := httptest.NewRecorder()
	h.VerifyJSON(rr, req)
	if rr.Code == http.StatusOK {
		t.Fatalf("expected rejection for forged ct, got 200 body=%s", rr.Body.String())
	}
	for _, c := range rr.Result().Cookies() {
		if c.Name == "_bv" {
			t.Fatal("a _bv cookie was issued despite an invalid proof-of-load token")
		}
	}
}

// VerifyJSON: bot-like signal → 403 + no cookie.
func TestVerifyJSON_BehavioralFail(t *testing.T) {
	h := newTestHandler(t)
	body := `{"token":"x","sig":{"hasMouseEvents":false,"clickAt":50,"windowSize":[0,0]}}`
	req := httptest.NewRequest(http.MethodPost, "/unmask/api/verify", strings.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("X-Real-IP", "1.2.3.4")
	rr := httptest.NewRecorder()
	h.VerifyJSON(rr, req)

	if rr.Code != http.StatusForbidden {
		t.Fatalf("expected 403, got %d body=%s", rr.Code, rr.Body.String())
	}
	for _, c := range rr.Result().Cookies() {
		if c.Name == "_bv" {
			t.Errorf("did not expect _bv cookie on fail; got %q", c.Value)
		}
	}
}

// DebugBeacon: valid phase → INSERT succeeds, invalid phase → 400.
func TestDebugBeacon(t *testing.T) {
	h := newTestHandler(t)

	// In production ServeChallenge issues the beacon token and challenge.js
	// echoes it back.  The test bypasses that by issuing a valid token here
	// with the same secret.
	bt := issueBeaconToken(h.cfg().Secret.CaptchaSecretBase)
	body := `{"phase":"load","flags":3,"reload_count":1,"ua":"x","bt":"` + bt + `"}`
	req := httptest.NewRequest(http.MethodPost, "/unmask/api/debug", strings.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("X-Real-IP", "1.2.3.4")
	rr := httptest.NewRecorder()
	h.DebugBeacon(rr, req)
	if rr.Code != http.StatusOK {
		t.Errorf("phase=load should be 200, got %d body=%s", rr.Code, rr.Body.String())
	}

	// A beacon without a token is rejected with 403 bad_token.
	noTok := `{"phase":"load"}`
	reqNoTok := httptest.NewRequest(http.MethodPost, "/unmask/api/debug", strings.NewReader(noTok))
	reqNoTok.Header.Set("Content-Type", "application/json")
	reqNoTok.Header.Set("X-Real-IP", "1.2.3.4")
	rrNoTok := httptest.NewRecorder()
	h.DebugBeacon(rrNoTok, reqNoTok)
	if rrNoTok.Code != http.StatusForbidden {
		t.Errorf("tokenless beacon should be 403, got %d", rrNoTok.Code)
	}

	bad := `{"phase":"haxxor"}`
	req2 := httptest.NewRequest(http.MethodPost, "/unmask/api/debug", strings.NewReader(bad))
	req2.Header.Set("Content-Type", "application/json")
	req2.Header.Set("X-Real-IP", "1.2.3.4")
	rr2 := httptest.NewRecorder()
	h.DebugBeacon(rr2, req2)
	if rr2.Code != http.StatusBadRequest {
		t.Errorf("invalid phase should be 400, got %d", rr2.Code)
	}

	// Confirm 1 row was INSERTed.
	row := h.DB.QueryRowContext(context.Background(), "SELECT count(*) FROM unmask_event WHERE phase='load'")
	var n int
	if err := row.Scan(&n); err != nil {
		t.Fatalf("count: %v", err)
	}
	if n != 1 {
		t.Errorf("expected 1 inserted event, got %d", n)
	}
}

// CaptchaNew: a, b in [1,20], token is 64 hex chars.
func TestCaptchaNew(t *testing.T) {
	h := newTestHandler(t)
	// Without a page's proof-of-load token there is no question: the
	// arithmetic fallback used to be a two-request script.
	bare := httptest.NewRecorder()
	h.CaptchaNew(bare, httptest.NewRequest(http.MethodGet, "/unmask/api/captcha/new", nil))
	if bare.Code != http.StatusForbidden {
		t.Fatalf("captcha/new without ct expected 403, got %d", bare.Code)
	}
	ct := agedCT(h.cfg().Secret.CaptchaSecretBase, "192.0.2.1") // httptest's RemoteAddr
	req := httptest.NewRequest(http.MethodGet, "/unmask/api/captcha/new?ct="+ct, nil)
	rr := httptest.NewRecorder()
	h.CaptchaNew(rr, req)
	if rr.Code != http.StatusOK {
		t.Fatalf("captcha/new expected 200, got %d", rr.Code)
	}
	if !strings.Contains(rr.Body.String(), `"ct":"`+ct+`"`) {
		t.Errorf("captcha/new did not hand the page's token back: %s", rr.Body.String())
	}
	var resp struct {
		A, B  int
		Token string
	}
	if err := json.Unmarshal(rr.Body.Bytes(), &resp); err != nil {
		t.Fatalf("json: %v", err)
	}
	if resp.A < 1 || resp.A > 20 || resp.B < 1 || resp.B > 20 {
		t.Errorf("a/b out of [1,20]: %+v", resp)
	}
	// token format is "<issued>.<hmac>": a unix-second timestamp, a dot, then
	// the 64-char sha256 hex (now IP/time-bound, see captcha.MathChallenge).
	issued, sig, ok := strings.Cut(resp.Token, ".")
	if !ok || issued == "" || len(sig) != 64 {
		t.Errorf("token format want <issued>.<64-hex sha256>, got %q", resp.Token)
	}
}

// AdminMyIP: skips rDNS resolution; verifies is_loopback=true via loopback IP.
func TestAdminMyIP(t *testing.T) {
	h := newTestHandler(t)
	req := httptest.NewRequest(http.MethodGet, "/unmask/admin/api/myip?ip=127.0.0.1", nil)
	rr := httptest.NewRecorder()
	h.AdminMyIP(rr, req)
	if rr.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d", rr.Code)
	}
	var resp map[string]any
	if err := json.Unmarshal(rr.Body.Bytes(), &resp); err != nil {
		t.Fatalf("json: %v", err)
	}
	if resp["family"] != "v4" {
		t.Errorf("family=v4 expected, got %v", resp["family"])
	}
	if resp["is_loopback"] != true {
		t.Errorf("is_loopback=true expected, got %v", resp["is_loopback"])
	}
}

// AdminMyIP invalid input.
func TestAdminMyIP_Invalid(t *testing.T) {
	h := newTestHandler(t)
	req := httptest.NewRequest(http.MethodGet, "/unmask/admin/api/myip?ip=zzz", nil)
	rr := httptest.NewRecorder()
	h.AdminMyIP(rr, req)
	if rr.Code != http.StatusBadRequest {
		t.Errorf("invalid ip should yield 400, got %d", rr.Code)
	}
}

// TestIPAllowed: exact + CIDR matching for admin_allowed_ips.
func TestIPAllowed(t *testing.T) {
	cases := []struct {
		name      string
		ip        string
		allowList []string
		want      bool
	}{
		{"empty list → allow all (compat)", "127.0.0.1", nil, true},
		{"empty list public → allow all", "1.2.3.4", nil, true},
		{"empty list invalid ip → allow all", "zzz", nil, true},
		{"exact match", "10.0.0.5", []string{"10.0.0.5"}, true},
		{"exact non-match", "10.0.0.6", []string{"10.0.0.5"}, false},
		{"CIDR /24 match", "10.0.0.99", []string{"10.0.0.0/24"}, true},
		{"CIDR /24 non-match", "10.0.1.99", []string{"10.0.0.0/24"}, false},
		{"v6 CIDR match", "2001:db8::1", []string{"2001:db8::/32"}, true},
		{"mixed list match later", "192.168.1.1", []string{"127.0.0.1", "192.168.1.0/24"}, true},
		{"non-empty list invalid IP rejected", "zzz", []string{"0.0.0.0/0"}, false},
		// A unix-socket peer reached without a forwarded header has an empty IP
		// (adminClientIP -> ""); an allow-all list still admits it, a specific
		// list does not (use the socket file's 0660 group for that).
		{"socket empty IP + allow-all → allowed", "", []string{"0.0.0.0/0", "::/0"}, true},
		{"socket empty IP + specific list → rejected", "", []string{"10.0.0.5"}, false},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			got := ipAllowed(c.ip, c.allowList)
			if got != c.want {
				t.Errorf("ipAllowed(%q, %v) = %v, want %v", c.ip, c.allowList, got, c.want)
			}
		})
	}
}

// TestAdminClientIPSocketPeer guards the unix-socket trust posture: a socket
// peer (no IP) is trusted like gunicorn / nginx set_real_ip_from unix:, so the
// web server's forwarded X-Real-IP is honored and admin_allowed_ips can match
// the real client.  An untrusted TCP peer's forwarded header is still ignored.
func TestAdminClientIPSocketPeer(t *testing.T) {
	cfg := settings.Settings{}
	// unix-socket peer (RemoteAddr "@") -> trust X-Real-IP set by the web server.
	req := httptest.NewRequest(http.MethodGet, "/unmask/admin/", nil)
	req.RemoteAddr = "@"
	req.Header.Set("X-Real-IP", "203.0.113.7")
	if got := adminClientIP(req, cfg); got != "203.0.113.7" {
		t.Errorf("adminClientIP(socket peer) = %q, want 203.0.113.7", got)
	}
	// untrusted TCP peer -> a spoofed X-Real-IP is ignored; the connecting IP wins.
	req2 := httptest.NewRequest(http.MethodGet, "/unmask/admin/", nil)
	req2.RemoteAddr = "198.51.100.9:5555"
	req2.Header.Set("X-Real-IP", "203.0.113.7")
	if got := adminClientIP(req2, cfg); got != "198.51.100.9" {
		t.Errorf("adminClientIP(untrusted TCP) = %q, want 198.51.100.9", got)
	}
	// socket peer with NO forwarded header -> "" (not the socket's "@"), so
	// ipAllowed treats it as a socket peer and an allow-all list admits it.
	req3 := httptest.NewRequest(http.MethodGet, "/unmask/admin/", nil)
	req3.RemoteAddr = "@"
	if got := adminClientIP(req3, cfg); got != "" {
		t.Errorf("adminClientIP(socket, no header) = %q, want empty", got)
	}
}

// A link-local IPv6 peer reaches a daemon that listens beyond the loopback
// over TCP, and Go names it with its zone.  It is not the web server on the
// unix socket: what it says of the client's address and of the host is not
// believed, and it does not read /metrics by naming the loopback.
func TestLinkLocalPeerIsNotTheUnixSocket(t *testing.T) {
	for addr, want := range map[string]bool{
		"":                      true,
		"@":                     true,
		"127.0.0.1:5555":        false,
		"[::1]:5555":            false,
		"[2001:db8::7]:5555":    false,
		"[fe80::1%eth0]:5555":   false,
		"[fe80::1%25eth0]:5555": false,
		"fe80::1%eth0":          false,
	} {
		if got := peerIsUnixSocket(addr); got != want {
			t.Errorf("peerIsUnixSocket(%q) = %v, want %v", addr, got, want)
		}
	}

	cfg := settings.Settings{}
	req := httptest.NewRequest(http.MethodGet, "/unmask/admin/", nil)
	req.RemoteAddr = "[fe80::1%eth0]:5555"
	req.Host = "daemon.internal:9477"
	req.Header.Set("X-Real-IP", "127.0.0.1")
	req.Header.Set("X-Forwarded-Host", "admin.example.com")
	if got := adminClientIP(req, cfg); got == "127.0.0.1" {
		t.Errorf("adminClientIP(link-local peer) = %q: the peer's X-Real-IP was believed", got)
	}
	if got := adminClientHost(req, cfg); got == "admin.example.com" {
		t.Errorf("adminClientHost(link-local peer) = %q: the peer's X-Forwarded-Host was believed", got)
	}

	h := &Handler{}
	h.settingsPtr.Store(&cfg)
	rec := httptest.NewRecorder()
	h.Metrics(rec, req)
	if rec.Code != http.StatusForbidden {
		t.Errorf("/metrics for a link-local peer that names the loopback: status %d, want 403", rec.Code)
	}
}

// TestResolveHostFilterEncodedCookie guards the multi-select host picker bug:
// the picker JS writes the cookie with encodeURIComponent, so a comma-joined
// host list arrives as "a%2Cb" — resolveHostFilter must percent-decode before
// splitting, otherwise two selected hosts collapse into one junk entry.
func TestResolveHostFilterEncodedCookie(t *testing.T) {
	req := httptest.NewRequest(http.MethodGet, "/unmask/admin/", nil)
	req.AddCookie(&http.Cookie{Name: "unmask_hosts", Value: "edge-tokyo-1%2Cedge-osaka-2"})
	got := resolveHostFilter(req)
	if len(got) != 2 || got[0] != "edge-tokyo-1" || got[1] != "edge-osaka-2" {
		t.Fatalf("resolveHostFilter = %v, want [edge-tokyo-1 edge-osaka-2]", got)
	}
	// a plain single value (= no encoding needed) still works.
	req2 := httptest.NewRequest(http.MethodGet, "/unmask/admin/", nil)
	req2.AddCookie(&http.Cookie{Name: "unmask_hosts", Value: "edge-tokyo-1"})
	if got := resolveHostFilter(req2); len(got) != 1 || got[0] != "edge-tokyo-1" {
		t.Fatalf("single host: resolveHostFilter = %v", got)
	}
}

// TestResolveSiteFilterEncodedCookie: an IPv6 site id keeps its colons through
// the encodeURIComponent / decode round-trip.
func TestResolveSiteFilterEncodedCookie(t *testing.T) {
	req := httptest.NewRequest(http.MethodGet, "/unmask/admin/", nil)
	req.AddCookie(&http.Cookie{Name: "unmask_site", Value: "2001%3Adb8%3A%3A1"})
	if got := resolveSiteFilter(req); got != "2001:db8::1" {
		t.Fatalf("resolveSiteFilter = %q, want 2001:db8::1", got)
	}
}

// TestResolveTZEncodedCookie: the picker JS writes the cookie via
// encodeURIComponent(), so "Asia/Tokyo" arrives as "Asia%2FTokyo".  Without a
// decode step the '%' fails the safety allowlist and the operator silently
// drops back to UTC -- the bug we are guarding against here.
func TestResolveTZEncodedCookie(t *testing.T) {
	cases := []struct{ cookie, wantTZ string }{
		{"Asia/Tokyo", "Asia/Tokyo"},
		{"Asia%2FTokyo", "Asia/Tokyo"},
		{"America%2FNew_York", "America/New_York"},
		{"Europe/London", "Europe/London"},
		{"auto", ""},
		{"browser", ""},
		{"", ""},
		{"%E6%97%A5%E6%9C%AC", ""}, // multi-byte junk falls through safety filter.
	}
	for _, c := range cases {
		req := httptest.NewRequest(http.MethodGet, "/unmask/admin/", nil)
		if c.cookie != "" {
			req.AddCookie(&http.Cookie{Name: "unmask_tz", Value: c.cookie})
		}
		if got := resolveTZ(req); got != c.wantTZ {
			t.Errorf("cookie=%q: resolveTZ = %q, want %q", c.cookie, got, c.wantTZ)
		}
	}
}

// navigationAcceptHdr: the Accept a browser sends when it moves to a page.
const navigationAcceptHdr = "text/html,application/xhtml+xml,application/xml;q=0.9,image/avif,image/webp,*/*;q=0.8"

// TestIsHTMLNavigation drives the client-type detector used by
// ServeChallengeOrJSON.  Browser document navigation -> HTML challenge;
// fetch / XHR / explicit JSON Accept -> JSON 403.
func TestIsHTMLNavigation(t *testing.T) {
	mk := func(method string, headers map[string]string) *http.Request {
		req := httptest.NewRequest(method, "/api/foo", nil)
		for k, v := range headers {
			req.Header.Set(k, v)
		}
		return req
	}
	cases := []struct {
		name string
		req  *http.Request
		want bool
	}{
		{
			"browser navigation: Sec-Fetch-Dest=document",
			mk("GET", map[string]string{"Sec-Fetch-Dest": "document", "Accept": "text/html"}),
			true,
		},
		{
			"iframe load also HTML",
			mk("GET", map[string]string{"Sec-Fetch-Dest": "iframe"}),
			true,
		},
		{
			"fetch / XHR: Sec-Fetch-Dest=empty",
			mk("POST", map[string]string{"Sec-Fetch-Dest": "empty", "Accept": "*/*"}),
			false,
		},
		{
			"CORS POST without Sec-Fetch-Dest still classifies via Sec-Fetch-Mode",
			mk("POST", map[string]string{"Sec-Fetch-Mode": "cors", "Accept": "*/*"}),
			false,
		},
		{
			"explicit JSON Accept on POST is not HTML",
			mk("POST", map[string]string{"Accept": "application/json"}),
			false,
		},
		{
			"legacy GET with no fetch metadata + Accept text/html",
			mk("GET", map[string]string{"Accept": "text/html"}),
			true,
		},
		{
			"bare GET with no headers falls back to method (HTML)",
			mk("GET", map[string]string{}),
			true,
		},
		{
			"bare POST with no headers falls back to method (not HTML)",
			mk("POST", map[string]string{}),
			false,
		},
		// A site's service worker that answers a navigation by asking for
		// it itself: the destination is "empty", as a fetch's is.
		{
			"a navigation passed on by a service worker",
			mk("GET", map[string]string{"Sec-Fetch-Dest": "empty", "Sec-Fetch-Mode": "navigate", "Accept": navigationAcceptHdr}),
			true,
		},
		{
			"a form passed on by a service worker",
			mk("POST", map[string]string{"Sec-Fetch-Dest": "empty", "Sec-Fetch-Mode": "navigate", "Accept": navigationAcceptHdr}),
			true,
		},
		{
			"a navigation a service worker made anew",
			mk("GET", map[string]string{"Sec-Fetch-Dest": "empty", "Sec-Fetch-Mode": "same-origin", "Accept": navigationAcceptHdr}),
			true,
		},
		// ... and what a page asks for itself, which no tab will show.
		{
			"a fetch held to the site's own origin",
			mk("GET", map[string]string{"Sec-Fetch-Dest": "empty", "Sec-Fetch-Mode": "same-origin", "Accept": "*/*"}),
			false,
		},
		{
			"such a fetch for a piece of HTML",
			mk("GET", map[string]string{"Sec-Fetch-Dest": "empty", "Sec-Fetch-Mode": "same-origin", "Accept": "text/html"}),
			false,
		},
		{
			"such a fetch that takes XHTML before HTML",
			mk("GET", map[string]string{"Sec-Fetch-Dest": "empty", "Sec-Fetch-Mode": "same-origin", "Accept": "application/xhtml+xml, text/html"}),
			false,
		},
		{
			"a script that loads whole pages by fetch",
			mk("GET", map[string]string{"Sec-Fetch-Dest": "empty", "Sec-Fetch-Mode": "cors", "Accept": "text/html, application/xhtml+xml"}),
			false,
		},
		{
			"a fetch with no word of its mode",
			mk("GET", map[string]string{"Sec-Fetch-Dest": "empty", "Accept": navigationAcceptHdr}),
			false,
		},
		{
			"an image, whatever its Accept says",
			mk("GET", map[string]string{"Sec-Fetch-Dest": "image", "Sec-Fetch-Mode": "same-origin", "Accept": navigationAcceptHdr}),
			false,
		},
	}
	for _, c := range cases {
		got := isHTMLNavigation(c.req)
		if got != c.want {
			t.Errorf("%s: got %v want %v", c.name, got, c.want)
		}
	}
}

// TestServeChallengeOrJSON_NonHTMLClient verifies the JSON path: API
// client gets application/json with a parseable body carrying challenge_url,
// retry_after, and reason -- here off the rate path, so with 429.  This is
// the regression guard against the pre-v0.1 405 + "Method Not Allowed" leak.
func TestServeChallengeOrJSON_NonHTMLClient(t *testing.T) {
	h := newTestHandler(t)
	req := httptest.NewRequest(http.MethodPost, "/unmask/_rl/api/foo", strings.NewReader(`{"any":"body"}`))
	req.Header.Set("Sec-Fetch-Dest", "empty")
	req.Header.Set("Sec-Fetch-Mode", "cors")
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("X-Real-IP", "1.2.3.4")

	rr := httptest.NewRecorder()
	h.ServeChallengeOrJSON(rr, req)

	if rr.Code != http.StatusTooManyRequests {
		t.Fatalf("status: got %d want 429 (the request came off the rate path)", rr.Code)
	}
	if ct := rr.Header().Get("Content-Type"); !strings.HasPrefix(ct, "application/json") {
		t.Errorf("Content-Type = %q, want application/json*", ct)
	}
	if rr.Header().Get("Retry-After") != "600" {
		t.Errorf("Retry-After = %q, want 600", rr.Header().Get("Retry-After"))
	}
	if rr.Header().Get("X-Robots-Tag") == "" {
		t.Errorf("X-Robots-Tag missing")
	}
	var body map[string]any
	if err := json.Unmarshal(rr.Body.Bytes(), &body); err != nil {
		t.Fatalf("body not JSON: %v\n%s", err, rr.Body.String())
	}
	if body["error"] != "challenge_required" {
		t.Errorf("error = %v, want challenge_required", body["error"])
	}
	chURL, _ := body["challenge_url"].(string)
	if !strings.HasPrefix(chURL, "/unmask/challenge/") {
		t.Errorf("challenge_url = %q, want prefix /unmask/challenge/", chURL)
	}
	// _rl/api/foo -> orig_path /api/foo -> challenge_url should embed it.
	if !strings.Contains(chURL, "_orig=") {
		t.Errorf("challenge_url missing _orig= query: %q", chURL)
	}
	if body["reason"] != "rate_limit" {
		t.Errorf("reason = %v, want rate_limit (path was /_rl/...)", body["reason"])
	}
	if body["retry_after"].(float64) != 600 {
		t.Errorf("retry_after = %v, want 600", body["retry_after"])
	}
}

// TestChallengeStatusByPath pins which challenge answers 429: the one that
// came off the rate path (/_rl/), in either form.  Every other challenge stays
// 403 -- a page to pass, not a request to come back later, which curl --retry
// and crawler frameworks would act on by themselves.
func TestChallengeStatusByPath(t *testing.T) {
	h := newTestHandler(t)
	for _, tc := range []struct {
		name, path string
		page       bool
		want       int
	}{
		{"page", "/unmask/challenge/?_orig=%2Fdocs%2F", true, http.StatusForbidden},
		{"page off the rate path", "/unmask/_rl/docs/", true, http.StatusTooManyRequests},
		{"api", "/unmask/challenge/?_orig=%2Fapi%2Ffoo", false, http.StatusForbidden},
		{"api off the rate path", "/unmask/_rl/api/foo", false, http.StatusTooManyRequests},
	} {
		t.Run(tc.name, func(t *testing.T) {
			req := httptest.NewRequest(http.MethodGet, tc.path, nil)
			if tc.page {
				req.Header.Set("Sec-Fetch-Dest", "document")
			} else {
				req.Header.Set("Sec-Fetch-Dest", "empty")
				req.Header.Set("Sec-Fetch-Mode", "cors")
			}
			req.Header.Set("X-Real-IP", "192.0.2.10")
			rr := httptest.NewRecorder()
			h.ServeChallengeOrJSON(rr, req)
			if rr.Code != tc.want {
				t.Errorf("status %d, want %d", rr.Code, tc.want)
			}
			if rr.Header().Get("Retry-After") == "" {
				t.Error("no Retry-After")
			}
		})
	}
	// Each answer records its event from a goroutine of its own; wait for the
	// four so none is still writing when the test's database goes.
	deadline := time.Now().Add(5 * time.Second)
	for n := 0; n < 4 && time.Now().Before(deadline); time.Sleep(20 * time.Millisecond) {
		if err := h.DB.QueryRow(`SELECT COUNT(*) FROM unmask_event`).Scan(&n); err != nil {
			t.Fatal(err)
		}
	}
}

// TestServeChallengeOrJSON_HTMLClient verifies the HTML challenge path stays
// the default for browser navigation.  We don't exercise the full HTML body
// (= templates / placeholders need more setup); we just check the response
// is HTML-shaped rather than JSON.
func TestServeChallengeOrJSON_HTMLClient(t *testing.T) {
	h := newTestHandler(t)
	req := httptest.NewRequest(http.MethodGet, "/unmask/challenge/", nil)
	req.Header.Set("Sec-Fetch-Dest", "document")
	req.Header.Set("Accept", "text/html")
	req.Header.Set("X-Real-IP", "1.2.3.4")

	rr := httptest.NewRecorder()
	h.ServeChallengeOrJSON(rr, req)

	// HTML branch may 500 if the embedded asset isn't loaded in this test
	// (= newTestHandler doesn't wire up assets).  Either way it must NOT be
	// a JSON 403 with the API shape.
	if ct := rr.Header().Get("Content-Type"); strings.HasPrefix(ct, "application/json") {
		t.Errorf("HTML client got JSON Content-Type %q (= took the API branch by mistake)", ct)
	}
}

// On a site whose service worker passes navigations on, the answer to a
// challenged one fills the visitor's tab: it is the page, not the JSON a
// fetch gets.  The worker's own forms of the request, the plain navigation
// beside them, and a fetch of the page's for the opposite.
func TestANavigationAServiceWorkerPassesOnGetsThePage(t *testing.T) {
	for _, c := range []struct {
		name, method, dest, mode, accept, want string
	}{
		{"no worker", http.MethodGet, "document", "navigate", navigationAcceptHdr, "text/html"},
		{"passed on", http.MethodGet, "empty", "navigate", navigationAcceptHdr, "text/html"},
		{"made anew", http.MethodGet, "empty", "same-origin", navigationAcceptHdr, "text/html"},
		{"a form passed on", http.MethodPost, "empty", "navigate", navigationAcceptHdr, "text/html"},
		{"a fetch", http.MethodGet, "empty", "cors", "*/*", "application/json"},
		{"a fetch of its own origin", http.MethodGet, "empty", "same-origin", "*/*", "application/json"},
	} {
		t.Run(c.name, func(t *testing.T) {
			h := newTestHandler(t)
			serve := func(name string, answer http.HandlerFunc) {
				req := httptest.NewRequest(c.method, "/unmask/challenge/", nil)
				req.Header.Set("X-Original-Host", "shop.example.com")
				req.Header.Set("X-Original-URI", "/news")
				req.Header.Set("X-Real-IP", "203.0.113.7")
				req.Header.Set("Sec-Fetch-Site", "same-origin")
				req.Header.Set("Sec-Fetch-Dest", c.dest)
				req.Header.Set("Sec-Fetch-Mode", c.mode)
				req.Header.Set("Accept", c.accept)
				rr := httptest.NewRecorder()
				answer(rr, req)
				if ct := rr.Header().Get("Content-Type"); !strings.HasPrefix(ct, c.want) {
					t.Errorf("%s: answered as %s, want %s: %.80s", name, ct, c.want, rr.Body.String())
				}
			}
			serve("the challenge", h.ServeChallengeOrJSON)
			serve("the ban's page", h.ServeBanDeny)
		})
	}
}

// A proof-of-load token earns one pass.  The second submit with the same ct
// is refused as stale even though its signal would pass: one fetch of the
// challenge page, one cookie.
func TestVerifyJSON_CtSingleUse(t *testing.T) {
	h := newTestHandler(t)
	ct := agedCT("test-base", "1.2.3.4")
	post := func(ip string) *httptest.ResponseRecorder {
		body := `{"token":"x","ct":"` + ct + `","sig":{"hasMouseEvents":true,"clickAt":3000,"mouseTrail":[[10,10,1],[40,33,80],[70,55,160],[100,77,240],[130,99,320]],"windowSize":[1440,900]}}`
		req := httptest.NewRequest(http.MethodPost, "/unmask/api/verify", strings.NewReader(body))
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("X-Real-IP", ip)
		rr := httptest.NewRecorder()
		h.VerifyJSON(rr, req)
		return rr
	}
	if rr := post("1.2.3.4"); rr.Code != http.StatusOK {
		t.Fatalf("first submit: expected 200, got %d body=%s", rr.Code, rr.Body.String())
	}
	rr := post("1.2.3.4")
	if rr.Code != http.StatusForbidden || !strings.Contains(rr.Body.String(), "stale_challenge") {
		t.Fatalf("second submit with the same ct: expected 403 stale_challenge, got %d body=%s", rr.Code, rr.Body.String())
	}
	for _, c := range rr.Result().Cookies() {
		if c.Name == "_bv" {
			t.Fatal("a second _bv was issued on a consumed proof-of-load token")
		}
	}
}

// The proof-of-load token is bound to the client the page was served to, the
// way its pass will be: the page fetched through one address and the answer
// posted through another is refused, with no cookie.  (A client whose
// requests leave through the exits of one relay is bound to the relay's key
// on both, TestVerifyJSON_BindKeyHeader.)
func TestVerifyJSON_CtBoundToAddress(t *testing.T) {
	h := newTestHandler(t)
	// Issued while serving the page to one address...
	ct := agedCT("test-base", "198.51.100.7")
	// ...posted back from another.
	body := `{"token":"x","ct":"` + ct + `","sig":{"hasMouseEvents":true,"clickAt":3000,"mouseTrail":[[10,10,1],[40,33,80],[70,55,160],[100,77,240],[130,99,320]],"windowSize":[1440,900]}}`
	req := httptest.NewRequest(http.MethodPost, "/unmask/api/verify", strings.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("X-Real-IP", "203.0.113.77")
	rr := httptest.NewRecorder()
	h.VerifyJSON(rr, req)
	if rr.Code != http.StatusForbidden || !strings.Contains(rr.Body.String(), "stale_challenge") {
		t.Fatalf("a verify from another address: want 403 stale_challenge, got %d body=%s", rr.Code, rr.Body.String())
	}
	for _, c := range rr.Result().Cookies() {
		if c.Name == "_bv" {
			t.Fatalf("a _bv was issued to the other address: %q", c.Value)
		}
	}
}

// With nginx's bind key on the request (X-Unmask-Bind-Key, from http.inc's
// $unmask_bind_key: a relay's published egress range for a client inside one)
// the cookie is bound to that key, not to the address the relay used for this
// one request -- so the plugin, verifying with the same variable, accepts it
// from every address in the range.
func TestVerifyJSON_BindKeyHeader(t *testing.T) {
	h := newTestHandler(t)
	ct := agedCTFor("test-base", "192.0.2.192/26", "example.com", settings.RateChallengeCaptchaOnly) // the page was served under the same key
	body := `{"token":"x","ct":"` + ct + `","sig":{"hasMouseEvents":true,"clickAt":3000,"mouseTrail":[[10,10,1],[40,33,80],[70,55,160],[100,77,240],[130,99,320]],"windowSize":[1440,900]}}`
	req := httptest.NewRequest(http.MethodPost, "/unmask/api/verify", strings.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("X-Real-IP", "192.0.2.200")
	req.Header.Set("X-Unmask-Bind-Key", "192.0.2.192/26")
	rr := httptest.NewRecorder()
	h.VerifyJSON(rr, req)
	if rr.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d body=%s", rr.Code, rr.Body.String())
	}
	var bv string
	for _, c := range rr.Result().Cookies() {
		if c.Name == "_bv" {
			bv = c.Value
		}
	}
	if bv == "" {
		t.Fatal("expected a _bv cookie")
	}
	secret := h.cfg().Secret.BVSecret
	if !cookies.Verify(bv, secret, "192.0.2.192/26", "example.com", 7*86400, 14*86400, 16) {
		t.Errorf("the cookie must verify against the bind key the request carried; value %q", bv)
	}
	if cookies.Verify(bv, secret, "192.0.2.200", "example.com", 7*86400, 14*86400, 16) {
		t.Errorf("the cookie must not be bound to the request's address when a bind key was given; value %q", bv)
	}
	// Without the header the address is the key, as before.
	if got := bindKeyFor(httptest.NewRequest(http.MethodGet, "/", nil)); got == "" || strings.Contains(got, "/") {
		t.Errorf("bindKeyFor without a header must be the address, got %q", got)
	}
}
