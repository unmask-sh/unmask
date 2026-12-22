package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"sort"
	"strings"
	"testing"
	"time"

	"github.com/unmask-sh/unmask/admin/internal/db"
	"github.com/unmask-sh/unmask/admin/internal/events"
	"github.com/unmask-sh/unmask/admin/internal/settings"
)

// mcpRoundTrip feeds newline-delimited JSON-RPC requests to a server with no
// DB behind it (protocol-level tests never touch storage) and returns the
// decoded responses in order.
func mcpRoundTrip(t *testing.T, lines ...string) []rpcResponse {
	t.Helper()
	srv := &mcpServer{logw: &bytes.Buffer{}}
	var out bytes.Buffer
	in := strings.NewReader(strings.Join(lines, "\n") + "\n")
	if err := srv.serve(in, &out); err != nil {
		t.Fatalf("serve: %v", err)
	}
	var resps []rpcResponse
	dec := json.NewDecoder(&out)
	for dec.More() {
		var r rpcResponse
		if err := dec.Decode(&r); err != nil {
			t.Fatalf("decode response: %v", err)
		}
		resps = append(resps, r)
	}
	return resps
}

func TestMCPInitializeAndToolsList(t *testing.T) {
	resps := mcpRoundTrip(t,
		`{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-06-18","capabilities":{}}}`,
		`{"jsonrpc":"2.0","method":"notifications/initialized"}`,
		`{"jsonrpc":"2.0","id":2,"method":"tools/list"}`,
		`{"jsonrpc":"2.0","id":3,"method":"ping"}`,
	)
	// The notification must not produce a response: 3 replies for 4 lines.
	if len(resps) != 3 {
		t.Fatalf("expected 3 responses, got %d", len(resps))
	}
	init, ok := resps[0].Result.(map[string]any)
	if !ok {
		t.Fatalf("initialize result is %T", resps[0].Result)
	}
	if init["protocolVersion"] != mcpProtocolVersion {
		t.Errorf("protocolVersion = %v", init["protocolVersion"])
	}
	si, _ := init["serverInfo"].(map[string]any)
	if si["name"] != "unmask" {
		t.Errorf("serverInfo.name = %v", si["name"])
	}

	list, _ := resps[1].Result.(map[string]any)
	tools, _ := list["tools"].([]any)
	if len(tools) != 6 {
		t.Fatalf("expected 6 tools, got %d", len(tools))
	}
	// Every tool must carry the three fields clients require.
	for _, raw := range tools {
		tool := raw.(map[string]any)
		for _, k := range []string{"name", "description", "inputSchema"} {
			if _, ok := tool[k]; !ok {
				t.Errorf("tool %v lacks %s", tool["name"], k)
			}
		}
	}
}

func TestMCPUnknownMethodAndTool(t *testing.T) {
	resps := mcpRoundTrip(t,
		`{"jsonrpc":"2.0","id":1,"method":"resources/list"}`,
		`{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"no_such_tool","arguments":{}}}`,
	)
	if len(resps) != 2 {
		t.Fatalf("expected 2 responses, got %d", len(resps))
	}
	if resps[0].Error == nil || resps[0].Error.Code != -32601 {
		t.Errorf("unknown method should be -32601, got %+v", resps[0].Error)
	}
	// An unknown TOOL is a tool-level error (isError result), not an RPC error.
	if resps[1].Error != nil {
		t.Fatalf("unknown tool must not be an RPC error: %+v", resps[1].Error)
	}
	res, _ := resps[1].Result.(map[string]any)
	if res["isError"] != true {
		t.Errorf("unknown tool should set isError, got %v", res)
	}
}

// TestMCPEventsFilterByAddressOrNetwork: the address filter takes one address
// or a network, and anything else is an error that says so: a filter that is
// dropped answers with every visitor's events, as if they were that address's.
func TestMCPEventsFilterByAddressOrNetwork(t *testing.T) {
	ctx := context.Background()
	srv := &mcpServer{conn: openStatsTestDB(t)}
	for _, ip := range []string{"203.0.113.7", "203.0.113.9", "198.51.100.9", "2001:db8::7"} {
		if err := events.Insert(ctx, srv.conn, &events.Event{IPPacked: events.PackIP(ip), Phase: "serve"}); err != nil {
			t.Fatal(err)
		}
	}
	for ip, want := range map[string]int{
		"": 4, "203.0.113.7": 1, "203.0.113.": 2, "203.0.113.0/24": 2, "2001:db8::/32": 1, "192.0.2.0/24": 0,
	} {
		res, err := srv.runTool(ctx, "unmask_events", json.RawMessage(fmt.Sprintf(`{"ip":%q}`, ip)))
		if err != nil {
			t.Errorf("events of %q: %v", ip, err)
			continue
		}
		if got := res.(map[string]any)["count"]; got != want {
			t.Errorf("events of %q: %v, want %d", ip, got, want)
		}
	}
	for _, ip := range []string{"203.0.113.777", "203", "the office"} {
		if res, err := srv.runTool(ctx, "unmask_events", json.RawMessage(fmt.Sprintf(`{"ip":%q}`, ip))); err == nil || !strings.Contains(err.Error(), "203.0.113.0/24") {
			t.Errorf("events of %q: want an error that says what it takes, got %v: %v", ip, err, res)
		}
	}
}

// TestMCPSettingsSummaryRedaction proves the summary is an allowlist: seed
// every secret-carrying field with a marker and require the marshalled output
// to be free of it.
func TestMCPSettingsSummaryRedaction(t *testing.T) {
	const marker = "SECRET-MARKER-3f9c"
	var s settings.Settings
	s.Secret.BVSecret = marker
	s.Secret.CaptchaSecretBase = marker
	s.DB.MariaDB.Password = marker
	s.SMTP.Password = marker
	s.CommunityBans.Token = marker
	s.DB.Driver = "sqlite"
	s.Nginx.BypassIPEnabledPresets = []string{"google-common"}

	body, err := json.Marshal(mcpSettingsSummary(s))
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(body), marker) {
		t.Fatalf("settings summary leaked a secret: %s", body)
	}
	if !strings.Contains(string(body), `"driver":"sqlite"`) {
		t.Errorf("expected db driver in summary: %s", body)
	}
	if !strings.Contains(string(body), "google-common") {
		t.Errorf("expected preset names in summary: %s", body)
	}
}

// unmask_lookup_ip finds the ban on the network that holds the address, and
// both ban answers say how a row is enforced and whether it is in force: a
// row keeps an empty action for its source's default, and a lapsed one stays
// in the table.
func TestMCPBansNameTheNetworkAndTheirStanding(t *testing.T) {
	old := net.DefaultResolver // no name lookup leaves this test
	net.DefaultResolver = &net.Resolver{PreferGo: true, Dial: func(context.Context, string, string) (net.Conn, error) {
		return nil, errors.New("no network in a test")
	}}
	t.Cleanup(func() { net.DefaultResolver = old })

	srv := &mcpServer{conn: openStatsTestDB(t)}
	srv.settings.Nginx.Bans.ManualDefaultAction = "captcha_only"
	now := time.Now().Unix()
	for _, b := range []db.Ban{
		{IP: "2001:db8:1:2::/64", Source: "manual", Reason: "network", Scope: "ip_only", BannedAt: now - 60},
		{IP: "2001:db8:1:2::5", Source: "honeypot", Reason: "address", Action: "deny", Scope: "ip_only", BannedAt: now - 30, ExpiresAt: now - 10},
	} {
		if err := srv.conn.Gorm.Create(&b).Error; err != nil {
			t.Fatal(err)
		}
	}
	want := `[{"Reason":"network","Action":"captcha_only","Active":true},{"Reason":"address","Action":"deny","Active":false}]`
	for _, c := range []struct {
		tool string
		args string
	}{
		{"unmask_lookup_ip", `{"ip":"2001:DB8:1:2::5"}`},
		{"unmask_bans", `{}`},
	} {
		got, err := srv.runTool(t.Context(), c.tool, json.RawMessage(c.args))
		if err != nil {
			t.Fatal(err)
		}
		js, err := json.Marshal(got.(map[string]any)["bans"])
		if err != nil {
			t.Fatal(err)
		}
		var rows []struct {
			Reason, Action string
			Active         bool
		}
		if err := json.Unmarshal(js, &rows); err != nil {
			t.Fatal(err)
		}
		sort.SliceStable(rows, func(i, j int) bool { return rows[i].Active && !rows[j].Active })
		if js, _ = json.Marshal(rows); string(js) != want {
			t.Errorf("%s: %s, want %s", c.tool, js, want)
		}
	}
}
