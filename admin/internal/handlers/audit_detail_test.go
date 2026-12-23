package handlers

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/unmask-sh/unmask/admin/internal/user"
)

func TestAuditDetailText(t *testing.T) {
	update := `{"role":"admin","email":"new@example.com","alert_opt_out":false,"password_changed":true,"before":{"role":"viewer","email":""}}`
	for _, tc := range []struct {
		detail    string
		addresses bool
		want      string
	}{
		{update, true, `role: viewer → admin, email: "" → new@example.com, alert_opt_out: false, password_changed: true`},
		{update, false, `role: viewer → admin, email: *** → ***, alert_opt_out: false, password_changed: true`},
		{`{"reason":"seen in the log","duration_sec":3600}`, false, `reason: seen in the log, duration_sec: 3600`},
		{`{"count":2,"clients":["198.18.0.1 t13d","198.18.0.2"]}`, false, `count: 2, clients: [198.18.0.1 t13d, 198.18.0.2]`},
		{`{"applied":[{"name":"0056_a","seconds":0},{"name":"0057_b","seconds":0.35}]}`, false, `applied: [0056_a (0 s), 0057_b (0.35 s)]`},
		{`{"disabled":[],"rules":{"a":1},"note":"","until":null}`, false, `disabled: [], rules: {"a":1}, note: "", until: null`},
		{`203.0.113.9`, false, `203.0.113.9`},
		{`{"reason":"cut of`, false, `{"reason":"cut of`},
		{``, false, ``},
	} {
		if got := auditDetailText(tc.detail, tc.addresses); got != tc.want {
			t.Errorf("%s\n got %s\nwant %s", tc.detail, got, tc.want)
		}
	}
}

// The page showed what a save of the settings changed and a dash for every
// other row: who gave an account which role was in the database only.
func TestAuditPageShowsWhatAnEditOfAUserChanged(t *testing.T) {
	h := auditedHandler(t)
	was := user.AccountEdit{Role: user.RoleViewer, Email: "old@example.com"}
	now := user.AccountEdit{Role: user.RoleAdmin, Email: "new@example.com"}
	h.UserRepo.Record(context.Background(), 1, "root", "user_update", "carol", userUpdateDetail(was, now))
	for role, address := range map[string]bool{user.RoleSuperadmin: true, user.RoleAdmin: false} {
		rr := httptest.NewRecorder()
		h.AdminAuditIndex(rr, asRole(httptest.NewRequest(http.MethodGet, "/unmask/admin/audit/", nil), role))
		body := rr.Body.String()
		if rr.Code != http.StatusOK || !strings.Contains(body, "role: viewer → admin") {
			t.Errorf("%s: %d, the row does not say which role the account got", role, rr.Code)
		}
		if got := strings.Contains(body, "new@example.com"); got != address {
			t.Errorf("%s: the account's address is on the page: %v, want %v", role, got, address)
		}
	}
}
