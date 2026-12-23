package handlers

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strconv"
	"testing"
	"time"

	"github.com/unmask-sh/unmask/admin/internal/dashboard"
	"github.com/unmask-sh/unmask/admin/internal/events"
	"github.com/unmask-sh/unmask/admin/internal/mail"
	"github.com/unmask-sh/unmask/admin/internal/notifier"
	"github.com/unmask-sh/unmask/admin/internal/outbound"
	"github.com/unmask-sh/unmask/admin/internal/settings"
)

// restoreRow writes an audit row that restores s, and returns its id.
func restoreRow(t *testing.T, h *Handler, uid int64, s settings.Settings) int64 {
	t.Helper()
	body, err := settings.MarshalYAML(s)
	if err != nil {
		t.Fatal(err)
	}
	det, _ := json.Marshal(AuditSettingsDetail{Section: "notifications", Before: body, After: body})
	h.UserRepo.Record(context.Background(), uid, "auditor", "settings_save", "notifications", string(det))
	row, _ := latestAudit(t, h, "settings_save")
	return row.ID
}

func restore(h *Handler, uid, id int64) *httptest.ResponseRecorder {
	rr := httptest.NewRecorder()
	h.AdminAuditRestore(rr, asSuperadmin(httptest.NewRequest(http.MethodPost, "/unmask/admin/audit/restore?id="+strconv.FormatInt(id, 10), nil), uid))
	return rr
}

// "Restore this state" put the settings back into config.yml and on the
// pages, and nothing told what runs on a copy of them: the alerts went on to
// the address that had just been taken back, until the daemon was restarted.
func TestARestoreReachesTheLiveParts(t *testing.T) {
	h, cfgPath, uid := auditHandler(t)
	prev := outbound.Current()
	t.Cleanup(func() { outbound.SetPolicy(prev) })
	hits := make(chan string, 8)
	hook := func(name string) *httptest.Server {
		s := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { hits <- name }))
		t.Cleanup(s.Close)
		return s
	}
	right, wrong := hook("the restored address"), hook("the address from before the restore")
	// One event of a node the restored settings leave out of the statistics.
	t.Cleanup(func() { dashboard.SetDisabledHosts(nil) })
	if err := events.Insert(context.Background(), h.DB, &events.Event{Site: "default", Host: "retired-node", OccurredAt: time.Now().Add(-time.Minute), IPPacked: events.PackIP("198.51.100.9"), Phase: string(events.PhaseServe), JA4Verdict: "none"}); err != nil {
		t.Fatal(err)
	}
	counted := func() int {
		t.Helper()
		rows, err := dashboard.VerdictDistribution(context.Background(), h.DB, "default", nil, 24)
		if err != nil {
			t.Fatal(err)
		}
		n := 0
		for _, r := range rows {
			n += r.Count
		}
		return n
	}

	good := h.snapshotSettings()
	good.Notifications.URL, good.Notifications.Format, good.Notifications.BanEvents = right.URL, "generic", true
	good.Outbound.AllowLoopback, good.Outbound.DenyPrivate = true, true
	good.Hosts.Disabled = []string{"retired-node"}
	id := restoreRow(t, h, uid, good)

	bad := good
	bad.Notifications.URL, bad.SMTP.Host, bad.Outbound.DenyPrivate, bad.Hosts.Disabled = wrong.URL, "", false, nil
	if err := settings.Save(bad, cfgPath); err != nil {
		t.Fatal(err)
	}
	h.SetSettings(bad)
	h.Notifier, h.Mailer = notifier.New(notifier.Config{}), mail.New(mail.Config{})
	h.applyLiveSettings(bad)
	if n := counted(); n != 1 {
		t.Fatalf("the statistics count %d event(s) of the node before the restore, want 1", n)
	}

	if rr := restore(h, uid, id); rr.Code != http.StatusFound || h.cfg().Notifications.URL != right.URL {
		t.Fatalf("the restore did not go through: %d, url %q", rr.Code, h.cfg().Notifications.URL)
	}
	h.Notifier.BanCreated("198.51.100.7", "", "manual", "a test", "auditor")
	select {
	case got := <-hits:
		if got != "the restored address" {
			t.Errorf("a ban's alert went to %s", got)
		}
	case <-time.After(10 * time.Second):
		t.Error("a ban's alert went nowhere")
	}
	if !h.Mailer.Enabled() {
		t.Error("the restored mail relay is not in use")
	}
	if !outbound.Current().DenyPrivate {
		t.Error("the restored outbound.deny_private is not in force")
	}
	if n := counted(); n != 0 {
		t.Errorf("the restored settings leave the node out of the statistics, which count %d event(s) of it", n)
	}
}
