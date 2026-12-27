package handlers

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/unmask-sh/unmask/admin/internal/ipgeo"
	"github.com/unmask-sh/unmask/admin/internal/notifier"
	"github.com/unmask-sh/unmask/admin/internal/settings"
)

// inboxLines collects what the notifier hands the notification list.
type inboxLines struct{ got chan map[string]any }

func (c *inboxLines) Add(event string, fields map[string]any) {
	fields["_event"] = event
	c.got <- fields
}

// A country or network rule set to deny takes a shared link's card away as the
// challenge does, and the notification list said nothing of it: only the
// challenge was counted.
func TestDeniedLinkPreviewsAreTold(t *testing.T) {
	t.Setenv("UNMASK_TEST_GEO_OVERRIDE", "192.0.2.5:US:64500")
	const card = "Slackbot-LinkExpanding 1.0 (+https://api.slack.com/robots)"
	const chrome = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/149.0.0.0 Safari/537.36"
	type visit struct {
		path, ua string
		byName   bool
	}
	run := func(geoAction, asnDefault string, v visit) map[string]any {
		t.Helper()
		h := newTestHandler(t)
		h.IPGeo = ipgeo.Open("", "")
		ib := &inboxLines{got: make(chan map[string]any, 8)}
		h.Notifier = notifier.New(notifier.Config{}).WithInbox(ib)
		s := h.snapshotSettings()
		s.Server.BasePath = "/unmask"
		if geoAction != "" {
			s.Nginx.Geo = settings.GeoConfig{Rules: []settings.GeoRule{{Country: "US", Action: geoAction, Enabled: true}}}
		}
		s.Nginx.Asn = settings.AsnConfig{DefaultAction: asnDefault}
		h.SetSettings(s)
		for i := 0; i < 5; i++ {
			r := httptest.NewRequest(http.MethodGet, v.path, nil)
			r.RemoteAddr = "192.0.2.5:5000"
			r.Header.Set("User-Agent", v.ua)
			if v.byName {
				r.Header.Set("X-Unmask-Named-Rescue", "1")
			}
			w := httptest.NewRecorder()
			if strings.Contains(v.path, "/_deny/") {
				h.ServeAxisDeny(w, r)
				if w.Code != http.StatusForbidden {
					t.Fatalf("%s: status %d", v.path, w.Code)
				}
			} else {
				h.ServeChallenge(w, r)
			}
		}
		select {
		case f := <-ib.got:
			return f
		case <-time.After(300 * time.Millisecond):
			return nil
		}
	}
	const denied, challenged = "/unmask/_deny/posts/1", "/unmask/challenge/?_orig=%2Fposts%2F1"
	for _, c := range []struct {
		name, geo, asn string
		v              visit
		axis           string // "" = nothing is told
	}{
		{"a country rule that denies", settings.RateChallengeDeny, "", visit{denied, card, true}, "geo"},
		{"the ASN default, denying", "", settings.RateChallengeDeny, visit{denied, card, true}, "asn"},
		{"a country rule that challenges", settings.RateChallengeCaptchaOnly, "", visit{challenged, card, true}, "geo"},
		{"the ASN default, challenging", "", settings.RateChallengeCaptchaOnly, visit{challenged, card, true}, "asn"},
		{"a browser the rule denies", settings.RateChallengeDeny, "", visit{denied, chrome, false}, ""},
		{"a deny of something else", "", "", visit{denied, card, true}, ""},
	} {
		f := run(c.geo, c.asn, c.v)
		if c.axis == "" {
			if f != nil {
				t.Errorf("%s: told %v", c.name, f)
			}
			continue
		}
		if f == nil || f["axis"] != c.axis || f["count"] != int64(5) || !strings.HasPrefix(toText(f["crawlers"]), "Slackbot") {
			t.Errorf("%s: told %v, want five of Slackbot's by %s", c.name, f, c.axis)
		}
	}
}

func toText(v any) string {
	b, _ := json.Marshal(v)
	return strings.Trim(string(b), `"`)
}
