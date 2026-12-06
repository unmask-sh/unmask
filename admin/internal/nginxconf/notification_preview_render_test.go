package nginxconf

import (
	"strings"
	"testing"

	"github.com/unmask-sh/unmask/admin/internal/classify"
	"github.com/unmask-sh/unmask/admin/internal/settings"
)

// The notification-preview group's rescue is a composite: the UA must be
// backed by Apple's TLS stack (JA4_b cipher hash against $effective_ja4).
// These fetchers run on subscribers' own devices -- residential IPs, no
// vendor ranges -- so putting the pattern in the plain $is_search_bot UA
// whitelist would make the rescue one copied header line.
func TestNotificationPreviewRenderGuarded(t *testing.T) {
	conf := renderHTTPInc(t, nil)

	for _, want := range []string{
		`map $http_user_agent $unmask_notif_preview_ua {`,
		// The list's pattern with its open repetition bounded, as the map
		// and the daemon's matchers both read it (classify.MatchExpr).
		`"~*Notification(Service)?Extension/.{0,100}CFNetwork" 1;`,
		`map $effective_ja4 $unmask_apple_tls {`,
		`"~` + classify.AppleCFNetworkJA4B + `" 1;`,
		`map "$unmask_search_bot_ua$unmask_notif_preview_ua$unmask_apple_tls:$request_method" $is_search_bot {`,
		`"~^011:(?:GET|HEAD)$"`,
	} {
		if !strings.Contains(conf, want) {
			t.Errorf("default render must carry the guarded composite; missing %q", want)
		}
	}

	// The pattern must appear ONLY in the guarded map -- inside the plain UA
	// whitelist it would rescue on the UA string alone.
	uaMap := conf[strings.Index(conf, "$unmask_search_bot_ua {"):]
	uaMap = uaMap[:strings.Index(uaMap, "}")]
	if strings.Contains(uaMap, "NotificationExtension") {
		t.Error("notification-preview pattern leaked into the plain UA whitelist")
	}

	// Downstream consumers keep the $is_search_bot name: the composite swap
	// must be invisible to $final_challenge and the axis exemption keys.
	if !strings.Contains(conf, `:$is_search_bot:`) {
		t.Error("downstream maps no longer reference $is_search_bot")
	}
}

// Turning the group off ("none") removes the guarded maps entirely and falls
// back to the plain two-stage map (the UA list, then the GET / HEAD gate).
func TestNotificationPreviewRenderOff(t *testing.T) {
	conf := renderHTTPInc(t, func(s *settings.Settings) {
		s.Nginx.SearchBots.UpstreamGroupMode = map[string]string{
			classify.NotificationPreviewTag: classify.GroupModeNone,
		}
	})
	for _, absent := range []string{"$unmask_notif_preview_ua", "$unmask_apple_tls"} {
		if strings.Contains(conf, absent) {
			t.Errorf("group off: %q must not render", absent)
		}
	}
	if !strings.Contains(conf, `map "$unmask_search_bot_ua:$request_method" $is_search_bot {`) {
		t.Error("group off: the plain $is_search_bot map must come back")
	}
}

// A crawler set on its own behaves like every other upstream pattern: the
// guarded maps disappear with their last pattern set to pass, and come back
// for one set to pass inside a group that is not.
func TestNotificationPreviewRenderPatternSetOnItsOwn(t *testing.T) {
	const pat = "Notification(Service)?Extension/.*CFNetwork"
	conf := renderHTTPInc(t, func(s *settings.Settings) {
		s.Nginx.SearchBots.UpstreamPatternMode = map[string]string{pat: "none"}
	})
	if strings.Contains(conf, "$unmask_notif_preview_ua") {
		t.Error("setting the only pattern to normal checks must drop the guarded maps")
	}
	conf = renderHTTPInc(t, func(s *settings.Settings) {
		s.Nginx.SearchBots.UpstreamGroupMode = map[string]string{"notification-preview": "none"}
		s.Nginx.SearchBots.UpstreamPatternMode = map[string]string{pat: "white"}
	})
	if !strings.Contains(conf, "$unmask_notif_preview_ua") {
		t.Error("the pattern set to pass in a group set to normal checks must keep the guarded maps")
	}
}
