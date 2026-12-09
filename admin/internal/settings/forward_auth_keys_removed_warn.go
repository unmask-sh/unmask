package settings

import (
	"log"
	"strings"

	"gopkg.in/yaml.v3"
)

// warnRemovedForwardAuthKeys: nginx.trust_forwarded_site and the window_sec of
// the rate limits were read by forward-auth's own checks alone, and went with
// them in 0.1.62.  Nothing changes on a module or gateway install: nginx
// counts every limit per minute, and the site is the host nginx served.  The
// generic unknown-key line would leave the operator wondering whether a
// setting they made still holds; name the keys, and say it does not matter.
func warnRemovedForwardAuthKeys(resolved string, raw []byte) {
	type windowed struct {
		WindowSec *int `yaml:"window_sec"`
	}
	var probe struct {
		Nginx struct {
			TrustForwardedSite *bool `yaml:"trust_forwarded_site"`
		} `yaml:"nginx"`
		RateLimit struct {
			Default    windowed   `yaml:"default"`
			IPLimit    windowed   `yaml:"ip_limit"`
			JA4Limit   windowed   `yaml:"ja4_limit"`
			IPJA4Limit windowed   `yaml:"ipja4_limit"`
			Zones      []windowed `yaml:"zones"`
		} `yaml:"rate_limit"`
	}
	if yaml.Unmarshal(raw, &probe) != nil {
		return
	}
	var keys []string
	if probe.Nginx.TrustForwardedSite != nil {
		keys = append(keys, "nginx.trust_forwarded_site")
	}
	rl := probe.RateLimit
	for _, w := range []struct {
		key string
		v   windowed
	}{
		{"rate_limit.default.window_sec", rl.Default},
		{"rate_limit.ip_limit.window_sec", rl.IPLimit},
		{"rate_limit.ja4_limit.window_sec", rl.JA4Limit},
		{"rate_limit.ipja4_limit.window_sec", rl.IPJA4Limit},
	} {
		if w.v.WindowSec != nil {
			keys = append(keys, w.key)
		}
	}
	for _, z := range rl.Zones {
		if z.WindowSec != nil {
			keys = append(keys, "rate_limit.zones[].window_sec")
			break
		}
	}
	if len(keys) == 0 {
		return
	}
	log.Printf("unmask: config %s still carries %s -- REMOVED in 0.1.62 with forward-auth and ignored. Only "+
		"forward-auth read them: nginx counts every rate limit per minute, and the site is the host nginx served. "+
		"Delete the key(s) to silence this.", resolved, strings.Join(keys, ", "))
}
