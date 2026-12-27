package settings

import "testing"

// The endpoint's help says that an empty one uses the provider's default
// address.  For Ollama it switched the advisor off, and every page said that
// no AI was set up.
func TestAIAdvisorActive(t *testing.T) {
	for name, c := range map[string]struct {
		cfg  AIAdvisorConfig
		want bool
	}{
		"off":                          {AIAdvisorConfig{Provider: "ollama", Endpoint: "http://127.0.0.1:11434"}, false},
		"Ollama, no endpoint":          {AIAdvisorConfig{Enabled: true, Provider: "ollama"}, true},
		"Ollama, an endpoint":          {AIAdvisorConfig{Enabled: true, Provider: "ollama", Endpoint: "http://192.0.2.1:11434"}, true},
		"Anthropic without a key":      {AIAdvisorConfig{Enabled: true, Provider: "anthropic"}, false},
		"Anthropic":                    {AIAdvisorConfig{Enabled: true, Provider: "anthropic", APIKey: "k"}, true},
		"OpenAI, own server, no key":   {AIAdvisorConfig{Enabled: true, Provider: "openai", Endpoint: "http://192.0.2.1:8000"}, false},
		"no provider named, but a key": {AIAdvisorConfig{Enabled: true, APIKey: "k"}, true},
	} {
		if got := c.cfg.Active(); got != c.want {
			t.Errorf("%s: active %v, want %v", name, got, c.want)
		}
	}
}
