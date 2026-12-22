// advisor_models.go — the model picker's live list.
package handlers

import (
	"context"
	"encoding/json"
	"errors"
	"log"
	"net/http"
	"os"
	"time"

	"github.com/unmask-sh/unmask/admin/internal/advisor"
	"github.com/unmask-sh/unmask/admin/internal/settings"
)

// The fetched list is kept beside the daemon's other state, so the picker
// opens on it from then on (the operator's 2026-10-10 call) rather than on
// the presets until the button is pressed again.  A different provider or
// endpoint sets it aside; the next fetch replaces it.  The daemon fetches it
// again by itself (RunModelList); the button is for having it now.
//
// ModelCachePath is the file; tests point it at a temporary one.
var ModelCachePath = "/var/lib/unmask/ai-models.json"

type aiModelCache struct {
	Provider  string              `json:"provider"`
	Endpoint  string              `json:"endpoint"`
	FetchedAt int64               `json:"fetched_at"`
	Models    []advisor.ModelInfo `json:"models"`
}

// loadModelCache returns the cached list when it is the saved provider's.
func (h *Handler) loadModelCache() *aiModelCache {
	b, err := os.ReadFile(ModelCachePath)
	if err != nil {
		return nil
	}
	var c aiModelCache
	if json.Unmarshal(b, &c) != nil || len(c.Models) == 0 {
		return nil
	}
	cfg := h.cfg().AIAdvisor
	if c.Provider != cfg.ResolvedProvider() || c.Endpoint != cfg.Endpoint {
		return nil
	}
	// In the pickers' order, whatever order the file was kept in.
	advisor.SortModels(c.Models)
	return &c
}

func saveModelCache(c aiModelCache) error {
	b, err := json.Marshal(c)
	if err != nil {
		return err
	}
	tmp := ModelCachePath + ".tmp"
	if err := os.WriteFile(tmp, b, 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, ModelCachePath)
}

// fetchModelList asks the saved provider for its models and keeps the list.
// An empty list is an error: it would take the place of a good one, and says
// that the endpoint is not the kind it was saved as.
func fetchModelList(ctx context.Context, cfg settings.AIAdvisorConfig) (aiModelCache, error) {
	models, err := advisor.ListModels(ctx, cfg)
	if err != nil {
		return aiModelCache{}, err
	}
	if len(models) == 0 {
		return aiModelCache{}, errors.New("the provider listed no models")
	}
	c := aiModelCache{Provider: cfg.ResolvedProvider(), Endpoint: cfg.Endpoint, FetchedAt: time.Now().Unix(), Models: models}
	if err := saveModelCache(c); err != nil {
		log.Printf("ai-models: keeping the list: %v", err)
	}
	return c, nil
}

// WantsAICatalog reports whether the hub's list of model prices and default
// efforts (aicatalog) is worth a request: only the AI advisor reads it, and a
// local model has no price.  An advisor that is off makes no request at all.
func (h *Handler) WantsAICatalog() bool {
	cfg := h.cfg().AIAdvisor
	return cfg.Active() && cfg.ResolvedProvider() != "ollama"
}

// How often the list is fetched again by itself, how soon after a failure,
// and how often RunModelList looks whether it is time.
const (
	modelListEvery = 24 * time.Hour
	modelListRetry = time.Hour
	modelListLook  = time.Minute
)

// RunModelList keeps the provider's model list current while the AI advisor
// is on, so a model the provider adds is in the pickers without anyone
// pressing the button: fetched within a minute of a provider being saved,
// then once a day.  Listing models bills nothing, and an advisor that is off
// makes no request.
func (h *Handler) RunModelList(ctx context.Context) {
	look := time.NewTicker(modelListLook)
	defer look.Stop()
	var last modelListTry
	for {
		h.keepModelList(ctx, time.Now(), &last)
		select {
		case <-ctx.Done():
			return
		case <-look.C:
		}
	}
}

// modelListTry is the last fetch RunModelList made: of which provider, when,
// and how it failed ("" when it did not).
type modelListTry struct {
	provider, endpoint, key string
	at                      time.Time
	err                     string
}

// keepModelList is one look: a fetch when the kept list is a day old or not
// the saved provider's, but not again within the hour of a try that failed.
func (h *Handler) keepModelList(ctx context.Context, now time.Time, last *modelListTry) {
	cfg := h.cfg().AIAdvisor
	if !cfg.Active() {
		return
	}
	if c := h.loadModelCache(); c != nil {
		// A list from the future is a clock that was wrong: fetched again.
		if age := now.Sub(time.Unix(c.FetchedAt, 0)); age >= 0 && age < modelListEvery {
			return
		}
	}
	try := modelListTry{provider: cfg.ResolvedProvider(), endpoint: cfg.Endpoint, key: cfg.APIKey, at: now}
	again := try.provider == last.provider && try.endpoint == last.endpoint && try.key == last.key
	if again && now.Sub(last.at) < modelListRetry {
		return
	}
	if _, err := fetchModelList(ctx, cfg); err != nil && ctx.Err() == nil {
		try.err = err.Error()
		// Once per failure, not once an hour while it lasts; and on one line,
		// which a provider's error body often is not.
		if !again || try.err != last.err {
			log.Printf("ai-models: fetching the provider's model list: %s", LogSafe(try.err))
		}
	}
	*last = try
}

// AdminAIModels: GET {base}/admin/api/ai-models
//
// Lists the models of the provider the operator SAVED.  No query overrides
// on purpose: the stored credential is sent to the provider, and a parameter
// that redirected the request would let a crafted link turn this GET into a
// key exfiltration.  Change the provider, save, then fetch.
func (h *Handler) AdminAIModels(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	cfg := h.cfg().AIAdvisor
	c, err := fetchModelList(r.Context(), cfg)
	if err != nil {
		// A 200 with an error field: the picker shows it inline and keeps
		// the preset list, which is the right fallback for "can't reach it".
		_ = json.NewEncoder(w).Encode(map[string]any{
			"provider": cfg.ResolvedProvider(),
			"error":    err.Error(),
		})
		return
	}
	_ = json.NewEncoder(w).Encode(map[string]any{
		"provider":   c.Provider,
		"models":     c.Models,
		"fetched_at": c.FetchedAt,
	})
}
