// Package aicatalog knows what the AI providers publish of their models: the
// list price, what the prompt cache costs, the effort a model runs at when a
// request names none, and which models are on offer.
//
// The ask and advisor pages estimate what a question cost from it, name what
// "default" effort means for a model, and give a request room to think.  A
// provider's API lists its models by id and name and says nothing of prices,
// so these were tables kept by hand, and they fell behind with every new
// model: on 2026-12-22 nine models were missing, two of which were shown at
// an older model's price.  The unmask.sh hub now reads the providers' own
// pages every day and publishes what they say (ai-catalog.json, signed and
// pulled like relay-egress.json, while the AI advisor is on).  Until a hub
// document is in, the snapshot built into this binary stands in.
//
// A leaf package: it parses, checks and holds the document; nginxconf
// fetches it and the advisor reads it.
package aicatalog

import (
	_ "embed"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

// FileName: the hub document, and the copy kept in the sync dir.
const FileName = "ai-catalog.json"

// SchemaVersion: the document shape this build reads.
const SchemaVersion = 1

// MinRetention: a document with less than this share of the current one's
// models is refused.  The hub's documents only ever grow.
const MinRetention = 0.5

// NoEffort marks a model that takes no effort; naming one is an error there.
const NoEffort = "-"

// maxPrice bounds a price in USD per million tokens: ten times the dearest
// model there has been, and far below what a misplaced point would make.
const maxPrice = 10000

// Doc: the hub document.
type Doc struct {
	SchemaVersion int              `json:"schemaVersion"`
	GeneratedAt   string           `json:"generatedAt"`
	Models        map[string]Model `json:"models"`
}

// Model: what a provider publishes of one model.  Prices are USD per million
// tokens, for the shortest prompts where the provider prices long ones apart.
type Model struct {
	Provider string `json:"provider"` // "anthropic" or "openai"
	// Name: the display name, "" where the provider shows the id.
	Name string  `json:"name"`
	In   float64 `json:"in"`
	Out  float64 `json:"out"`
	// CacheRead, CacheWrite: a token read from the prompt cache and one
	// written to it; 0 where the provider prices neither apart from In.
	CacheRead  float64 `json:"cacheRead"`
	CacheWrite float64 `json:"cacheWrite"`
	// Effort: the level a request that names none runs at, NoEffort for a
	// model that takes none, "" where the provider does not say.
	Effort string `json:"effort"`
	// Offered: on the provider's price page and open to every account.  A
	// retired model stays in the document, for what was asked of it.
	Offered bool `json:"offered"`
}

// Table: a checked document.  Immutable once built.
type Table struct {
	models      map[string]Model
	GeneratedAt time.Time
	// Snapshot: the table is the one built into the binary, not a hub
	// document (the settings page says so).
	Snapshot bool
}

var idRE = regexp.MustCompile(`^[a-z0-9][a-z0-9._-]{0,63}$`)

// efforts: the levels a default may name.  Another word is a level this
// build does not know, and the model's default is then unknown.
var efforts = []string{NoEffort, "none", "minimal", "low", "medium", "high", "xhigh", "max"}

// valid reports whether a row can be used: an id and a name that can go into
// a page and a log line, and prices a model can have.
func (m Model) valid(id string) bool {
	if !idRE.MatchString(id) || (m.Provider != "anthropic" && m.Provider != "openai") {
		return false
	}
	if len(m.Name) > 64 || strings.ContainsFunc(m.Name, func(r rune) bool { return r < ' ' || r > '~' }) {
		return false
	}
	for _, p := range []float64{m.In, m.Out, m.CacheRead, m.CacheWrite} {
		if p < 0 || p > maxPrice {
			return false
		}
	}
	return m.In > 0 && m.Out > 0
}

// Compile builds the table.  A row that cannot be used is skipped -- one bad
// row must not cost the rest -- and a document with none left is refused.
func Compile(doc Doc) (*Table, error) {
	if doc.SchemaVersion != SchemaVersion {
		return nil, fmt.Errorf("unsupported schemaVersion %d", doc.SchemaVersion)
	}
	at, err := time.Parse(time.RFC3339, doc.GeneratedAt)
	if err != nil {
		return nil, fmt.Errorf("generatedAt: %w", err)
	}
	t := &Table{models: map[string]Model{}, GeneratedAt: at.UTC()}
	for id, m := range doc.Models {
		if !m.valid(id) {
			continue
		}
		if !slices.Contains(efforts, m.Effort) {
			m.Effort = ""
		}
		t.models[id] = m
	}
	if len(t.models) == 0 {
		return nil, errors.New("no usable model")
	}
	return t, nil
}

// Parse decodes and compiles a document.
func Parse(body []byte) (*Table, error) {
	var doc Doc
	if err := json.Unmarshal(body, &doc); err != nil {
		return nil, fmt.Errorf("unmarshal: %w", err)
	}
	return Compile(doc)
}

// dateRE: the date a provider pins a model id with (-20251101, -2024-05-13).
var dateRE = regexp.MustCompile(`-(?:\d{8}|\d{4}-\d{2}-\d{2})$`)

// Key is a model id as the catalog keys it: without the date it is pinned
// with or a "-latest" alias.
func Key(id string) string {
	id = strings.TrimSuffix(strings.ToLower(strings.TrimSpace(id)), "-latest")
	return dateRE.ReplaceAllString(id, "")
}

// Get finds a model by its id, dated and -latest ids included.  The rest of
// the id is matched whole: claude-opus-5 says nothing of claude-opus-5-6,
// nor gpt-5.5 of gpt-5.5-pro, which costs six times as much.  Nil-safe.
func (t *Table) Get(id string) (Model, bool) {
	if t == nil {
		return Model{}, false
	}
	m, ok := t.models[Key(id)]
	return m, ok
}

// Len is the number of models.  Nil-safe.
func (t *Table) Len() int {
	if t == nil {
		return 0
	}
	return len(t.models)
}

// Offered lists the ids of the models a provider offers, sorted.
func (t *Table) Offered(provider string) []string {
	if t == nil {
		return nil
	}
	var ids []string
	for id, m := range t.models {
		if m.Offered && m.Provider == provider {
			ids = append(ids, id)
		}
	}
	slices.Sort(ids)
	return ids
}

var current atomic.Pointer[Table]

// Current: the hub document loaded, nil when none is.
func Current() *Table { return current.Load() }

// Set installs t (nil clears).  For the sync, the loader and tests.
func Set(t *Table) { current.Store(t) }

//go:embed snapshot.json
var snapshotJSON []byte

// Snapshot: the catalog built into this binary, for an install that has no
// hub document yet.
var Snapshot = sync.OnceValue(func() *Table {
	t, err := Parse(snapshotJSON)
	if err != nil {
		panic("aicatalog: built-in snapshot: " + err.Error())
	}
	t.Snapshot = true
	return t
})

// Active: the table in use -- the hub document when one is loaded, else the
// built-in snapshot.
func Active() *Table {
	if t := current.Load(); t != nil {
		return t
	}
	return Snapshot()
}

// Lookup finds a model in the table in use, and in the snapshot for one a
// hub document left out.
func Lookup(id string) (Model, bool) {
	if m, ok := Active().Get(id); ok {
		return m, true
	}
	return Snapshot().Get(id)
}

// LoadDir installs the copy kept in dir, if there is one and it is not older
// than the snapshot: an upgrade can bring newer data than a host that does
// not pull has on disk.  A missing file is not an error.
func LoadDir(dir string) error {
	path := filepath.Join(dir, FileName)
	b, err := os.ReadFile(path)
	if os.IsNotExist(err) {
		return nil
	}
	if err != nil {
		return err
	}
	t, err := Parse(b)
	if err != nil {
		return fmt.Errorf("%s: %w", path, err)
	}
	if !t.GeneratedAt.Before(Snapshot().GeneratedAt) {
		Set(t)
	}
	return nil
}

// Ingest checks a pulled document against the one in use and, when it passes,
// writes it to dir and installs it.  Refused: a document that does not parse,
// one older than the table in use (a replayed signed document; the built-in
// snapshot counts), and one with less than MinRetention of its models.
func Ingest(dir string, body []byte) (*Table, error) {
	t, err := Parse(body)
	if err != nil {
		return nil, err
	}
	cur := Active()
	if t.GeneratedAt.Before(cur.GeneratedAt) {
		return nil, fmt.Errorf("document generatedAt %s is older than the one in use (%s): rollback refused",
			t.GeneratedAt.Format(time.RFC3339), cur.GeneratedAt.Format(time.RFC3339))
	}
	if float64(t.Len()) < MinRetention*float64(cur.Len()) {
		return nil, fmt.Errorf("model count dropped %d -> %d: keeping the catalog in use", cur.Len(), t.Len())
	}
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return nil, err
	}
	path := filepath.Join(dir, FileName)
	if err := os.WriteFile(path+".tmp", body, 0o644); err != nil {
		return nil, err
	}
	if err := os.Rename(path+".tmp", path); err != nil {
		return nil, err
	}
	Set(t)
	return t, nil
}
