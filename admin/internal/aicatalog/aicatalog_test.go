package aicatalog

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func doc(at time.Time, models map[string]Model) []byte {
	b, _ := json.Marshal(Doc{SchemaVersion: SchemaVersion, GeneratedAt: at.Format(time.RFC3339), Models: models})
	return b
}

// many is n models beside extra, so that a document passes the drop guard.
func many(n int, extra map[string]Model) map[string]Model {
	out := map[string]Model{}
	for i := range n {
		out["gpt-7."+string(rune('a'+i%26))+string(rune('a'+i/26))] = Model{Provider: "openai", In: 1, Out: 2}
	}
	for id, m := range extra {
		out[id] = m
	}
	return out
}

func TestGet(t *testing.T) {
	tb, err := Parse(doc(time.Now(), map[string]Model{
		"claude-opus-5":   {Provider: "anthropic", In: 5, Out: 25, Effort: "high"},
		"claude-opus-4":   {Provider: "anthropic", In: 15, Out: 75, Effort: NoEffort},
		"claude-opus-4-1": {Provider: "anthropic", In: 15, Out: 75},
		"gpt-5.5":         {Provider: "openai", In: 5, Out: 30},
	}))
	if err != nil {
		t.Fatal(err)
	}
	for id, want := range map[string]float64{
		"claude-opus-5":            5,
		" Claude-Opus-5 ":          5,
		"claude-opus-5-latest":     5,
		"claude-opus-5-20260601":   5,
		"gpt-5.5-2026-04-23":       5,
		"claude-opus-4-20250514":   15,
		"claude-opus-4-1-20250805": 15,
		// A newer version, or another variant, is another model.
		"claude-opus-5-6":          0,
		"claude-opus-5-6-20261201": 0,
		"gpt-5.5-pro":              0,
		"gpt-5":                    0,
		"":                         0,
	} {
		m, ok := tb.Get(id)
		if m.In != want || ok != (want != 0) {
			t.Errorf("%q: %+v %v, want in %v", id, m, ok, want)
		}
	}
	if _, ok := (*Table)(nil).Get("gpt-5.5"); ok || (*Table)(nil).Len() != 0 || (*Table)(nil).Offered("openai") != nil {
		t.Error("a nil table knows a model")
	}
}

// A row that cannot be used is dropped and the rest go in; an effort this
// build does not know is unknown, not passed on.
func TestCompileDropsWhatItCannotUse(t *testing.T) {
	good := Model{Provider: "openai", In: 1, Out: 2}
	with := func(f func(*Model)) Model { m := good; f(&m); return m }
	tb, err := Parse(doc(time.Now(), map[string]Model{
		"ok":                       with(func(m *Model) { m.Offered, m.Effort = true, "low" }),
		"new-level":                with(func(m *Model) { m.Effort = "balanced" }),
		"<script>":                 good,
		"UPPER":                    good,
		strings.Repeat("a", 65):    good,
		"free":                     with(func(m *Model) { m.In = 0 }),
		"negative":                 with(func(m *Model) { m.CacheRead = -1 }),
		"dear":                     with(func(m *Model) { m.Out = maxPrice + 1 }),
		"elsewhere":                with(func(m *Model) { m.Provider = "acme" }),
		"named-in-two-lines":       with(func(m *Model) { m.Name = "A\nB" }),
		"named-at-too-much-length": with(func(m *Model) { m.Name = strings.Repeat("n", 65) }),
	}))
	if err != nil {
		t.Fatal(err)
	}
	if tb.Len() != 2 {
		t.Errorf("%d models, want ok and new-level: %v", tb.Len(), tb.models)
	}
	if m, _ := tb.Get("new-level"); m.Effort != "" {
		t.Errorf("an unknown level went through: %q", m.Effort)
	}
	if got := tb.Offered("openai"); len(got) != 1 || got[0] != "ok" {
		t.Errorf("offered: %v", got)
	}
	for name, body := range map[string][]byte{
		"not JSON":       []byte("<html>"),
		"nothing usable": doc(time.Now(), map[string]Model{"free": {Provider: "openai"}}),
		"another schema": []byte(`{"schemaVersion":2,"generatedAt":"2026-12-22T00:00:00Z","models":{"ok":{"provider":"openai","in":1,"out":2}}}`),
		"no date":        []byte(`{"schemaVersion":1,"models":{"ok":{"provider":"openai","in":1,"out":2}}}`),
	} {
		if _, err := Parse(body); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

// Ingest takes a newer document and refuses an older one (the built-in
// catalog counts) and one that lost most of its models; a model the hub's
// document leaves out is still found in the built-in one.
func TestIngest(t *testing.T) {
	t.Cleanup(func() { Set(nil) })
	Set(nil)
	dir, base := t.TempDir(), Snapshot().GeneratedAt
	n := Snapshot().Len()

	for name, body := range map[string][]byte{
		"older than the built-in one": doc(base.Add(-time.Hour), many(n, nil)),
		"most models gone":            doc(base.Add(time.Hour), many(n/2-1, nil)),
		"not a document":              []byte("no"),
	} {
		if _, err := Ingest(dir, body); err == nil || Current() != nil {
			t.Errorf("%s: err %v, installed %v", name, err, Current() != nil)
		}
	}
	if fs, _ := os.ReadDir(dir); len(fs) != 0 {
		t.Errorf("a refused document was written: %v", fs)
	}

	body := doc(base.Add(time.Hour), many(n, map[string]Model{"claude-opus-9": {Provider: "anthropic", In: 1, Out: 9}}))
	if _, err := Ingest(dir, body); err != nil {
		t.Fatal(err)
	}
	if m, ok := Lookup("claude-opus-9"); !ok || m.Out != 9 || Active().Snapshot {
		t.Errorf("the pulled catalog is not in use: %+v %v", m, ok)
	}
	if _, ok := Lookup("claude-3-5-haiku-20241022"); !ok {
		t.Error("a model only the built-in catalog has is not found")
	}
	if _, err := Ingest(dir, doc(base.Add(30*time.Minute), many(n, nil))); err == nil {
		t.Error("an older document replaced the one in use")
	}

	// A restart opens on the copy kept on disk, unless the upgrade it came
	// with brought a newer catalog.
	Set(nil)
	if err := LoadDir(dir); err != nil || Current() == nil {
		t.Errorf("the kept copy was not loaded: %v", err)
	}
	Set(nil)
	if err := os.WriteFile(filepath.Join(dir, FileName), doc(base.Add(-time.Hour), many(n, nil)), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := LoadDir(dir); err != nil || Current() != nil {
		t.Errorf("a copy older than the built-in catalog went over it: %v", err)
	}
	if err := LoadDir(t.TempDir()); err != nil {
		t.Errorf("no kept copy: %v", err)
	}
	if err := os.WriteFile(filepath.Join(dir, FileName), []byte("{"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := LoadDir(dir); err == nil || Current() != nil {
		t.Error("a broken copy was not said, or was used")
	}
}

// The catalog built into the binary: both providers, no row lost to the
// checks, and prices that fit together.
func TestSnapshot(t *testing.T) {
	var d Doc
	if err := json.Unmarshal(snapshotJSON, &d); err != nil {
		t.Fatal(err)
	}
	s := Snapshot()
	if !s.Snapshot || s.Len() != len(d.Models) {
		t.Errorf("%d of %d models usable", s.Len(), len(d.Models))
	}
	for _, p := range []string{"anthropic", "openai"} {
		if n := len(s.Offered(p)); n < 8 {
			t.Errorf("%s offers %d models", p, n)
		}
	}
	for id, m := range s.models {
		if m.Out < m.In || m.CacheRead > m.In || (m.CacheWrite != 0 && m.CacheWrite < m.In) {
			t.Errorf("%s: %+v", id, m)
		}
		if m.Provider == "anthropic" && (m.Effort == "" || m.CacheRead == 0 || m.CacheWrite == 0) {
			t.Errorf("%s: Anthropic publishes all of it: %+v", id, m)
		}
	}
}
