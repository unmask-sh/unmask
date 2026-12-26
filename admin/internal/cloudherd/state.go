package cloudherd

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"time"
)

// StatePath is the file the herds are kept in over a restart: a crawler that
// was found would otherwise be let in on its proof of work again, until sixty
// more of its addresses had come.  The visitors of the day are not kept.
// A variable for the tests.
var StatePath = "/var/lib/unmask/cloud-herds.json"

// saveEvery is how old the file's word on when a herd was last met may get.
const saveEvery = time.Hour

// stateMax bounds the file that is read; maxHerds of the longest are less than
// half of it.
const stateMax = 4 << 20

type state struct {
	Version int    `json:"version"`
	Herds   []Herd `json:"herds"`
}

// Load reads the herds of the file at path, or of StatePath, in place of the
// ones there are.  A row of a provider the catalog does not know (known), of
// no browser or of a herd whose time is over is left out.  No file is no error.
func (w *Watch) Load(path string, known func(provider string) bool, now time.Time) error {
	if w == nil {
		return nil
	}
	if path == "" {
		path = StatePath
	}
	f, err := os.Open(path)
	if errors.Is(err, fs.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	defer f.Close()
	b, err := io.ReadAll(io.LimitReader(f, stateMax+1))
	if err != nil {
		return err
	}
	if len(b) > stateMax {
		return fmt.Errorf("%s: larger than %d bytes", path, stateMax)
	}
	var s state
	if err := json.Unmarshal(b, &s); err != nil {
		return fmt.Errorf("%s: %w", path, err)
	}
	if s.Version != 1 {
		return fmt.Errorf("%s: version %d is not known here", path, s.Version)
	}
	w.mu.Lock()
	defer w.mu.Unlock()
	clear(w.herds)
	for _, h := range s.Herds {
		if !known(h.Provider) || !usableUA(h.UA) {
			continue
		}
		// Written under a clock that was ahead: counted from now.
		if h.LastMet.After(now) {
			h.LastMet = now
		}
		if h.Since.After(h.LastMet) {
			h.Since = h.LastMet
		}
		if now.Sub(h.LastMet) > Hold {
			continue
		}
		asns := h.ASNs
		h.ASNs = nil
		for _, asn := range asns {
			h.ASNs = withASN(h.ASNs, asn)
		}
		w.room()
		w.herds[w.group(h.Provider, h.UA)] = &h
	}
	w.changed, w.met, w.saved = false, false, now
	return nil
}

// Save writes the herds to the file at path, or to StatePath, when they are
// others than it has, and once in saveEvery when they were met since.  last is
// the daemon's last word: written whenever the file is behind.
func (w *Watch) Save(path string, now time.Time, last bool) error {
	if w == nil {
		return nil
	}
	if path == "" {
		path = StatePath
	}
	w.mu.Lock()
	herds := w.list(now) // ends the ones whose time is over
	due := w.changed || w.met && (last || now.Sub(w.saved) >= saveEvery)
	if !due {
		w.mu.Unlock()
		return nil
	}
	changed, met, saved := w.changed, w.met, w.saved
	w.changed, w.met, w.saved = false, false, now
	w.mu.Unlock()
	for i := range herds {
		h := &herds[i]
		h.Since, h.LastMet = h.Since.UTC().Truncate(time.Second), h.LastMet.UTC().Truncate(time.Second)
	}
	err := write(path, state{Version: 1, Herds: herds})
	if err != nil {
		// Still to be written.
		w.mu.Lock()
		w.changed, w.met, w.saved = w.changed || changed, w.met || met, saved
		w.mu.Unlock()
	}
	return err
}

func write(path string, s state) error {
	var b bytes.Buffer
	enc := json.NewEncoder(&b)
	enc.SetEscapeHTML(false) // a User-Agent as it was sent
	enc.SetIndent("", "  ")
	if err := enc.Encode(s); err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		return err
	}
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, b.Bytes(), 0o644); err != nil {
		return err
	}
	return os.Rename(tmp, path)
}
