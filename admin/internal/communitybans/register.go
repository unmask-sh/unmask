package communitybans

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"

	"github.com/unmask-sh/unmask/admin/internal/settings"
)

// Register: if no token is configured, hit the register endpoint to obtain one and persist it.
// If a token already exists, this is a no-op.  Network failures return an error, but the caller
// is expected to log it and continue without aborting startup (= subscribe / submit don't work
// without a token, but the LP /feed/ page guides the user to re-register).
func (c *Client) Register(ctx context.Context) error {
	c.mu.Lock()
	defer c.mu.Unlock()

	cur := c.SettingsGetter()
	if strings.TrimSpace(cur.CommunityBans.Token) != "" {
		return nil // already have a token
	}

	url := cur.CommunityBans.ResolvedRegisterURL()
	name := strings.TrimSpace(cur.CommunityBans.HNOverride)
	body, err := json.Marshal(RegisterRequest{
		UnmaskVersion:  cur.Nginx.SeenVersion,
		PublishCountry: cur.CommunityBans.PublishCountry,
		OverrideHN:     name,
	})
	if err != nil {
		return fmt.Errorf("marshal register: %w", err)
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodPost, url, bytes.NewReader(body))
	if err != nil {
		return fmt.Errorf("new request: %w", err)
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("User-Agent", c.UserAgent)

	resp, err := c.httpClient().Do(req)
	if err != nil {
		return fmt.Errorf("post register: %w", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		raw, _ := io.ReadAll(io.LimitReader(resp.Body, 1024))
		return fmt.Errorf("register: status %d: %s", resp.StatusCode, string(raw))
	}

	var rr RegisterResponse
	if err := json.NewDecoder(io.LimitReader(resp.Body, 1<<20)).Decode(&rr); err != nil {
		return fmt.Errorf("decode register: %w", err)
	}
	tok := strings.TrimSpace(rr.Token)
	if tok == "" {
		return errors.New("register: empty token in response")
	}

	hn := strings.TrimSpace(rr.HN)
	if err := c.SettingsUpdate(func(s *settings.Settings) {
		s.CommunityBans.Token = tok
		s.CommunityBans.HN = hn
	}); err != nil {
		return fmt.Errorf("save token: %w", err)
	}
	c.noteTold(cur, newToldName(tok, name))
	c.logf("communitybans: registered new token (len=%d, hn=%q)", len(tok), hn)
	return nil
}

// TellHN gives the hub the name this install goes by: HNOverride, where an
// empty one stands for the derived name.  The hub keeps the name it was last
// told and puts it on reports, votes and comments.  A report carries a name
// only when one is set (Submit), and a vote or a comment carries none, so
// without this a name that was blanked stayed in use, and a new one waited
// for the next report.  No-op without a token, while this install neither
// reports nor fetches, and once the hub has the name.
func (c *Client) TellHN(ctx context.Context) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	cur := c.SettingsGetter()
	tok, name := strings.TrimSpace(cur.CommunityBans.Token), strings.TrimSpace(cur.CommunityBans.HNOverride)
	if tok == "" || !cur.CommunityBans.SpeaksToHub() {
		return nil
	}
	told := newToldName(tok, name)
	if last := c.guardStateFor(cur).Told; last != nil && *last == told {
		return nil
	}
	meURL := strings.TrimRight(strings.TrimSuffix(cur.CommunityBans.ResolvedRegisterURL(), "/register"), "/") + "/me"
	body, _ := json.Marshal(map[string]string{"override_hn": name})
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, meURL, bytes.NewReader(body))
	if err != nil {
		return fmt.Errorf("hn req: %w", err)
	}
	req.Header.Set("Authorization", "Bearer "+tok)
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("User-Agent", c.UserAgent)
	resp, err := c.httpClient().Do(req)
	if err != nil {
		return fmt.Errorf("hn call: %w", err)
	}
	defer resp.Body.Close()
	switch resp.StatusCode {
	case http.StatusOK:
	case http.StatusBadRequest, http.StatusNotFound, http.StatusMethodNotAllowed:
		// The hub does not take this name, or takes none here: asking again
		// every hour gets the same answer.
		raw, _ := io.ReadAll(io.LimitReader(resp.Body, 1024))
		c.logf("communitybans: the hub refused the handle name %q: status %d: %s", name, resp.StatusCode, strings.TrimSpace(string(raw)))
	default:
		raw, _ := io.ReadAll(io.LimitReader(resp.Body, 1024))
		return fmt.Errorf("hn: status %d: %s", resp.StatusCode, string(raw))
	}
	// What was sent, not what the settings say by now: a name saved while this
	// ran differs from it, and is told next.
	c.noteTold(cur, told)
	return nil
}

// noteTold keeps what name the hub has.  Under mu.
func (c *Client) noteTold(cur settings.Settings, told toldName) {
	c.guardStateFor(cur).Told = &told
	c.saveGuardState(cur)
}

// carriedHN: a report has taken a name to the hub, which keeps it.  Where the
// hub had been told another one -- the name was changed while the report was
// under way -- it is told again.
func (c *Client) carriedHN(ctx context.Context, cur settings.Settings, carried toldName) {
	c.mu.Lock()
	st := c.guardStateFor(cur)
	again := st.Told != nil && *st.Told != carried
	if again {
		st.Told = nil
		c.saveGuardState(cur)
	}
	c.mu.Unlock()
	if !again {
		return
	}
	if err := c.TellHN(ctx); err != nil {
		c.logf("communitybans: handle name after a report: %v", err)
	}
}

// BackfillHN: when the install has a token from a pre-v2 register (= HN
// derivation didn't exist yet, so settings.CommunityBans.HN was cached as
// ""), ask the hub to re-derive from the raw token we still hold and cache
// the result.  No-op when HN is already populated.  Safe to call on every
// startup -- one POST per cold cache; subsequent runs short-circuit.
func (c *Client) BackfillHN(ctx context.Context) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	cur := c.SettingsGetter()
	tok := strings.TrimSpace(cur.CommunityBans.Token)
	if tok == "" || strings.TrimSpace(cur.CommunityBans.HN) != "" {
		return nil
	}
	rederiveURL := strings.TrimRight(strings.TrimSuffix(cur.CommunityBans.ResolvedRegisterURL(), "/register"), "/") + "/me/rederive"
	body, _ := json.Marshal(map[string]string{"token": tok})
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, rederiveURL, bytes.NewReader(body))
	if err != nil {
		return fmt.Errorf("rederive req: %w", err)
	}
	req.Header.Set("Authorization", "Bearer "+tok)
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("User-Agent", c.UserAgent)
	resp, err := c.httpClient().Do(req)
	if err != nil {
		return fmt.Errorf("rederive call: %w", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		raw, _ := io.ReadAll(io.LimitReader(resp.Body, 1024))
		return fmt.Errorf("rederive: status %d: %s", resp.StatusCode, string(raw))
	}
	var rr struct {
		HN         string `json:"hn"`
		HNDerived  string `json:"hn_derived"`
		HNOverride string `json:"hn_override"`
	}
	if err := json.NewDecoder(io.LimitReader(resp.Body, 1<<20)).Decode(&rr); err != nil {
		return fmt.Errorf("rederive decode: %w", err)
	}
	hn := strings.TrimSpace(rr.HNDerived)
	if hn == "" {
		return nil // hub didn't derive; nothing to cache
	}
	if err := c.SettingsUpdate(func(s *settings.Settings) {
		s.CommunityBans.HN = hn
	}); err != nil {
		return fmt.Errorf("persist hn: %w", err)
	}
	c.logf("communitybans: backfilled HN from hub: %q", hn)
	return nil
}
