package handlers

import (
	"encoding/json"
	"strings"
	"time"

	"github.com/unmask-sh/unmask/admin/internal/ban"
)

// banRecord is what the audit log keeps of a ban that was placed, edited or
// lifted, beside the client in the record's target.  A lift deletes the row,
// and an edit writes over it: what neither says here nobody can find out
// afterwards.  The audit page lists the fields in this order
// (auditDetailText).
type banRecord struct {
	ID int64 `json:"id,omitempty"`
	// Client: "<address>|<fingerprint>", of an edit that moved the ban to
	// another one.
	Client string `json:"client,omitempty"`
	// Address: the one the BAN button was beside, where the ban is on its /64.
	Address     string `json:"address,omitempty"`
	Scope       string `json:"scope"`
	Action      string `json:"action"`
	Source      string `json:"source,omitempty"`
	Reason      string `json:"reason"`
	BannedBy    string `json:"banned_by,omitempty"`
	DurationSec *int64 `json:"duration_sec,omitempty"`
	Ends        string `json:"ends,omitempty"`
	// Held: a ban a schema update kept out of the table (ban.Entry.Held).
	Held bool `json:"held,omitempty"`
	// Before: what the edit changed, as it was.
	Before map[string]string `json:"before,omitempty"`
}

func (r banRecord) String() string {
	b, _ := json.Marshal(r)
	return string(b)
}

// banClient is whom a ban is on, as the audit log writes it.
func banClient(ip, ja4 string) string { return ip + "|" + ja4 }

// banActionRecord is a ban's action for the audit log.  A ban that leaves its
// action to the settings says so, with what they made of it at the time.
func (h *Handler) banActionRecord(action, source string) string {
	if a := strings.TrimSpace(action); a != "" {
		return a
	}
	return "default (" + h.BanMgr.EffectiveAction("", source) + ")"
}

// liftedRecord is the audit log's record of a ban that was lifted.
func (h *Handler) liftedRecord(e ban.Entry) banRecord {
	r := banRecord{ID: e.ID, Scope: e.Scope, Action: h.banActionRecord(e.Action, e.Source), Source: e.Source, Reason: e.Reason,
		BannedBy: e.BannedBy, Ends: "never", Held: e.Held}
	if !e.ExpiresAt.IsZero() {
		r.Ends = e.ExpiresAt.UTC().Format(time.RFC3339)
	}
	return r
}

// editedRecord is the audit log's record of an edit: the ban as it was written,
// and what of it was another before.
func (h *Handler) editedRecord(was ban.Entry, ip, ja4, scope, reason, action string, durSec int64) banRecord {
	r := banRecord{Scope: ban.EffectiveScope(ip, ja4, scope), Action: h.banActionRecord(action, ban.SourceManual), Reason: reason, Before: map[string]string{}}
	if durSec != ban.KeepExpiry {
		r.DurationSec = &durSec
	}
	if now, before := banClient(ip, ja4), banClient(was.IP, was.JA4); now != before {
		r.Client, r.Before["client"] = now, before
	}
	if was.Scope != r.Scope {
		r.Before["scope"] = was.Scope
	}
	if a := h.banActionRecord(was.Action, was.Source); a != r.Action {
		r.Before["action"] = a
	}
	if was.Reason != reason {
		r.Before["reason"] = was.Reason
	}
	return r
}
