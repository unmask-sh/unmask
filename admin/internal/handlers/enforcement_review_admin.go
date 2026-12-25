package handlers

import (
	"encoding/json"
	"errors"
	"net/http"

	"github.com/unmask-sh/unmask/admin/internal/nginxconf"
	"github.com/unmask-sh/unmask/admin/internal/settings"
)

// AdminUpgradeReviewApply acknowledges the held enforcement upgrade posted from
// the dashboard banner: it advances enforcement_reviewed_version to this binary's
// version so every held preset activates, records an audit entry, and (native
// mode) re-renders the conf so a reload picks the presets up.  A no-op when
// nothing is held (already acknowledged, or the policy is "apply"), and when the
// banner was drawn by another release, which had another list: the dashboard
// this leads to has the present one.
func (h *Handler) AdminUpgradeReviewApply(w http.ResponseWriter, r *http.Request) {
	base := h.cfg().Server.BasePath
	dash := base + "/admin/"
	if r.FormValue("version") != h.Version {
		http.Redirect(w, r, dash, http.StatusFound)
		return
	}
	if h.ConfigPath == "" {
		setFlash(w, r, base, "err", "config path unknown — cannot persist")
		http.Redirect(w, r, dash, http.StatusFound)
		return
	}
	// Nothing held (already acknowledged, or the policy is "apply") is not a
	// failure: this error tells it apart, and it saves nothing.
	errNothingHeld := errors.New("nothing held")
	var held []nginxconf.HeldPreset
	// reload-prompt only when the rendered conf actually changed (it will, since
	// held presets become active); errors conservatively assume a reload.
	reloadNeeded := true
	cur, err := h.mutateSettings(func(cur *settings.Settings) error {
		held = nginxconf.HeldEnforcementPresets(*cur)
		if len(held) == 0 {
			return errNothingHeld
		}
		if beforeSig, beforeErr := nginxconf.RenderSignature(*cur, "", h.Version); beforeErr == nil {
			cur.Nginx.EnforcementReviewedVersion = "v" + h.Version
			if afterSig, afterErr := nginxconf.RenderSignature(*cur, "", h.Version); afterErr == nil {
				reloadNeeded = afterSig != beforeSig
			}
		} else {
			cur.Nginx.EnforcementReviewedVersion = "v" + h.Version
		}
		return nil
	})
	if errors.Is(err, errNothingHeld) {
		http.Redirect(w, r, dash, http.StatusFound) // nothing to acknowledge
		return
	}
	if err != nil {
		setFlash(w, r, base, "err", err.Error())
		http.Redirect(w, r, dash, http.StatusFound)
		return
	}
	// The saved copy is the running config already (mutateSettings publishes
	// it) -- without that the in-memory snapshot stays stale, so the banner
	// would persist and the daemon's own matchers would keep holding the
	// presets until a restart.

	if pay := SessionFromContext(r); pay != nil && h.UserRepo != nil {
		username := ""
		if u, uerr := h.UserRepo.GetByID(r.Context(), pay.UserID); uerr == nil && u != nil {
			username = u.Username
		}
		ids := make([]string, 0, len(held))
		for _, hp := range held {
			ids = append(ids, hp.Category+":"+hp.ID)
		}
		blob, _ := json.Marshal(map[string]any{
			"reviewed_version": cur.Nginx.EnforcementReviewedVersion,
			"applied":          ids,
		})
		h.UserRepo.Record(r.Context(), pay.UserID, username, "upgrade_review_apply",
			cur.Nginx.EnforcementReviewedVersion, string(blob))
	}

	// After its row in the audit log: the render can fail on its own, with the
	// presets in force in the daemon already.
	if err := nginxconf.RenderFor(cur, "", h.Version, nginxconf.RenderCause{Kind: nginxconf.RenderByReview}); err != nil {
		setFlash(w, r, base, "err", "saved, but nginx render failed: "+err.Error())
		http.Redirect(w, r, dash, http.StatusFound)
		return
	}

	dst := dash + "?upgrade_applied=1"
	if reloadNeeded {
		dst += "&reload=1"
	}
	http.Redirect(w, r, dst, http.StatusFound)
}
