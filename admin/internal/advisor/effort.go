package advisor

import (
	"strings"

	"github.com/unmask-sh/unmask/admin/internal/aicatalog"
)

// EffortDefault says what a model does with no effort named: def is the
// level it runs at, takes is false for a model that takes no effort at all
// (naming one is an error there), and known is false when the catalog does
// not say (then def is "" and takes is true -- nothing is held back from it:
// the pick says "the model's own" and the request is sent as it is).  A
// variant (a -pro, a -codex, a -chat) can run on a different default from its
// base model, so it is in the catalog or unknown, never inherited.
func EffortDefault(model string) (def string, takes, known bool) {
	m, ok := aicatalog.Lookup(model)
	switch {
	case !ok || m.Effort == "":
		return "", true, false
	case m.Effort == aicatalog.NoEffort:
		return "", false, true
	}
	return m.Effort, true, true
}

// TakesEffort is false only for a model known to refuse an effort.
func TakesEffort(model string) bool {
	_, takes, _ := EffortDefault(model)
	return takes
}

// effortToSend is the effort a request carries: the configured (or picked)
// one, unless the model is known to refuse it -- the request then goes out
// without, as the model would run anyway, rather than failing.
func effortToSend(model, effort string) string {
	if effort == "" || !TakesEffort(model) {
		return ""
	}
	return effort
}

// effortFor is the effort a request runs at: the one it carries, else the
// model's own default ("" for a model the table does not know, or one that
// takes no effort).
func effortFor(model, effort string) string {
	if e := effortToSend(model, effort); e != "" {
		return e
	}
	def, _, _ := EffortDefault(model)
	return def
}

// ThinksLong is true where a request runs at xhigh or max: the model may
// think for minutes before it answers, and a caller's time budget should
// allow it.
func ThinksLong(model, effort string) bool {
	switch effortFor(model, effort) {
	case "xhigh", "max":
		return true
	}
	return false
}

// maxTokensFor is max_tokens for a request whose reply needs about reply
// tokens.  Where the model thinks, the thinking counts against the same
// limit and grows with the effort: at xhigh and max the provider's
// guidance is 64K, or the answer is cut off mid-thought (seen at max: the
// review spent all of 8192 thinking and never wrote its JSON); high gets
// half of that, low and medium 16K.  A model that takes no effort keeps
// reply, and so does one the catalog does not know running at its own
// default: the older models cap their output below these.  Except a Claude
// model: one the catalog does not know is newer than it, and those all think
// by default and can write far more than this, so it gets the room of high
// (it was given 4096 for thinking and answer together).  The limit costs
// nothing where it is not reached.
func maxTokensFor(model, effort string, reply int) int {
	n := reply
	switch effortFor(model, effort) {
	case "xhigh", "max":
		n = 64000
	case "high":
		n = 32000
	case "low", "medium":
		n = 16000
	case "":
		if _, _, known := EffortDefault(model); !known && strings.HasPrefix(aicatalog.Key(model), "claude-") {
			n = 32000
		}
	}
	return max(n, reply)
}
