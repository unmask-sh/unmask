package advisor

import (
	"fmt"
	"strings"

	"github.com/unmask-sh/unmask/admin/internal/aicatalog"
)

// Price is a model's list price in USD per million tokens: input and output,
// and what a token read from the prompt cache and one written to it cost.
type Price struct {
	In         float64
	Out        float64
	CacheRead  float64
	CacheWrite float64
}

// PriceFor finds a model's list price (aicatalog: what the providers publish,
// followed daily); ok is false for a model the catalog does not know -- a
// local one, or one newer than the catalog.  A newer model is not given the
// price of the one its id begins with: it can cost several times as much, and
// no estimate is better than a wrong one.  Batch and long-context rates are
// not here: what the page shows is an estimate from these, and the provider's
// statement is the bill.
func PriceFor(model string) (Price, bool) {
	m, ok := aicatalog.Lookup(model)
	if !ok {
		// OpenAI's -chat ids are the version ChatGPT runs, at the price of
		// the model they are named after.
		base, chat := strings.CutSuffix(aicatalog.Key(model), "-chat")
		if !chat {
			return Price{}, false
		}
		if m, ok = aicatalog.Lookup(base); !ok {
			return Price{}, false
		}
	}
	p := Price{In: m.In, Out: m.Out, CacheRead: m.CacheRead, CacheWrite: m.CacheWrite}
	// A provider that prices the cache no differently charges it as input.
	if p.CacheRead == 0 {
		p.CacheRead = p.In
	}
	if p.CacheWrite == 0 {
		p.CacheWrite = p.In
	}
	return p, true
}

// Cost is what in input and out output tokens come to at the model's list
// price, in USD; ok is false when the price is unknown.
func Cost(model string, in, out int) (float64, bool) {
	return CostOf(model, Usage{Input: in, Output: out})
}

// CostOf is Cost with the prompt cache told apart: the input tokens read
// from or written to it at their rates, the rest at the input rate.
func CostOf(model string, u Usage) (float64, bool) {
	p, ok := PriceFor(model)
	if !ok {
		return 0, false
	}
	full := max(u.Input-u.CacheRead-u.CacheWrite, 0)
	return (float64(full)*p.In + float64(u.CacheRead)*p.CacheRead + float64(u.CacheWrite)*p.CacheWrite + float64(u.Output)*p.Out) / 1e6, true
}

// FormatUSD writes a cost as the page shows it: to the cent from a tenth of
// a dollar up, to the thousandth below, and "<$0.001" under half of one.
func FormatUSD(usd float64) string {
	switch {
	case usd >= 0.1:
		return fmt.Sprintf("$%.2f", usd)
	case usd >= 0.0005:
		return fmt.Sprintf("$%.3f", usd)
	default:
		return "<$0.001"
	}
}
