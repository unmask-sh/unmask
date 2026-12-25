package nginxlog

import (
	"cmp"
	"net/http"
	"slices"
	"sync"
)

// The hostnames a gateway refused.  A request for one that is not on the list
// of settings > Gateway gets a 421 from nginx (gateway-server.inc), and its
// log line is the only trace of it.  The tab names them beside the list, which
// is where a name that ought to be on it is missing.
//
// In memory, since the start of the daemon: whoever asks chooses the name, so
// what is held is bounded and nothing of it is worth a table.

// refusedNamesMax bounds the names held at a time; hostnameMax is the longest
// hostname there is.
const (
	refusedNamesMax = 500
	hostnameMax     = 253
)

// RefusedName is a hostname the gateway refused, and how often.
type RefusedName struct {
	Host  string
	Count int64
}

type refusedNames struct {
	mu sync.Mutex
	n  map[string]int64
}

// refusedName: the gateway refused the request for the hostname it asks for: a
// 421 with no reason in why=.  A 421 of the site's own has one.
func (p parsed) refusedName() bool {
	return p.st == http.StatusMisdirectedRequest && p.why == ""
}

func (s *refusedNames) add(host string) {
	if host == "" || len(host) > hostnameMax {
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.n == nil {
		s.n = map[string]int64{}
	}
	if _, held := s.n[host]; !held && len(s.n) >= refusedNamesMax {
		// A scanner's names are asked for once each.  One that visitors use
		// comes again, and stays.
		for h, n := range s.n {
			if n == 1 {
				delete(s.n, h)
			}
		}
		if len(s.n) >= refusedNamesMax {
			return
		}
	}
	s.n[host]++
}

// RefusedNames lists the hostnames the gateway refused since the daemon
// started, the most often asked for first.
func (r *Reader) RefusedNames() []RefusedName {
	if r == nil {
		return nil
	}
	r.refused.mu.Lock()
	defer r.refused.mu.Unlock()
	out := make([]RefusedName, 0, len(r.refused.n))
	for h, n := range r.refused.n {
		out = append(out, RefusedName{h, n})
	}
	slices.SortFunc(out, func(a, b RefusedName) int {
		return cmp.Or(cmp.Compare(b.Count, a.Count), cmp.Compare(a.Host, b.Host))
	})
	return out
}
