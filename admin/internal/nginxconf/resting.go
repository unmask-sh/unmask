package nginxconf

import (
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"

	"github.com/unmask-sh/unmask/admin/internal/ipgeo"
	"github.com/unmask-sh/unmask/admin/internal/settings"
)

// Resting says of the country filter and of the ASN filter why it does
// nothing although it is set to: the database it goes by is not there, or
// places no address.  nil for a filter that is in force, and for one that has
// neither a rule nor a default action.
//
// Each goes by its own database and rests by itself.  At rest the render
// leaves out the rules, the rates and the default action alike.  Left in, the
// default action met everyone: "every country but these" is every visitor
// when no address has a country, and an allow list that lost its database
// closed the site.
//
// The custom rules go by the same databases where a condition is on the
// country or on the network.  Such a rule stays in the configuration and holds
// for nobody, a denial as well as the lighter answer for a site's own country;
// RulesCountry and RulesASN say why.
type Resting struct{ Country, ASN, RulesCountry, RulesASN error }

// RestingAxes asks the files on disk, as the render does.  What the daemon has
// open is not the measure: it keeps a database whose file is gone.
func RestingAxes(s settings.Settings) Resting {
	var r Resting
	look := func(filter, rules bool, usable func(string) error, path string) (ofFilter, ofRules error) {
		if !filter && !rules {
			return nil, nil
		}
		why := usable(path)
		if filter {
			ofFilter = why
		}
		if rules {
			ofRules = why
		}
		return ofFilter, ofRules
	}
	byCountry, byNetwork := s.Nginx.CustomRulesGoBy()
	r.Country, r.RulesCountry = look(s.Nginx.Geo.InUse(), byCountry, ipgeo.CountryDBUsable, s.IPGeo.MMDBPath)
	r.ASN, r.RulesASN = look(s.Nginx.Asn.InUse(), byNetwork, ipgeo.ASNDBUsable, s.IPGeo.MMDBASNPath)
	return r
}

// The render says in the head of http.inc what it left out, and
// why.  What nginx is given is not always what the files would say now: a
// database that opens, names countries and breaks off midway is found out by
// the walk of the render alone; one that was away for the moment of a render
// is back before anyone looks; and one that went since leaves the rules in the
// configuration that is there.
const (
	restHead    = "at rest: " // behind the "#  " of the head's lines
	restCountry = "country"
	restASN     = "asn"
	// The custom rules with a condition on the country, and on the network.
	restRulesCountry = "custom rules by country"
	restRulesASN     = "custom rules by network"
	// A comment longer than nginx's buffer keeps nginx from starting.
	restWhyMax = 500
	// The head of http.inc, with room for all four.
	restHeadMax = 8192
)

// restNote is the head's line on a filter that is left out.
func restNote(axis string, why error) string {
	w := OneLine(why.Error())
	if len(w) > restWhyMax {
		w = strings.ToValidUTF8(w[:restWhyMax], "")
	}
	return restHead + axis + ": " + w
}

// LeftOut says which of the filters, and of the custom rules' conditions, the
// configuration in dir was written without, and why.  known is false where
// there is none to be read.
func LeftOut(dir string) (r Resting, known bool) {
	f, err := os.Open(filepath.Join(dir, "http.inc"))
	if err != nil {
		return r, false
	}
	defer f.Close()
	head, err := io.ReadAll(io.LimitReader(f, restHeadMax))
	if err != nil {
		return r, false
	}
	for _, ln := range strings.Split(string(head), "\n") {
		note, ok := strings.CutPrefix(ln, "#  "+restHead)
		if !ok {
			continue
		}
		switch axis, why, _ := strings.Cut(note, ": "); axis {
		case restCountry:
			r.Country = errors.New(why)
		case restASN:
			r.ASN = errors.New(why)
		case restRulesCountry:
			r.RulesCountry = errors.New(why)
		case restRulesASN:
			r.RulesASN = errors.New(why)
		}
	}
	return r, true
}
