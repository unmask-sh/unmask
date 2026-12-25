package ipgeo

import (
	"errors"
	"fmt"
	"io/fs"
	"strings"

	"github.com/oschwald/maxminddb-golang"
)

// What a country or a network rule needs before it can act on anyone: a
// database that says where an address belongs.  Without one every address is
// nowhere, and "every country but these" is everyone.

// usableLook is how many networks are looked at for one with a country (an AS
// number).  It is among the first of a database that has them; the bound is
// for one of another kind, which would be read to its end each time.
const usableLook = 16384

// CountryDBUsable is nil when the database at path places addresses in
// countries, and says what is the matter with it otherwise: none configured,
// no file there, a file that is no database, a database of something else.
func CountryDBUsable(path string) error {
	return usable(path, "names no country", func(nets *maxminddb.Networks) (bool, error) {
		var rec struct {
			Country struct {
				ISOCode string `maxminddb:"iso_code"`
			} `maxminddb:"country"`
		}
		_, err := nets.Network(&rec)
		return rec.Country.ISOCode != "", err
	})
}

// ASNDBUsable is CountryDBUsable for the database of AS numbers.
func ASNDBUsable(path string) error {
	return usable(path, "names no AS number", func(nets *maxminddb.Networks) (bool, error) {
		var rec struct {
			ASN uint `maxminddb:"autonomous_system_number"`
		}
		_, err := nets.Network(&rec)
		return rec.ASN != 0, err
	})
}

// ErrNoDatabase: no path is configured.
var ErrNoDatabase = errors.New("no database is configured")

func usable(path, nothing string, names func(*maxminddb.Networks) (bool, error)) error {
	if path = strings.TrimSpace(path); path == "" {
		return ErrNoDatabase
	}
	db, err := maxminddb.Open(path)
	if errors.Is(err, fs.ErrNotExist) || errors.Is(err, fs.ErrPermission) {
		return err // it names the file
	}
	if err != nil {
		return fmt.Errorf("open %s: %w", path, err)
	}
	defer db.Close()
	nets := db.Networks(maxminddb.SkipAliasedNetworks)
	for n := 0; n < usableLook && nets.Next(); n++ {
		if ok, err := names(nets); err == nil && ok {
			return nil
		}
	}
	if err := nets.Err(); err != nil {
		return fmt.Errorf("read %s: %w", path, err)
	}
	return fmt.Errorf("%s %s", path, nothing)
}
