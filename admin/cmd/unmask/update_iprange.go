// update-iprange: refresh the bypass-IP snapshot (Googlebot / Bingbot / GPTBot
// etc. official ranges) from the unmask.sh hub-aggregated document.
//
// Run at release time against the embed source so a fresh install ships
// current ranges instead of a months-old build snapshot:
//
//	unmask update-iprange -out admin/assets/iprange   # refresh the embed source
//	# then rebuild -- the JSONs are compiled in via //go:embed iprange/*.json
//	git add admin/assets/iprange && git commit
//
// With no -out it writes the runtime override dir (= a one-shot manual sync,
// equivalent to one tick of the daemon's background goroutine).  Best-effort:
// on a fetch error nothing is written and the previous files stay in place.
package main

import (
	"context"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"time"

	"github.com/unmask-sh/unmask/admin/internal/nginxconf"
	"github.com/unmask-sh/unmask/admin/internal/outbound"
)

func cmdUpdateIPRange(args []string) error {
	fs := flag.NewFlagSet("update-iprange", flag.ExitOnError)
	out := fs.String("out", nginxconf.SyncDefaultDir,
		"output dir for the per-vendor JSONs (= pass admin/assets/iprange to refresh the embed source)")
	url := fs.String("url", nginxconf.SyncDefaultHubURL, "hub aggregated-doc URL")
	file := fs.String("file", "",
		"read the aggregated doc from a local file instead of the hub (for hosts that cannot verify the hub TLS certificate; transfer bypass-iprange-all.json out of band)")
	relayFile := fs.String("relay-file", "",
		"read the relay egress list (relay-egress.json, with its .sig beside it) from a local file -- the -file path for the relay list (iCloud Private Relay, cloud proxies); may be given alone")
	insecure := fs.Bool("insecure-tls", false,
		"skip transport certificate verification; the feed's detached signature then becomes REQUIRED (unsigned documents are refused)")
	requireSig := fs.Bool("require-signature", false,
		"refuse an unsigned document even over verified TLS (for -file, and for a hub of your own: the published feed, the default -url, is refused without its signature in any case)")
	timeout := fs.Duration("timeout", 60*time.Second, "HTTP timeout")
	if err := parseFlags(fs, args); err != nil {
		return err
	}

	s := nginxconf.NewSync()
	s.Dir = *out
	s.HubURL = *url
	s.UserAgent = "unmask/" + Version
	s.InsecureTLS = *insecure
	s.RequireSignature = *requireSig
	if !*insecure {
		s.HTTPClient = outbound.Client(*timeout)
	}

	// The relay list goes beside the bypass-IP document only in the runtime
	// dir: the release-time refresh of the embed source (-out
	// admin/assets/iprange) must not compile it in.
	s.PullRelay = *out == nginxconf.SyncDefaultDir
	if *relayFile != "" {
		if err := s.PullRelayFromFile(*relayFile); err != nil {
			return fmt.Errorf("relay list from %s: %w", *relayFile, err)
		}
		if *file == "" {
			return nil
		}
	}
	if *file != "" {
		if err := s.PullFromFile(*file); err != nil {
			return fmt.Errorf("refresh from %s: %w", *file, err)
		}
	} else {
		ctx, cancel := context.WithTimeout(context.Background(), *timeout+5*time.Second)
		defer cancel()
		if err := s.PullOnce(ctx); err != nil {
			return fmt.Errorf("refresh from %s: %w", *url, err)
		}
	}
	// Drop the If-Modified-Since markers PullOnce leaves behind.  They are not
	// embedded (go:embed is iprange/*.json) but keep the embed tree clean.
	_ = os.Remove(filepath.Join(*out, ".last-modified"))
	_ = os.Remove(filepath.Join(*out, ".last-modified-lists"))

	entries, _ := filepath.Glob(filepath.Join(*out, "*.json"))
	fmt.Fprintf(os.Stderr, "refreshed %d vendor iprange file(s) in %s\n", len(entries), *out)
	if *out == nginxconf.SyncDefaultDir {
		// The point the incident hinged on: this CLI is its own process, so
		// the daemon's memory is untouched.  Since 0.1.33 the daemon notices
		// the newer files by mtime on its next render; say so, and say what
		// older daemons need, because "worked, then a settings save undid it"
		// is the failure nobody catches.
		fmt.Fprintf(os.Stderr, "a running daemon picks these up automatically within seconds (0.1.33+); on older daemons restart unmask BEFORE render-nginx, or the next settings save re-renders from its stale in-memory snapshot\n")
	}
	for _, e := range entries {
		if fi, err := os.Stat(e); err == nil {
			fmt.Fprintf(os.Stderr, "  %s (%d bytes)\n", filepath.Base(e), fi.Size())
		}
	}
	return nil
}
