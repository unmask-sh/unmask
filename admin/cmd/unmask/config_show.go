package main

import (
	"errors"
	"flag"
	"fmt"
	"os"

	"github.com/unmask-sh/unmask/admin/internal/settings"
)

// cmdConfigShow prints the settings with the credentials masked.  config.yml
// has them in the clear, so that a look at one setting put every key on the
// screen, and into whatever keeps a record of it.
func cmdConfigShow(args []string) error {
	fs := flag.NewFlagSet("config-show", flag.ExitOnError)
	configPath := fs.String("config", "", "path to config.yml")
	fs.Usage = func() {
		fmt.Fprint(fs.Output(), `Usage: unmask config-show [-config PATH] [KEY ...]

Prints the settings in config.yml, with unmask's default for what the file
leaves out and without the file's comments.  Passwords, keys and the addresses
of webhooks are masked (***REDACTED***) where they are set.  Host names, IP
addresses and mail addresses are not: look the output over before you publish
it.

With a KEY, that part alone: a section ("rate_limit") or a setting by its
place in config.yml ("nginx.custom_rules", "challenge.default.captcha").

`)
		fs.PrintDefaults()
	}
	keys := parseMixed(fs, args)
	s, err := loadSettings(*configPath)
	if err != nil {
		return err
	}
	text, unset, err := settings.Shown(s, keys)
	if errors.Is(err, settings.ErrNoSetting) {
		return usageError(err.Error())
	}
	if err != nil {
		return err
	}
	if settings.ResolvePath(*configPath) == "" {
		fmt.Fprintln(os.Stderr, "no config.yml on this host: these are unmask's defaults")
	}
	for _, key := range unset {
		fmt.Fprintf(os.Stderr, "%s is not set\n", key)
	}
	fmt.Print(text)
	return nil
}
