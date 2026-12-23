package notifier

import (
	"fmt"
	"strings"
	"time"
)

// EventNativeFailsafe: the plugin's fail-safe stripped the nginx module
// (place-module.sh found no bundled module for the host's nginx, or
// `nginx -t` failed on unmask's configuration) and the configuration is
// rendered without it -- nginx runs, the admin answers, and nothing is
// challenged, banned or rate-limited.  The daemon sees the marker it leaves
// (handlers.RunNativeFailsafeWatch) and this is the alert: the one every
// operator wants, so it is gated on nothing but the notifications section
// being on, and it is critical while the module is out.  The clearing, when
// the module is wired again, is information on the same channels.
const EventNativeFailsafe = "native_failsafe"

// The state of the protection while the module is out of nginx's
// configuration (FailsafeReport.Protection, and "protection" in the payload
// and the list's row).  An nginx that was running when the fail-safe took the
// module out has it loaded still, and "protection is off" would have the
// operator reload it, which is what ends the protection.
const (
	ProtectionOff         = "off"          // nginx runs without the module
	ProtectionUntilReload = "until_reload" // the running nginx has it loaded still
	ProtectionUnknown     = "unknown"      // nginx has logged no line since
)

// FailsafeReport is what the watch saw change.
type FailsafeReport struct {
	Active     bool      // the module is out now (false: it is back)
	Protection string    // one of the above while it is out
	Reason     string    // what place-module wrote as the cause ("" when it wrote none)
	Since      time.Time // when the marker was written (zero when unknown)
	Host       string    // the node whose nginx it is ("" when it has no name)
}

// NativeFailsafe sends the fail-safe alert by webhook and by mail.  The
// admin's list is not written here: the watch writes its own row, before
// this, in the same transaction of thought as reading the list's last row
// (so a restart in either state repeats nothing), and the row's fields are
// the ones the generic payload carries.
func (n *Notifier) NativeFailsafe(r FailsafeReport) {
	if n == nil {
		return
	}
	cfg := n.currentCfg()
	fields := map[string]any{
		"event":  EventNativeFailsafe,
		"active": r.Active,
		"reason": r.Reason,
		"site":   cfg.Sites,
		"ts":     time.Now().Unix(),
	}
	if !r.Since.IsZero() {
		fields["since"] = r.Since.Unix()
	}
	if r.Host != "" {
		fields["host"] = r.Host
	}
	if r.Active {
		fields["protection"] = r.Protection
	}
	fields["severity"] = Severity(EventNativeFailsafe, fields)
	if cfg.Disabled {
		return
	}
	text := failsafeLine(r, cfg.Sites)
	if u, f := cfg.hookFor(EventNativeFailsafe, fields); u != "" {
		go n.send(u, f, EventNativeFailsafe, fields, text)
	}
	go n.sendMail(failsafeSubject(r, cfg.Sites), failsafeMail(r, text))
}

// failsafeLine is the webhook's text.
func failsafeLine(r FailsafeReport, site string) string {
	if !r.Active {
		return "[OK] unmask: the nginx module is back; protection resumes once nginx reloads (restarts, when the module file changed)" + siteSuffix(site) + r.hostSuffix(site)
	}
	var what, then string
	switch r.Protection {
	case ProtectionOff:
		what = "the nginx module is not loaded; protection is OFF"
		then = ": nginx runs and the admin answers, but nothing is challenged, banned or rate-limited."
	case ProtectionUntilReload:
		what = "the nginx module was taken out of the configuration; protection ENDS with nginx's next reload or restart"
		then = ". The nginx that is running still has the module loaded and goes on protecting the sites: do not reload or restart it before the cause is fixed."
	default:
		what = "the nginx module was taken out of the configuration"
		then = ". An nginx that was running with the module before that has it loaded still and protects the sites until its next reload or restart: do neither before the cause is fixed. One that has started since runs without it: nothing is challenged, banned or rate-limited."
	}
	var b strings.Builder
	b.WriteString("[CRITICAL] unmask: " + what)
	b.WriteString(siteSuffix(site))
	b.WriteString(r.hostSuffix(site))
	b.WriteString("\nThe plugin's fail-safe stripped the module and rendered the configuration without it" + then)
	if r.Reason != "" {
		b.WriteString("\n• cause: ")
		b.WriteString(untrusted(r.Reason, reasonMax))
	}
	if !r.Since.IsZero() {
		b.WriteString("\n• since: ")
		b.WriteString(r.Since.UTC().Format("2006-01-02 15:04:05 UTC"))
	}
	b.WriteString("\n• run `unmask doctor` for the cause; once `nginx -t` passes with the module wired, the full configuration is rendered again")
	return b.String()
}

func failsafeSubject(r FailsafeReport, site string) string {
	what := "nginx module taken out of the configuration"
	switch {
	case !r.Active:
		what = "nginx module back: protection resumes"
	case r.Protection == ProtectionOff:
		what = "nginx module OFF: protection is off"
	case r.Protection == ProtectionUntilReload:
		what = "nginx module taken out: protection ends with nginx's next reload"
	}
	what += r.hostSuffix(site)
	if site == "" {
		return "[unmask] " + what
	}
	return "[unmask:" + site + "] " + what
}

// hostSuffix names the node the report is about: of several behind one
// address, one can be without its module while the others protect.  Not where
// the site label is that name already (site_label: __hostname__).
func (r FailsafeReport) hostSuffix(site string) string {
	if r.Host == "" || r.Host == site {
		return ""
	}
	return " (host: " + r.Host + ")"
}

// failsafeMail is the mail's body: the webhook's text with what to do.
func failsafeMail(r FailsafeReport, text string) string {
	if !r.Active {
		return text + "\n"
	}
	then := "Then run `sh /usr/share/unmask/plugin/place-module.sh`, before any reload or restart of nginx; once"
	if r.Protection == ProtectionOff {
		then = "Then run `sh /usr/share/unmask/plugin/place-module.sh` or restart nginx (systemd runs it before each start); once"
	}
	return fmt.Sprintf("%s\n\nWhat to do:\n  - `unmask doctor` names the cause: an nginx the plugin has no module for (install a plugin build that has one, or build the module for it), or a configuration error (fix it).\n  - %s `nginx -t` passes with the module wired, the marker clears and the full configuration is rendered.\n", text, then)
}
