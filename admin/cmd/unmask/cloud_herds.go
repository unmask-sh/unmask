package main

import (
	"context"
	"log"
	"time"

	"github.com/unmask-sh/unmask/admin/internal/cloudherd"
	"github.com/unmask-sh/unmask/admin/internal/settings"
)

// loadCloudHerds: the watch for herds from a cloud, with the ones the daemon
// had found when it last stopped.  Without them a herd would be let in on its
// proof of work again until it was found anew.
func loadCloudHerds() *cloudherd.Watch {
	w := cloudherd.New()
	known := func(provider string) bool { return settings.HostingProviderByID(provider) != nil }
	if err := w.Load("", known, time.Now()); err != nil {
		log.Printf("cloud herds: what was found before is not read: %v; they are found again as their visitors come", err)
	}
	return w
}

// saveCloudHerds keeps the file of the herds current, looking every so often
// whether there is anything to write, and writes what is left when the daemon
// stops.  A failure is logged once, and again only when it changes.
func saveCloudHerds(ctx context.Context, w *cloudherd.Watch, every time.Duration) {
	t := time.NewTicker(every)
	defer t.Stop()
	last := ""
	save := func(final bool) {
		msg := ""
		if err := w.Save("", time.Now(), final); err != nil {
			msg = err.Error()
		}
		if msg != "" && msg != last {
			log.Printf("cloud herds: what was found is not kept for the next start: %s", msg)
		}
		last = msg
	}
	for tick(ctx, t) {
		save(false)
	}
	save(true)
}
