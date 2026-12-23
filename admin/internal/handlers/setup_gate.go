package handlers

import (
	"context"
	"sync"
	"time"
)

// setupGate: what the daemon does by itself towards the outside -- the shared
// ban list, the GeoIP databases -- waits until this install is set up.  The
// wizard's options step is where the operator says which of it to do
// (setup_options.go), and a box nobody has set up yet does none of it.
//
// It opens once and stays open: at the start on an install that has an admin
// account (cmd/unmask), else with the wizard's last step, or once an account
// made on the command line is found (WaitSetupComplete, or an admin request
// before it).  It was a
// flag read at the start, and only a switch of database starts the daemon
// over after the wizard: on the database the package sets up, everything that
// read the flag stayed off until the next restart, whenever that was.
//
// The zero value is a closed gate.
type setupGate struct {
	mu   sync.Mutex
	ch   chan struct{} // closed when the gate opens; made by whoever comes first
	open bool
}

// opened is the channel that closes when the gate opens.
func (g *setupGate) opened() <-chan struct{} {
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.ch == nil {
		g.ch = make(chan struct{})
	}
	return g.ch
}

// openUp opens the gate; opening an open one is nothing.
func (g *setupGate) openUp() {
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.open {
		return
	}
	if g.ch == nil {
		g.ch = make(chan struct{})
	}
	g.open = true
	close(g.ch)
}

// MarkSetupComplete: this install has an admin account.  What waited for that
// starts, and a user count that fails from here on is a busy database, never
// a fresh install (adminSeen).
func (h *Handler) MarkSetupComplete() {
	h.adminSeen.Store(true)
	h.setupGate.openUp()
}

// setupAskEvery: how often the wait for the setup looks for an account.  A
// variable for the tests.
var setupAskEvery = time.Minute

// WaitSetupComplete waits until this install is set up, or until ctx ends;
// false then.
func (h *Handler) WaitSetupComplete(ctx context.Context) bool {
	// `unmask user` makes the account in a process of its own, and where nobody
	// opened a page of the admin after it nothing told the daemon.  Found twice
	// before it counts: the wizard makes its account a moment before the
	// options chosen in it are in force.
	ask := time.NewTicker(setupAskEvery)
	defer ask.Stop()
	for found := false; ; {
		select {
		case <-ctx.Done():
			return false
		case <-h.setupGate.opened():
			return true
		case <-ask.C:
			n, err := h.accounts()
			if found && n > 0 {
				h.MarkSetupComplete()
			}
			found = err == nil && n > 0
		}
	}
}
