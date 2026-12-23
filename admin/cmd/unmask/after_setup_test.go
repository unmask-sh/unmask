package main

import (
	"context"
	"go/ast"
	"go/parser"
	"go/token"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/unmask-sh/unmask/admin/internal/handlers"
	"github.com/unmask-sh/unmask/admin/internal/nginxconf"
)

// What the daemon does towards the outside by itself waits until the install
// is set up: the wizard's options step, where it can be switched off, comes
// after the token, the database and the account.  Two of them did not wait --
// the crawler ranges went out 30 seconds after the first start, the browser
// versions after 60.  Those two wait an hour at most.
func TestNothingCallsTheHubBeforeSetupIsDone(t *testing.T) {
	f, err := parser.ParseFile(token.NewFileSet(), "main.go", nil, 0)
	if err != nil {
		t.Fatal(err)
	}
	started := map[string]string{} // worker -> how it is started
	ast.Inspect(f, func(n ast.Node) bool {
		call, ok := n.(*ast.CallExpr)
		if !ok || len(call.Args) == 0 {
			return true
		}
		sel, ok := call.Fun.(*ast.SelectorExpr)
		if !ok || !strings.HasPrefix(sel.Sel.Name, "Go") {
			return true
		}
		if lit, ok := call.Args[0].(*ast.BasicLit); ok {
			if name, err := strconv.Unquote(lit.Value); err == nil {
				started[name] = sel.Sel.Name
			}
		}
		return true
	})
	for name, by := range map[string]string{
		"ipgeo-first-fetch": "GoAfterSetup", "ipgeo-auto-update": "GoAfterSetup", "community-bans": "GoAfterSetup",
		"iprange-sync": "GoAfterSetupWithin", "browser-majors-sync": "GoAfterSetupWithin",
	} {
		if started[name] != by {
			t.Errorf("%s is started by %q, want %s", name, started[name], by)
		}
	}
}

// An install run from its config.yml has no account and never gets one.  Its
// crawler ranges stood still from the update that made them wait for one: the
// next address a search engine added was challenged.
func TestTheRangesDoNotWaitForAnAccountForGood(t *testing.T) {
	dir := t.TempDir()
	nginxconf.SetOverrideDir(dir)
	t.Cleanup(func() { nginxconf.SetOverrideDir("") })
	if got := hubWait(); got != time.Hour {
		t.Errorf("an install that has fetched nothing yet waits %v", got)
	}
	if err := os.WriteFile(filepath.Join(dir, "snapshot-meta.json"), []byte(`{"generatedAt": "2026-12-01T00:00:00Z"}`), 0o644); err != nil {
		t.Fatal(err)
	}
	if got := hubWait(); got != 0 {
		t.Errorf("an install that has fetched them before waits %v", got)
	}

	g := newWorkerGroup(context.Background())
	started := make(chan string, 2)
	g.GoAfterSetupWithin("no wait", 0, &handlers.Handler{}, func(context.Context) { started <- "at once" })
	g.GoAfterSetupWithin("a wait", 50*time.Millisecond, &handlers.Handler{}, func(context.Context) { started <- "after it" })
	for range 2 {
		select {
		case <-started:
		case <-time.After(10 * time.Second):
			t.Fatal("no account, and the pulls never started")
		}
	}
	g.GoAfterSetupWithin("stopped", time.Hour, &handlers.Handler{}, func(context.Context) { started <- "at the shutdown" })
	g.Cancel()
	if !g.Wait(10 * time.Second) {
		t.Fatal("the wait holds up the shutdown")
	}
	if len(started) != 0 {
		t.Errorf("a pull was started %s", <-started)
	}
}
