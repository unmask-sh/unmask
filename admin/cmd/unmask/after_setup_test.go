package main

import (
	"go/ast"
	"go/parser"
	"go/token"
	"strconv"
	"testing"
)

// What the daemon does towards the outside by itself waits until the install
// is set up: the wizard's options step, where it can be switched off, comes
// after the token, the database and the account.  Two of them did not wait --
// the crawler ranges went out 30 seconds after the first start, the browser
// versions after 60.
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
		if !ok || sel.Sel.Name != "Go" && sel.Sel.Name != "GoAfterSetup" {
			return true
		}
		if lit, ok := call.Args[0].(*ast.BasicLit); ok {
			if name, err := strconv.Unquote(lit.Value); err == nil {
				started[name] = sel.Sel.Name
			}
		}
		return true
	})
	for _, name := range []string{"ipgeo-first-fetch", "ipgeo-auto-update", "community-bans", "iprange-sync", "browser-majors-sync"} {
		if started[name] != "GoAfterSetup" {
			t.Errorf("%s is started by %q, want GoAfterSetup", name, started[name])
		}
	}
}
