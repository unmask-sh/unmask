package handlers

import (
	"html"
	"net/http"
	"net/http/httptest"
	"net/url"
	"regexp"
	"strings"
	"testing"
)

// The headings of the shared ban list sort what the filter left, and a change
// of the filter keeps the order.  The links carried the filter as one string,
// which the template escaped as one value ("q%3dsqlmap%26..."): a click named
// a parameter nobody reads, and both the filter and the sort were gone.
func TestCommunityBansSortKeepsTheFilter(t *testing.T) {
	h := newTestHandler(t)
	get := func(qs string) string {
		t.Helper()
		rr := httptest.NewRecorder()
		h.AdminCommunityBansIndex(rr, httptest.NewRequest(http.MethodGet, "/unmask/admin/community-bans/"+qs, nil))
		if rr.Code != http.StatusOK {
			t.Fatalf("GET %s: %d", qs, rr.Code)
		}
		return rr.Body.String()
	}
	heading := regexp.MustCompile(`href="(\?[^"]*sort=(\w+)[^"]*)"`)
	const typed = "sqlmap & 50% #1"
	for _, filter := range []url.Values{{}, {"q": {typed}}, {"match": {"ip_ja4"}}, {"q": {typed}, "match": {"ip_ja4"}}} {
		seen := 0
		for _, m := range heading.FindAllStringSubmatch(get("?"+filter.Encode()), -1) {
			qs := html.UnescapeString(m[1])
			if strings.Contains(qs, "page=") {
				continue // the pager's own
			}
			seen++
			q, err := url.ParseQuery(strings.TrimPrefix(qs, "?"))
			if err != nil || q.Get("q") != filter.Get("q") || q.Get("match") != filter.Get("match") || q.Get("sort") != m[2] {
				t.Errorf("filtered by %v, the %q heading links to %q", filter, m[2], qs)
			}
		}
		if seen < 5 {
			t.Errorf("filtered by %v: %d sortable headings, want 5", filter, seen)
		}
	}
	// The filter form keeps an order that was picked, and names none of its own.
	form := regexp.MustCompile(`(?s)<form method="GET" class="filter-bar">.*?</form>`)
	if got := form.FindString(get("?sort=reports&order=asc")); !strings.Contains(got, `name="sort" value="reports"`) || !strings.Contains(got, `name="order" value="asc"`) {
		t.Errorf("the filter form drops the order: %s", got)
	}
	if got := form.FindString(get("")); got == "" || strings.Contains(got, `name="sort"`) {
		t.Errorf("without an order picked, the filter form: %q", got)
	}
}
