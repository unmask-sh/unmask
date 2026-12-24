package events

import (
	"context"
	"slices"
	"testing"
	"time"
)

// The rankings leave out the hosts an operator disabled, whether anything is
// picked or not.
func TestRankingsLeaveOutDisabledHosts(t *testing.T) {
	rankings := rankingsOfFour(t)
	t.Cleanup(func() { SetDisabledHosts(nil) })
	SetDisabledHosts([]string{"web2"})
	checkRankScope(t, rankings, []rankScopeCase{
		{"a disabled host", "", nil, []string{"1", "3"}},
		{"a site and a disabled host", "a.example", nil, []string{"1"}},
		{"a disabled host that is picked", "", []string{"web2"}, nil},
	})
}

// The log of the bot hunt and its hourly counts leave a disabled host out as
// the rankings above them do.  A ref is the exception: a visitor quotes the
// one page they were shown, and it is found whatever became of the host that
// showed it.
func TestTheHuntLogLeavesOutDisabledHosts(t *testing.T) {
	d := asnTestDB(t)
	ctx := context.Background()
	t.Cleanup(func() { SetDisabledHosts(nil) })
	refs := map[string]string{"web1": "00000000000000a1", "web2": "00000000000000b2"}
	for host, ref := range refs {
		if err := Insert(ctx, d, &Event{
			Site: "a.example", Host: host, IPPacked: PackIP("192.0.2.1"), Phase: "serve",
			Payload: map[string]any{"ref": ref}, OccurredAt: time.Now().UTC().Add(-time.Minute),
		}); err != nil {
			t.Fatal(err)
		}
	}
	SetDisabledHosts([]string{"web2"})
	for _, c := range []struct {
		ref   string
		hosts []string
		want  []string
	}{
		{"", nil, []string{"web1"}},
		{"", []string{"web1", "web2"}, []string{"web1"}},
		{refs["web2"], nil, []string{"web2"}},
		{refs["web2"], []string{"web1"}, nil},
	} {
		rows, err := FetchPaged(ctx, d, "", "", "", c.ref, "", "", "", c.hosts, 60, 10, 0)
		if err != nil {
			t.Fatal(err)
		}
		var got []string
		for _, r := range rows {
			got = append(got, r.Host)
		}
		if !slices.Equal(got, c.want) {
			t.Errorf("ref %q, hosts %v: the log shows the events of %v, want %v", c.ref, c.hosts, got, c.want)
		}
	}
	counts, err := CountHourly(ctx, d, "", "", "", "", "", "", nil, 60, time.UTC)
	if err != nil {
		t.Fatal(err)
	}
	n := 0
	for _, h := range counts.Hours {
		n += h.Phases["serve"]
	}
	if n != 1 {
		t.Errorf("the hourly counts hold %d events, want the enabled host's 1", n)
	}
}
