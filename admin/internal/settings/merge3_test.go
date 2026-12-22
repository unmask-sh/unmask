package settings

import (
	"reflect"
	"strings"
	"testing"

	"gopkg.in/yaml.v3"
)

func TestMerge3TakesEachSidesOwnChanges(t *testing.T) {
	base := "nginx:\n  a: 1\n  b: x\n  list:\n    - p\n    - q\nserver:\n  port: 9477\n"
	ours := "nginx:\n  a: 2\n  b: x\n  list:\n    - p\n    - q\nserver:\n  port: 9477\n"   // the page changed a
	theirs := "nginx:\n  a: 1\n  b: y\n  list:\n    - p\n    - q\nserver:\n  port: 9478\n" // others changed b and the port
	merged, conflicts, err := Merge3(base, ours, theirs)
	if err != nil || len(conflicts) != 0 {
		t.Fatalf("Merge3: conflicts=%v err=%v", conflicts, err)
	}
	for _, want := range []string{"a: 2", "b: y", "port: 9478"} {
		if !strings.Contains(merged, want) {
			t.Errorf("merged lacks %q:\n%s", want, merged)
		}
	}
}

func TestMerge3ConflictNamesThePath(t *testing.T) {
	base := "nginx:\n  a: 1\n  b: x\n"
	ours := "nginx:\n  a: 2\n  b: x\n"
	theirs := "nginx:\n  a: 3\n  b: z\n"
	merged, conflicts, err := Merge3(base, ours, theirs)
	if err != nil {
		t.Fatal(err)
	}
	if merged != "" || len(conflicts) != 1 || conflicts[0] != "nginx.a" {
		t.Fatalf("want one conflict at nginx.a and nothing merged, got %v / %q", conflicts, merged)
	}
}

func TestMerge3SameChangeOnBothSides(t *testing.T) {
	base := "x: 1\n"
	merged, conflicts, err := Merge3(base, "x: 5\n", "x: 5\n")
	if err != nil || len(conflicts) != 0 || !strings.Contains(merged, "x: 5") {
		t.Fatalf("an alike change: %v %v %q", conflicts, err, merged)
	}
}

// A list is one value: a row added on each side is a conflict, not a merge.
func TestMerge3ListsAreOneValue(t *testing.T) {
	base := "rows:\n  - a\n"
	_, conflicts, err := Merge3(base, "rows:\n  - a\n  - b\n", "rows:\n  - a\n  - c\n")
	if err != nil || len(conflicts) != 1 || conflicts[0] != "rows" {
		t.Fatalf("two edits of one list: %v %v", conflicts, err)
	}
	// One side's edit of a list, the other side untouched: that edit.
	merged, conflicts, err := Merge3(base, "rows:\n  - a\n  - b\n", base)
	if err != nil || len(conflicts) != 0 || !strings.Contains(merged, "- b") {
		t.Fatalf("one edit of a list: %v %v %q", conflicts, err, merged)
	}
}

// A list kept as columns side by side is one value with them.  One side
// removed the first row, the other switched off the second: merged column by
// column, the switch landed on the third.
func TestMerge3ColumnsGoWithTheirRows(t *testing.T) {
	const base = "nginx:\n  ips: [a, b, c]\n  ips_title: ['', off this, me]\n  port: 1\n"
	removed := "nginx:\n  ips: [b, c]\n  ips_title: [off this, me]\n  port: 1\n"
	switchedOff := "nginx:\n  ips: [a, b, c]\n  ips_title: ['', off this, me]\n  ips_disabled: [false, true, false]\n  port: 1\n"
	for _, sides := range [][2]string{{removed, switchedOff}, {switchedOff, removed}} {
		merged, conflicts, err := Merge3(base, sides[0], sides[1])
		if err != nil || merged != "" || len(conflicts) != 1 || conflicts[0] != "nginx.ips" {
			t.Errorf("rows on one side, switches on the other: %v %v %q", conflicts, err, merged)
		}
	}

	// The other side changed something else: the list comes whole from the
	// side that changed it, new columns and columns gone with it.
	moved := strings.Replace(base, "port: 1", "port: 2", 1)
	for _, side := range []string{removed, switchedOff, strings.Replace(base, "  ips_title: ['', off this, me]\n", "", 1)} {
		for _, sides := range [][2]string{{side, moved}, {moved, side}} {
			merged, conflicts, err := Merge3(base, sides[0], sides[1])
			if err != nil || len(conflicts) != 0 {
				t.Fatalf("one side's edit of a list: %v %v", conflicts, err)
			}
			var got, want map[string]any
			if yaml.Unmarshal([]byte(merged), &got) != nil || yaml.Unmarshal([]byte(strings.Replace(side, "port: 1", "port: 2", 1)), &want) != nil || !reflect.DeepEqual(got, want) {
				t.Errorf("merged %q\nwant   %v", merged, want)
			}
		}
	}

	// A shared beginning is no column: neither is the other's list.
	merged, conflicts, err := Merge3("x: [1]\nx2: [1]\nxs_y: [1]\n", "x: [2]\nx2: [1]\nxs_y: [1]\n", "x: [1]\nx2: [2]\nxs_y: [2]\n")
	if err != nil || len(conflicts) != 0 || !strings.Contains(merged, "x: [2]\nx2: [2]\nxs_y: [2]\n") {
		t.Errorf("three lists of their own: %v %v %q", conflicts, err, merged)
	}
}

// The settings' lists kept as columns, so that a new one that does not follow
// the naming listColumns goes by is seen here.
func TestListColumnsAreFoundByName(t *testing.T) {
	var walk func(rt reflect.Type)
	seen := map[reflect.Type]bool{}
	found := map[string]int{}
	walk = func(rt reflect.Type) {
		for rt.Kind() == reflect.Pointer || rt.Kind() == reflect.Slice || rt.Kind() == reflect.Map {
			rt = rt.Elem()
		}
		if rt.Kind() != reflect.Struct || seen[rt] {
			return
		}
		seen[rt] = true
		m := &yaml.Node{Kind: yaml.MappingNode}
		for i := range rt.NumField() {
			f := rt.Field(i)
			walk(f.Type)
			key, _, _ := strings.Cut(f.Tag.Get("yaml"), ",")
			if f.Type.Kind() == reflect.Slice && key != "" {
				m.Content = append(m.Content, &yaml.Node{Kind: yaml.ScalarNode, Value: key}, &yaml.Node{Kind: yaml.SequenceNode})
			}
		}
		columns := listColumns(m)
		for i := 0; i+1 < len(m.Content); i += 2 {
			key := m.Content[i].Value
			list := columns[key]
			if list != "" {
				found[list]++
			}
			for _, suffix := range []string{"_title", "_disabled", "_created_at", "_updated_at", "_action"} {
				if strings.HasSuffix(key, suffix) && list == "" {
					t.Errorf("%s.%s: a column without the list it belongs to", rt.Name(), key)
				}
			}
		}
	}
	walk(reflect.TypeFor[Settings]())
	for _, list := range []string{"bypass_ips", "stats_exclude_ips", "admin_allowed_ips", "admin_allowed_hosts", "metrics_allow_from", "extra", "defined"} {
		if found[list] < 2 {
			t.Errorf("%s: no columns found", list)
		}
	}
}

// A key one side removed and the other left alone is removed; one side
// removed, the other changed: a conflict.  A key both added differently is
// merged when both values are mappings.
func TestMerge3KeysComingAndGoing(t *testing.T) {
	merged, conflicts, err := Merge3("a: 1\nb: 2\n", "a: 1\n", "a: 1\nb: 2\nc: 3\n")
	if err != nil || len(conflicts) != 0 || strings.Contains(merged, "b:") || !strings.Contains(merged, "c: 3") {
		t.Fatalf("removed on one side, added on the other: %v %v %q", conflicts, err, merged)
	}
	if _, conflicts, _ := Merge3("a: 1\nb: 2\n", "a: 1\n", "a: 1\nb: 9\n"); len(conflicts) != 1 || conflicts[0] != "b" {
		t.Fatalf("removed against changed: %v", conflicts)
	}
	merged, conflicts, err = Merge3("a: 1\n", "a: 1\nm:\n  x: 1\n", "a: 1\nm:\n  y: 2\n")
	if err != nil || len(conflicts) != 0 || !strings.Contains(merged, "x: 1") || !strings.Contains(merged, "y: 2") {
		t.Fatalf("a mapping added on both sides: %v %v %q", conflicts, err, merged)
	}
}

// Layout does not count: the same values written differently are equal.
func TestMerge3IgnoresHowValuesAreWritten(t *testing.T) {
	base := "a: \"1x\"\nb: 2\n"
	merged, conflicts, err := Merge3(base, "a: 1x\nb: 3\n", "a: '1x'\nb: 2\n")
	if err != nil || len(conflicts) != 0 || !strings.Contains(merged, "b: 3") {
		t.Fatalf("quoting is no change: %v %v %q", conflicts, err, merged)
	}
}

// Real settings round-trip: two edits of different sections, merged, load
// back with both.
func TestMerge3OnSavedYAML(t *testing.T) {
	s, err := LoadFromYAML("secret:\n  bv_secret: \"0123456789abcdef0123456789abcdef\"\n")
	if err != nil {
		t.Fatal(err)
	}
	base, err := SavedYAML(s)
	if err != nil {
		t.Fatal(err)
	}
	o := s
	o.VersionCheckDisabled = !s.VersionCheckDisabled
	th := s
	th.Server.Port = s.Server.Port + 1
	ours, _ := SavedYAML(o)
	theirs, _ := SavedYAML(th)
	merged, conflicts, err := Merge3(base, ours, theirs)
	if err != nil || len(conflicts) != 0 {
		t.Fatalf("Merge3: %v %v", conflicts, err)
	}
	got, err := LoadFromYAML(merged)
	if err != nil {
		t.Fatal(err)
	}
	if got.VersionCheckDisabled != o.VersionCheckDisabled || got.Server.Port != th.Server.Port {
		t.Errorf("merged settings: version check %v (want %v), port %d (want %d)",
			got.VersionCheckDisabled, o.VersionCheckDisabled, got.Server.Port, th.Server.Port)
	}
	if Version(base) == Version(merged) || len(Version(base)) != 16 {
		t.Errorf("versions: %q %q", Version(base), Version(merged))
	}
}
