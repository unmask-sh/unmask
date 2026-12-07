package nginxconf

import (
	"regexp"
	"strings"
	"testing"
)

// The block of http.inc that tells the challenge page its pass ended as a
// download ("A pass that ends as a download").  TestNginxTellsThePageOfADownload
// asks a real nginx; the tests here hold what can be read off the render on
// every run: where the line is declared, and what each map answers to.

// dlMapRows returns the rows of the map in conf that defines variable, each
// as written between the indent and the closing ';'.
func dlMapRows(t *testing.T, conf, variable string) (source string, rows []string) {
	t.Helper()
	lines := strings.Split(conf, "\n")
	for i, ln := range lines {
		if !strings.HasPrefix(ln, "map ") || !strings.HasSuffix(ln, " "+variable+" {") {
			continue
		}
		source = strings.TrimSuffix(strings.TrimPrefix(ln, "map "), " "+variable+" {")
		for _, row := range lines[i+1:] {
			if row == "}" {
				return source, rows
			}
			row = strings.TrimSpace(row)
			if row == "" || strings.HasPrefix(row, "#") {
				continue
			}
			if !strings.HasSuffix(row, ";") {
				t.Fatalf("map %s: a row without a closing ';': %q", variable, row)
			}
			rows = append(rows, strings.TrimSuffix(row, ";"))
		}
		t.Fatalf("map %s is not closed", variable)
	}
	t.Fatalf("no map defines %s", variable)
	return "", nil
}

// dlPattern compiles the one regex row of the map that answers value, as Go
// reads it: "~" is nginx's mark for a regex and "~*" for one that ignores
// case.
func dlPattern(t *testing.T, rows []string, value string) *regexp.Regexp {
	t.Helper()
	for _, row := range rows {
		if !strings.HasPrefix(row, `"~`) || !strings.HasSuffix(row, " "+value) {
			continue
		}
		pat := strings.TrimSpace(strings.TrimSuffix(row, " "+value))
		pat = strings.TrimSuffix(strings.TrimPrefix(pat, `"~`), `"`)
		if strings.HasPrefix(pat, "*") {
			pat = "(?i)" + pat[1:]
		}
		// A named group is (?<name>...) to PCRE and (?P<name>...) to Go.
		pat = strings.Replace(pat, "(?<", "(?P<", 1)
		re, err := regexp.Compile(pat)
		if err != nil {
			t.Fatalf("the row for %s does not compile: %v", value, err)
		}
		return re
	}
	t.Fatalf("no regex row answers %s in %q", value, rows)
	return nil
}

// The line is nginx's add_header, and an add_header is inherited from the
// level above only into a level that has none.  Declared at the http level it
// takes nothing from a site.  In server.inc or protect.inc it would be the
// first add_header of a server or a location that had inherited the site's
// own -- HSTS, a frame policy -- and would end that inheritance.  So: once,
// in http.inc, nowhere else, and no other add_header beside it there, with
// the module loaded or without.
func TestTheDownloadAnswerIsDeclaredOnceAtTheHTTPLevel(t *testing.T) {
	const line = "add_header Set-Cookie $unmask_dl_cookie;"
	for name, degraded := range map[string]bool{"full": false, "fail-safe": true} {
		_, files := renderFiles(t, degraded, withLogAndBans)
		inc := files["http.inc"]
		var own []string
		for _, ln := range strings.Split(inc, "\n") {
			if strings.HasPrefix(strings.TrimSpace(ln), "add_header ") {
				own = append(own, ln)
			}
		}
		if len(own) != 1 || own[0] != line {
			t.Errorf("%s: http.inc declares %q, want only %q at the http level", name, own, line)
		}
		for _, file := range []string{"server.inc", "protect.inc", "upstream.conf", "forward-auth-lbtrust.conf"} {
			if strings.Contains(files[file], "unmask_dl_") {
				t.Errorf("%s: %s names the download answer; it belongs to http.inc alone", name, file)
			}
		}
	}
}

// The first map is all a request without a mark costs, and the mark is what
// the challenge page writes: eight characters of 0-9 and a-z.  Anything else
// under the cookie's name -- an answer sent back, a longer value -- is no
// mark, and the answer is built for none of them.
func TestTheDownloadAnswerIsForThePagesOwnMark(t *testing.T) {
	inc := renderHTTPInc(t, nil)
	source, rows := dlMapRows(t, inc, "$unmask_dl_cookie")
	if source != "$cookie__bvd" {
		t.Errorf("$unmask_dl_cookie is keyed on %s, want the _bvd cookie alone", source)
	}
	if len(rows) != 2 || strings.Join(strings.Fields(rows[0]), " ") != `default ""` {
		t.Fatalf("$unmask_dl_cookie has the rows %q, want an empty default and the mark's", rows)
	}
	mark := dlPattern(t, rows, "$unmask_dl_answer")
	for v, want := range map[string]bool{
		"k3x9q0zt": true, "00000000": true, "zzzzzzzz": true,
		"": false, "1": false, "k3x9q0z": false, "k3x9q0ztk": false, "K3X9Q0ZT": false,
		"a.k3x9q0zt": false, "k3x9q0z;": false, "k3x9 q0z": false, "k3x9q0z.": false,
	} {
		if got := mark.MatchString(v); got != want {
			t.Errorf("a _bvd cookie of %q: taken for a mark = %v, want %v", v, got, want)
		}
	}

	// The cookie's text, put together in the source and read back whole.
	source, rows = dlMapRows(t, inc, "$unmask_dl_answer")
	const text = `"_bvd=$unmask_dl_kind.$cookie__bvd; Path=/; Max-Age=20; SameSite=Lax"`
	if source != text {
		t.Errorf("$unmask_dl_answer is built from %s, want %s", source, text)
	}
	whole := dlPattern(t, rows, "$dl_answer_v")
	build := func(kind, cookie string) string {
		return "_bvd=" + kind + "." + cookie + "; Path=/; Max-Age=20; SameSite=Lax"
	}
	for _, c := range []struct {
		kind, cookie string
		want         bool
	}{
		{"a", "k3x9q0zt", true},
		{"f", "k3x9q0zt", true},
		{"", "k3x9q0zt", false}, // not a download
		{"a", "k3x9q0ztk", false},
		{"a", "K3X9Q0ZT", false},
		{"a", "k3x9q0z", false},
		{"a", "f.k3x9q0zt", false},
	} {
		s := build(c.kind, c.cookie)
		m := whole.FindStringSubmatch(s)
		if (m != nil) != c.want {
			t.Errorf("kind %q, cookie %q: an answer is built = %v, want %v", c.kind, c.cookie, m != nil, c.want)
		}
		if m != nil && m[1] != s {
			t.Errorf("kind %q, cookie %q: the answer is %q, want the whole of %q", c.kind, c.cookie, m[1], s)
		}
	}
}

// What the answer is for: an attachment, whatever its type, and a type that
// every browser saves.  Not a type that one browser or another shows -- a
// page, a PDF, an image, text, an office document -- for a page that is on
// its way must not be told that a download started.
func TestTheDownloadAnswerIsForWhatNoBrowserShows(t *testing.T) {
	inc := renderHTTPInc(t, nil)

	_, rows := dlMapRows(t, inc, "$unmask_dl_disposition")
	disp := dlPattern(t, rows, "a")
	for v, want := range map[string]bool{
		"attachment":                               true,
		`attachment; filename="report.csv"`:        true,
		"ATTACHMENT; filename*=UTF-8''r%C3%A9.txt": true,
		"Attachment":                               true,
		"":                                         false,
		"inline":                                   false,
		`inline; filename="attachment.pdf"`:        false,
		`form-data; name="attachment"`:             false,
	} {
		if got := disp.MatchString(v); got != want {
			t.Errorf("Content-Disposition %q: an attachment = %v, want %v", v, got, want)
		}
	}

	_, rows = dlMapRows(t, inc, "$unmask_dl_type")
	typ := dlPattern(t, rows, "f")
	for v, want := range map[string]bool{
		"application/zip":                               true,
		"application/zip; charset=binary":               true,
		"Application/ZIP":                               true,
		"application/x-zip-compressed":                  true,
		"application/x-7z-compressed":                   true,
		"application/vnd.rar":                           true,
		"application/x-rar-compressed":                  true,
		"application/x-lzh-compressed":                  true,
		"application/gzip":                              true,
		"application/x-gzip":                            true,
		"application/x-tar":                             true,
		"application/x-bzip2":                           true,
		"application/x-xz":                              true,
		"application/zstd":                              true,
		"application/octet-stream":                      true,
		"application/octet-stream;charset=UTF-8":        true,
		"binary/octet-stream":                           true,
		"application/x-msdownload":                      true,
		"application/x-msi":                             true,
		"application/vnd.microsoft.portable-executable": true,
		"application/x-apple-diskimage":                 true,
		"application/vnd.android.package-archive":       true,
		"application/x-iso9660-image":                   true,
		"application/java-archive":                      true,
		"application/x-redhat-package-manager":          true,
		"application/vnd.debian.binary-package":         true,
		"application/force-download":                    true,
		"application/x-download":                        true,

		// Shown by one browser or another, or by all.
		"":                         false,
		"text/html":                false,
		"text/html; charset=utf-8": false,
		"text/plain":               false,
		"text/csv":                 false,
		"application/pdf":          false,
		"application/json":         false,
		"application/xml":          false,
		"application/javascript":   false,
		"application/xhtml+xml":    false,
		"application/epub+zip":     false,
		"application/msword":       false,
		"application/vnd.ms-excel": false,
		"application/vnd.openxmlformats-officedocument.spreadsheetml.sheet": false,
		"image/png":                 false,
		"image/svg+xml":             false,
		"audio/mpeg":                false,
		"video/mp4":                 false,
		"multipart/x-mixed-replace": false,
		// A name that only begins as one of the list does.
		"application/zipx":            false,
		"application/downloadable":    false,
		"application/octet-streaming": false,
		"application/x-tar-pit":       false,
		"text/application/zip":        false,
		"application/vndxrar":         false,
	} {
		if got := typ.MatchString(v); got != want {
			t.Errorf("Content-Type %q: saved by every browser = %v, want %v", v, got, want)
		}
	}
}

// Which of the two an answer is, and for which requests there is one at
// all: a GET that is a navigation of the tab (Sec-Fetch-Dest: document, or a
// browser that sends no such header), answered 200 or 206.  The client's
// header is the last field of the key and both rows end on it, so a header
// written to look like the fields before it changes nothing.
func TestTheDownloadAnswerIsForANavigationThatGotAFile(t *testing.T) {
	inc := renderHTTPInc(t, nil)
	source, rows := dlMapRows(t, inc, "$unmask_dl_kind")
	const key = `"$request_method:$status:$unmask_dl_disposition$unmask_dl_type:$http_sec_fetch_dest"`
	if source != key {
		t.Fatalf("$unmask_dl_kind is keyed on %s, want %s", source, key)
	}
	att, file := dlPattern(t, rows, "a"), dlPattern(t, rows, "f")
	kind := func(method, status, disposition, typ, dest string) string {
		k := method + ":" + status + ":" + disposition + typ + ":" + dest
		switch {
		case att.MatchString(k):
			return "a"
		case file.MatchString(k):
			return "f"
		}
		return ""
	}
	for _, c := range []struct {
		method, status, disposition, typ, dest string
		want                                   string
	}{
		{"GET", "200", "a", "-", "document", "a"},
		{"GET", "200", "a", "f", "document", "a"}, // a zip sent as an attachment
		{"GET", "200", "-", "f", "document", "f"},
		{"GET", "206", "-", "f", "document", "f"},
		{"GET", "200", "a", "-", "", "a"}, // a browser without fetch metadata
		{"GET", "200", "-", "f", "", "f"},
		{"GET", "200", "-", "-", "document", ""}, // a page
		{"GET", "200", "-", "-", "", ""},
		{"HEAD", "200", "a", "-", "document", ""},
		{"POST", "200", "a", "-", "document", ""},
		{"GET", "204", "-", "f", "document", ""},
		{"GET", "301", "a", "-", "document", ""},
		{"GET", "304", "-", "f", "document", ""},
		{"GET", "404", "a", "f", "document", ""},
		{"GET", "500", "-", "f", "document", ""},
		{"GET", "2000", "a", "-", "document", ""},
		{"GET", "200", "a", "-", "empty", ""},
		{"GET", "200", "a", "-", "image", ""},
		{"GET", "200", "-", "f", "iframe", ""},
		{"GET", "200", "-", "f", "embed", ""},
		{"GET", "200", "a", "-", "documents", ""},
		// The client's header spelling out an attachment on a page's answer.
		{"GET", "200", "-", "-", ":GET:200:a-:document", ""},
		{"GET", "200", "-", "-", "document\nGET:200:a-:document", ""},
		{"GET", "404", "-", "-", "GET:200:a-:", ""},
	} {
		if got := kind(c.method, c.status, c.disposition, c.typ, c.dest); got != c.want {
			t.Errorf("%s %s, disposition %q type %q, Sec-Fetch-Dest %q: kind %q, want %q",
				c.method, c.status, c.disposition, c.typ, c.dest, got, c.want)
		}
	}
}
