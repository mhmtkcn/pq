// Copyright 2026 Mehmet Akcin
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"encoding/json"
	"io/fs"
	"net/http"
	"net/http/httptest"
	"regexp"
	"sort"
	"strings"
	"testing"
)

func langFile(t *testing.T, lang string) map[string]string {
	t.Helper()
	b, err := fs.ReadFile(webFS, "web/lang/"+lang+".js")
	if err != nil {
		t.Fatal(err)
	}
	s := string(b)
	s = strings.TrimSuffix(strings.TrimSpace(s[strings.Index(s, "I18N = ")+len("I18N = "):]), ";")
	var m map[string]string
	if err := json.Unmarshal([]byte(s), &m); err != nil {
		t.Fatalf("%s.js: %v", lang, err)
	}
	return m
}

// Every page language has the same English keys, a translation for each,
// and the same {name} placeholders and tags as the English.
func TestLanguageFiles(t *testing.T) {
	marks := regexp.MustCompile(`\{\w+\}|</?[a-z]+`)
	sorted := func(s string) string { m := marks.FindAllString(s, -1); sort.Strings(m); return strings.Join(m, " ") }
	base := langFile(t, "pt")
	for _, lang := range languages[1:] {
		m := langFile(t, lang)
		if len(m) != len(base) {
			t.Errorf("%s has %d entries, pt has %d", lang, len(m), len(base))
		}
		for en, x := range m {
			if _, ok := base[en]; !ok {
				t.Errorf("%s: %q is not in pt", lang, en)
			}
			if x == "" || sorted(x) != sorted(en) {
				t.Errorf("%s: %q -> %q: placeholders or tags differ", lang, en, x)
			}
		}
	}
}

// Pages link versioned assets that browsers may keep; pages themselves are
// revalidated.
func TestSiteCaching(t *testing.T) {
	static, _ := fs.Sub(webFS, "web")
	s := loadSite(static)
	get := func(url, etag string) *httptest.ResponseRecorder {
		w := httptest.NewRecorder()
		r := httptest.NewRequest("GET", url, nil)
		if etag != "" {
			r.Header.Set("If-None-Match", etag)
		}
		s.ServeHTTP(w, r)
		return w
	}
	page := get("/about.html", "")
	if !strings.Contains(page.Body.String(), `/i18n.js?v=`+s.ver+`"`) || page.Header().Get("Cache-Control") != "no-cache" {
		t.Errorf("page: assets not versioned or wrong caching (%q)", page.Header().Get("Cache-Control"))
	}
	if w := get("/about.html", page.Header().Get("ETag")); w.Code != http.StatusNotModified {
		t.Errorf("revalidation: got %d, want 304", w.Code)
	}
	if w := get("/lang/tr.js?v="+s.ver, ""); !strings.Contains(w.Header().Get("Cache-Control"), "immutable") || !strings.Contains(w.Header().Get("Content-Type"), "javascript") {
		t.Errorf("asset headers: %v", w.Header())
	}
	if w := get("/nope.js", ""); w.Code != http.StatusNotFound {
		t.Errorf("missing file: got %d", w.Code)
	}
}

// A shared result comes back exactly as saved, under a stable id.
func TestSnapshots(t *testing.T) {
	s := openSnapshots(t.TempDir())
	rep := &Report{Domain: "example.com", Headline: "h", Options: Options{Subdomains: true},
		Sections: []Section{{ID: "web", Items: []Item{{Target: "example.com:443", Facts: map[string]string{"k": "v"}}}}}}
	rep.Score.Value = 77
	id, err := s.save("example.com|k", rep)
	if err != nil || !snapshotID.MatchString(id) {
		t.Fatal(id, err)
	}
	if id2, _ := s.save("example.com|k", rep); id2 != id || s.n != 1 {
		t.Errorf("saving twice: %s then %s, %d files", id, id2, s.n)
	}
	got := s.load(id)
	if got == nil || got.Domain != "example.com" || got.Score.Value != 77 || !got.Options.Subdomains || got.Sections[0].Items[0].Facts["k"] != "v" {
		t.Errorf("round trip: %+v", got)
	}
	if s.load("../../etc/passwd") != nil || s.load("0000000000000000") != nil {
		t.Error("unknown ids must load nothing")
	}
}
