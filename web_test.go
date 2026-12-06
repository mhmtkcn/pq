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
