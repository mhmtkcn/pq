// Copyright 2026 Mehmet Akcin
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"io/fs"
	"mime"
	"net/http"
	"path"
	"strings"
	"time"
)

// site holds the embedded pages in memory. Pages link their scripts and
// styles with ?v=<hash of the whole site>, so browsers keep those for a year
// and still fetch new ones after a deploy; the pages themselves are
// revalidated with an ETag, which costs a round trip but no download.
type site struct {
	files map[string][]byte // by URL path, e.g. "/style.css"
	ver   string
}

func loadSite(fsys fs.FS) *site {
	s := &site{files: map[string][]byte{}}
	sum := sha256.New()
	fs.WalkDir(fsys, ".", func(p string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			return err
		}
		b, err := fs.ReadFile(fsys, p)
		if err == nil {
			s.files["/"+p] = b
			sum.Write([]byte(p))
			sum.Write(b)
		}
		return err
	})
	s.ver = hex.EncodeToString(sum.Sum(nil))[:12]
	for p, b := range s.files {
		if strings.HasSuffix(p, ".html") {
			for _, asset := range []string{"/style.css", "/i18n.js", "/pow.js"} {
				b = bytes.ReplaceAll(b, []byte(`="`+asset+`"`), []byte(`="`+asset+`?v=`+s.ver+`"`))
			}
			s.files[p] = b
		}
	}
	return s
}

func (s *site) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	b, ok := s.files[r.URL.Path]
	if !ok {
		// People type and share /leaderboard; send them to the page.
		if p := strings.TrimSuffix(r.URL.Path, "/") + ".html"; s.files[p] != nil {
			if r.URL.RawQuery != "" {
				p += "?" + r.URL.RawQuery
			}
			http.Redirect(w, r, p, http.StatusMovedPermanently)
			return
		}
		http.NotFound(w, r)
		return
	}
	h := w.Header()
	if ct := mime.TypeByExtension(path.Ext(r.URL.Path)); ct != "" {
		h.Set("Content-Type", ct)
	}
	h.Set("ETag", `"`+s.ver+`"`)
	if r.URL.Query().Get("v") == s.ver {
		h.Set("Cache-Control", "public, max-age=31536000, immutable")
	} else {
		h.Set("Cache-Control", "no-cache")
	}
	http.ServeContent(w, r, "", time.Time{}, bytes.NewReader(b))
}
