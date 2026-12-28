package main

import (
	"context"
	"encoding/base64"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"

	"golang.org/x/net/dns/dnsmessage"
)

func TestDoHMatchesEndpointAndDNSQuestion(t *testing.T) {
	query, _, err := buildQuery("example.com", 1)
	if err != nil {
		t.Fatal(err)
	}
	var reached atomic.Bool
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/redirect":
			http.Redirect(w, r, "/valid", http.StatusFound)
			return
		case "/valid":
			reached.Store(true)
		case "/garbage":
			w.Header().Set("Content-Type", "application/dns-message")
			_, _ = w.Write([]byte("not DNS"))
			return
		}
		raw, _ := base64.RawURLEncoding.DecodeString(r.URL.Query().Get("dns"))
		var msg dnsmessage.Message
		if msg.Unpack(raw) != nil {
			http.Error(w, "bad request", 400)
			return
		}
		msg.Response = true
		if r.URL.Path == "/mismatch" {
			msg.ID++
		}
		body, err := msg.Pack()
		if err != nil {
			http.Error(w, "pack", 500)
			return
		}
		w.Header().Set("Content-Type", "application/dns-message")
		_, _ = w.Write(body)
	}))
	defer srv.Close()
	for _, path := range []string{"/redirect", "/garbage", "/mismatch"} {
		if _, err := probeDoH(context.Background(), srv.Client(), srv.URL+path, query); err == nil {
			t.Errorf("%s accepted", path)
		}
	}
	if reached.Load() {
		t.Fatal("redirect was followed")
	}
	if st, err := probeDoH(context.Background(), srv.Client(), srv.URL+"/valid", query); err != nil || st == nil {
		t.Fatalf("valid DoH reply: %v", err)
	}
}

func TestUnsubscribeMustBePersisted(t *testing.T) {
	dir := t.TempDir()
	a := &Watch{Domain: "a.example", Token: strings.Repeat("a", 36)}
	b := &Watch{Domain: "b.example", Token: strings.Repeat("b", 36)}
	c := &Watch{Domain: "c.example", Token: strings.Repeat("c", 36)}
	s := &watchStore{path: filepath.Join(dir, "watches.json"), List: []*Watch{a, b, c}}
	if err := s.saveLocked(); err != nil {
		t.Fatal(err)
	}
	// A directory at the temporary-file path forces a write failure even as root.
	if err := os.Mkdir(s.path+".tmp", 0700); err != nil {
		t.Fatal(err)
	}
	if _, err := s.stop(b.Token); !errors.Is(err, errStopSave) {
		t.Fatalf("failed write acknowledged: %v", err)
	}
	if len(s.List) != 3 || s.List[1] != b || s.List[2] != c {
		t.Fatal("failed save corrupted list")
	}
	if err := os.Remove(s.path + ".tmp"); err != nil {
		t.Fatal(err)
	}
	if d, err := s.stop(b.Token); err != nil || d != b.Domain {
		t.Fatalf("stop: %s %v", d, err)
	}
	reloaded := openWatches(dir, nil, "")
	if len(reloaded.List) != 2 || reloaded.find(b.Token) != nil {
		t.Fatal("unsubscribe did not persist")
	}
}
