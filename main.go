// Copyright 2026 Mehmet Akcin
// SPDX-License-Identifier: Apache-2.0

// pqready checks whether the public services under a domain
// (web, email, DNS) are ready for post-quantum cryptography.
package main

import (
	"context"
	"embed"
	"encoding/json"
	"flag"
	"io/fs"
	"log"
	"net"
	"net/http"
	"os"
	"regexp"
	"strings"
	"sync"
	"time"
)

//go:embed web
var webFS embed.FS

var domainRe = regexp.MustCompile(`^([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z][a-z0-9-]{0,61}[a-z0-9]$`)

// normalizeDomain turns "https://www.Example.com/path" into "example.com"-style input.
// It keeps subdomains other than a leading "www." so people can test a specific zone.
func normalizeDomain(in string) (string, bool) {
	d := strings.TrimSpace(strings.ToLower(in))
	for _, p := range []string{"https://", "http://"} {
		d = strings.TrimPrefix(d, p)
	}
	if i := strings.IndexAny(d, "/?#:@"); i >= 0 {
		d = d[:i]
	}
	d = strings.TrimSuffix(d, ".")
	d = strings.TrimPrefix(d, "www.")
	if len(d) > 253 || !domainRe.MatchString(d) {
		return "", false
	}
	return d, true
}

// ---- small per-IP rate limiter and result cache ----

type limiter struct {
	mu   sync.Mutex
	hits map[string][]time.Time
	max  int
	win  time.Duration
}

func (l *limiter) allow(ip string) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	now := time.Now()
	keep := l.hits[ip][:0]
	for _, t := range l.hits[ip] {
		if now.Sub(t) < l.win {
			keep = append(keep, t)
		}
	}
	if len(keep) >= l.max {
		l.hits[ip] = keep
		return false
	}
	l.hits[ip] = append(keep, now)
	return true
}

type cacheEntry struct {
	r   *Report
	exp time.Time
}

type cache struct {
	mu sync.Mutex
	m  map[string]cacheEntry
}

func (c *cache) get(k string) *Report {
	c.mu.Lock()
	defer c.mu.Unlock()
	if e, ok := c.m[k]; ok && time.Now().Before(e.exp) {
		return e.r
	}
	return nil
}

func (c *cache) put(k string, r *Report, ttl time.Duration) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.m[k] = cacheEntry{r, time.Now().Add(ttl)}
}

func clientIP(r *http.Request, trustProxy bool) string {
	if trustProxy {
		if xf := r.Header.Get("X-Forwarded-For"); xf != "" {
			return strings.TrimSpace(strings.Split(xf, ",")[0])
		}
	}
	h, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		return r.RemoteAddr
	}
	return h
}

func main() {
	if len(os.Args) > 1 && os.Args[1] == "check" {
		os.Exit(runCheck(os.Args[2:]))
	}
	if len(os.Args) > 1 && os.Args[1] == "serve" {
		os.Args = append(os.Args[:1], os.Args[2:]...)
	}
	addr := flag.String("listen", ":8080", "address to listen on")
	trustProxy := flag.Bool("trust-proxy", false, "use X-Forwarded-For for rate limiting (only behind your own reverse proxy)")
	perMin := flag.Int("rate", 6, "checks allowed per client IP per minute")
	allowPrivate := flag.Bool("allow-private", false, "allow checking private/loopback addresses (testing only)")
	certFile := flag.String("tls-cert", "", "certificate file (full chain); enables post-quantum HTTPS")
	keyFile := flag.String("tls-key", "", "private key file for -tls-cert")
	httpRedirect := flag.String("http-redirect", "", "also listen on this address (e.g. :80) and redirect to HTTPS")
	corsOrigin := flag.String("cors-origin", "", "let a page on this origin (e.g. https://mehmet.akcin.net) call the API")
	flag.Parse()

	checker := NewChecker(!*allowPrivate)
	lim := &limiter{hits: map[string][]time.Time{}, max: *perMin, win: time.Minute}
	cch := &cache{m: map[string]cacheEntry{}}

	mux := http.NewServeMux()
	static, _ := fs.Sub(webFS, "web")
	mux.Handle("GET /", http.FileServer(http.FS(static)))

	mux.HandleFunc("GET /api/check", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("Cache-Control", "no-store")
		if *corsOrigin != "" {
			w.Header().Set("Access-Control-Allow-Origin", *corsOrigin)
			w.Header().Set("Vary", "Origin")
		}
		d, ok := normalizeDomain(r.URL.Query().Get("domain"))
		if !ok {
			w.WriteHeader(http.StatusBadRequest)
			json.NewEncoder(w).Encode(map[string]string{"error": "That doesn't look like a domain name. Try something like example.com."})
			return
		}
		if rep := cch.get(d); rep != nil {
			json.NewEncoder(w).Encode(rep)
			return
		}
		if !lim.allow(clientIP(r, *trustProxy)) {
			w.WriteHeader(http.StatusTooManyRequests)
			json.NewEncoder(w).Encode(map[string]string{"error": "Too many checks from your address. Please wait a minute."})
			return
		}
		ctx, cancel := context.WithTimeout(r.Context(), 45*time.Second)
		defer cancel()
		rep := checker.Check(ctx, d)
		cch.put(d, rep, 10*time.Minute)
		json.NewEncoder(w).Encode(rep)
	})

	useTLS := *certFile != ""
	srv := &http.Server{
		Addr:              *addr,
		Handler:           securityHeaders(mux, useTLS),
		ReadHeaderTimeout: 5 * time.Second,
		WriteTimeout:      60 * time.Second,
	}
	if !useTLS {
		log.Printf("pqready listening on %s (plain HTTP; put a post-quantum TLS proxy in front, or use -tls-cert)", *addr)
		log.Fatal(srv.ListenAndServe())
	}
	certs, err := newCertReloader(*certFile, *keyFile)
	if err != nil {
		log.Fatalf("loading certificate: %v", err)
	}
	srv.TLSConfig = serverTLSConfig(certs)
	if *httpRedirect != "" {
		go func() {
			r := &http.Server{Addr: *httpRedirect, Handler: http.HandlerFunc(redirectToHTTPS), ReadHeaderTimeout: 5 * time.Second}
			log.Fatal(r.ListenAndServe())
		}()
	}
	log.Printf("pqready listening on %s (HTTPS, X25519MLKEM768 preferred)", *addr)
	log.Fatal(srv.ListenAndServeTLS("", ""))
}

func securityHeaders(h http.Handler, https bool) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if https {
			w.Header().Set("Strict-Transport-Security", "max-age=31536000; includeSubDomains")
		}
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.Header().Set("Referrer-Policy", "no-referrer")
		w.Header().Set("Content-Security-Policy", "default-src 'self'; style-src 'self' 'unsafe-inline'; script-src 'self' 'unsafe-inline'; img-src 'self' data:")
		h.ServeHTTP(w, r)
	})
}
