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
	"fmt"
	"io/fs"
	"log"
	"net"
	"net/http"
	"net/url"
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

// normalizeHost is normalizeDomain without dropping a leading "www.".
func normalizeHost(in string) (string, bool) {
	d := strings.TrimSpace(strings.ToLower(in))
	for _, p := range []string{"https://", "http://"} {
		d = strings.TrimPrefix(d, p)
	}
	if i := strings.IndexAny(d, "/?#:@"); i >= 0 {
		d = d[:i]
	}
	d = strings.TrimSuffix(d, ".")
	if len(d) > 253 || !domainRe.MatchString(d) {
		return "", false
	}
	return d, true
}

// optionsFrom reads the check options from a request's query string.
// Subdomains are on unless subdomains=0; the port probes are opt-in.
func optionsFrom(q url.Values) (Options, string) {
	opt := Options{Subdomains: q.Get("subdomains") != "0", Extended: q.Get("extended") == "1", SkipThirdParty: q.Get("thirdparty") == "0"}
	if h := q.Get("nts"); h != "" {
		n, ok := normalizeHost(h)
		if !ok {
			return opt, "The time server doesn't look like a host name."
		}
		opt.NTSHost = n
	}
	if h := q.Get("resolver"); h != "" {
		n, ok := normalizeHost(h)
		if !ok {
			return opt, "The resolver doesn't look like a host name."
		}
		opt.Resolver = n
	}
	return opt, ""
}

func cacheKey(d string, o Options) string {
	return fmt.Sprintf("%s|%v|%v|%s|%s|%v", d, o.Subdomains, o.Extended, o.NTSHost, o.Resolver, o.SkipThirdParty)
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
		opt, bad := optionsFrom(r.URL.Query())
		if bad != "" {
			w.WriteHeader(http.StatusBadRequest)
			json.NewEncoder(w).Encode(map[string]string{"error": bad})
			return
		}
		key := cacheKey(d, opt)
		if rep := cch.get(key); rep != nil && r.URL.Query().Get("fresh") != "1" {
			json.NewEncoder(w).Encode(rep)
			return
		}
		if !lim.allow(clientIP(r, *trustProxy)) {
			w.WriteHeader(http.StatusTooManyRequests)
			json.NewEncoder(w).Encode(map[string]string{"error": "Too many checks from your address. Please wait a minute."})
			return
		}
		ctx, cancel := context.WithTimeout(r.Context(), 55*time.Second)
		defer cancel()
		rep := checker.Check(ctx, d, opt)
		cch.put(key, rep, 10*time.Minute)
		if opt == (Options{Subdomains: true}) {
			cch.put(d, rep, 24*time.Hour) // what the badge shows
		}
		json.NewEncoder(w).Encode(rep)
	})

	// GET /badge/example.com.svg — a small badge with the last default check
	// of the domain. It never starts a check, so it can't be used to scan.
	mux.HandleFunc("GET /badge/{file}", func(w http.ResponseWriter, r *http.Request) {
		d, ok := normalizeDomain(strings.TrimSuffix(r.PathValue("file"), ".svg"))
		if !ok {
			http.NotFound(w, r)
			return
		}
		st, score := "unknown", -1
		if rep := cch.get(d); rep != nil {
			st, score = rep.Overall, rep.Score.Value
		}
		w.Header().Set("Content-Type", "image/svg+xml")
		w.Header().Set("Cache-Control", "max-age=3600")
		if *corsOrigin != "" {
			w.Header().Set("Access-Control-Allow-Origin", "*")
		}
		w.Write(badgeSVG(st, score))
	})

	useTLS := *certFile != ""
	srv := &http.Server{
		Addr:              *addr,
		Handler:           securityHeaders(mux, useTLS),
		ReadHeaderTimeout: 5 * time.Second,
		WriteTimeout:      70 * time.Second,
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

// badgeSVG draws a flat two-part badge: "post-quantum" and the verdict.
func badgeSVG(status string, score int) []byte {
	v := map[string][2]string{
		StReady:    {"ready", "#137a4b"},
		StPartial:  {"partly ready", "#9a6200"},
		StNotReady: {"not ready", "#b3261e"},
	}[status]
	text, color := v[0], v[1]
	if text == "" {
		text, color = "not checked", "#6b7280"
	} else if score >= 0 {
		text = fmt.Sprintf("%s · %d/100", text, score)
	}
	lw, rw := 92, 12+7*len(text)
	return []byte(fmt.Sprintf(`<svg xmlns="http://www.w3.org/2000/svg" width="%d" height="20" role="img" aria-label="post-quantum: %s"><title>post-quantum: %s</title><rect width="%d" height="20" rx="3" fill="#374151"/><rect x="%d" width="%d" height="20" rx="3" fill="%s"/><rect x="%d" width="4" height="20" fill="%s"/><g fill="#fff" font-family="Verdana,DejaVu Sans,sans-serif" font-size="11" text-anchor="middle"><text x="%d" y="14">post-quantum</text><text x="%d" y="14">%s</text></g></svg>`,
		lw+rw, text, text, lw+rw, lw, rw, color, lw, color, lw/2, lw+rw/2, text))
}
