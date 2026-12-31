// Copyright 2026 Mehmet Akcin
// SPDX-License-Identifier: Apache-2.0

// pq checks whether the public services under a domain
// (web, email, DNS) are ready for post-quantum cryptography.
package main

import (
	"embed"
	"encoding/json"
	"flag"
	"fmt"
	"log"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/signal"
	"regexp"
	"strings"
	"syscall"
	"time"
)

//go:embed web
var webFS embed.FS

var domainRe = regexp.MustCompile(`^([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z][a-z0-9-]{0,61}[a-z0-9]$`)

// normalizeDomain turns "https://www.Example.com/path" into "example.com"-style input.
// It keeps subdomains other than a leading "www." so people can test a specific zone.
func normalizeDomain(in string) (string, bool) {
	d, ok := normalizeHost(in)
	if d = strings.TrimPrefix(d, "www."); !ok || !domainRe.MatchString(d) {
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
	if len(d) > 253 || !domainRe.MatchString(d) || reservedName(d) {
		return "", false
	}
	return d, true
}

// reservedTLDs never resolve on the public internet: special-use names
// (RFC 6761, 6762, 7686, 9476, 8375), names ICANN keeps for private
// networks (.internal) and endings commonly used inside companies. Checking
// one would only waste a scan on a DNS lookup that can't succeed.
var reservedTLDs = map[string]bool{
	"local": true, "localhost": true, "internal": true, "test": true, "invalid": true,
	"example": true, "onion": true, "alt": true, "arpa": true,
	"lan": true, "home": true, "corp": true, "intranet": true, "private": true,
}

func reservedName(d string) bool {
	return reservedTLDs[d[strings.LastIndexByte(d, '.')+1:]]
}

// writeJSON sends v as the JSON reply with the given status.
func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	json.NewEncoder(w).Encode(v)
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

func clientIP(r *http.Request, trustProxy bool) string {
	if trustProxy {
		// Take the last hop: that is the address our own proxy saw. Earlier
		// entries come from the client and can be forged to dodge limits.
		// Some proxies add their own header line after the client's, so read
		// the last line, not the first.
		if xf := r.Header.Values("X-Forwarded-For"); len(xf) > 0 && xf[len(xf)-1] != "" {
			parts := strings.Split(xf[len(xf)-1], ",")
			return visitorKey(strings.TrimSpace(parts[len(parts)-1]))
		}
	}
	h, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		return r.RemoteAddr
	}
	return visitorKey(h)
}

func main() {
	if len(os.Args) > 1 && (os.Args[1] == "version" || os.Args[1] == "-version") {
		b := buildInfo()
		fmt.Printf("pq %s (commit %.12s, %s, %s)\n", b.Version, b.Commit, b.Time, b.Go)
		return
	}
	if len(os.Args) > 1 && os.Args[1] == "leaderboard" {
		os.Exit(runLeaderboard(os.Args[2:]))
	}
	if len(os.Args) > 1 && os.Args[1] == "check" {
		os.Exit(runCheck(os.Args[2:]))
	}
	if len(os.Args) > 1 && os.Args[1] == "serve" {
		os.Args = append(os.Args[:1], os.Args[2:]...)
	}
	addr := flag.String("listen", ":8080", "address to listen on")
	trustProxy := flag.Bool("trust-proxy", false, "use X-Forwarded-For for rate limiting (only behind your own reverse proxy)")
	perMin := flag.Int("rate", 4, "new checks allowed per client IP per minute (saved results are free)")
	perHour := flag.Int("hourly", 30, "new checks allowed per client IP per hour")
	targetHourly := flag.Int("target-hourly", 12, "new checks allowed per target domain (including its subdomains) per hour, from all visitors")
	targetRate := flag.Int("target-rate", 40, "connections per minute this checker may open to one IPv4 address or IPv6 /64")
	perVisitor := flag.Int("per-visitor", 2, "checks one visitor may have running at the same time")
	maxConc := flag.Int("max-concurrent", 6, "checks that may run at the same time")
	powBits := flag.Int("pow-bits", 18, "proof-of-work difficulty for new checks from the website (0 turns it off)")
	allowPrivate := flag.Bool("allow-private", false, "allow checking private/loopback addresses (testing only)")
	trustedNets := flag.String("trusted-nets", "", "networks (comma-separated) whose firewalls trust this server; like on this server itself, only ports 443 and 25 are tested there")
	certFile := flag.String("tls-cert", "", "certificate file (full chain); enables post-quantum HTTPS")
	keyFile := flag.String("tls-key", "", "private key file for -tls-cert")
	httpRedirect := flag.String("http-redirect", "", "also listen on this address (e.g. :80) and redirect to HTTPS")
	publicURL := flag.String("public-url", "", "address the site is shared from, e.g. https://pq.example.com (default: from the request)")
	dataDir := flag.String("data", "", "directory for score history and the leaderboard (off when empty)")
	smtpHost := flag.String("smtp-host", "", "outgoing mail server as host:port, for weekly monitoring emails (off when empty); the password comes from PQ_SMTP_PASSWORD")
	smtpUser := flag.String("smtp-user", "", "SMTP user name")
	smtpFrom := flag.String("smtp-from", "", "sender, e.g. \"PQ Ready <alerts@example.com>\"")
	corsOrigin := flag.String("cors-origin", "", "let a page on this origin (e.g. https://mehmet.akcin.net) call the API")
	flag.Parse()
	nets, err := parseNets(*trustedNets)
	if err != nil {
		log.Fatalf("-trusted-nets: %v", err)
	}

	s, err := newServer(serverConfig{
		trustProxy: *trustProxy, perMin: *perMin, perHour: *perHour, targetHourly: *targetHourly, targetRate: *targetRate,
		perVisitor: *perVisitor, maxConc: *maxConc, powBits: *powBits, allowPrivate: *allowPrivate, trustedNets: nets,
		publicURL: *publicURL, dataDir: *dataDir, corsOrigin: *corsOrigin,
		mailer: Mailer{Host: *smtpHost, User: *smtpUser, Pass: os.Getenv("PQ_SMTP_PASSWORD"), From: *smtpFrom},
	})
	if err != nil {
		log.Fatal(err)
	}
	go func() { // keep the count across restarts
		sig := make(chan os.Signal, 1)
		signal.Notify(sig, syscall.SIGTERM, os.Interrupt)
		<-sig
		s.counter.save()
		os.Exit(0)
	}()
	go s.watches.run(s.recheck)

	useTLS := *certFile != ""
	srv := newHTTPServer(*addr, securityHeaders(s.routes(), s.pages.scripts, useTLS))
	if !useTLS {
		log.Printf("pq listening on %s (plain HTTP; put a post-quantum TLS proxy in front, or use -tls-cert)", *addr)
		log.Fatal(srv.ListenAndServe())
	}
	certs, err := newCertReloader(*certFile, *keyFile)
	if err != nil {
		log.Fatalf("loading certificate: %v", err)
	}
	srv.TLSConfig = serverTLSConfig(certs)
	if *httpRedirect != "" {
		go func() {
			log.Fatal(newHTTPServer(*httpRedirect, http.HandlerFunc(redirectToHTTPS)).ListenAndServe())
		}()
	}
	log.Printf("pq listening on %s (HTTPS, X25519MLKEM768 preferred)", *addr)
	log.Fatal(srv.ListenAndServeTLS("", ""))
}

// newHTTPServer sets a limit on every phase of a connection, so clients that
// connect and go quiet can't use up the server's file descriptors.
func newHTTPServer(addr string, h http.Handler) *http.Server {
	// up to 20s waiting for a slot + 55s check, with room to spare
	const reply = 90 * time.Second
	return &http.Server{
		Addr:              addr,
		Handler:           h,
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       reply, // no shorter than a check, which it also spans
		WriteTimeout:      reply,
		IdleTimeout:       2 * time.Minute,
	}
}

// securityHeaders sets the headers every reply carries. scripts are the hashes
// of the pages' own inline scripts: the browser runs those and our script
// files, and nothing else that might end up in a page.
func securityHeaders(h http.Handler, scripts string, https bool) http.Handler {
	csp := "default-src 'self'; style-src 'self' 'unsafe-inline'; script-src 'self'" + scripts + "; img-src 'self' data:; object-src 'none'; base-uri 'none'; form-action 'self'; frame-ancestors 'none'"
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if https {
			w.Header().Set("Strict-Transport-Security", "max-age=31536000; includeSubDomains")
		}
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.Header().Set("Referrer-Policy", "no-referrer")
		w.Header().Set("Content-Security-Policy", csp)
		h.ServeHTTP(w, r)
	})
}
