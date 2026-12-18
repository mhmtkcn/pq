// Copyright 2026 Mehmet Akcin
// SPDX-License-Identifier: Apache-2.0

// pq checks whether the public services under a domain
// (web, email, DNS) are ready for post-quantum cryptography.
package main

import (
	"bytes"
	"context"
	"embed"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"html"
	"io"
	"io/fs"
	"log"
	"maps"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/signal"
	"path/filepath"
	"regexp"
	"strconv"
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
		if xf := r.Header.Get("X-Forwarded-For"); xf != "" {
			parts := strings.Split(xf, ",")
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

	checker := NewChecker(!*allowPrivate)
	checker.CTWait = 6 * time.Second // visitors are waiting; see Checker.CTWait
	mux := http.NewServeMux()
	checker.LimitTargets(*targetRate)
	limMin := newWindowLimiter(*perMin, time.Minute)
	limHour := newWindowLimiter(*perHour, time.Hour)
	limTarget := newWindowLimiter(*targetHourly, time.Hour)
	slots := make(chan struct{}, max(1, *maxConc))
	inFlight := newRunning(*perVisitor)
	var pow *powIssuer
	if *powBits > 0 {
		pow = newPowIssuer(min(*powBits, powMaxBits))
	}
	cors := func(w http.ResponseWriter) {
		if *corsOrigin != "" {
			w.Header().Set("Access-Control-Allow-Origin", *corsOrigin)
			w.Header().Set("Vary", "Origin")
		}
	}

	// GET /api/version: which code is running, for the page footer.
	mux.HandleFunc("GET /api/version", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "max-age=300")
		cors(w)
		writeJSON(w, http.StatusOK, buildInfo())
	})

	// GET /api/challenge: what the browser must solve before a new check.
	mux.HandleFunc("GET /api/challenge", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "no-store")
		cors(w)
		out := map[string]any{}
		if pow != nil {
			bits := pow.bitsFor(limHour.count(clientIP(r, *trustProxy)))
			out["challenge"], out["bits"] = pow.issue(bits), bits
		}
		writeJSON(w, http.StatusOK, out)
	})
	cch := newMemo() // latest standard report per domain, for badges and share images
	var hist *history
	if *dataDir != "" {
		h, err := openHistory(*dataDir)
		if err != nil {
			log.Fatalf("score history: %v", err)
		}
		hist = h
	}
	// GET /api/leaderboard: the latest weekly scan, written by
	// `pq leaderboard -out <data>/leaderboard.json`.
	board := &leaderboardFile{path: filepath.Join(*dataDir, "leaderboard.json")}
	mux.HandleFunc("GET /api/leaderboard", func(w http.ResponseWriter, r *http.Request) {
		cors(w)
		raw, mod := board.render(r.URL.Query().Get("lang"))
		if *dataDir == "" || raw == nil {
			writeJSON(w, http.StatusNotFound, map[string]string{"error": "The first weekly scan hasn't finished yet."})
			return
		}
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("Cache-Control", "max-age=600")
		http.ServeContent(w, r, "", mod, bytes.NewReader(raw)) // answers "not modified" to repeat visits
	})
	counter := openCounter(*dataDir)
	go func() { // keep the count across restarts
		sig := make(chan os.Signal, 1)
		signal.Notify(sig, syscall.SIGTERM, os.Interrupt)
		<-sig
		counter.save()
		os.Exit(0)
	}()
	// GET /api/stats: how many checks people have run.
	mux.HandleFunc("GET /api/stats", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "max-age=30")
		cors(w)
		writeJSON(w, http.StatusOK, counter.numbers())
	})
	// GET /api/history?domain=…: past scores from standard checks.
	mux.HandleFunc("GET /api/history", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "no-store")
		cors(w)
		d, _ := normalizeDomain(r.URL.Query().Get("domain"))
		writeJSON(w, http.StatusOK, map[string]any{"domain": d, "points": hist.get(d)})
	})
	reports := newMemo()
	snaps := openSnapshots(*dataDir) // results kept under permanent links

	static, _ := fs.Sub(webFS, "web")
	pages := loadSite(static)
	mux.Handle("GET /", pages)

	// The address pages are shared from, for absolute Open Graph links.
	base := func(r *http.Request) string {
		if *publicURL != "" {
			return strings.TrimSuffix(*publicURL, "/")
		}
		scheme := "http"
		if r.TLS != nil || (*trustProxy && r.Header.Get("X-Forwarded-Proto") == "https") {
			scheme = "https"
		}
		return scheme + "://" + r.Host
	}
	// lastReport is the latest standard check of a domain, if any.
	lastReport := func(d string) *Report {
		if v, _, ok := cch.get(d); ok {
			return v.(*Report)
		}
		if v, _, ok := reports.get(cacheKey(d, Options{Subdomains: true})); ok {
			return v.(*Report)
		}
		return nil
	}

	// GET /api/benchmark?score=N: where a score sits among the leaderboard sites.
	mux.HandleFunc("GET /api/benchmark", func(w http.ResponseWriter, r *http.Request) {
		cors(w)
		q := r.URL.Query()
		score, err := strconv.Atoi(q.Get("score"))
		if err != nil || score < 0 || score > 100 || *dataDir == "" {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "Pass a score from 0 to 100."})
			return
		}
		lb, _ := board.load()
		if lb == nil || len(lb.Entries) == 0 {
			writeJSON(w, http.StatusNotFound, map[string]string{"error": "No benchmark yet."})
			return
		}
		w.Header().Set("Cache-Control", "max-age=600")
		writeJSON(w, http.StatusOK, benchmark(lb, score, q.Get("sector"), q.Get("region")))
	})

	// Weekly monitoring by email (double opt-in), on only with -smtp-host.
	watches := openWatches(*dataDir, &Mailer{Host: *smtpHost, User: *smtpUser, Pass: os.Getenv("PQ_SMTP_PASSWORD"), From: *smtpFrom}, *publicURL)
	limWatch := newWindowLimiter(5, time.Hour)
	// recheck runs the standard check outside a visitor's request, for the
	// weekly emails and for badges that have gone stale.
	recheck := func(ctx context.Context, d string) *Report {
		select {
		case slots <- struct{}{}:
			defer func() { <-slots }()
		case <-ctx.Done():
			return &Report{Domain: d, Overall: StError}
		}
		rep := checker.Check(ctx, d, Options{Subdomains: true})
		if rep.cacheable() {
			cch.put(d, rep, 24*time.Hour, 0)
			hist.add(d, rep)
		}
		return rep
	}
	go watches.run(recheck)
	mux.HandleFunc("GET /api/watch", func(w http.ResponseWriter, r *http.Request) {
		cors(w)
		writeJSON(w, http.StatusOK, map[string]bool{"enabled": watches.enabled()})
	})
	watchReply := func(w http.ResponseWriter, code int, out map[string]any) {
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("Cache-Control", "no-store")
		w.WriteHeader(code)
		json.NewEncoder(w).Encode(out)
	}
	// POST /api/watch {email, domain, challenge, nonce}
	mux.HandleFunc("POST /api/watch", func(w http.ResponseWriter, r *http.Request) {
		if !watches.enabled() {
			watchReply(w, http.StatusNotFound, map[string]any{"error": "Monitoring isn't switched on for this site."})
			return
		}
		var in struct{ Email, Domain, Challenge, Nonce, Lang string }
		if json.NewDecoder(http.MaxBytesReader(w, r.Body, 4096)).Decode(&in) != nil {
			watchReply(w, http.StatusBadRequest, map[string]any{"error": "Bad request."})
			return
		}
		if pow != nil {
			if err := pow.verify(in.Challenge, in.Nonce, pow.bits); err != nil {
				watchReply(w, http.StatusPreconditionRequired, map[string]any{"error": "Needs a proof of work first.", "challenge": pow.issue(pow.bits), "bits": pow.bits})
				return
			}
		}
		if !limWatch.allow(clientIP(r, *trustProxy)) {
			watchReply(w, http.StatusTooManyRequests, map[string]any{"error": "Too many requests from your address. Try again in an hour."})
			return
		}
		d, ok := normalizeDomain(in.Domain)
		if !ok {
			watchReply(w, http.StatusBadRequest, map[string]any{"error": "That doesn't look like a domain name."})
			return
		}
		if err := watches.request(in.Email, d, in.Lang); err != nil {
			watchReply(w, http.StatusBadRequest, map[string]any{"error": err.Error()})
			return
		}
		watchReply(w, http.StatusOK, map[string]any{"ok": true})
	})
	// POST /api/watch/confirm and /api/watch/stop {token}: buttons on
	// watch.html, so a mail scanner opening the link changes nothing.
	mux.HandleFunc("POST /api/watch/{action}", func(w http.ResponseWriter, r *http.Request) {
		var in struct{ Token string }
		json.NewDecoder(http.MaxBytesReader(w, r.Body, 1024)).Decode(&in)
		switch r.PathValue("action") {
		case "confirm":
			watches.mu.Lock()
			wt := watches.find(in.Token)
			watches.mu.Unlock()
			var base *Report
			if wt != nil {
				base = lastReport(wt.Domain)
			}
			wt2, err := watches.confirm(in.Token, base)
			if err != nil {
				watchReply(w, http.StatusNotFound, map[string]any{"error": err.Error()})
				return
			}
			watchReply(w, http.StatusOK, map[string]any{"domain": wt2.Domain})
		case "stop":
			d, err := watches.stop(in.Token)
			if err != nil {
				watchReply(w, http.StatusNotFound, map[string]any{"error": err.Error()})
				return
			}
			watchReply(w, http.StatusOK, map[string]any{"domain": d})
		default:
			http.NotFound(w, r)
		}
	})

	// GET / and /?d=example.com: the page, with share tags for the result,
	// since link previews (LinkedIn, X, Slack) don't run JavaScript.
	mux.HandleFunc("GET /{$}", func(w http.ResponseWriter, r *http.Request) {
		page := string(pages.files["/index.html"])
		b := base(r)
		img, title, desc, u := b+"/og/site.png", "PQ Ready", "", b+"/"
		if rep := snaps.load(r.URL.Query().Get("r")); rep != nil {
			img, u = b+"/og/"+rep.Domain+".png", b+"/?r="+r.URL.Query().Get("r")
			title = fmt.Sprintf("%s: %d/100 (%s) on %s · PQ Ready", rep.Domain, rep.Score.Value, rep.Score.Grade, rep.CheckedAt.Format("2 Jan 2006"))
			desc = rep.Headline
			if rep.Score.Incomplete {
				title = rep.Domain + " · Incomplete assessment"
				img = b + "/og/site.png"
			}
		} else if d, ok := normalizeDomain(r.URL.Query().Get("d")); ok {
			img, u = b+"/og/"+d+".png", b+"/?d="+d
			title = d + " · PQ Ready"
			if rep := lastReport(d); rep != nil {
				title = fmt.Sprintf("%s: %d/100 (%s) · PQ Ready", d, rep.Score.Value, rep.Score.Grade)
				desc = rep.Headline
				if rep.Score.Incomplete {
					title = rep.Domain + " · Incomplete assessment"
					img = b + "/og/site.png"
				}
			}
		}
		esc := html.EscapeString
		page = strings.Replace(page, `<meta property="og:title" content="PQ Ready">`, `<meta property="og:title" content="`+esc(title)+`">`, 1)
		page = strings.Replace(page, `<meta property="og:url" content="/">`, `<meta property="og:url" content="`+esc(u)+`">`, 1)
		page = strings.Replace(page, `<meta property="og:image" content="/og/site.png">`, `<meta property="og:image" content="`+esc(img)+`">`, 1)
		if desc != "" {
			page = strings.Replace(page, `<meta property="og:description" content="Is your business ready for the quantum era? Free 30-second quantum risk assessment.">`, `<meta property="og:description" content="`+esc(desc)+`">`, 1)
		}
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		w.Header().Set("Cache-Control", "no-cache")
		io.WriteString(w, page)
	})

	favicon := icoFile(map[int][]byte{16: iconPNG(16, false), 32: iconPNG(32, false), 48: iconPNG(48, false)}, 16, 32, 48)
	touchIcon := iconPNG(180, true)
	mux.HandleFunc("GET /favicon.ico", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "image/x-icon")
		w.Header().Set("Cache-Control", "max-age=604800")
		w.Write(favicon)
	})
	for _, p := range []string{"/apple-touch-icon.png", "/apple-touch-icon-precomposed.png"} {
		mux.HandleFunc("GET "+p, func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "image/png")
			w.Header().Set("Cache-Control", "max-age=604800")
			w.Write(touchIcon)
		})
	}
	ogCards := newMemo()
	// GET /og/example.com.png: the share card for a domain's latest
	// standard result (or the generic card). Never starts a check.
	mux.HandleFunc("GET /og/{file}", func(w http.ResponseWriter, r *http.Request) {
		name := strings.TrimSuffix(r.PathValue("file"), ".png")
		host := strings.TrimPrefix(strings.TrimPrefix(base(r), "https://"), "http://")
		var rep *Report
		if d, ok := normalizeDomain(name); ok && name != "site" && name != "leaderboard" {
			rep = lastReport(d)
		}
		// Drawing a card takes ~40ms of CPU, so keep each one for the life
		// of its report rather than redrawing it on every request.
		key := host + "|generic"
		if rep != nil {
			key = fmt.Sprintf("%s|%s|%d", host, rep.Domain, rep.CheckedAt.UnixNano())
		}
		png := ogCards.do(key, 15*time.Minute, 0, func() (any, bool) {
			return ogImage(rep, host), true
		}).([]byte)
		w.Header().Set("Content-Type", "image/png")
		w.Header().Set("Cache-Control", "max-age=900")
		w.Write(png)
	})

	mux.HandleFunc("GET /api/check", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("Cache-Control", "no-store")
		cors(w)
		d, ok := normalizeDomain(r.URL.Query().Get("domain"))
		if !ok {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "That doesn't look like a domain name. Try something like example.com."})
			return
		}
		opt, bad := optionsFrom(r.URL.Query())
		if bad != "" {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": bad})
			return
		}
		// Every visitor shares one result per domain and options for
		// reportTTL: repeat checks, other visitors and "check again" within
		// that window cost nothing, and two people checking the same domain
		// at once share a single scan.
		key := cacheKey(d, opt)
		if v, at, ok := reports.get(key); ok {
			writeReport(w, localize(v.(*Report), r.URL.Query().Get("lang")), at, true)
			return
		}
		fail := func(code int, msg string, extra map[string]any) {
			out := map[string]any{"error": msg}
			maps.Copy(out, extra)
			writeJSON(w, code, out)
		}
		ip := clientIP(r, *trustProxy)
		// 1. Proof of work increases the cost of repeated requests. The more new
		// checks this visitor has run in the last hour, the higher the cost.
		if pow != nil {
			bits := pow.bitsFor(limHour.count(ip))
			if err := pow.verify(r.URL.Query().Get("challenge"), r.URL.Query().Get("nonce"), bits); err != nil {
				fail(http.StatusPreconditionRequired, "This check needs a quick proof of work first ("+err.Error()+").", map[string]any{"challenge": pow.issue(bits), "bits": bits})
				return
			}
		}
		// 2. One visitor, a couple of checks at a time. Asked before the
		// hourly count, so a check turned away here doesn't use it up.
		if !inFlight.start(ip) {
			fail(http.StatusTooManyRequests, "You already have checks running. Wait for one to finish, then start the next.", nil)
			return
		}
		defer inFlight.done(ip)
		// 3. Per visitor, per minute and per hour.
		if !limMin.allow(ip) || !limHour.allow(ip) {
			fail(http.StatusTooManyRequests, "Too many new checks from your address. Saved results still load instantly; new checks open up again in a few minutes.", nil)
			return
		}
		res := reports.do(key, reportTTL, 0, func() (any, bool) {
			// 4. Per target, from all visitors together: a domain and its
			// subdomains can't be made to absorb more than a few scans an hour.
			if !limTarget.allowTargets(d, opt) {
				return errors.New("A requested target has been checked many times in the last hour, so we're pausing new checks of it to avoid loading its servers. Try again later."), false
			}
			// 5. Across the whole checker.
			select {
			case slots <- struct{}{}:
				defer func() { <-slots }()
			case <-time.After(20 * time.Second):
				return errors.New("The checker is busy right now. Please try again in a minute."), false
			}
			// Not tied to this request: a visitor closing the tab shouldn't
			// cancel a scan that others may be waiting on.
			ctx, cancel := context.WithTimeout(context.Background(), 55*time.Second)
			defer cancel()
			rep := checker.Check(ctx, d, opt)
			counter.add(d)
			keep := rep.cacheable()
			if keep && opt == (Options{Subdomains: true}) {
				cch.put(d, rep, 24*time.Hour, 0)
				hist.add(d, rep)
			}
			return rep, keep
		})
		rep, ok := res.(*Report)
		if !ok {
			msg := "The check couldn't run."
			if e, isErr := res.(error); isErr {
				msg = e.Error()
			}
			fail(http.StatusTooManyRequests, msg, nil)
			return
		}
		_, at, _ := reports.get(key)
		writeReport(w, localize(rep, r.URL.Query().Get("lang")), at, false)
	})

	// GET /api/cbom?domain=…: the last result as a CycloneDX CBOM. Like the
	// badge, it never starts a check: run /api/check first.
	mux.HandleFunc("GET /api/cbom", func(w http.ResponseWriter, r *http.Request) {
		cors(w)
		d, ok := normalizeDomain(r.URL.Query().Get("domain"))
		opt, bad := optionsFrom(r.URL.Query())
		v, _, found := reports.get(cacheKey(d, opt))
		if !ok || bad != "" || !found {
			writeJSON(w, http.StatusNotFound, map[string]string{"error": "No recent result for this domain and options. Run the check first; results are kept for 5 minutes."})
			return
		}
		w.Header().Set("Content-Type", "application/vnd.cyclonedx+json")
		w.Header().Set("Content-Disposition", `attachment; filename="`+d+`.cbom.json"`)
		w.Header().Set("Cache-Control", "no-store")
		enc := json.NewEncoder(w)
		enc.SetIndent("", "  ")
		enc.Encode(BuildCBOM(v.(*Report)))
	})

	// POST /api/snapshot?domain=…: keep the current result under a permanent
	// link. Like the CBOM it never starts a check. GET /api/snapshot/{id}
	// returns that result as it was.
	limSnap := newWindowLimiter(30, time.Hour)
	mux.HandleFunc("POST /api/snapshot", func(w http.ResponseWriter, r *http.Request) {
		cors(w)
		d, ok := normalizeDomain(r.URL.Query().Get("domain"))
		opt, bad := optionsFrom(r.URL.Query())
		v, _, found := reports.get(cacheKey(d, opt))
		if !ok || bad != "" || !found {
			writeJSON(w, http.StatusNotFound, map[string]string{"error": "This result is no longer saved. Run the check again, then share it."})
			return
		}
		if !limSnap.allow(clientIP(r, *trustProxy)) {
			writeJSON(w, http.StatusTooManyRequests, map[string]string{"error": "Too many permanent links from your address. Try again in an hour."})
			return
		}
		id, err := snaps.save(cacheKey(d, opt), v.(*Report))
		if err != nil {
			writeJSON(w, http.StatusServiceUnavailable, map[string]string{"error": err.Error()})
			return
		}
		writeJSON(w, http.StatusOK, map[string]string{"id": id, "url": base(r) + "/?r=" + id})
	})
	mux.HandleFunc("GET /api/snapshot/{id}", func(w http.ResponseWriter, r *http.Request) {
		cors(w)
		rep := snaps.load(r.PathValue("id"))
		if rep == nil {
			writeJSON(w, http.StatusNotFound, map[string]string{"error": "There is no saved result under this link."})
			return
		}
		w.Header().Set("Cache-Control", "public, max-age=86400")
		writeJSON(w, http.StatusOK, struct {
			*Report
			Snapshot string `json:"snapshot"`
		}{localize(rep, r.URL.Query().Get("lang")), r.PathValue("id")})
	})

	// GET /badge/example.com.svg: the badge site owners embed, drawn from
	// the latest standard check. A badge nobody has checked for a week is
	// checked again in the background, at most once a day per domain; a
	// domain that was never checked is never scanned from here.
	limBadge := newWindowLimiter(1, 24*time.Hour)
	mux.HandleFunc("GET /badge/{file}", func(w http.ResponseWriter, r *http.Request) {
		d, ok := normalizeDomain(strings.TrimSuffix(r.PathValue("file"), ".svg"))
		if !ok {
			http.NotFound(w, r)
			return
		}
		svg := badgeSVG("not checked yet", 0, "")
		if p, ok := hist.latest(d); ok {
			age := time.Since(p.At)
			if svg = badgeSVG(p.Overall, p.Score, p.Grade); age > badgeMaxAge {
				svg = badgeSVG("check expired", 0, "")
			}
			if age > badgeRefresh && limBadge.allow(d) && limTarget.allow(baseDomain(d)) {
				go func() {
					ctx, cancel := context.WithTimeout(context.Background(), 90*time.Second)
					defer cancel()
					recheck(ctx, d)
				}()
			}
		}
		w.Header().Set("Content-Type", "image/svg+xml")
		w.Header().Set("Cache-Control", "max-age=3600")
		w.Write(svg)
	})

	useTLS := *certFile != ""
	srv := &http.Server{
		Addr:              *addr,
		Handler:           securityHeaders(mux, useTLS),
		ReadHeaderTimeout: 5 * time.Second,
		WriteTimeout:      90 * time.Second, // up to 20s waiting for a slot + 55s check, with room to spare
	}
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
			r := &http.Server{Addr: *httpRedirect, Handler: http.HandlerFunc(redirectToHTTPS), ReadHeaderTimeout: 5 * time.Second}
			log.Fatal(r.ListenAndServe())
		}()
	}
	log.Printf("pq listening on %s (HTTPS, X25519MLKEM768 preferred)", *addr)
	log.Fatal(srv.ListenAndServeTLS("", ""))
}

// reportTTL is how long a finished check is reused for everyone.
const reportTTL = 5 * time.Minute

// writeReport adds cache information to the report: whether it came from
// the cache, how old it is, and how long until a new check can run.
func writeReport(w http.ResponseWriter, rep *Report, at time.Time, cached bool) {
	if at.IsZero() {
		at = time.Now()
	}
	age := time.Since(at)
	refresh := int(max(0, (reportTTL - age).Seconds()))
	if !cached && !rep.cacheable() {
		refresh = 0
	}
	json.NewEncoder(w).Encode(struct {
		*Report
		Cached     bool `json:"cached"`
		AgeSeconds int  `json:"age_seconds"`
		RefreshIn  int  `json:"refresh_in_seconds"`
	}{rep, cached, int(age.Seconds()), refresh})
}

func securityHeaders(h http.Handler, https bool) http.Handler {
	const csp = "default-src 'self'; style-src 'self' 'unsafe-inline'; script-src 'self' 'unsafe-inline'; img-src 'self' data:; frame-ancestors 'none'"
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
