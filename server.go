// Copyright 2026 Mehmet Akcin
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"maps"
	"net/http"
	"net/netip"
	"path/filepath"
	"strconv"
	"strings"
	"time"
)

// serverConfig is the website's part of the command-line flags.
type serverConfig struct {
	trustProxy   bool
	perMin       int
	perHour      int
	targetHourly int
	targetRate   int
	perVisitor   int
	maxConc      int
	powBits      int
	allowPrivate bool
	trustedNets  []netip.Prefix // networks whose firewalls trust this server
	publicURL    string
	dataDir      string
	corsOrigin   string
	mailer       Mailer
}

// server is the website: the pages, the API and everything they share.
type server struct {
	cfg     serverConfig
	checker *Checker
	pages   *site

	limMin, limHour, limTarget, limWatch, limSnap, limBadge *windowLimiter

	slots    chan struct{} // checks running now, across all visitors
	inFlight *running      // checks running now, per visitor
	pow      *powIssuer    // nil when turned off

	reports *memo // finished checks, by domain and options, for reportTTL
	// partial keeps results with gaps, by domain, options and time. They are
	// never reused for another check, so the next one tries again, but the
	// person who got one can still share, print or export it.
	partial *memo
	latest  *memo // latest standard report per domain, for badges and share images
	ogCards *memo // drawn share images

	hist    *history
	board   *leaderboardFile
	counter *checkCounter
	snaps   *snapshots  // results kept under permanent links
	watches *watchStore // weekly monitoring by email, on only with -smtp-host
}

func newServer(cfg serverConfig) (*server, error) {
	static, err := fs.Sub(webFS, "web")
	if err != nil {
		return nil, err
	}
	s := &server{
		cfg:       cfg,
		checker:   NewChecker(!cfg.allowPrivate),
		pages:     loadSite(static),
		limMin:    newWindowLimiter(cfg.perMin, time.Minute),
		limHour:   newWindowLimiter(cfg.perHour, time.Hour),
		limTarget: newWindowLimiter(cfg.targetHourly, time.Hour),
		limWatch:  newWindowLimiter(5, time.Hour),
		limSnap:   newWindowLimiter(30, time.Hour),
		limBadge:  newWindowLimiter(1, 24*time.Hour),
		slots:     make(chan struct{}, max(1, cfg.maxConc)),
		inFlight:  newRunning(cfg.perVisitor),
		reports:   newMemo(),
		partial:   newMemo(),
		latest:    newMemo(),
		ogCards:   newMemo(),
		board:     &leaderboardFile{path: filepath.Join(cfg.dataDir, "leaderboard.json")},
		counter:   openCounter(cfg.dataDir),
		snaps:     openSnapshots(cfg.dataDir),
		watches:   openWatches(cfg.dataDir, &cfg.mailer, cfg.publicURL),
	}
	s.partial.max = 200
	s.ogCards.max = 500                // images, so larger than other entries
	s.checker.CTWait = 6 * time.Second // visitors are waiting; see Checker.CTWait
	s.checker.LimitTargets(cfg.targetRate)
	if !cfg.allowPrivate {
		s.checker.GuardNetworks(cfg.trustedNets)
	}
	s.pages.base = s.base
	if cfg.powBits > 0 {
		s.pow = newPowIssuer(min(cfg.powBits, powMaxBits))
	}
	if cfg.dataDir != "" {
		if s.hist, err = openHistory(cfg.dataDir); err != nil {
			return nil, fmt.Errorf("score history: %w", err)
		}
	}
	return s, nil
}

// routes maps every address of the website to its handler.
func (s *server) routes() http.Handler {
	mux := http.NewServeMux()
	mux.Handle("GET /", s.pages)
	mux.HandleFunc("GET /api/version", s.version)
	mux.HandleFunc("GET /api/challenge", s.challenge)
	mux.HandleFunc("GET /api/leaderboard", s.leaderboard)
	mux.HandleFunc("GET /api/stats", s.stats)
	mux.HandleFunc("GET /api/history", s.history)
	mux.HandleFunc("GET /api/benchmark", s.benchmark)
	mux.HandleFunc("GET /api/watch", s.watchEnabled)
	mux.HandleFunc("POST /api/watch", s.watchRequest)
	mux.HandleFunc("POST /api/watch/{action}", s.watchAction)
	mux.HandleFunc("GET /{$}", s.home)
	mux.HandleFunc("GET /og/{file}", s.shareCard)
	mux.HandleFunc("GET /api/check", s.check)
	mux.HandleFunc("GET /api/cbom", s.cbom)
	mux.HandleFunc("POST /api/snapshot", s.snapshotSave)
	mux.HandleFunc("GET /api/snapshot/{id}", s.snapshotLoad)
	mux.HandleFunc("GET /badge/{file}", s.badge)
	favicon := icoFile(map[int][]byte{16: iconPNG(16, false), 32: iconPNG(32, false), 48: iconPNG(48, false)}, 16, 32, 48)
	mux.HandleFunc("GET /favicon.ico", serveIcon("image/x-icon", favicon))
	touch := serveIcon("image/png", iconPNG(180, true))
	mux.HandleFunc("GET /apple-touch-icon.png", touch)
	mux.HandleFunc("GET /apple-touch-icon-precomposed.png", touch)
	return mux
}

// serveIcon serves one image that browsers may keep for a week.
func serveIcon(contentType string, img []byte) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", contentType)
		w.Header().Set("Cache-Control", "max-age=604800")
		w.Write(img)
	}
}

func (s *server) cors(w http.ResponseWriter) {
	if s.cfg.corsOrigin != "" {
		w.Header().Set("Access-Control-Allow-Origin", s.cfg.corsOrigin)
		w.Header().Set("Vary", "Origin")
	}
}

// base is the address pages are shared from, for absolute links.
func (s *server) base(r *http.Request) string {
	if s.cfg.publicURL != "" {
		return strings.TrimSuffix(s.cfg.publicURL, "/")
	}
	scheme := "http"
	if r.TLS != nil || (s.cfg.trustProxy && r.Header.Get("X-Forwarded-Proto") == "https") {
		scheme = "https"
	}
	return scheme + "://" + r.Host
}

// lastReport is the latest standard check of a domain, if any.
func (s *server) lastReport(d string) *Report {
	if v, _, ok := s.latest.get(d); ok {
		return v.(*Report)
	}
	if v, _, ok := s.reports.get(cacheKey(d, Options{Subdomains: true})); ok {
		return v.(*Report)
	}
	return nil
}

// recheck runs the standard check outside a visitor's request, for the
// weekly emails and for badges that have gone stale.
func (s *server) recheck(ctx context.Context, d string) *Report {
	select {
	case s.slots <- struct{}{}:
		defer func() { <-s.slots }()
	case <-ctx.Done():
		return &Report{Domain: d, Overall: StError}
	}
	rep := s.checker.Check(ctx, d, Options{Subdomains: true})
	if rep.cacheable() {
		s.latest.put(d, rep, 24*time.Hour, 0)
		s.hist.add(d, rep)
	}
	return rep
}

func watchReply(w http.ResponseWriter, code int, out map[string]any) {
	w.Header().Set("Cache-Control", "no-store")
	writeJSON(w, code, out)
}

// version tells which code is running, for the page footer.
func (s *server) version(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "max-age=300")
	s.cors(w)
	writeJSON(w, http.StatusOK, buildInfo())
}

// challenge hands out what the browser must solve before a new check.
func (s *server) challenge(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	s.cors(w)
	out := map[string]any{}
	if s.pow != nil {
		bits := s.pow.bitsFor(s.limHour.count(clientIP(r, s.cfg.trustProxy)))
		out["challenge"], out["bits"] = s.pow.issue(bits), bits
	}
	writeJSON(w, http.StatusOK, out)
}

// leaderboard returns the latest weekly scan, written by
// `pq leaderboard -out <data>/leaderboard.json`.
func (s *server) leaderboard(w http.ResponseWriter, r *http.Request) {
	s.cors(w)
	raw, mod := s.board.render(r.URL.Query().Get("lang"))
	if s.cfg.dataDir == "" || raw == nil {
		writeJSON(w, http.StatusNotFound, map[string]string{"error": "The first weekly scan hasn't finished yet."})
		return
	}
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "max-age=600")
	http.ServeContent(w, r, "", mod, bytes.NewReader(raw)) // answers "not modified" to repeat visits
}

// stats tells how many checks people have run.
func (s *server) stats(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "max-age=30")
	s.cors(w)
	writeJSON(w, http.StatusOK, s.counter.numbers())
}

// history returns a domain's past scores from standard checks (?domain=…).
func (s *server) history(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	s.cors(w)
	d, _ := normalizeDomain(r.URL.Query().Get("domain"))
	writeJSON(w, http.StatusOK, map[string]any{"domain": d, "points": s.hist.get(d)})
}

// benchmark tells where a score (?score=N) sits among the leaderboard sites.
func (s *server) benchmark(w http.ResponseWriter, r *http.Request) {
	s.cors(w)
	q := r.URL.Query()
	score, err := strconv.Atoi(q.Get("score"))
	if err != nil || score < 0 || score > 100 || s.cfg.dataDir == "" {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "Pass a score from 0 to 100."})
		return
	}
	lb, _ := s.board.load()
	if lb == nil || len(lb.Entries) == 0 {
		writeJSON(w, http.StatusNotFound, map[string]string{"error": "No benchmark yet."})
		return
	}
	w.Header().Set("Cache-Control", "max-age=600")
	writeJSON(w, http.StatusOK, benchmark(lb, score, q.Get("sector"), q.Get("region")))
}

// watchEnabled tells whether weekly monitoring is switched on.
func (s *server) watchEnabled(w http.ResponseWriter, r *http.Request) {
	s.cors(w)
	writeJSON(w, http.StatusOK, map[string]bool{"enabled": s.watches.enabled()})
}

// watchRequest starts monitoring: {email, domain, challenge, nonce}.
func (s *server) watchRequest(w http.ResponseWriter, r *http.Request) {
	if !s.watches.enabled() {
		watchReply(w, http.StatusNotFound, map[string]any{"error": "Monitoring isn't switched on for this site."})
		return
	}
	var in struct{ Email, Domain, Challenge, Nonce, Lang string }
	if json.NewDecoder(http.MaxBytesReader(w, r.Body, 4096)).Decode(&in) != nil {
		watchReply(w, http.StatusBadRequest, map[string]any{"error": "Bad request."})
		return
	}
	if s.pow != nil {
		if err := s.pow.verify(in.Challenge, in.Nonce, s.pow.bits); err != nil {
			watchReply(w, http.StatusPreconditionRequired, map[string]any{"error": "Needs a proof of work first.", "challenge": s.pow.issue(s.pow.bits), "bits": s.pow.bits})
			return
		}
	}
	if !s.limWatch.allow(clientIP(r, s.cfg.trustProxy)) {
		watchReply(w, http.StatusTooManyRequests, map[string]any{"error": "Too many requests from your address. Try again in an hour."})
		return
	}
	d, ok := normalizeDomain(in.Domain)
	if !ok {
		watchReply(w, http.StatusBadRequest, map[string]any{"error": "That doesn't look like a domain name."})
		return
	}
	if err := s.watches.request(in.Email, d, in.Lang); err != nil {
		watchReply(w, http.StatusBadRequest, map[string]any{"error": err.Error()})
		return
	}
	watchReply(w, http.StatusOK, map[string]any{"ok": true})
}

// watchAction confirms or stops monitoring: {token}. These are buttons on
// watch.html, so a mail scanner opening the link changes nothing.
func (s *server) watchAction(w http.ResponseWriter, r *http.Request) {
	var in struct{ Token string }
	json.NewDecoder(http.MaxBytesReader(w, r.Body, 1024)).Decode(&in)
	switch r.PathValue("action") {
	case "confirm":
		s.watches.mu.Lock()
		wt := s.watches.find(in.Token)
		s.watches.mu.Unlock()
		var base *Report
		if wt != nil {
			base = s.lastReport(wt.Domain)
		}
		wt2, err := s.watches.confirm(in.Token, base)
		if err != nil {
			watchReply(w, http.StatusNotFound, map[string]any{"error": err.Error()})
			return
		}
		watchReply(w, http.StatusOK, map[string]any{"domain": wt2.Domain})
	case "stop":
		d, err := s.watches.stop(in.Token)
		if err != nil {
			code := http.StatusNotFound
			if errors.Is(err, errStopSave) {
				code = http.StatusServiceUnavailable
			}
			watchReply(w, code, map[string]any{"error": err.Error()})
			return
		}
		watchReply(w, http.StatusOK, map[string]any{"domain": d})
	default:
		http.NotFound(w, r)
	}
}

// home serves / and /?d=example.com with share tags for the result, since
// link previews (LinkedIn, X, Slack) don't run JavaScript.
func (s *server) home(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	b, lang := s.base(r), pageLang(r)
	var sh share
	rep := s.snaps.load(q.Get("r"))
	if rep != nil {
		sh.url, sh.image = b+"/?r="+q.Get("r"), b+"/og/"+rep.Domain+".png"
		sh.title = fmt.Sprintf("%s: %d/100 (%s) on %s · PQ Ready", rep.Domain, rep.Score.Value, rep.Score.Grade, rep.CheckedAt.Format("2 Jan 2006"))
	} else if d, ok := normalizeDomain(q.Get("d")); ok {
		sh.url, sh.image, sh.title = b+"/?d="+d, b+"/og/"+d+".png", d+" · PQ Ready"
		if rep = s.lastReport(d); rep != nil {
			sh.title = fmt.Sprintf("%s: %d/100 (%s) · PQ Ready", d, rep.Score.Value, rep.Score.Grade)
		}
	}
	if rep != nil {
		sh.desc = T(lang, rep.Headline)
		if rep.Score.Incomplete {
			sh.title, sh.image = rep.Domain+" · Incomplete assessment", b+"/og/site.png"
		}
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	s.pages.serve(w, r, []byte(s.pages.render("/index.html", lang, b, sh)))
}

// shareCard draws /og/example.com.png: the share card for a domain's latest
// standard result (or the generic card). It never starts a check.
func (s *server) shareCard(w http.ResponseWriter, r *http.Request) {
	name := strings.TrimSuffix(r.PathValue("file"), ".png")
	// The address on the card is the configured one, never the Host header:
	// a client could vary that to have a new image drawn every time.
	site := s.cfg.publicURL
	if site == "" {
		site = projectURL
	}
	host := strings.TrimSuffix(strings.TrimPrefix(strings.TrimPrefix(site, "https://"), "http://"), "/")
	var rep *Report
	if d, ok := normalizeDomain(name); ok && name != "site" && name != "leaderboard" {
		rep = s.lastReport(d)
	}
	// Drawing a card takes ~40ms of CPU, so keep each one for the life
	// of its report rather than redrawing it on every request.
	key := host + "|generic"
	if rep != nil {
		key = fmt.Sprintf("%s|%s|%d", host, rep.Domain, rep.CheckedAt.UnixNano())
	}
	png := s.ogCards.do(key, 15*time.Minute, 0, func() (any, bool) {
		return ogImage(rep, host), true
	}).([]byte)
	w.Header().Set("Content-Type", "image/png")
	w.Header().Set("Cache-Control", "max-age=900")
	w.Write(png)
}

// check runs a check, or returns the saved result.
func (s *server) check(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	s.cors(w)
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
	if rep, at := s.partialResult(key, r); rep != nil {
		writeReport(w, localize(rep, r.URL.Query().Get("lang")), at, true)
		return
	}
	if v, at, ok := s.reports.get(key); ok {
		writeReport(w, localize(v.(*Report), r.URL.Query().Get("lang")), at, true)
		return
	}
	fail := func(code int, msg string, extra map[string]any) {
		out := map[string]any{"error": msg}
		maps.Copy(out, extra)
		writeJSON(w, code, out)
	}
	ip := clientIP(r, s.cfg.trustProxy)
	// 1. Proof of work increases the cost of repeated requests. The more new
	// checks this visitor has run in the last hour, the higher the cost.
	if s.pow != nil {
		bits := s.pow.bitsFor(s.limHour.count(ip))
		if err := s.pow.verify(r.URL.Query().Get("challenge"), r.URL.Query().Get("nonce"), bits); err != nil {
			fail(http.StatusPreconditionRequired, "This check needs a quick proof of work first ("+err.Error()+").", map[string]any{"challenge": s.pow.issue(bits), "bits": bits})
			return
		}
	}
	// 2. One visitor, a couple of checks at a time. Asked before the
	// hourly count, so a check turned away here doesn't use it up.
	if !s.inFlight.start(ip) {
		fail(http.StatusTooManyRequests, "You already have checks running. Wait for one to finish, then start the next.", nil)
		return
	}
	defer s.inFlight.done(ip)
	// 3. Per visitor, per minute and per hour.
	if !s.limMin.allow(ip) || !s.limHour.allow(ip) {
		fail(http.StatusTooManyRequests, "Too many new checks from your address. Saved results still load instantly; new checks open up again in a few minutes.", nil)
		return
	}
	res := s.reports.do(key, reportTTL, 0, func() (any, bool) {
		if s.checker.missing(context.Background(), d) {
			return errNoDomain, false
		}
		// 4. Per target, from all visitors together: a domain and its
		// subdomains can't be made to absorb more than a few scans an hour.
		if !s.limTarget.allowTargets(d, opt) {
			return errors.New("A requested target has been checked many times in the last hour, so we're pausing new checks of it to avoid loading its servers. Try again later."), false
		}
		// 5. Across the whole checker.
		select {
		case s.slots <- struct{}{}:
			defer func() { <-s.slots }()
		case <-time.After(20 * time.Second):
			return errors.New("The checker is busy right now. Please try again in a minute."), false
		}
		// Not tied to this request: a visitor closing the tab shouldn't
		// cancel a scan that others may be waiting on.
		ctx, cancel := context.WithTimeout(context.Background(), 55*time.Second)
		defer cancel()
		rep := s.checker.Check(ctx, d, opt)
		s.counter.add(d)
		keep := rep.cacheable()
		if keep && opt == (Options{Subdomains: true}) {
			s.latest.put(d, rep, 24*time.Hour, 0)
			s.hist.add(d, rep)
		}
		if !keep {
			s.partial.put(partialKey(key, rep.CheckedAt.Format(time.RFC3339Nano)), rep, partialTTL, 0)
		}
		return rep, keep
	})
	rep, ok := res.(*Report)
	if !ok {
		if res == errNoDomain {
			fail(http.StatusNotFound, errNoDomain.Error(), nil)
			return
		}
		msg := "The check couldn't run."
		if e, isErr := res.(error); isErr {
			msg = e.Error()
		}
		fail(http.StatusTooManyRequests, msg, nil)
		return
	}
	_, at, _ := s.reports.get(key)
	writeReport(w, localize(rep, r.URL.Query().Get("lang")), at, false)
}

// cbom returns the last result as a CycloneDX CBOM. Like the badge, it never
// starts a check: run /api/check first.
func (s *server) cbom(w http.ResponseWriter, r *http.Request) {
	s.cors(w)
	d, ok := normalizeDomain(r.URL.Query().Get("domain"))
	opt, bad := optionsFrom(r.URL.Query())
	rep := s.recent(cacheKey(d, opt), r)
	if !ok || bad != "" || rep == nil {
		writeJSON(w, http.StatusNotFound, map[string]string{"error": "No recent result for this domain and options. Run the check first; results are kept for 5 minutes."})
		return
	}
	w.Header().Set("Content-Type", "application/vnd.cyclonedx+json")
	w.Header().Set("Content-Disposition", `attachment; filename="`+d+`.cbom.json"`)
	w.Header().Set("Cache-Control", "no-store")
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	enc.Encode(BuildCBOM(rep))
}

// snapshotSave keeps the current result under a permanent link. Like the CBOM
// it never starts a check.
func (s *server) snapshotSave(w http.ResponseWriter, r *http.Request) {
	s.cors(w)
	d, ok := normalizeDomain(r.URL.Query().Get("domain"))
	opt, bad := optionsFrom(r.URL.Query())
	rep := s.recent(cacheKey(d, opt), r)
	if !ok || bad != "" || rep == nil {
		writeJSON(w, http.StatusNotFound, map[string]string{"error": "This result is no longer saved. Run the check again, then share it."})
		return
	}
	if !s.limSnap.allow(clientIP(r, s.cfg.trustProxy)) {
		writeJSON(w, http.StatusTooManyRequests, map[string]string{"error": "Too many permanent links from your address. Try again in an hour."})
		return
	}
	id, err := s.snaps.save(cacheKey(d, opt), rep)
	if err != nil {
		writeJSON(w, http.StatusServiceUnavailable, map[string]string{"error": err.Error()})
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{"id": id, "url": s.base(r) + "/?r=" + id})
}

// snapshotLoad returns a result kept under a permanent link, as it was.
func (s *server) snapshotLoad(w http.ResponseWriter, r *http.Request) {
	s.cors(w)
	rep := s.snaps.load(r.PathValue("id"))
	if rep == nil {
		writeJSON(w, http.StatusNotFound, map[string]string{"error": "There is no saved result under this link."})
		return
	}
	w.Header().Set("Cache-Control", "public, max-age=86400")
	writeJSON(w, http.StatusOK, struct {
		*Report
		Snapshot string `json:"snapshot"`
		Partial  bool   `json:"partial,omitempty"`
	}{localize(rep, r.URL.Query().Get("lang")), r.PathValue("id"), !rep.cacheable()})
}

// badge draws the badge site owners embed, from the latest standard check.
// A badge nobody has checked for a week is checked again in the background,
// at most once a day per domain; a domain that was never checked is never
// scanned from here.
func (s *server) badge(w http.ResponseWriter, r *http.Request) {
	d, ok := normalizeDomain(strings.TrimSuffix(r.PathValue("file"), ".svg"))
	if !ok {
		http.NotFound(w, r)
		return
	}
	svg := badgeSVG("not checked yet", 0, "")
	if p, ok := s.hist.latest(d); ok {
		age := time.Since(p.At)
		if svg = badgeSVG(p.Overall, p.Score, p.Grade); age > badgeMaxAge {
			svg = badgeSVG("check expired", 0, "")
		}
		if age > badgeRefresh && s.limBadge.allow(d) && s.limTarget.allow(baseDomain(d)) {
			go func() {
				ctx, cancel := context.WithTimeout(context.Background(), 90*time.Second)
				defer cancel()
				s.recheck(ctx, d)
			}()
		}
	}
	w.Header().Set("Content-Type", "image/svg+xml")
	w.Header().Set("Cache-Control", "max-age=3600")
	w.Write(svg)
}

// reportTTL is how long a finished check is reused for everyone.
const reportTTL = 5 * time.Minute

// partialTTL is how long a result with gaps can be shared or exported.
const partialTTL = 30 * time.Minute

func partialKey(key, checkedAt string) string { return key + "|" + checkedAt }

// partialResult returns the result with gaps that a request names with
// ?at=<checked_at>, or nil.
func (s *server) partialResult(key string, r *http.Request) (*Report, time.Time) {
	at := r.URL.Query().Get("at")
	if at == "" {
		return nil, time.Time{}
	}
	v, stored, ok := s.partial.get(partialKey(key, at))
	if !ok {
		return nil, time.Time{}
	}
	return v.(*Report), stored
}

// recent returns the finished result a request asks for, or nil. With ?at= it
// is that exact result with gaps; otherwise the one everyone shares.
func (s *server) recent(key string, r *http.Request) *Report {
	if r.URL.Query().Get("at") != "" {
		rep, _ := s.partialResult(key, r)
		return rep
	}
	if v, _, ok := s.reports.get(key); ok {
		return v.(*Report)
	}
	return nil
}

// writeReport adds cache information to the report: whether it came from
// the cache, how old it is, and how long until a new check can run.
func writeReport(w http.ResponseWriter, rep *Report, at time.Time, cached bool) {
	if at.IsZero() {
		at = time.Now()
	}
	age := time.Since(at)
	refresh := int(max(0, (reportTTL - age).Seconds()))
	if !rep.cacheable() {
		refresh = 0
	}
	json.NewEncoder(w).Encode(struct {
		*Report
		Cached     bool `json:"cached"`
		AgeSeconds int  `json:"age_seconds"`
		RefreshIn  int  `json:"refresh_in_seconds"`
		Partial    bool `json:"partial,omitempty"` // some checks couldn't finish
	}{rep, cached, int(age.Seconds()), refresh, !rep.cacheable()})
}
