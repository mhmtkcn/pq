// Copyright 2026 Mehmet Akcin
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"regexp"
	"sort"
	"strings"
	"sync"
	"time"
)

// ---------------- every address behind a name ----------------

// maxAddrs caps how many A/AAAA records we test per name.
const maxAddrs = 8

// handshakeAt dials one specific address and sends SNI for host, so each
// server behind a load balancer or anycast name can be tested on its own.
func (c *Checker) handshakeAt(ctx context.Context, ip, port, host string, cfg *tls.Config) (*tls.ConnectionState, error) {
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	conn, err := c.dialer.DialContext(ctx, "tcp", net.JoinHostPort(ip, port))
	if err != nil {
		return nil, err
	}
	defer conn.Close()
	if dl, ok := ctx.Deadline(); ok {
		conn.SetDeadline(dl)
	}
	tc := tls.Client(conn, cfg)
	if err := tc.HandshakeContext(ctx); err != nil {
		return nil, err
	}
	st := tc.ConnectionState()
	return &st, nil
}

type addrResult struct {
	tested, pq int
	v4, v6     int
	classical  []string // addresses that refused ML-KEM
	failed     []string // addresses we couldn't reach
}

// addressSpread offers only X25519MLKEM768 to every address the name
// resolves to. A pool where some nodes were never upgraded shows up here
// even when the first connection happened to land on a good one.
func (c *Checker) addressSpread(ctx context.Context, host, port string) addrResult {
	var r addrResult
	addrs, err := c.resolver.LookupHost(ctx, host)
	if err != nil {
		return r
	}
	sort.Strings(addrs)
	if len(addrs) > maxAddrs {
		addrs = addrs[:maxAddrs]
	}
	type one struct {
		ip  string
		ok  bool
		err error
	}
	res := make([]one, len(addrs))
	var wg sync.WaitGroup
	for i, ip := range addrs {
		wg.Add(1)
		go func(i int, ip string) {
			defer wg.Done()
			cfg := &tls.Config{
				ServerName:         host,
				MinVersion:         tls.VersionTLS13,
				CurvePreferences:   []tls.CurveID{tls.X25519MLKEM768},
				InsecureSkipVerify: true,
			}
			_, err := c.handshakeAt(ctx, ip, port, host, cfg)
			if err != nil && !refusedByServer(err) && !isReachErr(err) && ctx.Err() == nil {
				// A reset or EOF is often a busy edge, not an answer: try once more.
				time.Sleep(700 * time.Millisecond)
				_, err = c.handshakeAt(ctx, ip, port, host, cfg)
			}
			res[i] = one{ip: ip, ok: err == nil, err: err}
		}(i, ip)
	}
	wg.Wait()
	for _, o := range res {
		ip := net.ParseIP(o.ip)
		isV6 := ip != nil && ip.To4() == nil
		switch {
		case o.ok:
			r.tested++
			r.pq++
		case refusedByServer(o.err):
			r.tested++
			r.classical = append(r.classical, o.ip)
		default: // couldn't reach it, or the connection dropped: not a verdict
			r.failed = append(r.failed, o.ip)
			continue
		}
		if isV6 {
			r.v6++
		} else {
			r.v4++
		}
	}
	return r
}

// refusedByServer reports a handshake the server answered with a TLS alert,
// which is how a server without ML-KEM refuses a client that offers only it.
// An "internal error" alert means the server is busy, not that it lacks
// ML-KEM, so it doesn't count.
func refusedByServer(err error) bool {
	if err == nil {
		return false
	}
	s := err.Error()
	for _, a := range []string{"handshake failure", "illegal parameter", "insufficient security", "protocol version", "unsupported extension"} {
		if strings.Contains(s, "remote error: tls: "+a) {
			return true
		}
	}
	return false
}

// isReachErr separates "couldn't connect" (no route, timeout, blocked) from
// "connected, but the server refused the handshake".
func isReachErr(err error) bool {
	if err == nil {
		return false
	}
	var ne net.Error
	if errors.As(err, &ne) && ne.Timeout() {
		return true
	}
	s := err.Error()
	for _, k := range []string{"connection refused", "no route", "network is unreachable", "i/o timeout", "private or reserved"} {
		if strings.Contains(s, k) {
			return true
		}
	}
	var oe *net.OpError
	return errors.As(err, &oe) && oe.Op == "dial"
}

func (a addrResult) fact() string {
	fam := []string{}
	if a.v4 > 0 {
		fam = append(fam, fmt.Sprintf("%d IPv4", a.v4))
	}
	if a.v6 > 0 {
		fam = append(fam, fmt.Sprintf("%d IPv6", a.v6))
	}
	s := fmt.Sprintf("%d of %d accept ML-KEM", a.pq, a.tested)
	if len(fam) > 0 {
		s += " (" + strings.Join(fam, ", ") + ")"
	}
	if len(a.failed) > 0 {
		s += fmt.Sprintf("; %d unreachable from the checker", len(a.failed))
	}
	return s
}

// ---------------- RSA key exchange in TLS 1.2 ----------------

// rsaKexSuites are the TLS 1.2 suites where the client encrypts the session
// secret to the certificate's RSA key. There is no forward secrecy: whoever
// later recovers that key, for example with a quantum computer, can decrypt
// every recorded session.
var rsaKexSuites = []uint16{
	tls.TLS_RSA_WITH_AES_128_GCM_SHA256, tls.TLS_RSA_WITH_AES_256_GCM_SHA384,
	tls.TLS_RSA_WITH_AES_128_CBC_SHA, tls.TLS_RSA_WITH_AES_256_CBC_SHA,
	tls.TLS_RSA_WITH_AES_128_CBC_SHA256, tls.TLS_RSA_WITH_3DES_EDE_CBC_SHA,
}

// anySuite is every suite Go can offer over TLS 1.2 and older that a real
// server may still depend on: Go's current ones, then RSA key exchange. Go
// leaves the latter out by default, and without them a server that knows
// nothing else looks as if it refused the TLS version or failed.
var anySuite = func() []uint16 {
	var ids []uint16
	for _, s := range tls.CipherSuites() {
		ids = append(ids, s.ID)
	}
	return append(ids, rsaKexSuites...)
}()

// oldTLS tries TLS 1.0 and 1.1 only; a nil error means the server accepts them.
func (c *Checker) oldTLS(ctx context.Context, host, port string) error {
	_, err := c.handshake(ctx, host, port, false, &tls.Config{
		ServerName:         host,
		MinVersion:         tls.VersionTLS10,
		MaxVersion:         tls.VersionTLS11,
		CipherSuites:       anySuite,
		InsecureSkipVerify: true,
	})
	return err
}

func (c *Checker) rsaKex(ctx context.Context, host, port string) (string, error) {
	st, err := c.handshake(ctx, host, port, false, &tls.Config{
		ServerName:         host,
		MinVersion:         tls.VersionTLS10,
		MaxVersion:         tls.VersionTLS12,
		CipherSuites:       rsaKexSuites,
		InsecureSkipVerify: true,
	})
	if err != nil {
		return "", err
	}
	return tls.CipherSuiteName(st.CipherSuite), nil
}

// ---------------- third parties the homepage loads ----------------

const maxThirdParty = 8

var (
	// script/link/iframe first: they run code or styles in the visitor's page.
	tagSrcRe = regexp.MustCompile(`(?is)<(script|link|iframe|img|source|video|audio|form)\b[^>]*?\b(?:src|href|action)\s*=\s*["']?((?:https?:)?//[^"'\s>]+)`)
	hostOK   = regexp.MustCompile(`^[a-z0-9]([a-z0-9-]*[a-z0-9])?(\.[a-z0-9]([a-z0-9-]*[a-z0-9])?)+$`)
)

var tagRank = map[string]int{"script": 0, "iframe": 1, "form": 1, "link": 2, "img": 3, "source": 3, "video": 3, "audio": 3}

// externalHosts lists hosts outside the domain referenced by the page,
// most sensitive tags first.
func externalHosts(html, domain string) []string {
	type ref struct {
		host string
		rank int
	}
	best := map[string]int{}
	for _, m := range tagSrcRe.FindAllStringSubmatch(html, 400) {
		raw := m[2]
		if strings.HasPrefix(raw, "//") {
			raw = "https:" + raw
		}
		u, err := url.Parse(raw)
		if err != nil {
			continue
		}
		h := strings.TrimSuffix(strings.ToLower(u.Hostname()), ".")
		if h == "" || !hostOK.MatchString(h) || h == domain || strings.HasSuffix(h, "."+domain) {
			continue
		}
		r := tagRank[strings.ToLower(m[1])]
		if old, ok := best[h]; !ok || r < old {
			best[h] = r
		}
	}
	refs := make([]ref, 0, len(best))
	for h, r := range best {
		refs = append(refs, ref{h, r})
	}
	sort.Slice(refs, func(i, j int) bool {
		if refs[i].rank != refs[j].rank {
			return refs[i].rank < refs[j].rank
		}
		return refs[i].host < refs[j].host
	})
	out := make([]string, 0, len(refs))
	for _, r := range refs {
		out = append(out, r.host)
	}
	return out
}

// safeRedirect says whether a redirect chosen by a tested site may be
// followed: only over HTTPS, to the normal port and without credentials, so
// a site can't aim the checker at other services.
func safeRedirect(req *http.Request) bool {
	u := req.URL
	return u.Scheme == "https" && (u.Port() == "" || u.Port() == "443") && u.User == nil
}

// fetchHomepage GETs https://domain/ and follows up to three redirects that
// stay on the same site (example.com -> www.example.com).
func (c *Checker) fetchHomepage(ctx context.Context, domain string) (string, string, error) {
	ctx, cancel := context.WithTimeout(ctx, 12*time.Second)
	defer cancel()
	tr := &http.Transport{
		DialContext:       c.dialer.DialContext,
		TLSClientConfig:   &tls.Config{InsecureSkipVerify: true}, // reading HTML only
		DisableKeepAlives: true, MaxResponseHeaderBytes: maxHeaders,
	}
	cl := &http.Client{Transport: tr, CheckRedirect: func(req *http.Request, via []*http.Request) error {
		h := req.URL.Hostname()
		if len(via) > 3 || !safeRedirect(req) || (h != domain && !strings.HasSuffix(h, "."+domain)) {
			return http.ErrUseLastResponse
		}
		return nil
	}}
	req, _ := http.NewRequestWithContext(ctx, "GET", "https://"+domain+"/", nil)
	req.Header.Set("User-Agent", "Mozilla/5.0 (compatible; pq; +https://github.com/mhmtkcn/pq)")
	req.Header.Set("Accept", "text/html")
	resp, err := cl.Do(req)
	if err != nil {
		return "", "", err
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	return string(b), resp.Request.URL.Hostname(), nil
}

func (c *Checker) checkThirdParty(ctx context.Context, domain string) Section {
	s := Section{
		ID:    "thirdparty",
		Title: "Third parties your homepage loads",
		Why:   "Every script, font, analytics tag or embed on your homepage opens another TLS connection from the visitor's browser. Those connections can carry cookies, form data and page views, so they are part of what an attacker could record. They don't count toward your verdict, because other companies run them.",
	}
	html, final, err := c.fetchHomepage(ctx, domain)
	if err != nil || html == "" {
		s.Status = StNA
		s.Items = []Item{{Target: domain, Status: StNA, Summary: "We couldn't load the homepage to see what it pulls in."}}
		return s
	}
	hosts := externalHosts(html, domain)
	total := len(hosts)
	if total == 0 {
		s.Status = StNA
		s.Items = []Item{{Target: final, Status: StNA, Summary: "The homepage HTML doesn't load anything from other domains (scripts added later by JavaScript aren't visible to us)."}}
		return s
	}
	if len(hosts) > maxThirdParty {
		hosts = hosts[:maxThirdParty]
	}
	items := make([]Item, len(hosts))
	sem := make(chan struct{}, 4)
	var wg sync.WaitGroup
	for i, h := range hosts {
		wg.Add(1)
		go func(i int, h string) {
			defer wg.Done()
			sem <- struct{}{}
			defer func() { <-sem }()
			p := c.probe(ctx, h, "443", false)
			it := tlsItem(h, h, p)
			// Certificate details are noise for someone else's server.
			for _, k := range []string{"Certificate key", "Certificate signed with", "Certificate expires", "Certificate valid", "Cipher"} {
				delete(it.Facts, k)
			}
			if it.Status == StNotReady || it.Status == StPartial {
				it.Fix = []string{"This is another company's server. Ask the vendor about post-quantum TLS, self-host the file, or replace the provider."}
			}
			items[i] = it
		}(i, h)
	}
	wg.Wait()
	s.Items = items
	s.Status = rollup(items)
	if total > len(hosts) {
		s.Why += fmt.Sprintf(" The page references %d outside hosts; we tested the first %d, scripts first.", total, len(hosts))
	}
	return s
}
