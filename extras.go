// Copyright 2026 Mehmet Akcin
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"context"
	"crypto/tls"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"mime"
	"net/http"
	"net/url"
	"slices"
	"sort"
	"strings"
	"sync"
	"time"

	"golang.org/x/net/dns/dnsmessage"
)

// Options choose the probes beyond the default web, email and DNS checks.
type Options struct {
	Subdomains bool   // look up subdomains in Certificate Transparency logs and test them
	Extended   bool   // SSH, email-client ports and DNS-over-TLS on the name servers (opt-in port probes)
	NTSHost    string // also test this host for Network Time Security (TCP 4460)
	Resolver   string // also test this host for DNS over TLS (853) and DNS over HTTPS
	// SkipThirdParty turns off testing the outside hosts the homepage loads.
	// It's a "skip" flag so the zero value keeps the default (on).
	SkipThirdParty bool
}

// ---------------- HTTP facts: HSTS, server software, CDN ----------------

type httpInfo struct {
	hsts   string
	server string
	cdn    string
	altSvc string
}

func (c *Checker) httpFacts(ctx context.Context, host string) *httpInfo {
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	tr := &http.Transport{
		DialContext:       c.dialer.DialContext,
		TLSClientConfig:   &tls.Config{ServerName: host, InsecureSkipVerify: true}, // headers only
		DisableKeepAlives: true, MaxResponseHeaderBytes: maxHeaders,
	}
	cl := &http.Client{Transport: tr, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	req, _ := http.NewRequestWithContext(ctx, "GET", "https://"+host+"/", nil)
	req.Header.Set("User-Agent", "pq (+https://github.com/mhmtkcn/pq)")
	resp, err := cl.Do(req)
	if err != nil {
		return nil
	}
	io.CopyN(io.Discard, resp.Body, 64<<10)
	resp.Body.Close()
	h := resp.Header
	info := &httpInfo{hsts: h.Get("Strict-Transport-Security"), server: clip(h.Get("Server"), maxFact), altSvc: h.Get("Alt-Svc")}
	sv := strings.ToLower(info.server)
	switch {
	case h.Get("Cf-Ray") != "" || sv == "cloudflare":
		info.cdn = "Cloudflare"
	case h.Get("X-Amz-Cf-Id") != "" || strings.Contains(sv, "cloudfront"):
		info.cdn = "Amazon CloudFront"
	case strings.Contains(sv, "akamai") || h.Get("X-Akamai-Transformed") != "":
		info.cdn = "Akamai"
	case h.Get("X-Served-By") != "" && strings.Contains(strings.ToLower(h.Get("Via")), "varnish") || h.Get("Fastly-Debug-Digest") != "":
		info.cdn = "Fastly"
	case h.Get("X-Azure-Ref") != "":
		info.cdn = "Azure Front Door"
	case h.Get("X-Vercel-Id") != "":
		info.cdn = "Vercel"
	case h.Get("X-Nf-Request-Id") != "":
		info.cdn = "Netlify"
	case sv == "gws" || sv == "google frontend" || sv == "gfe":
		info.cdn = "Google"
	}
	return info
}

// ---------------- fix steps ----------------

// onlyNISTHybrid reports whether tlsItem found a NIST-curve hybrid group
// but no X25519MLKEM768.
func onlyNISTHybrid(it *Item) bool {
	return strings.HasSuffix(it.Facts["Key exchange"], "but not X25519MLKEM768")
}

func webFix(it *Item, info *httpInfo, versionLow, preferred, supported bool) {
	if supported && preferred {
		return
	}
	if onlyNISTHybrid(it) {
		it.Fix = append(it.Fix, "The server accepts a NIST-curve hybrid group but not X25519MLKEM768, the one browsers offer. Add X25519MLKEM768 to the server's key-exchange groups and put it first.")
		return
	}
	if versionLow {
		it.Fix = append(it.Fix, "Turn on TLS 1.3 first. Post-quantum key exchange only exists in TLS 1.3.")
	}
	if supported && !preferred {
		it.Fix = append(it.Fix, "The server supports X25519MLKEM768 but picks X25519 when a browser offers both, so real visitors get classical key exchange. Put X25519MLKEM768 first in the server's list of key-exchange groups.")
		return
	}
	if info != nil && info.cdn != "" {
		it.Fix = append(it.Fix, info.cdn+" handles TLS for this site. Turn on post-quantum key exchange in its settings, or ask them when it will be available.")
		return
	}
	sv := ""
	if info != nil {
		sv = strings.ToLower(info.server)
	}
	switch {
	case strings.HasPrefix(sv, "nginx") || strings.HasPrefix(sv, "openresty"):
		it.Fix = append(it.Fix, "nginx: run it with OpenSSL 3.5 or later, then set `ssl_ecdh_curve X25519MLKEM768:X25519:prime256v1;`. OpenSSL 3.5 offers it by default, so also remove any older ssl_ecdh_curve line that overrides it.")
	case strings.HasPrefix(sv, "apache"):
		it.Fix = append(it.Fix, "Apache: run it with OpenSSL 3.5 or later and add `SSLOpenSSLConfCmd Groups X25519MLKEM768:X25519:secp256r1`.")
	case strings.Contains(sv, "microsoft-iis") || strings.Contains(sv, "microsoft-httpapi"):
		it.Fix = append(it.Fix, "IIS / Windows Server 2025: install the July 2026 update (KB5099536) or later, then run `Enable-TlsEccCurve -Name \"X25519_MLKEM768\" -Position 0` as administrator, or set it by Group Policy. It is off by default.")
	case strings.HasPrefix(sv, "caddy"):
		it.Fix = append(it.Fix, "Caddy: upgrade. Caddy built with Go 1.24 or later offers X25519MLKEM768 by default.")
	case strings.HasPrefix(sv, "litespeed"), strings.HasPrefix(sv, "envoy"), strings.HasPrefix(sv, "haproxy"):
		it.Fix = append(it.Fix, info.server+": upgrade to a release built with a TLS library that has ML-KEM (OpenSSL 3.5+, BoringSSL or AWS-LC), then put X25519MLKEM768 first in its curves or groups setting.")
	default:
		it.Fix = append(it.Fix, "Upgrade the TLS library behind this site to one with hybrid ML-KEM (OpenSSL 3.5+, BoringSSL, AWS-LC, or Go 1.24+), then put X25519MLKEM768 first in the server's key-exchange groups.")
	}
}

func mailFix(it *Item, mxHost, banner string, supported, preferred bool) {
	if supported && preferred {
		return
	}
	if onlyNISTHybrid(it) {
		it.Fix = append(it.Fix, "The mail server accepts a NIST-curve hybrid group but not X25519MLKEM768, the one other mail servers and email apps offer. Add X25519MLKEM768 to its key-exchange groups and put it first.")
		return
	}
	if supported && !preferred {
		it.Fix = append(it.Fix, "The mail server supports X25519MLKEM768 but picks a classical group when both are offered. Put X25519MLKEM768 first in its group list.")
		return
	}
	switch p := mailProvider(mxHost); {
	case p != "":
		it.Fix = append(it.Fix, p+" runs this mail server. You can't change it yourself; ask them when post-quantum key exchange is coming for inbound mail.")
		return
	}
	switch bannerProduct(banner) {
	case "Postfix":
		it.Fix = append(it.Fix, "Postfix: verify the linked OpenSSL version and group configuration. Postfix 3.10 added support for delegating group selection to OpenSSL 3.5. Check that X25519MLKEM768 is included in `tls_eecdh_auto_curves`.")
	case "Exim":
		it.Fix = append(it.Fix, "Exim: build it with OpenSSL 3.5 or later and list X25519MLKEM768 first in `tls_eccurve`.")
	case "Microsoft Exchange":
		it.Fix = append(it.Fix, "Exchange on Windows Server 2025: install the July 2026 update (KB5099536) or later, then run `Enable-TlsEccCurve -Name \"X25519_MLKEM768\" -Position 0`. It is off by default.")
	default:
		it.Fix = append(it.Fix, "Upgrade the mail server's TLS library to one with hybrid ML-KEM (OpenSSL 3.5+ or equivalent) and put X25519MLKEM768 first in its key-exchange groups.")
	}
}

// ---------------- extra facts for a web endpoint ----------------

func handshakeFinding(err error) string {
	switch {
	case err == nil:
		return "Accepted"
	case refusedByServer(err):
		return "Refused"
	default:
		return "Unverified"
	}
}

// webExtras adds the facts beyond key exchange: CNSA 2.0 grade, old TLS
// versions, HSTS and server software, plus the fix steps.
func (c *Checker) webExtras(ctx context.Context, it *Item, host string, p tlsProbe) {
	var wg sync.WaitGroup
	var info *httpInfo
	var cnsaHybrid, cnsaPure bool
	var legacyErr, rsaErr error
	var rsaSuite string
	var spread addrResult
	var reuse13, reuse12 reuseRun
	wg.Add(7)
	go func() { defer wg.Done(); reuse13, reuse12 = c.keyReuse(ctx, host, "443") }()
	go func() { defer wg.Done(); rsaSuite, rsaErr = c.rsaKex(ctx, host, "443") }()
	go func() { defer wg.Done(); spread = c.addressSpread(ctx, host, "443") }()
	go func() { defer wg.Done(); info = c.httpFacts(ctx, host) }()
	go func() { defer wg.Done(); cnsaHybrid, _ = c.groupAccepted(ctx, host, "443", grpSecP384r1MLKEM1024, nil) }()
	go func() { defer wg.Done(); cnsaPure, _ = c.groupAccepted(ctx, host, "443", grpMLKEM1024, nil) }()
	go func() { defer wg.Done(); legacyErr = c.oldTLS(ctx, host, "443") }()
	wg.Wait()

	switch {
	case cnsaPure && cnsaHybrid:
		it.Facts["CNSA 2.0 (ML-KEM-1024)"] = "Accepted: MLKEM1024 and SecP384r1MLKEM1024"
	case cnsaPure:
		it.Facts["CNSA 2.0 (ML-KEM-1024)"] = "Accepted: MLKEM1024"
	case cnsaHybrid:
		it.Facts["CNSA 2.0 (ML-KEM-1024)"] = "Accepted: SecP384r1MLKEM1024 (hybrid)"
	default:
		it.Facts["CNSA 2.0 (ML-KEM-1024)"] = "No acceptance observed"
	}
	it.Facts["Old TLS (1.0/1.1)"] = handshakeFinding(legacyErr)
	it.Facts["RSA key exchange (TLS 1.2)"] = handshakeFinding(rsaErr)
	if legacyErr == nil {
		it.Fix = append(it.Fix, "Turn off TLS 1.0 and 1.1. They can't do post-quantum key exchange and are deprecated (RFC 8996).")
	}
	if rsaErr == nil {
		it.Facts["RSA key exchange (TLS 1.2)"] = "Accepted (" + rsaSuite + "): no forward secrecy"
	}
	reuseFix := ""
	if fact, fix, _, ok := reuseFact(reuse13, reuse12); ok {
		it.Facts[factKeyReuse] = fact
		reuseFix = fix
	}
	if spread.tested > 1 {
		it.Facts["Servers behind this name"] = spread.fact()
		if len(spread.classical) > 0 && spread.pq > 0 {
			if it.Status == StReady || it.Status == StNotReady {
				it.Status = StPartial
			}
			it.Summary = fmt.Sprintf("Mixed results across addresses. %d of %d tested servers refused ML-KEM.", len(spread.classical), spread.tested)
			it.Fix = append([]string{"Upgrade every server behind this name. These addresses refused X25519MLKEM768: " + strings.Join(spread.classical, ", ") + "."}, it.Fix...)
		}
	}
	if port, ok := h3Port(info); ok {
		c.quicFacts(ctx, it, host, port, p)
	}
	if info == nil {
		it.Facts["HSTS"] = "Unverified"
	} else {
		if info.hsts != "" {
			if !hstsEnabled(info.hsts) {
				it.Fix = append(it.Fix, "Send a Strict-Transport-Security header with a positive max-age.")
			}
			it.Facts["HSTS"] = clip(info.hsts, maxFact)
		} else {
			it.Facts["HSTS"] = "Not set"
			it.Fix = append(it.Fix, "Send a Strict-Transport-Security header so browsers never fall back to plain HTTP.")
		}
		if info.cdn != "" {
			it.Facts["TLS handled by"] = info.cdn
		}
		if info.server != "" {
			it.Facts["Server"] = info.server
		}
	}
	low := p.classic != nil && p.classic.Version < tls.VersionTLS13
	if p.classErr == nil && !(it.Status == StPartial && !p.supported() && !onlyNISTHybrid(it)) {
		webFix(it, info, low, p.preferred(), p.supported())
	}
	if rsaErr == nil {
		it.Fix = append(it.Fix, "Remove the TLS 1.2 cipher suites that use RSA key exchange (`TLS_RSA_WITH_*`; in OpenSSL syntax add `!kRSA`). Sessions that use them can all be decrypted by whoever later breaks the certificate's RSA key, and a quantum computer can.")
	}
	if reuseFix != "" {
		it.Fix = append(it.Fix, reuseFix)
	}
}

// ---------------- subdomains from Certificate Transparency ----------------

var sensitiveLabels = []string{"login", "sso", "auth", "id", "account", "accounts", "api", "vpn", "remote", "portal",
	"webmail", "owa", "autodiscover", "mail", "admin", "secure", "pay", "payments", "billing", "bank", "app", "my", "gateway", "shop", "store", "crm", "erp", "hr"}

func rankSubdomain(name, domain string) int {
	first := strings.SplitN(strings.TrimSuffix(name, "."+domain), ".", 2)[0]
	for i, s := range sensitiveLabels {
		if first == s || strings.HasPrefix(first, s+"-") || strings.HasPrefix(first, s+"1") {
			return i
		}
	}
	return len(sensitiveLabels) + strings.Count(name, ".")
}

var ctClient = &http.Client{Timeout: 40 * time.Second}

type ctResult struct {
	names []string
	src   string
}

// ctNamesCached keeps certificate-log results for hours: they change slowly,
// and crt.sh and Cert Spotter are slow or rate-limited much of the time. A
// check waits only CTWait for them; the lookup carries on in the background
// so the next check of the domain has the list. When there is no fresh
// answer in time, the last good list (up to three days old) is used.
func (c *Checker) ctNamesCached(ctx context.Context, domain string) ([]string, string, error) {
	key := "ct|" + domain
	done := make(chan any, 1)
	go func() {
		done <- c.cache.do(key, ctTTL, ctStale, func() (any, bool) {
			bg, cancel := context.WithTimeout(context.Background(), ctClient.Timeout)
			defer cancel()
			names, src, err := ctNames(bg, domain)
			if err != nil {
				return err, false
			}
			return ctResult{names, src}, true
		})
	}()
	wait := time.NewTimer(c.CTWait)
	defer wait.Stop()
	err := errors.New("certificate logs are slow to answer")
	select {
	case v := <-done:
		if r, ok := v.(ctResult); ok {
			return r.names, r.src, nil
		}
		if e, ok := v.(error); ok {
			err = e
		}
	case <-wait.C:
	case <-ctx.Done():
	}
	if old, ok := c.cache.stale(key); ok {
		r := old.(ctResult)
		return r.names, r.src + " (saved earlier)", nil
	}
	return nil, "", err
}

// ctNames returns names under domain from public CT logs. crt.sh is asked
// first; SSLMate's Cert Spotter joins after ctHedge, or at once when crt.sh
// fails, and the first list to arrive wins.
func ctNames(ctx context.Context, domain string) ([]string, string, error) {
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	get := func(u string, v any) error {
		req, _ := http.NewRequestWithContext(ctx, "GET", u, nil)
		req.Header.Set("User-Agent", "pq (+https://github.com/mhmtkcn/pq)")
		resp, err := ctClient.Do(req)
		if err != nil {
			return err
		}
		defer resp.Body.Close()
		if resp.StatusCode != 200 {
			return fmt.Errorf("HTTP %d", resp.StatusCode)
		}
		return json.NewDecoder(io.LimitReader(resp.Body, 16<<20)).Decode(v)
	}
	type answer struct {
		src   string
		names []string
		err   error
	}
	out := make(chan answer, 2)
	crtFailed := make(chan struct{})
	go func() {
		var rows []struct {
			NameValue string `json:"name_value"`
		}
		a := answer{src: "crt.sh"}
		if a.err = get("https://crt.sh/?q="+url.QueryEscape("%."+domain)+"&output=json&exclude=expired", &rows); a.err != nil {
			close(crtFailed)
		}
		for _, e := range rows {
			a.names = append(a.names, strings.Split(e.NameValue, "\n")...)
		}
		out <- a
	}()
	go func() {
		select {
		case <-time.After(ctHedge):
		case <-crtFailed:
		case <-ctx.Done():
		}
		var rows []struct {
			DNSNames []string `json:"dns_names"`
		}
		a := answer{src: "Cert Spotter"}
		a.err = get("https://api.certspotter.com/v1/issuances?domain="+url.QueryEscape(domain)+"&include_subdomains=true&expand=dns_names", &rows)
		for _, e := range rows {
			a.names = append(a.names, e.DNSNames...)
		}
		out <- a
	}()
	var got answer
	var errs []string
	for range 2 {
		if got = <-out; got.err == nil {
			break
		}
		errs = append(errs, got.src+": "+got.err.Error())
	}
	if got.err != nil {
		return nil, "", errors.New(strings.Join(errs, "; "))
	}
	seen := map[string]bool{}
	for _, n := range got.names {
		n = strings.ToLower(strings.TrimSpace(strings.TrimSuffix(n, ".")))
		if n == "" || strings.HasPrefix(n, "*.") || n == domain || n == "www."+domain || !strings.HasSuffix(n, "."+domain) {
			continue
		}
		seen[n] = true
	}
	names := make([]string, 0, len(seen))
	for n := range seen {
		names = append(names, n)
	}
	sort.Slice(names, func(i, j int) bool {
		ri, rj := rankSubdomain(names[i], domain), rankSubdomain(names[j], domain)
		if ri != rj {
			return ri < rj
		}
		return names[i] < names[j]
	})
	// Only the first names are ever looked at. Copy them, so that keeping
	// them for days doesn't keep the whole reply in memory.
	names = names[:min(len(names), maxSubdomainLookups)]
	for i, n := range names {
		names[i] = strings.Clone(n)
	}
	return slices.Clip(slices.Clone(names)), got.src, nil
}

const maxSubdomains = 10

// maxSubdomainLookups caps how many names from the logs we resolve to find them.
const maxSubdomainLookups = 40

func (c *Checker) checkSubdomains(ctx context.Context, domain string) Section {
	s := Section{
		ID:    "subdomains",
		Title: "Subdomains (from certificate logs)",
		Why:   "Sensitive traffic often goes to login, API, VPN and mail subdomains rather than the main site. We read public Certificate Transparency logs and test up to " + fmt.Sprint(maxSubdomains) + " of them, sensitive-looking names first.",
	}
	names, src, err := c.ctNamesCached(ctx, domain)
	if err != nil {
		s.Status = StError
		s.Items = []Item{{Target: domain, Status: StError, Summary: "The public certificate logs (crt.sh and Cert Spotter) didn't answer. Try again in a few minutes, or untick subdomains."}}
		return s
	}
	// Certificate logs keep every name forever, so retired hosts show up.
	// Names that no longer resolve or answer are listed as skipped and
	// left out of the score: retiring a host is a fix in itself.
	// Resolve a bounded number of names in parallel, then keep the first
	// live ones in the original order (sensitive-looking names first).
	names = names[:min(len(names), maxSubdomainLookups)]
	type lookup struct {
		live, gone bool
	}
	res := make([]lookup, len(names))
	var lwg sync.WaitGroup
	lsem := make(chan struct{}, 8)
	for i, n := range names {
		lwg.Add(1)
		go func(i int, n string) {
			defer lwg.Done()
			lsem <- struct{}{}
			defer func() { <-lsem }()
			lctx, cancel := context.WithTimeout(ctx, 3*time.Second)
			defer cancel()
			addrs, err := c.resolver.LookupHost(lctx, n)
			res[i] = lookup{live: err == nil && len(addrs) > 0, gone: err == nil && len(addrs) == 0 || notFound(err)}
		}(i, n)
	}
	lwg.Wait()
	var live, gone []string
	for i, n := range names {
		if res[i].live && len(live) < maxSubdomains {
			live = append(live, n)
		} else if res[i].gone && len(gone) < 5 && len(live) < maxSubdomains {
			gone = append(gone, n)
		}
	}
	var skipped []Item
	for _, n := range gone {
		skipped = append(skipped, Item{Target: n, Status: StSkipped, Summary: "Not reachable — skipped. It's in the certificate logs but no longer resolves, so it isn't scored."})
	}
	if len(live) == 0 && len(skipped) > 0 {
		s.Items = skipped
		s.Status = StNA
		return s
	}
	if len(live) == 0 {
		s.Status = StNA
		s.Items = []Item{{Target: domain, Status: StNA, Summary: fmt.Sprintf("No other subdomains with certificates and live addresses were found in %s.", src)}}
		return s
	}
	items := make([]Item, len(live))
	sem := make(chan struct{}, 5)
	var wg sync.WaitGroup
	for i, n := range live {
		wg.Add(1)
		go func(i int, n string) {
			defer wg.Done()
			sem <- struct{}{}
			defer func() { <-sem }()
			p := c.probe(ctx, n, "443", false)
			it := tlsItem(n+":443", n, p)
			if !p.pq && p.classErr != nil && isReachErr(p.classErr) {
				items[i] = Item{Target: n + ":443", Status: StSkipped, Summary: "Not reachable — skipped. It resolves but doesn't answer on port 443, so it isn't scored."}
				return
			}
			if it.Status != StError && p.classErr == nil {
				webFix(&it, nil, p.classic != nil && p.classic.Version < tls.VersionTLS13, p.preferred(), p.supported())
			}
			items[i] = it
		}(i, n)
	}
	wg.Wait()
	// reachable ones first, skipped ones after
	sort.SliceStable(items, func(i, j int) bool { return items[i].Status != StSkipped && items[j].Status == StSkipped })
	s.Items = append(items, skipped...)
	s.Status = rollup(s.Items)
	if len(names) > len(live) {
		s.Why += fmt.Sprintf(" %s lists %d names; %d answered.", src, len(names), len(live))
	}
	return s
}

// ---------------- mail downgrade protection: MTA-STS and DANE ----------------

func (c *Checker) mailPolicy(ctx context.Context, domain string, mxs []string) Item {
	it := Item{Target: "Downgrade protection", Facts: map[string]string{}, Flag: true}
	mode := c.stsMode(ctx, domain, mxs)
	it.Facts["MTA-STS"] = mode
	sample := mxs[:min(len(mxs), 3)]
	covered, unknown := 0, 0
	for _, mx := range sample {
		r, err := queryRRs(ctx, "_25._tcp."+mx, 52)
		if err != nil || r.rcode != 0 && r.rcode != 3 {
			unknown++
		} else if tlsaPublished(r) {
			covered++
		}
	}
	dane := covered > 0 && covered == len(mxs)
	it.Facts["DANE (TLSA)"] = fmt.Sprintf("DNSSEC-validated TLSA on %d of %d MX hosts (%d queried, %d inconclusive). Certificate matching not tested.", covered, len(mxs), len(sample), unknown)
	rpt := false
	if txts, err := c.resolver.LookupTXT(ctx, "_smtp._tls."+domain); err == nil {
		for _, t := range txts {
			rpt = rpt || strings.HasPrefix(strings.ToLower(t), "v=tlsrptv1")
		}
	}
	if rpt {
		it.Facts["TLS reporting (TLS-RPT)"] = "Published"
	} else {
		it.Facts["TLS reporting (TLS-RPT)"] = "Not published"
	}
	switch {
	case mode == "enforce" || dane:
		it.Status = StReady
		it.Summary = "An enforcing MTA-STS policy covers every listed MX."
		if mode != "enforce" {
			it.Summary = "All listed MX hosts publish DNSSEC-validated TLSA records. Certificate matching was not tested."
		}
	case covered > 0:
		it.Status = StPartial
		it.Summary = "Only partial policy coverage could be established for the listed mail exchangers."
		it.Fix = append(it.Fix, "Check the MTA-STS policy and TLSA coverage for every MX, including backups.")
	case mode == "Unverified" || unknown > 0 || len(sample) < len(mxs):
		it.Status = StError
		it.Summary = "Mail policy coverage could not be verified for every MX."
	case mode == "MX coverage incomplete":
		it.Status = StNotReady
		it.Summary = "The MTA-STS policy does not match every listed MX."
		it.Fix = append(it.Fix, "Verify every active and backup MX against the new MTA-STS patterns before updating the policy ID.")
	case mode == "testing":
		it.Status = StPartial
		it.Summary = "MTA-STS is in testing mode: failures are reported but mail is still delivered without TLS."
		fix := "Move the MTA-STS policy from mode: testing to mode: enforce once the TLS reports look clean, and change the id in the _mta-sts TXT record."
		if !rpt {
			fix = "Publish a TLS-RPT record (`_smtp._tls." + domain + ` TXT "v=TLSRPTv1; rua=mailto:tls-reports@` + domain + `"` + "`) so you get the reports, then " + strings.ToLower(fix[:1]) + fix[1:]
		}
		it.Fix = append(it.Fix, fix)
	default:
		it.Status = StNotReady
		it.Summary = "No valid enforcing MTA-STS policy or complete validated TLSA coverage was found."
		it.Fix = append(it.Fix, "Publish an MTA-STS policy or validated TLSA records for every MX. Start with mode: testing and a TLS-RPT record at _smtp._tls."+domain+", read the daily reports for a week or two, then switch to mode: enforce. The policy file goes at https://mta-sts."+domain+"/.well-known/mta-sts.txt.")
	}
	return it
}

// ---------------- email client ports (opt-in) ----------------

type endpoint struct {
	host, port string
	starttls   bool
	label      string
}

// mailClientPort says whether an SRV record may send us to this port. The
// owner of a domain writes its records, and could otherwise have the checker
// try any port on any server.
func mailClientPort(port uint16) bool {
	switch port {
	case 465, 587, 993, 995:
		return true
	}
	return false
}

func (c *Checker) clientEndpoints(ctx context.Context, domain string, mxHosts []string) []endpoint {
	var eps []endpoint
	seen := map[string]bool{}
	add := func(h, port, label string, st bool) {
		h = strings.TrimSuffix(strings.ToLower(h), ".")
		k := h + ":" + port
		if h == "" || seen[k] || len(eps) >= 5 {
			return
		}
		seen[k] = true
		eps = append(eps, endpoint{h, port, st, label})
	}
	for _, svc := range []struct {
		name, label string
		st          bool
	}{
		{"imaps", "IMAP", false}, {"submissions", "Submission", false}, {"submission", "Submission", true}, {"pop3s", "POP3", false},
	} {
		if _, srvs, err := c.resolver.LookupSRV(ctx, svc.name, "tcp", domain); err == nil {
			for _, s := range srvs {
				if s.Target != "." && mailClientPort(s.Port) {
					add(s.Target, fmt.Sprint(s.Port), svc.label, svc.st)
				}
			}
		}
	}
	prov := ""
	for _, mx := range mxHosts {
		if p := mailProvider(mx); p != "" {
			prov = p
		}
	}
	switch prov {
	case "Google Workspace":
		add("imap.gmail.com", "993", "IMAP", false)
		add("smtp.gmail.com", "465", "Submission", false)
	case "Microsoft 365":
		add("outlook.office365.com", "993", "IMAP", false)
		add("smtp.office365.com", "587", "Submission", true)
	}
	if len(eps) == 0 {
		for _, h := range []string{"imap." + domain, "mail." + domain} {
			if _, err := c.resolver.LookupHost(ctx, h); err == nil {
				add(h, "993", "IMAP", false)
				break
			}
		}
		for _, h := range []string{"smtp." + domain, "mail." + domain} {
			if _, err := c.resolver.LookupHost(ctx, h); err == nil {
				add(h, "465", "Submission", false)
				add(h, "587", "Submission", true)
				break
			}
		}
	}
	return eps
}

func (c *Checker) checkMailClients(ctx context.Context, domain string, mxHosts []string) Section {
	s := Section{
		ID:    "mailclients",
		Title: "Email clients (IMAP, POP3, submission)",
		Why:   "This is how people read and send their mail, separate from server-to-server delivery. We look for the servers in SRV records, your mail provider, or the usual imap., smtp. and mail. names.",
	}
	eps := c.clientEndpoints(ctx, domain, mxHosts)
	if len(eps) == 0 {
		s.Status = StNA
		s.Items = []Item{{Target: domain, Status: StNA, Summary: "No mail-client servers found for this domain."}}
		return s
	}
	items := make([]Item, len(eps))
	var wg sync.WaitGroup
	for i, e := range eps {
		wg.Add(1)
		go func(i int, e endpoint) {
			defer wg.Done()
			p := c.probe(ctx, e.host, e.port, e.starttls)
			it := tlsItem(e.host+":"+e.port+" ("+e.label+")", e.host, p)
			it.Summary = strings.Replace(it.Summary, "a browser offers", "an email app offers", 1)
			if it.Status != StError && p.classErr == nil {
				mailFix(&it, e.host, "", p.supported(), p.preferred())
			}
			items[i] = it
		}(i, e)
	}
	wg.Wait()
	s.Items = items
	s.Status = rollup(items)
	return s
}

// ---------------- SSH (opt-in) ----------------

func (c *Checker) checkSSH(ctx context.Context, domain string) Section {
	s := Section{
		ID:    "ssh",
		Title: "SSH",
		Why:   "SSH sessions to servers can be recorded and decrypted later just like web traffic. OpenSSH has offered post-quantum key exchange for years. We read the key exchanges the server offers on port 22 and log nothing in.",
	}
	it := Item{Target: domain + ":22", Facts: map[string]string{}}
	info, err := c.sshKex(ctx, domain, "22")
	switch {
	case err != nil:
		it.Status = StNA
		it.Summary = "No SSH server answered on port 22. " + friendlyErr(err)
		if errors.Is(err, errGuarded) {
			it.Summary = friendlyErr(err)
		}
	default:
		it.Facts["Server"] = strings.TrimPrefix(info.banner, "SSH-2.0-")
		if pq := containsFold(info.kex, sshPQKex...); pq != "" {
			it.Status = StReady
			it.Summary = "Offers post-quantum key exchange (" + pq + "). Up-to-date SSH clients will use it."
			it.Facts["Key exchange"] = pq
		} else {
			it.Status = StNotReady
			it.Summary = "Offers classical key exchange only."
			it.Facts["Key exchange"] = "Classical only"
			it.Fix = append(it.Fix, "OpenSSH 9.0 and later offer sntrup761x25519 by default, and 10.0 prefers mlkem768x25519-sha256. Upgrade, and check that KexAlgorithms in sshd_config doesn't remove them.")
		}
	}
	s.Items = []Item{it}
	s.Status = it.Status
	return s
}

// ---------------- DNS over TLS on the name servers (opt-in) ----------------

func (c *Checker) checkNSTransport(ctx context.Context, nsNames []string) Section {
	s := Section{
		ID:    "nstransport",
		Title: "Name servers: encrypted DNS (DoT)",
		Why:   "Resolvers can now encrypt their queries to authoritative servers (RFC 9539). Few name servers offer it yet, so this doesn't affect the verdict.",
	}
	if len(nsNames) == 0 {
		s.Status = StNA
		s.Items = []Item{{Target: "name servers", Status: StNA, Summary: "No name servers found."}}
		return s
	}
	items := make([]Item, len(nsNames))
	var wg sync.WaitGroup
	for i, ns := range nsNames {
		wg.Add(1)
		go func(i int, ns string) {
			defer wg.Done()
			it := Item{Target: ns + ":853", Facts: map[string]string{}}
			st, err := c.handshake(ctx, ns, "853", false, &tls.Config{ServerName: ns, MinVersion: tls.VersionTLS12, NextProtos: []string{"dot"}, InsecureSkipVerify: true})
			switch {
			case err != nil:
				it.Status = StNA
				it.Summary = "Doesn't offer DNS over TLS."
				if errors.Is(err, errGuarded) {
					it.Summary = friendlyErr(err)
				}
			case st.CurveID == tls.X25519MLKEM768:
				it.Status = StReady
				it.Summary = "Offers DNS over TLS with post-quantum key exchange."
				it.Facts["Key exchange"] = "X25519MLKEM768 (hybrid post-quantum)"
			default:
				it.Status = StNotReady
				it.Summary = "Offers DNS over TLS, but with classical key exchange."
				it.Facts["Key exchange"] = groupName(st.CurveID)
			}
			items[i] = it
		}(i, ns)
	}
	wg.Wait()
	s.Items = items
	s.Status = rollup(items)
	if s.Status == StError {
		s.Status = StNA
	}
	return s
}

// ---------------- time and resolvers named by the user ----------------

func groupName(id tls.CurveID) string {
	if n, ok := groupNames[uint16(id)]; ok {
		return n
	}
	if id == 0 {
		return "unknown"
	}
	return fmt.Sprintf("group 0x%04x", uint16(id))
}

func kexItem(target string, st *tls.ConnectionState, err error, what string) Item {
	it := Item{Target: target, Facts: map[string]string{}}
	switch {
	case err != nil:
		it.Status = StError
		it.Summary = friendlyErr(err)
	case st.CurveID == tls.X25519MLKEM768:
		it.Status = StReady
		it.Summary = what + " with post-quantum key exchange."
		it.Facts["Key exchange"] = "X25519MLKEM768 (hybrid post-quantum)"
		it.Facts["TLS version"] = tlsVersion(st.Version)
	default:
		it.Status = StNotReady
		it.Summary = what + ", but with classical key exchange."
		it.Facts["Key exchange"] = groupName(st.CurveID)
		it.Facts["TLS version"] = tlsVersion(st.Version)
		it.Fix = append(it.Fix, "Run it with a TLS library that has hybrid ML-KEM and prefers X25519MLKEM768. Zamantp (time) and Peyk DNS (resolver) do this out of the box.")
	}
	return it
}

func (c *Checker) checkNTS(ctx context.Context, host string) Section {
	s := Section{ID: "nts", Title: "Time server (NTS)", Why: "Network Time Security (RFC 8915) authenticates time. Its keys come from a TLS 1.3 handshake on port 4460, which can be post-quantum."}
	st, err := c.handshake(ctx, host, "4460", false, &tls.Config{ServerName: host, MinVersion: tls.VersionTLS13, NextProtos: []string{"ntske/1"}, InsecureSkipVerify: true})
	if err == nil && st.NegotiatedProtocol != "ntske/1" {
		err = errors.New("TLS works on port 4460 but the server didn't agree to NTS key establishment")
	}
	it := kexItem(host+":4460", st, err, "Offers NTS key establishment")
	s.Items = []Item{it}
	s.Status = it.Status
	return s
}

// DoH support is a property of the requested endpoint, not a redirect target.
// Verify that the bounded response is a DNS reply to the actual question.
func probeDoH(ctx context.Context, client *http.Client, endpoint string, query []byte) (*tls.ConnectionState, error) {
	cl := *client
	cl.CheckRedirect = func(_ *http.Request, _ []*http.Request) error { return http.ErrUseLastResponse }
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, endpoint+"?dns="+base64.RawURLEncoding.EncodeToString(query), nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Accept", "application/dns-message")
	resp, err := cl.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	media, _, err := mime.ParseMediaType(resp.Header.Get("Content-Type"))
	if err != nil || resp.StatusCode != http.StatusOK || media != "application/dns-message" {
		return nil, fmt.Errorf("no DNS over HTTPS at /dns-query (HTTP %d)", resp.StatusCode)
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, 65536))
	if err != nil || len(body) > 65535 {
		return nil, errors.New("invalid DoH response length")
	}
	var q, a dnsmessage.Message
	if q.Unpack(query) != nil || a.Unpack(body) != nil || !a.Response || a.Truncated ||
		a.ID != q.ID || len(q.Questions) != 1 || len(a.Questions) != 1 ||
		!strings.EqualFold(a.Questions[0].Name.String(), q.Questions[0].Name.String()) ||
		a.Questions[0].Type != q.Questions[0].Type || a.Questions[0].Class != q.Questions[0].Class {
		return nil, errors.New("invalid or mismatched DoH response")
	}
	return resp.TLS, nil
}

func (c *Checker) checkResolver(ctx context.Context, host string) Section {
	s := Section{ID: "resolver", Title: "DNS resolver (DoT, DoH)", Why: "Encrypted DNS hides which sites people visit. We test DNS over TLS on port 853 and DNS over HTTPS at /dns-query."}
	var dot, doh Item
	var wg sync.WaitGroup
	wg.Add(2)
	go func() {
		defer wg.Done()
		st, err := c.handshake(ctx, host, "853", false, &tls.Config{ServerName: host, MinVersion: tls.VersionTLS12, NextProtos: []string{"dot"}, InsecureSkipVerify: true})
		dot = kexItem(host+":853 (DoT)", st, err, "Answers DNS over TLS")
		if err != nil {
			dot.Status = StNA
			dot.Summary = "No DNS over TLS on port 853."
			if errors.Is(err, errGuarded) {
				dot.Summary = friendlyErr(err)
			}
		}
	}()
	go func() {
		defer wg.Done()
		q, _, _ := buildQuery("example.com", 1)
		binary.BigEndian.PutUint16(q, 0)
		tr := &http.Transport{DialContext: c.dialer.DialContext, ForceAttemptHTTP2: true, MaxResponseHeaderBytes: maxHeaders,
			TLSClientConfig: &tls.Config{ServerName: host, InsecureSkipVerify: true}}
		defer tr.CloseIdleConnections()
		cl := &http.Client{Transport: tr, Timeout: 10 * time.Second}
		st, err := probeDoH(ctx, cl, "https://"+host+"/dns-query", q)
		doh = kexItem("https://"+host+"/dns-query (DoH)", st, err, "Answers DNS over HTTPS")
		if err != nil {
			doh.Status = StNA
			doh.Summary = "No DNS over HTTPS at /dns-query."
		}
	}()
	wg.Wait()
	s.Items = []Item{dot, doh}
	s.Status = rollup(s.Items)
	if dot.Status == StNA && doh.Status == StNA {
		s.Status = StError
		s.Items[0].Summary = "Neither DNS over TLS nor DNS over HTTPS answered on this host."
		s.Items = s.Items[:1]
		s.Items[0].Status = StError
	}
	return s
}

// dnssecHealth adds what's weak about a signed zone today: SHA-1 algorithms,
// short RSA keys, and NSEC3 iterations above RFC 9276's advice.
// dnssecNoAction is advice, not a weakness; the score ignores it.
const dnssecNoAction = "No action needed for post-quantum yet: no post-quantum DNSSEC algorithm is standardised. Keep the zone signed so the switch will be a key rollover."

func (c *Checker) dnssecHealth(ctx context.Context, domain string, it *Item) {
	r, err := queryRRs(ctx, domain, typeDNSKEY)
	if err != nil {
		return
	}
	minRSA := 0
	sha1 := false
	for _, rec := range r.records {
		if rec.typ != typeDNSKEY || len(rec.data) < 4 {
			continue
		}
		switch alg := rec.data[3]; alg {
		case 5, 7:
			sha1 = true
			fallthrough
		case 8, 10:
			if b := rsaBits(rec.data[4:]); b > 0 && (minRSA == 0 || b < minRSA) {
				minRSA = b
			}
		}
	}
	if minRSA > 0 {
		it.Facts["Smallest RSA key"] = fmt.Sprintf("%d bits", minRSA)
		if minRSA < 2048 {
			it.Fix = append(it.Fix, fmt.Sprintf("A %d-bit RSA key signs this zone. Use at least 2048 bits, or better, roll to algorithm 13 (ECDSA P-256) or 15 (Ed25519).", minRSA))
		}
	}
	if sha1 {
		it.Fix = append(it.Fix, "The zone is signed with a SHA-1 algorithm (5 or 7), which is being retired and that some validators already reject. Roll to algorithm 13 (ECDSA P-256) or 15 (Ed25519).")
	}
	if p, err := queryRRs(ctx, domain, 51); err == nil { // NSEC3PARAM
		for _, rec := range p.records {
			if rec.typ == 51 && len(rec.data) >= 4 {
				iter := int(binary.BigEndian.Uint16(rec.data[2:]))
				it.Facts["Denial of existence"] = fmt.Sprintf("NSEC3, %d extra iterations", iter)
				if iter > 0 {
					it.Fix = append(it.Fix, "Set NSEC3 iterations to 0 and use no salt (RFC 9276). Extra iterations add no security, and above 150 many validators treat the zone as unsigned.")
				}
			}
		}
	}
	if _, ok := it.Facts["Denial of existence"]; !ok {
		it.Facts["Denial of existence"] = "NSEC"
	}
	it.Fix = append(it.Fix, dnssecNoAction)
}
