// Copyright 2026 Mehmet Akcin
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"context"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/mldsa"
	"crypto/rsa"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"sort"
	"strings"
	"sync"
	"syscall"
	"time"
)

// Status values shared by items, sections and the overall verdict.
const (
	StReady    = "ready"     // post-quantum protection is in place
	StPartial  = "partial"   // some endpoints are protected, some are not
	StNotReady = "not_ready" // classical only — exposed to harvest-now, decrypt-later
	StWaiting  = "waiting"   // no post-quantum standard is deployable yet; nobody passes this today
	StNA       = "na"        // service not present
	StError    = "error"     // could not reach / test
	StSkipped  = "skipped"   // listed somewhere but not reachable; left out of the score
)

type Item struct {
	Target  string            `json:"target"`
	Status  string            `json:"status"`
	Summary string            `json:"summary"`
	Facts   map[string]string `json:"facts,omitempty"`
	Fix     []string          `json:"fix,omitempty"` // what to change, most important first
	// Flag marks a policy check shown with a section (like email downgrade
	// protection) that is not one of its servers: it's left out of the
	// section's server count and status.
	Flag bool `json:"flag,omitempty"`
}

type Section struct {
	ID     string `json:"id"`
	Title  string `json:"title"`
	Status string `json:"status"`
	Why    string `json:"why"`
	Items  []Item `json:"items"`
	// Counted is true when the section's key exchange decides the verdict.
	Counted bool `json:"counted"`
	// Scored is true when the section adds points to the score.
	Scored bool `json:"scored"`
}

type Report struct {
	Domain    string    `json:"domain"`
	CheckedAt time.Time `json:"checked_at"`
	Overall   string    `json:"overall"`
	Headline  string    `json:"headline"`
	Warnings  []string  `json:"warnings,omitempty"` // risks that don't change the key-exchange verdict
	Score     Score     `json:"score"`
	// Actions are the fixes, worth the most points first; Projected is the
	// score once they're all done. Notes are advice with nothing to do.
	Actions   []Action    `json:"actions,omitempty"`
	Projected *Projection `json:"projected,omitempty"`
	Notes     []string    `json:"notes,omitempty"`
	// Deadlines line findings up against published transition dates.
	Deadlines []Deadline `json:"deadlines,omitempty"`
	Checker   BuildInfo  `json:"checker"`
	// The business view: risk in plain language, who you depend on, and
	// how findings relate to common rules.
	Summary    ExecSummary      `json:"summary"`
	Sector     string           `json:"sector,omitempty"`  // best guess; see sector.go
	Country    string           `json:"country,omitempty"` // ISO code, from the domain; see sector.go
	Suppliers  []Supplier       `json:"suppliers,omitempty"`
	Compliance []ComplianceItem `json:"compliance,omitempty"`
	Lang       string           `json:"lang,omitempty"` // set when the business layer is translated; see i18n.go
	Options    Options          `json:"options"`
	Sections   []Section        `json:"sections"`
}

type Checker struct {
	dialer   *net.Dialer
	resolver *net.Resolver
	cache    *memo // endpoint results and CT name lists, shared by all checks
	dest     *destLimiter
	guard    *netGuard // nil: no extra port limits (the CLI)
	// CTWait is how long a check waits for the certificate logs before
	// going on without subdomains (the lookup still finishes in the
	// background). The website keeps it short; the CLI waits them out.
	CTWait time.Duration
}

var errBlocked = errors.New("address is private or reserved; not tested")

func NewChecker(blockPrivate bool) *Checker {
	c := &Checker{resolver: net.DefaultResolver, cache: newMemo(), CTWait: ctClient.Timeout}
	// Every outbound connection passes through here: a domain that points at
	// internal addresses can't be used to probe our own network, and no
	// destination gets more than its share of connections (see LimitTargets).
	c.dialer = &net.Dialer{Timeout: 8 * time.Second, Control: func(network, address string, _ syscall.RawConn) error {
		host, port, err := net.SplitHostPort(address)
		if err != nil {
			return err
		}
		ip, err := netip.ParseAddr(host)
		if err != nil || blockPrivate && !publicAddr(ip) {
			return errBlocked
		}
		if !c.guard.allow(ip, port) {
			return errGuarded
		}
		if !c.dest.allow(host) {
			return errTargetBusy
		}
		return nil
	}}
	return c
}

// Check runs every probe for the domain in parallel and assembles the report.
func (c *Checker) Check(ctx context.Context, domain string, opt Options) *Report {
	rep := &Report{Domain: domain, CheckedAt: time.Now().UTC(), Options: opt}
	var web, subs, mail, clients, dns, nst, ssh, nts, res, third, agil, ports Section
	var wg sync.WaitGroup
	run := func(f func()) { wg.Add(1); go func() { defer wg.Done(); f() }() }
	run(func() { web = c.checkWeb(ctx, domain) })
	run(func() { agil = c.checkAgility(ctx, domain) })
	run(func() { rep.Sector = c.sectorOf(ctx, domain) })
	if opt.Subdomains {
		run(func() { subs = c.checkSubdomains(ctx, domain) })
	}
	if !opt.SkipThirdParty {
		run(func() { third = c.checkThirdParty(ctx, domain) })
	}
	run(func() {
		var mx []string
		mail, mx = c.checkMail(ctx, domain)
		if opt.Extended && mail.Status != StNA {
			clients = c.checkMailClients(ctx, domain, mx)
		}
	})
	run(func() {
		var ns []string
		dns, ns = c.checkDNS(ctx, domain)
		if opt.Extended {
			nst = c.checkNSTransport(ctx, ns)
		}
	})
	if opt.Extended {
		run(func() { ssh = c.checkSSH(ctx, domain) })
		run(func() { ports = c.checkOtherPorts(ctx, domain) })
	}
	if opt.NTSHost != "" {
		run(func() { nts = c.checkNTS(ctx, opt.NTSHost) })
	}
	if opt.Resolver != "" {
		run(func() { res = c.checkResolver(ctx, opt.Resolver) })
	}
	wg.Wait()
	counted := []Section{web}
	rep.Sections = []Section{web}
	for _, s := range []Section{subs, mail, clients, ssh, ports, nts, res} {
		if s.ID != "" {
			rep.Sections = append(rep.Sections, s)
			counted = append(counted, s)
		}
	}
	for i := range rep.Sections {
		rep.Sections[i].Counted = true
	}
	if third.ID != "" {
		rep.Sections = append(rep.Sections, third)
	}
	rep.Sections = append(rep.Sections, dns)
	if agil.ID != "" {
		rep.Sections = append(rep.Sections, agil)
	}
	if nst.ID != "" {
		rep.Sections = append(rep.Sections, nst)
	}
	clipSections(rep.Sections)
	rep.Overall, rep.Headline = verdict(counted...)
	for _, it := range mail.Items {
		if it.Target == "Downgrade protection" && it.Status != StReady {
			rep.Warnings = append(rep.Warnings, "Email: full downgrade protection could not be confirmed for all mail exchangers.")
		}
	}
	for _, it := range web.Items {
		if it.Facts["Old TLS (1.0/1.1)"] == "Accepted" {
			rep.Warnings = append(rep.Warnings, "Website: "+strings.TrimSuffix(it.Target, ":443")+" still accepts TLS 1.0/1.1.")
		}
		if strings.HasPrefix(it.Facts["RSA key exchange (TLS 1.2)"], "Accepted") {
			rep.Warnings = append(rep.Warnings, "Website: "+strings.TrimSuffix(it.Target, ":443")+" still allows RSA key exchange. Older clients that use it have no forward secrecy, so breaking the certificate key later decrypts every recorded session.")
		}
		if strings.HasPrefix(it.Facts[factKeyReuse], "Found") {
			rep.Warnings = append(rep.Warnings, "Website: "+strings.TrimSuffix(it.Target, ":443")+" reuses its key-exchange key between connections, so recovering that one key decrypts every recorded session that used it.")
		}
	}
	rep.Score = ComputeScore(rep)
	if rep.Score.Incomplete {
		if rep.Overall != StError { // else the headline already says nothing answered
			rep.Headline = "Incomplete assessment. Missing evidence prevents a reliable grade."
		}
		rep.Overall = StError
	}
	planActions(rep)
	rep.Deadlines = buildDeadlines(rep, time.Now())
	rep.Checker = buildInfo()
	rep.Country = countryOf(domain)
	rep.Summary = execSummary(rep)
	rep.Suppliers = suppliers(rep)
	rep.Compliance = compliance(rep)
	return rep
}

func (r *Report) cacheable() bool {
	if r.Score.Incomplete || r.Overall == StError {
		return false
	}
	for _, s := range r.Sections {
		if !s.Counted {
			continue
		}
		if s.Status == StError {
			return false
		}
		for _, it := range s.Items {
			if it.Status == StError || it.Facts["TLS preference"] == "Unverified" {
				return false
			}
		}
	}
	return true
}

// verdict is driven by key exchange on web and mail, because that is the part
// attackers can record today and decrypt later. DNSSEC and certificate
// signatures are reported but can't be fixed by anyone yet, so they don't count.
func verdict(sections ...Section) (string, string) {
	var ready, notReady, tested int
	for _, s := range sections {
		switch s.Status {
		case StReady:
			ready++
			tested++
		case StPartial:
			ready++
			notReady++
			tested++
		case StNotReady:
			notReady++
			tested++
		}
	}
	switch {
	case tested == 0:
		return StError, "We couldn't reach any service on this domain that uses TLS."
	case notReady == 0:
		return StReady, "The sampled services used post-quantum key exchange."
	case ready == 0:
		return StNotReady, "Traffic to this domain uses classical key exchange only. It could be recorded today and decrypted later."
	default:
		return StPartial, "Some services use post-quantum key exchange, others don't yet."
	}
}

func rollup(items []Item) string {
	var ready, notReady, absent, other int
	for _, it := range items {
		if it.Flag {
			continue
		}
		switch it.Status {
		case StReady:
			ready++
		case StPartial:
			ready++
			notReady++
		case StNotReady:
			notReady++
		case StNA, StSkipped:
			absent++
		default:
			other++
		}
	}
	switch {
	case ready == 0 && notReady == 0:
		if absent > 0 && other == 0 {
			return StNA
		}
		return StError
	case notReady == 0:
		return StReady
	case ready == 0:
		return StNotReady
	default:
		return StPartial
	}
}

// ---------------- TLS probing ----------------

// tlsProbe holds the outcome of the two handshakes we run against an endpoint:
// one offering only the hybrid post-quantum group, one offering classical groups.
type tlsProbe struct {
	pq       bool
	pqErr    error
	altPQ    tls.CurveID          // a NIST-curve hybrid accepted when X25519MLKEM768 is not
	classic  *tls.ConnectionState // browser-like handshake
	classErr error
	banner   string // SMTP greeting, for STARTTLS probes
}

// preferred reports whether the server chose post-quantum key exchange when
// offered both post-quantum and classical groups, as browsers do.
func (p tlsProbe) preferred() bool {
	return p.classic != nil && p.classic.CurveID == tls.X25519MLKEM768
}

func (p tlsProbe) supported() bool { return p.pq || p.preferred() }

func (p tlsProbe) cacheable() bool {
	return p.classErr == nil && (p.supported() || p.altPQ != 0 || refusedByServer(p.pqErr))
}

// handshake opens a fresh connection (plain TLS, or SMTP STARTTLS) and
// performs a TLS handshake with the given config.
func (c *Checker) handshake(ctx context.Context, host, port string, starttls bool, cfg *tls.Config) (*tls.ConnectionState, error) {
	st, _, err := c.handshakeB(ctx, host, port, starttls, cfg)
	return st, err
}

func (c *Checker) handshakeB(ctx context.Context, host, port string, starttls bool, cfg *tls.Config) (*tls.ConnectionState, string, error) {
	ctx, cancel := context.WithTimeout(ctx, 12*time.Second)
	defer cancel()
	conn, err := c.dialer.DialContext(ctx, "tcp", net.JoinHostPort(host, port))
	if err != nil {
		return nil, "", err
	}
	defer conn.Close()
	if dl, ok := ctx.Deadline(); ok {
		conn.SetDeadline(dl)
	}
	var banner string
	if starttls {
		if banner, err = smtpStartTLS(conn); err != nil {
			return nil, banner, err
		}
	}
	if port == "3389" {
		if err := rdpNegotiate(conn); err != nil {
			return nil, banner, err
		}
	}
	tc := tls.Client(conn, cfg)
	if err := tc.HandshakeContext(ctx); err != nil {
		return nil, banner, err
	}
	st := tc.ConnectionState()
	return &st, banner, nil
}

// factClassicalGroup names the group a classical-only server picked.
const factClassicalGroup = "Classical group"

var errNoStartTLS = errors.New("server does not offer STARTTLS")

// probe runs probeOnce, retrying once on a network hiccup, and caches the
// outcome per endpoint for a few minutes. Failed probes aren't cached, so
// the next check tries again.
func (c *Checker) probe(ctx context.Context, host, port string, starttls bool) tlsProbe {
	key := fmt.Sprintf("probe|%s|%s|%v", host, port, starttls)
	return c.cache.do(key, endpointTTL, 0, func() (any, bool) {
		p := c.probeOnce(ctx, host, port, starttls)
		if !p.supported() && (transient(p.classErr) || transient(p.pqErr)) && ctx.Err() == nil {
			select {
			case <-time.After(time.Second):
				p = c.probeOnce(ctx, host, port, starttls)
			case <-ctx.Done():
			}
		}
		return p, p.cacheable()
	}).(tlsProbe)
}

func (c *Checker) probeOnce(ctx context.Context, host, port string, starttls bool) tlsProbe {
	var p tlsProbe
	var wg sync.WaitGroup
	wg.Add(2)
	go func() {
		defer wg.Done()
		// Offer ONLY the hybrid X25519 + ML-KEM-768 group. If the server
		// doesn't support it, the handshake fails; if it succeeds, the
		// session key is post-quantum protected.
		_, _, p.pqErr = c.handshakeB(ctx, host, port, starttls, &tls.Config{
			ServerName:         host,
			MinVersion:         tls.VersionTLS13,
			CurvePreferences:   []tls.CurveID{tls.X25519MLKEM768},
			InsecureSkipVerify: true, // we only care about key exchange here
		})
		p.pq = p.pqErr == nil
	}()
	go func() {
		defer wg.Done()
		p.classic, p.banner, p.classErr = c.handshakeB(ctx, host, port, starttls, &tls.Config{
			// The groups browsers offer, with X25519MLKEM768 and X25519 key
			// shares both sent. Which one the server picks shows whether
			// real visitors get post-quantum protection. Listed explicitly
			// so a newer Go's defaults can't change what we test.
			ServerName:         host,
			MinVersion:         tls.VersionTLS10,
			CurvePreferences:   browserGroups,
			CipherSuites:       anySuite,
			InsecureSkipVerify: true, // validity is checked separately below
		})
	}()
	wg.Wait()
	// No X25519MLKEM768: see whether the server accepts one of the
	// NIST-curve hybrids instead, so it isn't reported as classical only.
	if !p.supported() && refusedByServer(p.pqErr) && p.classic != nil && p.classic.Version >= tls.VersionTLS13 {
		if st, _, err := c.handshakeB(ctx, host, port, starttls, &tls.Config{
			ServerName:         host,
			MinVersion:         tls.VersionTLS13,
			CurvePreferences:   nistHybrids,
			InsecureSkipVerify: true,
		}); err == nil {
			p.altPQ = st.CurveID
		}
	}
	return p
}

// browserGroups is what Chrome and Firefox offer; nistHybrids are the
// other hybrid groups some servers (often for compliance) enable instead.
var (
	browserGroups = []tls.CurveID{tls.X25519MLKEM768, tls.X25519, tls.CurveP256, tls.CurveP384}
	nistHybrids   = []tls.CurveID{tls.CurveID(grpSecP256r1MLKEM768), tls.CurveID(grpSecP384r1MLKEM1024)}
)

func tlsVersion(v uint16) string {
	switch v {
	case tls.VersionTLS13:
		return "TLS 1.3"
	case tls.VersionTLS12:
		return "TLS 1.2"
	case tls.VersionTLS11:
		return "TLS 1.1"
	case tls.VersionTLS10:
		return "TLS 1.0"
	}
	return fmt.Sprintf("0x%04x", v)
}

func keyDesc(cert *x509.Certificate) string {
	switch k := cert.PublicKey.(type) {
	case *rsa.PublicKey:
		return fmt.Sprintf("RSA %d", k.N.BitLen())
	case *ecdsa.PublicKey:
		return "ECDSA " + k.Curve.Params().Name
	case ed25519.PublicKey:
		return "Ed25519"
	case *mldsa.PublicKey:
		return k.Parameters().String()
	}
	return cert.PublicKeyAlgorithm.String()
}

// keyKind says whether a certificate's key survives a quantum computer.
func keyKind(cert *x509.Certificate) string {
	if _, ok := cert.PublicKey.(*mldsa.PublicKey); ok {
		return " (post-quantum)"
	}
	return " (classical)"
}

func friendlyErr(err error) string {
	var ne net.Error
	switch {
	case err == nil:
		return ""
	case errors.Is(err, errTargetBusy):
		return "Skipped: this server was already tested many times in the last minute, and we limit how hard we knock."
	case errors.Is(err, errBlocked):
		return "Points to a private or reserved address, so we didn't test it."
	case errors.Is(err, errGuarded):
		return "Not tested: on this network we only test the web and mail ports."
	case errors.Is(err, errNoStartTLS):
		return "The mail server doesn't offer STARTTLS, so mail to it travels unencrypted."
	case errors.As(err, &ne) && ne.Timeout():
		return "Timed out. The service may be down or filtering our checks."
	case strings.Contains(err.Error(), "connection refused"):
		return "Connection refused. Nothing is listening on this port."
	case strings.Contains(err.Error(), "no such host"):
		return "This name doesn't resolve."
	}
	return "Couldn't complete the check: " + err.Error()
}

// tlsItem turns a probe into a report line.
func tlsItem(target, host string, p tlsProbe) Item {
	it := Item{Target: target, Facts: map[string]string{}}
	if !p.supported() && p.classErr == nil && p.pqErr != nil && !refusedByServer(p.pqErr) {
		it.Status = StError
		it.Summary = "The hybrid handshake was inconclusive. No conclusion about ML-KEM support."
		return it
	}
	if p.classErr != nil && !p.supported() {
		it.Status = StError
		it.Summary = friendlyErr(p.classErr)
		if errors.Is(p.classErr, errNoStartTLS) {
			it.Status = StNotReady
		} else if errors.Is(p.classErr, errGuarded) {
			it.Status = StSkipped
		}
		return it
	}
	if p.classic != nil {
		st := p.classic
		if st.CurveID == tls.X25519 || st.CurveID == tls.CurveP256 {
			it.Facts[nistDeprecatedECC] = "Standalone TLS group: " + groupName(st.CurveID)
		}
		it.Facts["TLS version"] = tlsVersion(st.Version)
		it.Facts["Cipher"] = tls.CipherSuiteName(st.CipherSuite)
		if len(st.PeerCertificates) > 0 {
			leaf := st.PeerCertificates[0]
			it.Facts["Certificate key"] = keyDesc(leaf) + keyKind(leaf)
			it.Facts["Certificate signed with"] = leaf.SignatureAlgorithm.String()
			it.Facts["Certificate expires"] = leaf.NotAfter.UTC().Format("2006-01-02")
			inter := x509.NewCertPool()
			for _, ic := range st.PeerCertificates[1:] {
				inter.AddCert(ic)
			}
			chains, err := leaf.Verify(x509.VerifyOptions{DNSName: host, Intermediates: inter})
			browser := strings.HasSuffix(target, ":443")
			if err != nil || len(chains) == 0 {
				it.Facts["Certificate valid"] = "Unverified"
				if err != nil {
					it.Facts["Certificate valid"] = "No — " + err.Error()
				}
				chainFacts(&it, st.PeerCertificates, time.Now(), false)
				if browser {
					it.Facts[factP256CA] = "Unverified: server-supplied certificates only"
				}
			} else {
				it.Facts["Certificate valid"] = "Yes"
				chainFacts(&it, chains[0], time.Now(), false)
				if browser {
					browserChainFacts(&it, chains, time.Now())
				}
			}
		}
	}
	if p.supported() && (p.classic == nil || p.preferred()) {
		it.Status = StReady
		it.Facts["Key exchange"] = "X25519MLKEM768 (hybrid post-quantum)"
		it.Summary = "Uses hybrid post-quantum key exchange (X25519 + ML-KEM-768), and prefers it when a browser offers both."
		if p.classic == nil {
			it.Status = StPartial
			it.Facts["TLS preference"] = "Unverified"
			it.Summary = "Hybrid key exchange succeeded. Preference could not be verified."
		}
	} else if p.pq {
		it.Status = StPartial
		it.Facts["Key exchange"] = "Supports X25519MLKEM768, but chose " + groupName(p.classic.CurveID) + " when offered both"
		it.Summary = "Supports post-quantum key exchange, but picks a classical group when a browser offers both, so most visitors don't get it."
	} else if p.altPQ != 0 {
		it.Status = StPartial
		name := groupName(p.altPQ)
		it.Facts["Key exchange"] = name + " (hybrid post-quantum), but not X25519MLKEM768"
		it.Summary = "Supports post-quantum key exchange with " + name + ", but not X25519MLKEM768, which is what a browser offers, so most visitors don't get it."
	} else {
		it.Status = StNotReady
		it.Facts["Key exchange"] = "Classical only"
		if p.classic != nil && p.classic.CurveID != 0 {
			it.Facts[factClassicalGroup] = groupName(p.classic.CurveID)
		}
		if p.classic != nil && p.classic.Version < tls.VersionTLS13 {
			it.Summary = "Classical key exchange only. Post-quantum needs TLS 1.3, and this server negotiated " + tlsVersion(p.classic.Version) + "."
		} else {
			it.Summary = "Classical key exchange only. It does not accept X25519MLKEM768."
		}
	}
	return it
}

// copyItem returns a copy that can be changed without touching the cached one.
func copyItem(it Item) Item {
	f := make(map[string]string, len(it.Facts))
	for k, v := range it.Facts {
		f[k] = v
	}
	it.Facts = f
	it.Fix = append([]string(nil), it.Fix...)
	return it
}

// ---------------- Web ----------------

func (c *Checker) checkWeb(ctx context.Context, domain string) Section {
	s := Section{
		ID:    "web",
		Title: "Website (HTTPS)",
		Why:   "Browsers like Chrome, Edge and Firefox already offer post-quantum key exchange. If your web server accepts it, visits are protected against traffic being recorded now and decrypted later.",
	}
	hosts := []string{domain, "www." + domain}
	items := make([]Item, len(hosts))
	var wg sync.WaitGroup
	for i, h := range hosts {
		wg.Add(1)
		go func(i int, h string) {
			defer wg.Done()
			if _, err := c.resolver.LookupHost(ctx, h); err != nil {
				if notFound(err) {
					items[i] = Item{Target: h, Status: StNA, Summary: "No address records for this name."}
				} else {
					items[i] = Item{Target: h, Status: StError, Summary: "DNS lookup failed: " + err.Error()}
				}
				return
			}
			v := c.cache.do("web|"+h, endpointTTL, 0, func() (any, bool) {
				p := c.probe(ctx, h, "443", false)
				it := tlsItem(h+":443", h, p)
				if it.Status != StError {
					c.webExtras(ctx, &it, h, p)
				}
				return it, p.cacheable() && it.Status != StError && webUnknown(it) == 0
			}).(Item)
			items[i] = copyItem(v)
		}(i, h)
	}
	wg.Wait()
	// Drop a missing www when the apex exists; it's not a finding.
	var keep []Item
	for _, it := range items {
		if it.Status == StNA && len(items) > 1 && strings.HasPrefix(it.Target, "www.") {
			continue
		}
		keep = append(keep, it)
	}
	s.Items = keep
	s.Status = rollup(keep)
	return s
}

// ---------------- Email ----------------

func (c *Checker) checkMail(ctx context.Context, domain string) (Section, []string) {
	s := Section{
		ID:    "mail",
		Title: "Email (inbound SMTP)",
		Why:   "Mail between servers is encrypted with STARTTLS. We sample up to three mail servers from your MX records for post-quantum key exchange.",
	}
	mxs, err := c.resolver.LookupMX(ctx, domain)
	if err != nil && !notFound(err) {
		s.Status = StError
		s.Items = []Item{{Target: domain, Status: StError, Summary: "MX lookup failed: " + err.Error()}}
		return s, nil
	}
	if len(mxs) == 0 || (len(mxs) == 1 && mxs[0].Host == ".") {
		s.Status = StNA
		s.Items = []Item{{Target: domain, Status: StNA, Summary: "No MX records, so this domain doesn't receive email."}}
		return s, nil
	}
	sort.Slice(mxs, func(i, j int) bool { return mxs[i].Pref < mxs[j].Pref })
	var allMX []string
	seenMX := map[string]bool{}
	for _, mx := range mxs {
		host := strings.TrimSuffix(strings.ToLower(mx.Host), ".")
		if !seenMX[host] {
			seenMX[host] = true
			allMX = append(allMX, host)
		}
	}
	if len(mxs) > 3 {
		mxs = mxs[:3]
	}
	items := make([]Item, len(mxs))
	var wg sync.WaitGroup
	for i, mx := range mxs {
		wg.Add(1)
		go func(i int, host string) {
			defer wg.Done()
			host = strings.TrimSuffix(host, ".")
			p := c.probe(ctx, host, "25", true)
			it := tlsItem(host+":25", host, p)
			it.Summary = strings.Replace(it.Summary, "a browser offers", "a sending server offers", 1)
			it.Summary = strings.Replace(it.Summary, "so most visitors don't get it", "so most incoming mail doesn't get it", 1)
			if it.Status != StError && p.classErr == nil {
				mailFix(&it, host, p.banner, p.supported(), p.preferred())
			}
			if bp := bannerProduct(p.banner); bp != "" && mailProvider(host) == "" {
				it.Facts["Server"] = bp
			}
			it.Facts["Provider"] = mailProvider(host)
			if it.Facts["Provider"] == "" {
				delete(it.Facts, "Provider")
			}
			items[i] = it
		}(i, mx.Host)
	}
	wg.Wait()
	s.Status = rollup(items)
	var hosts []string
	for _, mx := range mxs {
		hosts = append(hosts, strings.TrimSuffix(mx.Host, "."))
	}
	// Downgrade protection is reported alongside, but the section status is
	// about key exchange; a missing policy is raised as a warning instead.
	s.Items = append(items, c.mailPolicy(ctx, domain, allMX))
	return s, hosts
}

// errNoDomain is the answer for a name that isn't registered, usually a typo.
// It is an error rather than a report: there is nothing to grade.
var errNoDomain = errors.New("This domain doesn't exist. Check the spelling and try again.")

// missing reports whether domain does not exist at all. Having no address is
// not enough, since a domain may only receive email: a public resolver must
// say NXDOMAIN too. When that can't be settled, the check goes ahead.
func (c *Checker) missing(ctx context.Context, domain string) bool {
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	if _, err := c.resolver.LookupHost(ctx, domain); !notFound(err) {
		return false
	}
	r, err := queryRRs(ctx, domain, 1) // A
	return err == nil && r.rcode == rcodeNXDomain
}

func notFound(err error) bool {
	var de *net.DNSError
	return errors.As(err, &de) && de.IsNotFound
}

func mailProvider(host string) string {
	h := strings.ToLower(host)
	switch {
	case strings.HasSuffix(h, "google.com"), strings.HasSuffix(h, "googlemail.com"):
		return "Google Workspace"
	case strings.HasSuffix(h, "outlook.com"), strings.HasSuffix(h, "office365.us"):
		return "Microsoft 365"
	case strings.HasSuffix(h, "pphosted.com"), strings.HasSuffix(h, "ppe-hosted.com"):
		return "Proofpoint"
	case strings.HasSuffix(h, "mimecast.com"):
		return "Mimecast"
	case strings.HasSuffix(h, "zoho.com"), strings.HasSuffix(h, "zoho.eu"):
		return "Zoho"
	}
	return ""
}

// ---------------- DNS ----------------

var dnssecAlgs = map[uint8]string{
	5: "RSA/SHA-1", 7: "RSA/SHA-1 (NSEC3)", 8: "RSA/SHA-256", 10: "RSA/SHA-512",
	13: "ECDSA P-256", 14: "ECDSA P-384", 15: "Ed25519", 16: "Ed448",
}

// zoneApex walks up from name to the first name with NS records and returns
// it with those records. It stops above the registered domain's parent, so it
// never reports a TLD; if nothing answers it returns name unchanged.
func (c *Checker) zoneApex(ctx context.Context, name string) (string, []*net.NS) {
	labels := strings.Split(strings.TrimSuffix(name, "."), ".")
	for i := 0; i < len(labels)-1; i++ {
		z := strings.Join(labels[i:], ".")
		if ns, err := c.resolver.LookupNS(ctx, z); err == nil && len(ns) > 0 {
			return z, ns
		}
	}
	return name, nil
}

func (c *Checker) checkDNS(ctx context.Context, domain string) (Section, []string) {
	s := Section{
		ID:    "dns",
		Title: "DNS (DNSSEC)",
		Why:   "DNSSEC uses signatures, and there is no post-quantum DNSSEC algorithm in production yet. Nobody can pass this today. It matters less right now, because a recorded signature can't be broken after the fact. What counts is being signed and ready to switch when a standard lands.",
	}
	// DNSSEC keys live at the zone apex, so for a name like api.example.com
	// look at the closest enclosing zone (the first name up the tree that has
	// its own NS records), not at the host name itself.
	zone, ns := c.zoneApex(ctx, domain)
	var nsNames []string
	for _, n := range ns {
		nsNames = append(nsNames, strings.TrimSuffix(n.Host, "."))
	}
	it := Item{Target: domain, Facts: map[string]string{}}
	if zone != domain {
		it.Facts["Zone"] = zone
	}
	if len(nsNames) > 0 {
		if len(nsNames) > 4 {
			nsNames = nsNames[:4]
		}
		it.Facts["Name servers"] = strings.Join(nsNames, ", ")
	}
	res, err := queryDNSKEY(ctx, zone)
	if err == nil && len(res.algs) > 0 {
		c.dnssecHealth(ctx, zone, &it)
	}
	switch {
	case err != nil:
		it.Status = StError
		it.Summary = "Couldn't query DNSSEC records: " + err.Error()
	case len(res.algs) == 0:
		it.Status = StNotReady
		it.Summary = "The zone isn't signed with DNSSEC. Signing it now makes the later move to post-quantum signatures a key rollover instead of a new project."
		it.Facts["DNSSEC"] = "Not signed"
	default:
		var names []string
		for _, a := range res.algs {
			n, ok := dnssecAlgs[a]
			if !ok {
				n = fmt.Sprintf("algorithm %d", a)
			}
			names = append(names, n)
			if a == 13 || a == 15 {
				it.Facts[nistDeprecatedECC] = "DNSSEC algorithm: " + n
			}
			if a == 3 || a == 6 {
				it.Facts[nistImmediate] = "DNSSEC algorithm: " + n
			}
		}
		it.Status = StWaiting
		it.Facts["DNSSEC"] = "Signed"
		it.Facts["Algorithm"] = strings.Join(names, ", ") + " (classical)"
		if res.validated {
			it.Facts["Chain of trust"] = "Validates (AD flag set by resolver)"
		} else {
			it.Facts["Chain of trust"] = "Not validated by resolver — check the DS record at your registrar"
		}
		it.Summary = "Signed with DNSSEC using a classical algorithm. That's the best anyone can do today."
	}
	s.Items = []Item{it}
	s.Status = it.Status
	return s, nsNames
}
