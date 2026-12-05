// Copyright (c) 2026 Mehmet Akcin. All rights reserved.
// Use of this source code is governed by a BSD-style license
// that can be found in the LICENSE file.

package main

import (
	"context"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/rsa"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"net"
	"net/smtp"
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
)

type Item struct {
	Target  string            `json:"target"`
	Status  string            `json:"status"`
	Summary string            `json:"summary"`
	Facts   map[string]string `json:"facts,omitempty"`
}

type Section struct {
	ID     string `json:"id"`
	Title  string `json:"title"`
	Status string `json:"status"`
	Why    string `json:"why"`
	Items  []Item `json:"items"`
}

type Report struct {
	Domain    string    `json:"domain"`
	CheckedAt time.Time `json:"checked_at"`
	Overall   string    `json:"overall"`
	Headline  string    `json:"headline"`
	Sections  []Section `json:"sections"`
}

type Checker struct {
	dialer   *net.Dialer
	resolver *net.Resolver
}

var errBlocked = errors.New("address is private or reserved; not tested")

func NewChecker(blockPrivate bool) *Checker {
	d := &net.Dialer{Timeout: 8 * time.Second}
	if blockPrivate {
		// Every outbound connection passes through here, so a domain that
		// points at internal addresses can't be used to probe our own network.
		d.Control = func(network, address string, _ syscall.RawConn) error {
			host, _, err := net.SplitHostPort(address)
			if err != nil {
				return err
			}
			ip := net.ParseIP(host)
			if ip == nil || !publicIP(ip) {
				return errBlocked
			}
			return nil
		}
	}
	return &Checker{dialer: d, resolver: net.DefaultResolver}
}

func publicIP(ip net.IP) bool {
	if ip.IsLoopback() || ip.IsPrivate() || ip.IsUnspecified() || ip.IsLinkLocalUnicast() ||
		ip.IsLinkLocalMulticast() || ip.IsMulticast() || ip.IsInterfaceLocalMulticast() {
		return false
	}
	// Carrier-grade NAT 100.64.0.0/10 and benchmarking 198.18.0.0/15.
	for _, c := range []string{"100.64.0.0/10", "198.18.0.0/15", "192.0.0.0/24", "240.0.0.0/4"} {
		_, n, _ := net.ParseCIDR(c)
		if n.Contains(ip) {
			return false
		}
	}
	return true
}

// Check runs every probe for the domain in parallel and assembles the report.
func (c *Checker) Check(ctx context.Context, domain string) *Report {
	rep := &Report{Domain: domain, CheckedAt: time.Now().UTC()}
	var web, mail, dns Section
	var wg sync.WaitGroup
	wg.Add(3)
	go func() { defer wg.Done(); web = c.checkWeb(ctx, domain) }()
	go func() { defer wg.Done(); mail = c.checkMail(ctx, domain) }()
	go func() { defer wg.Done(); dns = c.checkDNS(ctx, domain) }()
	wg.Wait()
	rep.Sections = []Section{web, mail, dns}
	rep.Overall, rep.Headline = verdict(web, mail)
	return rep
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
		return StError, "We couldn't reach any web or mail service on this domain."
	case notReady == 0:
		return StReady, "Traffic to this domain is protected with post-quantum key exchange."
	case ready == 0:
		return StNotReady, "Traffic to this domain uses classical key exchange only. It could be recorded today and decrypted later."
	default:
		return StPartial, "Some services use post-quantum key exchange, others don't yet."
	}
}

func rollup(items []Item) string {
	var ready, notReady, other int
	for _, it := range items {
		switch it.Status {
		case StReady:
			ready++
		case StNotReady:
			notReady++
		default:
			other++
		}
	}
	switch {
	case ready == 0 && notReady == 0:
		if len(items) > 0 && items[0].Status == StNA {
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
	classic  *tls.ConnectionState
	classErr error
}

// handshake opens a fresh connection (plain TLS, or SMTP STARTTLS) and
// performs a TLS handshake with the given config.
func (c *Checker) handshake(ctx context.Context, host, port string, starttls bool, cfg *tls.Config) (*tls.ConnectionState, error) {
	ctx, cancel := context.WithTimeout(ctx, 12*time.Second)
	defer cancel()
	conn, err := c.dialer.DialContext(ctx, "tcp", net.JoinHostPort(host, port))
	if err != nil {
		return nil, err
	}
	defer conn.Close()
	if dl, ok := ctx.Deadline(); ok {
		conn.SetDeadline(dl)
	}
	if !starttls {
		tc := tls.Client(conn, cfg)
		if err := tc.HandshakeContext(ctx); err != nil {
			return nil, err
		}
		st := tc.ConnectionState()
		return &st, nil
	}
	sc, err := smtp.NewClient(conn, host)
	if err != nil {
		return nil, fmt.Errorf("smtp greeting: %w", err)
	}
	if err := sc.Hello("pqready.check"); err != nil {
		return nil, fmt.Errorf("smtp EHLO: %w", err)
	}
	if ok, _ := sc.Extension("STARTTLS"); !ok {
		return nil, errNoStartTLS
	}
	if err := sc.StartTLS(cfg); err != nil {
		return nil, err
	}
	st, _ := sc.TLSConnectionState()
	sc.Quit()
	return &st, nil
}

var errNoStartTLS = errors.New("server does not offer STARTTLS")

func (c *Checker) probe(ctx context.Context, host, port string, starttls bool) tlsProbe {
	var p tlsProbe
	var wg sync.WaitGroup
	wg.Add(2)
	go func() {
		defer wg.Done()
		// Offer ONLY the hybrid X25519 + ML-KEM-768 group. If the server
		// doesn't support it, the handshake fails; if it succeeds, the
		// session key is post-quantum protected.
		_, p.pqErr = c.handshake(ctx, host, port, starttls, &tls.Config{
			ServerName:         host,
			MinVersion:         tls.VersionTLS13,
			CurvePreferences:   []tls.CurveID{tls.X25519MLKEM768},
			InsecureSkipVerify: true, // we only care about key exchange here
		})
		p.pq = p.pqErr == nil
	}()
	go func() {
		defer wg.Done()
		p.classic, p.classErr = c.handshake(ctx, host, port, starttls, &tls.Config{
			ServerName:         host,
			MinVersion:         tls.VersionTLS10,
			CurvePreferences:   []tls.CurveID{tls.X25519, tls.CurveP256, tls.CurveP384},
			InsecureSkipVerify: true, // validity is checked separately below
		})
	}()
	wg.Wait()
	return p
}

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
	}
	return cert.PublicKeyAlgorithm.String()
}

func friendlyErr(err error) string {
	var ne net.Error
	switch {
	case err == nil:
		return ""
	case errors.Is(err, errBlocked):
		return "Points to a private or reserved address, so we didn't test it."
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
	if p.classErr != nil && !p.pq {
		it.Status = StError
		it.Summary = friendlyErr(p.classErr)
		if errors.Is(p.classErr, errNoStartTLS) {
			it.Status = StNotReady
		}
		return it
	}
	if p.classic != nil {
		st := p.classic
		it.Facts["TLS version"] = tlsVersion(st.Version)
		it.Facts["Cipher"] = tls.CipherSuiteName(st.CipherSuite)
		if len(st.PeerCertificates) > 0 {
			leaf := st.PeerCertificates[0]
			it.Facts["Certificate key"] = keyDesc(leaf) + " (classical)"
			it.Facts["Certificate signed with"] = leaf.SignatureAlgorithm.String()
			it.Facts["Certificate expires"] = leaf.NotAfter.UTC().Format("2006-01-02")
			inter := x509.NewCertPool()
			for _, ic := range st.PeerCertificates[1:] {
				inter.AddCert(ic)
			}
			if _, err := leaf.Verify(x509.VerifyOptions{DNSName: host, Intermediates: inter}); err != nil {
				it.Facts["Certificate valid"] = "No — " + err.Error()
			} else {
				it.Facts["Certificate valid"] = "Yes"
			}
		}
	}
	if p.pq {
		it.Status = StReady
		it.Facts["Key exchange"] = "X25519MLKEM768 (hybrid post-quantum)"
		it.Summary = "Accepts hybrid post-quantum key exchange (X25519 + ML-KEM-768)."
	} else {
		it.Status = StNotReady
		it.Facts["Key exchange"] = "Classical only"
		if p.classic != nil && p.classic.Version < tls.VersionTLS13 {
			it.Summary = "Classical key exchange only. Post-quantum needs TLS 1.3, and this server negotiated " + tlsVersion(p.classic.Version) + "."
		} else {
			it.Summary = "Classical key exchange only. It does not accept X25519MLKEM768."
		}
	}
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
			items[i] = tlsItem(h+":443", h, c.probe(ctx, h, "443", false))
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

func (c *Checker) checkMail(ctx context.Context, domain string) Section {
	s := Section{
		ID:    "mail",
		Title: "Email (inbound SMTP)",
		Why:   "Mail between servers is encrypted with STARTTLS. We connect to each mail server listed in your MX records and check whether it accepts post-quantum key exchange.",
	}
	mxs, err := c.resolver.LookupMX(ctx, domain)
	if err != nil && !notFound(err) {
		s.Status = StError
		s.Items = []Item{{Target: domain, Status: StError, Summary: "MX lookup failed: " + err.Error()}}
		return s
	}
	if len(mxs) == 0 || (len(mxs) == 1 && mxs[0].Host == ".") {
		s.Status = StNA
		s.Items = []Item{{Target: domain, Status: StNA, Summary: "No MX records, so this domain doesn't receive email."}}
		return s
	}
	sort.Slice(mxs, func(i, j int) bool { return mxs[i].Pref < mxs[j].Pref })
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
			it := tlsItem(host+":25", host, c.probe(ctx, host, "25", true))
			it.Facts["Provider"] = mailProvider(host)
			if it.Facts["Provider"] == "" {
				delete(it.Facts, "Provider")
			}
			items[i] = it
		}(i, mx.Host)
	}
	wg.Wait()
	s.Items = items
	s.Status = rollup(items)
	return s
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

func (c *Checker) checkDNS(ctx context.Context, domain string) Section {
	s := Section{
		ID:    "dns",
		Title: "DNS (DNSSEC)",
		Why:   "DNSSEC uses signatures, and there is no post-quantum DNSSEC algorithm in production yet. Nobody can pass this today. It matters less right now, because a recorded signature can't be broken after the fact. What counts is being signed and ready to switch when a standard lands.",
	}
	ns, _ := c.resolver.LookupNS(ctx, domain)
	var nsNames []string
	for _, n := range ns {
		nsNames = append(nsNames, strings.TrimSuffix(n.Host, "."))
	}
	it := Item{Target: domain, Facts: map[string]string{}}
	if len(nsNames) > 0 {
		if len(nsNames) > 4 {
			nsNames = nsNames[:4]
		}
		it.Facts["Name servers"] = strings.Join(nsNames, ", ")
	}
	res, err := queryDNSKEY(ctx, domain)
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
	return s
}
