// Copyright 2026 Mehmet Akcin
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"crypto/tls"
	"net"
	"net/http"
	"os"
	"strings"
	"sync"
	"time"
)

// serverTLSConfig is what the site itself uses when it serves HTTPS.
// Hybrid post-quantum key exchange is listed first, so every browser that
// supports it (current Chrome, Edge, Firefox, Safari) gets it. The NIST-curve
// hybrids serve clients limited to those (SecP384r1MLKEM1024 for CNSA 2.0).
// Classical groups stay as a fallback for older clients.
func serverTLSConfig(certs *certReloader) *tls.Config {
	return &tls.Config{
		MinVersion: tls.VersionTLS12,
		CurvePreferences: []tls.CurveID{tls.X25519MLKEM768, tls.SecP384r1MLKEM1024, tls.SecP256r1MLKEM768,
			tls.X25519, tls.CurveP256, tls.CurveP384},
		GetCertificate: certs.get,
		NextProtos:     []string{"h2", "http/1.1"},
	}
}

// certReloader re-reads the certificate files when they change on disk,
// so a Let's Encrypt renewal (certbot, lego, acme.sh) needs no restart.
type certReloader struct {
	certFile, keyFile string
	mu                sync.Mutex
	cert              *tls.Certificate
	mod               time.Time
	checked           time.Time
}

func newCertReloader(certFile, keyFile string) (*certReloader, error) {
	r := &certReloader{certFile: certFile, keyFile: keyFile}
	if _, err := r.load(); err != nil {
		return nil, err
	}
	return r, nil
}

func (r *certReloader) load() (*tls.Certificate, error) {
	st, err := os.Stat(r.certFile)
	if err != nil {
		return nil, err
	}
	if r.cert != nil && !st.ModTime().After(r.mod) {
		return r.cert, nil
	}
	c, err := tls.LoadX509KeyPair(r.certFile, r.keyFile)
	if err != nil {
		return nil, err
	}
	r.cert, r.mod = &c, st.ModTime()
	return r.cert, nil
}

func (r *certReloader) get(*tls.ClientHelloInfo) (*tls.Certificate, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if time.Since(r.checked) > time.Minute {
		r.checked = time.Now()
		if c, err := r.load(); err == nil {
			return c, nil
		}
	}
	return r.cert, nil
}

// redirectToHTTPS answers plain-HTTP requests with a permanent redirect to
// the standard HTTPS port.
func redirectToHTTPS(w http.ResponseWriter, r *http.Request) {
	host := r.Host
	if h, _, err := net.SplitHostPort(host); err == nil {
		if host = h; strings.Contains(h, ":") { // IPv6 needs its brackets back
			host = "[" + h + "]"
		}
	}
	http.Redirect(w, r, "https://"+host+r.URL.RequestURI(), http.StatusMovedPermanently)
}
