// Copyright 2026 Mehmet Akcin
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"math/bits"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"time"
)

// ---------------- outbound limits: protect the servers being tested ----------------

// errTargetBusy is returned instead of connecting when a destination has
// already had its share of connections from this checker.
var errTargetBusy = errors.New("this server was already tested many times in the last minute; skipped to avoid loading it")

// bucket is a token bucket: capacity tokens, refilled at rate per second.
type bucket struct {
	tokens float64
	last   time.Time
}

// destLimiter caps connections per destination IP across every check this
// process runs. Whatever names an attacker points at one server, and however
// many checks they start, that server sees at most perMinute connections a
// minute from us.
type destLimiter struct {
	mu        sync.Mutex
	m         map[string]*bucket
	perMinute float64
}

func newDestLimiter(perMinute int) *destLimiter {
	return &destLimiter{m: map[string]*bucket{}, perMinute: float64(perMinute)}
}

func (d *destLimiter) allow(ip string) bool {
	if d == nil || d.perMinute <= 0 {
		return true
	}
	now := time.Now()
	d.mu.Lock()
	defer d.mu.Unlock()
	b, ok := d.m[ip]
	if !ok {
		b = &bucket{tokens: d.perMinute, last: now}
		d.m[ip] = b
	}
	b.tokens = min(d.perMinute, b.tokens+now.Sub(b.last).Seconds()*d.perMinute/60)
	b.last = now
	if len(d.m) > 20000 {
		for k, v := range d.m {
			if now.Sub(v.last) > 2*time.Minute {
				delete(d.m, k)
			}
		}
	}
	if b.tokens < 1 {
		return false
	}
	b.tokens--
	return true
}

// ---------------- inbound limits: protect the checker ----------------

// windowLimiter allows max events per key in a sliding window.
type windowLimiter struct {
	mu   sync.Mutex
	hits map[string][]time.Time
	max  int
	win  time.Duration
}

func newWindowLimiter(max int, win time.Duration) *windowLimiter {
	return &windowLimiter{hits: map[string][]time.Time{}, max: max, win: win}
}

func (l *windowLimiter) allow(key string) bool {
	if l.max <= 0 {
		return true
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	now := time.Now()
	keep := l.hits[key][:0]
	for _, t := range l.hits[key] {
		if now.Sub(t) < l.win {
			keep = append(keep, t)
		}
	}
	if len(keep) >= l.max {
		l.hits[key] = keep
		return false
	}
	l.hits[key] = append(keep, now)
	if len(l.hits) > 20000 {
		for k, v := range l.hits {
			if len(v) == 0 || now.Sub(v[len(v)-1]) > l.win {
				delete(l.hits, k)
			}
		}
	}
	return true
}

// baseDomain approximates the registered domain (example.com from
// a.b.example.com, example.co.uk from x.example.co.uk), so a per-target
// budget can't be dodged with made-up subdomains.
func baseDomain(d string) string {
	labels := strings.Split(d, ".")
	n := 2
	if len(labels) >= 3 {
		sld := labels[len(labels)-2]
		if len(labels[len(labels)-1]) == 2 && (len(sld) <= 3 || sld == "gov" || sld == "net" || sld == "org") {
			n = 3 // two-letter country code with a short second level: co.uk, com.br, gov.uk
		}
	}
	if len(labels) <= n {
		return d
	}
	return strings.Join(labels[len(labels)-n:], ".")
}

// ---------------- proof-of-work challenge (built-in CAPTCHA) ----------------

// powIssuer hands out signed challenges. A browser must find a nonce so that
// sha256(challenge ":" nonce) starts with `bits` zero bits before a fresh
// check runs. That costs a person well under a second once, and makes
// scripted bulk scanning expensive. Nothing is stored until a proof is used,
// and each challenge works once.
type powIssuer struct {
	key  []byte
	bits int
	ttl  time.Duration
	mu   sync.Mutex
	used map[string]time.Time
}

func newPowIssuer(bits int) *powIssuer {
	k := make([]byte, 32)
	rand.Read(k)
	return &powIssuer{key: k, bits: bits, ttl: 5 * time.Minute, used: map[string]time.Time{}}
}

func (p *powIssuer) sign(s string) string {
	m := hmac.New(sha256.New, p.key)
	m.Write([]byte(s))
	return base64.RawURLEncoding.EncodeToString(m.Sum(nil)[:16])
}

func (p *powIssuer) issue() string {
	r := make([]byte, 12)
	rand.Read(r)
	body := strconv.FormatInt(time.Now().Unix(), 10) + "." + strconv.Itoa(p.bits) + "." + hex.EncodeToString(r)
	return body + "." + p.sign(body)
}

func leadingZeroBits(b []byte) int {
	n := 0
	for _, x := range b {
		if x == 0 {
			n += 8
			continue
		}
		return n + bits.LeadingZeros8(x)
	}
	return n
}

// verify checks a solved challenge and marks it used.
func (p *powIssuer) verify(challenge, nonce string) error {
	parts := strings.Split(challenge, ".")
	if len(parts) != 4 || len(nonce) == 0 || len(nonce) > 32 {
		return errors.New("malformed proof")
	}
	body := strings.Join(parts[:3], ".")
	if !hmac.Equal([]byte(p.sign(body)), []byte(parts[3])) {
		return errors.New("challenge not issued by this server")
	}
	ts, err := strconv.ParseInt(parts[0], 10, 64)
	if err != nil || time.Since(time.Unix(ts, 0)) > p.ttl {
		return errors.New("challenge expired")
	}
	need, _ := strconv.Atoi(parts[1])
	sum := sha256.Sum256([]byte(challenge + ":" + nonce))
	if need < p.bits || leadingZeroBits(sum[:]) < need {
		return errors.New("proof of work is not valid")
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	now := time.Now()
	if _, dup := p.used[challenge]; dup {
		return errors.New("challenge already used")
	}
	p.used[challenge] = now
	if len(p.used) > 2000 {
		for k, t := range p.used {
			if now.Sub(t) > p.ttl {
				delete(p.used, k)
			}
		}
	}
	return nil
}

// ---------------- optional Cloudflare Turnstile ----------------

type turnstile struct {
	siteKey, secret string
	client          *http.Client
}

func (t *turnstile) verify(ctx context.Context, token, ip string) error {
	if token == "" {
		return errors.New("missing CAPTCHA token")
	}
	form := url.Values{"secret": {t.secret}, "response": {token}}
	if ip != "" {
		form.Set("remoteip", ip)
	}
	req, _ := http.NewRequestWithContext(ctx, "POST", "https://challenges.cloudflare.com/turnstile/v0/siteverify", strings.NewReader(form.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	resp, err := t.client.Do(req)
	if err != nil {
		return errors.New("couldn't reach the CAPTCHA service")
	}
	defer resp.Body.Close()
	var out struct {
		Success bool `json:"success"`
	}
	if json.NewDecoder(resp.Body).Decode(&out) != nil || !out.Success {
		return errors.New("CAPTCHA check failed")
	}
	return nil
}

// ---------------- wiring into the checker's dialer ----------------

// LimitTargets caps connections per destination IP per minute for every
// probe this checker makes (0 = no limit, the default for the CLI).
func (c *Checker) LimitTargets(perMinute int) { c.dest = newDestLimiter(perMinute) }
