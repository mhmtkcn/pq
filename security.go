// Copyright 2026 Mehmet Akcin
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"math/bits"
	"net/netip"
	"strconv"
	"strings"
	"sync"
	"time"

	"golang.org/x/net/publicsuffix"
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

// destLimiter shares a bucket across connections to one IPv4 address or IPv6 /64.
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
	ip = visitorKey(ip)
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

// Reserve every distinct key atomically. A rejected check spends no other target's budget.
func (l *windowLimiter) allow(keys ...string) bool {
	if l.max <= 0 {
		return true
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	now := time.Now()
	unique := make(map[string]bool, len(keys))
	for _, key := range keys {
		if unique[key] {
			continue
		}
		unique[key] = true
		hits := l.hits[key]
		for len(hits) > 0 && now.Sub(hits[0]) >= l.win {
			hits = hits[1:]
		}
		if len(hits) >= l.max {
			return false
		}
		if len(hits) == 0 {
			delete(l.hits, key)
		} else {
			l.hits[key] = hits
		}
	}
	for key := range unique {
		l.hits[key] = append(l.hits[key], now)
	}
	if len(l.hits) > 20000 {
		for k, v := range l.hits {
			if len(v) == 0 || now.Sub(v[len(v)-1]) > l.win {
				delete(l.hits, k)
			}
		}
	}
	return true
}

// count says how many events key has had in the window, without adding one.
func (l *windowLimiter) count(key string) int {
	l.mu.Lock()
	defer l.mu.Unlock()
	now, n := time.Now(), 0
	for _, t := range l.hits[key] {
		if now.Sub(t) < l.win {
			n++
		}
	}
	return n
}

// visitorKey is what the per-visitor limits count by. An IPv6 customer is
// handed a whole /64 (or more) and can pick any address in it, so those are
// counted by network; IPv4 is counted by address.
func visitorKey(ip string) string {
	a, err := netip.ParseAddr(ip)
	if err != nil {
		return ip
	}
	a = a.Unmap().WithZone("")
	if a.Is4() {
		return a.String()
	}
	p, _ := a.Prefix(64)
	return p.String()
}

// running caps how many checks one visitor may have in progress at once, so
// a handful of browser windows can't hold every slot of the checker.
type running struct {
	mu  sync.Mutex
	n   map[string]int
	max int
}

func newRunning(max int) *running { return &running{n: map[string]int{}, max: max} }

func (r *running) start(key string) bool {
	if r.max <= 0 {
		return true
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.n[key] >= r.max {
		return false
	}
	r.n[key]++
	return true
}

func (r *running) done(key string) {
	if r.max <= 0 {
		return
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.n[key]--; r.n[key] <= 0 {
		delete(r.n, key)
	}
}

// Use both public and private suffix rules so shared hosting tenants have separate budgets.
func baseDomain(d string) string {
	d = strings.ToLower(strings.TrimSuffix(d, "."))
	if name, err := publicsuffix.EffectiveTLDPlusOne(d); err == nil {
		return name
	}
	return d
}

func (l *windowLimiter) allowTargets(domain string, opt Options) bool {
	keys := []string{baseDomain(domain)}
	for _, h := range []string{opt.NTSHost, opt.Resolver} {
		if h != "" {
			keys = append(keys, baseDomain(h))
		}
	}
	return l.allow(keys...)
}

// ---------------- proof-of-work challenge (built-in CAPTCHA) ----------------

// powIssuer hands out signed challenges. A browser must find a nonce so that
// sha256(challenge ":" nonce) starts with `bits` zero bits before a fresh
// check runs. That costs a person well under a second once, and makes
// scripted bulk scanning expensive. Nothing is stored until a proof is used,
// and each challenge works once. The puzzle gets harder the more new checks a
// visitor has run in the last hour (see bitsFor): the first few stay quick,
// bulk use gets slow.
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

// powMaxBits keeps the hardest puzzle solvable in a browser.
const powMaxBits = 24

// bitsFor is the difficulty for a visitor who has run recent new checks in
// the last hour: one more bit, twice the work, for every four, up to 16x.
func (p *powIssuer) bitsFor(recent int) int {
	return min(powMaxBits, p.bits+min(4, recent/4))
}

func (p *powIssuer) issue(bits int) string {
	r := make([]byte, 12)
	rand.Read(r)
	body := strconv.FormatInt(time.Now().Unix(), 10) + "." + strconv.Itoa(bits) + "." + hex.EncodeToString(r)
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

// verify checks a solved challenge of at least want bits and marks it used.
func (p *powIssuer) verify(challenge, nonce string, want int) error {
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
	if need < want || leadingZeroBits(sum[:]) < need {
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

// ---------------- wiring into the checker's dialer ----------------

// LimitTargets caps connections per IPv4 address or IPv6 /64 per minute for every
// probe this checker makes (0 = no limit, the default for the CLI).
func (c *Checker) LimitTargets(perMinute int) { c.dest = newDestLimiter(perMinute) }
