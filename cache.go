// Copyright 2026 Mehmet Akcin
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"errors"
	"net"
	"strings"
	"sync"
	"time"
)

// memo is a small TTL cache with request coalescing: while a value is being
// computed, other callers asking for the same key wait for that result
// instead of starting their own. It keeps the last good value for a while
// after it expires, so a flaky upstream can fall back to it.
type memo struct {
	mu    sync.Mutex
	m     map[string]memoEntry
	calls map[string]*memoCall
	max   int // most entries kept
}

type memoEntry struct {
	v       any
	at      time.Time
	expires time.Time
	staleTo time.Time
}

type memoCall struct {
	done chan struct{}
	v    any
	ok   bool
}

func newMemo() *memo {
	return &memo{max: 5000, m: map[string]memoEntry{}, calls: map[string]*memoCall{}}
}

// get returns a fresh value and when it was stored.
func (m *memo) get(key string) (any, time.Time, bool) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if e, ok := m.m[key]; ok && time.Now().Before(e.expires) {
		return e.v, e.at, true
	}
	return nil, time.Time{}, false
}

// stale returns an expired value that is still inside its stale window.
func (m *memo) stale(key string) (any, bool) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if e, ok := m.m[key]; ok && time.Now().Before(e.staleTo) {
		return e.v, true
	}
	return nil, false
}

func (m *memo) put(key string, v any, ttl, staleFor time.Duration) {
	now := time.Now()
	m.mu.Lock()
	defer m.mu.Unlock()
	m.m[key] = memoEntry{v: v, at: now, expires: now.Add(ttl), staleTo: now.Add(ttl + staleFor)}
	if len(m.m) > m.max { // drop expired entries, then others if that's not enough
		for k, e := range m.m {
			if now.After(e.staleTo) {
				delete(m.m, k)
			}
		}
		for k := range m.m {
			if len(m.m) <= m.max*9/10 {
				break
			}
			if k != key {
				delete(m.m, k)
			}
		}
	}
}

// do returns the cached value for key, or runs f once (even if many callers
// ask at the same time). f's second result says whether to cache the value;
// errors usually shouldn't be, so the next caller tries again.
func (m *memo) do(key string, ttl, staleFor time.Duration, f func() (any, bool)) any {
	m.mu.Lock()
	if e, ok := m.m[key]; ok && time.Now().Before(e.expires) {
		m.mu.Unlock()
		return e.v
	}
	if c, ok := m.calls[key]; ok {
		m.mu.Unlock()
		<-c.done
		return c.v
	}
	c := &memoCall{done: make(chan struct{})}
	m.calls[key] = c
	m.mu.Unlock()

	defer func() {
		m.mu.Lock()
		delete(m.calls, key)
		m.mu.Unlock()
		close(c.done)
	}()
	c.v, c.ok = f()
	if c.ok {
		m.put(key, c.v, ttl, staleFor)
	}
	return c.v
}

// Cache lifetimes.
const (
	endpointTTL = 5 * time.Minute // one server's TLS probes and web facts
	ctTTL       = 6 * time.Hour   // subdomain names from certificate logs
	ctStale     = 72 * time.Hour  // ...reused when the logs are slow or rate-limit us
	ctHedge     = 2 * time.Second // head start crt.sh gets over Cert Spotter
)

// transient reports network failures worth one retry: timeouts and resets,
// not a server that answered and refused.
func transient(err error) bool {
	if err == nil || errors.Is(err, errBlocked) || errors.Is(err, errGuarded) || errors.Is(err, errNoStartTLS) || errors.Is(err, errTargetBusy) {
		return false
	}
	var ne net.Error
	if errors.As(err, &ne) && ne.Timeout() {
		return true
	}
	s := err.Error()
	for _, k := range []string{"connection reset", "broken pipe", "EOF", "i/o timeout", "no route to host", "network is unreachable", "tls: internal error"} {
		if strings.Contains(s, k) {
			return true
		}
	}
	return false
}
