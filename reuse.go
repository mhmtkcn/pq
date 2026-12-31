// Copyright 2026 Mehmet Akcin
// SPDX-License-Identifier: Apache-2.0

package main

// Ephemeral key reuse. Forward secrecy depends on the server making a fresh
// key-exchange key for every connection. Some servers and appliances cache
// one and reuse it for minutes or until restart, so whoever recovers that
// one key (from memory, a dump, or later by computation) opens every
// recorded session that used it. We connect a few times to the same address
// and compare the public keys the server sends: identical keys mean reuse.

import (
	"bytes"
	"context"
	"crypto/ecdh"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"sort"
	"strings"
	"time"
)

const (
	factKeyReuse   = "Key reuse between connections"
	fixKeyReuse    = "Make the server create a fresh key-exchange key for every connection"
	reuseAttempts  = 4
	reuseHandshake = 8 * time.Second
)

// hsReader returns handshake messages from a stream of TLS records,
// skipping ChangeCipherSpec and turning an alert into errAlert.
type hsReader struct {
	r   io.Reader
	buf []byte
}

func (h *hsReader) next() (byte, []byte, error) {
	for range maxTLSRecords {
		if len(h.buf) >= 4 {
			n := int(h.buf[1])<<16 | int(h.buf[2])<<8 | int(h.buf[3])
			if n > 1<<16 {
				return 0, nil, errors.New("oversized handshake message")
			}
			if len(h.buf) >= 4+n {
				typ, body := h.buf[0], h.buf[4:4+n]
				h.buf = h.buf[4+n:]
				return typ, body, nil
			}
		}
		var hdr [5]byte
		if _, err := io.ReadFull(h.r, hdr[:]); err != nil {
			return 0, nil, err
		}
		n := int(binary.BigEndian.Uint16(hdr[3:]))
		if n > 1<<14+256 {
			return 0, nil, errors.New("oversized record")
		}
		rec := make([]byte, n)
		if _, err := io.ReadFull(h.r, rec); err != nil {
			return 0, nil, err
		}
		switch hdr[0] {
		case 21:
			return 0, nil, errAlert
		case 20:
		case 22:
			h.buf = append(h.buf, rec...)
		default:
			return 0, nil, fmt.Errorf("unexpected record type %d", hdr[0])
		}
	}
	return 0, nil, errTooLong
}

// serverShare13 reads a TLS 1.3 ServerHello and returns the server's
// X25519 public key. It returns nil without error when the server answered
// with TLS 1.2 or asked for a different group.
func serverShare13(r io.Reader) (_ []byte, err error) {
	defer guard(&err)
	h := &hsReader{r: r}
	typ, p, err := h.next()
	if err != nil {
		return nil, err
	}
	if typ != 2 || len(p) < 2+32+1 {
		return nil, errors.New("not a ServerHello")
	}
	if bytes.Equal(p[2:34], helloRetryRandom) {
		return nil, nil
	}
	p = p[34:]
	sl := int(p[0])
	if len(p) < 1+sl+3+2 {
		return nil, errors.New("short ServerHello")
	}
	p = p[1+sl+3:]
	el := int(binary.BigEndian.Uint16(p))
	p = p[2:]
	if el > len(p) {
		return nil, errors.New("short extensions")
	}
	p = p[:el]
	for len(p) >= 4 {
		t, l := binary.BigEndian.Uint16(p), int(binary.BigEndian.Uint16(p[2:]))
		if 4+l > len(p) {
			break
		}
		if t == 51 && l >= 4 {
			e := p[4 : 4+l]
			kl := int(binary.BigEndian.Uint16(e[2:]))
			if binary.BigEndian.Uint16(e) != 0x001d || 4+kl > len(e) {
				return nil, nil
			}
			return append([]byte(nil), e[4:4+kl]...), nil
		}
		p = p[4+l:]
	}
	return nil, nil // TLS 1.2 answer: no key_share
}

// clientHello12 offers TLS 1.2 with ECDHE suites only, so the server's
// ephemeral key arrives in its ServerKeyExchange.
func clientHello12(serverName string) []byte {
	random := make([]byte, 32)
	rand.Read(random)
	var exts []byte
	if serverName != "" && net.ParseIP(serverName) == nil {
		name := append([]byte{0}, withLen16([]byte(serverName))...)
		exts = append(exts, ext(0, withLen16(name))...)
	}
	exts = append(exts, ext(10, withLen16([]byte{0x00, 0x1d, 0x00, 0x17, 0x00, 0x18}))...) // x25519, P-256, P-384
	exts = append(exts, ext(11, []byte{1, 0})...)                                          // ec_point_formats: uncompressed
	var sa []byte
	for _, s := range []uint16{0x0403, 0x0503, 0x0603, 0x0804, 0x0805, 0x0806, 0x0401, 0x0501, 0x0601, 0x0201, 0x0203} {
		sa = u16(sa, s)
	}
	exts = append(exts, ext(13, withLen16(sa))...)
	exts = append(exts, ext(23, nil)...)                               // extended_master_secret
	exts = append(exts, ext(0xff01, []byte{0})...)                     // renegotiation_info
	exts = append(exts, ext(16, withLen16([]byte("\x08http/1.1")))...) // ALPN

	var suites []byte
	for _, s := range []uint16{0xc02b, 0xc02f, 0xc02c, 0xc030, 0xcca9, 0xcca8, 0xc009, 0xc013, 0xc00a, 0xc014, 0xc023, 0xc027} {
		suites = u16(suites, s)
	}
	var body []byte
	body = u16(body, 0x0303)
	body = append(body, random...)
	body = append(body, 0) // no session id: we want a full handshake
	body = append(body, withLen16(suites)...)
	body = append(body, 1, 0)
	body = append(body, withLen16(exts)...)
	hs := []byte{1, byte(len(body) >> 16), byte(len(body) >> 8), byte(len(body))}
	hs = append(hs, body...)
	rec := []byte{22, 3, 1, byte(len(hs) >> 8), byte(len(hs))}
	return append(rec, hs...)
}

// serverShare12 reads up to the ServerKeyExchange and returns the curve name
// and the server's ephemeral public key. nil means no ECDHE key was sent.
func serverShare12(r io.Reader) (_ string, _ []byte, err error) {
	defer guard(&err)
	h := &hsReader{r: r}
	for i := 0; i < 6; i++ {
		typ, p, err := h.next()
		if err != nil {
			return "", nil, err
		}
		switch typ {
		case 2: // ServerHello
			if len(p) >= 2 && binary.BigEndian.Uint16(p) != 0x0303 {
				return "", nil, nil
			}
		case 12: // ServerKeyExchange: curve_type, named_curve, point
			if len(p) < 4 || p[0] != 3 {
				return "", nil, nil
			}
			g := binary.BigEndian.Uint16(p[1:])
			kl := int(p[3])
			if 4+kl > len(p) {
				return "", nil, errors.New("short ServerKeyExchange")
			}
			name := groupNames[g]
			if name == "" {
				name = fmt.Sprintf("group 0x%04x", g)
			}
			return name, append([]byte(nil), p[4:4+kl]...), nil
		case 14: // ServerHelloDone without a key exchange
			return "", nil, nil
		}
	}
	return "", nil, nil
}

// oneShare connects once to ip:port and returns the server's ephemeral
// public key for TLS 1.3 (X25519) or TLS 1.2 (ECDHE).
func (c *Checker) oneShare(ctx context.Context, ip, port, host string, v13 bool) (string, []byte, error) {
	ctx, cancel := context.WithTimeout(ctx, reuseHandshake)
	defer cancel()
	conn, err := c.dialer.DialContext(ctx, "tcp", net.JoinHostPort(ip, port))
	if err != nil {
		return "", nil, err
	}
	defer conn.Close()
	if dl, ok := ctx.Deadline(); ok {
		conn.SetDeadline(dl)
	}
	if !v13 {
		if _, err := conn.Write(clientHello12(host)); err != nil {
			return "", nil, err
		}
		return serverShare12(conn)
	}
	priv, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		return "", nil, err
	}
	share := u16(nil, 0x001d)
	share = append(share, withLen16(priv.PublicKey().Bytes())...)
	if _, err := conn.Write(clientHelloShare(host, []uint16{0x001d}, share)); err != nil {
		return "", nil, err
	}
	k, err := serverShare13(conn)
	return "X25519", k, err
}

// reuseRun is what one TLS version showed: how many keys we collected and
// how many of those repeated an earlier one.
type reuseRun struct {
	group        string
	keys, repeat int // repeat: connections whose key another one also got
}

// countRepeats returns how many connections got a key that another
// connection also got.
func countRepeats(keys [][]byte) int {
	seen := map[string]int{}
	for _, k := range keys {
		seen[string(k)]++
	}
	n := 0
	for _, c := range seen {
		if c > 1 {
			n += c
		}
	}
	return n
}

// keyReuse connects reuseAttempts times per TLS version to one address of
// host and compares the server's key-exchange keys.
func (c *Checker) keyReuse(ctx context.Context, host, port string) (v13, v12 reuseRun) {
	addrs, err := c.resolver.LookupHost(ctx, host)
	if err != nil || len(addrs) == 0 {
		return
	}
	sort.Strings(addrs)
	ip := addrs[0]
	run := func(tls13 bool) reuseRun {
		var r reuseRun
		var keys [][]byte
		for i := 0; i < reuseAttempts && ctx.Err() == nil; i++ {
			g, k, err := c.oneShare(ctx, ip, port, host, tls13)
			if err != nil || k == nil {
				if i == 0 {
					return r // this version isn't offered this way: no verdict
				}
				continue
			}
			r.group = g
			keys = append(keys, k)
		}
		r.keys = len(keys)
		if r.keys < 2 {
			return reuseRun{}
		}
		r.repeat = countRepeats(keys)
		return r
	}
	done := make(chan struct{})
	go func() { v12 = run(false); close(done) }()
	v13 = run(true)
	<-done
	return
}

// reuseFact turns the two runs into a fact and, when a key repeated, a fix.
// ok is false when neither version gave enough keys to judge.
func reuseFact(v13, v12 reuseRun) (fact, fix string, reused, ok bool) {
	var bad, good []string
	for _, x := range []struct {
		name string
		r    reuseRun
	}{{"TLS 1.3", v13}, {"TLS 1.2", v12}} {
		if x.r.keys < 2 {
			continue
		}
		if x.r.repeat > 0 {
			bad = append(bad, fmt.Sprintf("%s (%s): the same key came back on %d of %d connections", x.name, x.r.group, x.r.repeat, x.r.keys))
		} else {
			good = append(good, x.name)
		}
	}
	switch {
	case len(bad) > 0:
		fact = "Found. " + strings.Join(bad, "; ")
		fix = fixKeyReuse + " (" + strings.Join(bad, "; ") + "). Reusing it undoes forward secrecy: anyone who recovers that one key can decrypt every recorded session that used it. Look for a cached or static ECDH/DH key setting in the server, load balancer or TLS library, and update it."
		return fact, fix, true, true
	case len(good) > 0:
		return "None seen in sequential samples at one address (" + strings.Join(good, ", ") + ")", "", false, true
	}
	return "", "", false, false
}
