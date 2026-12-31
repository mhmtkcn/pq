// Copyright 2026 Mehmet Akcin
// SPDX-License-Identifier: Apache-2.0

package main

// A minimal QUIC v1 client: just enough to send a ClientHello in Initial
// packets and read the ServerHello back, to see which key exchange group a
// server picks over HTTP/3. Go's crypto/tls builds the ClientHello (through
// its QUIC API); this file does the packet protection from RFC 9001. No
// connection is completed and no request is sent.

import (
	"bytes"
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/hkdf"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"encoding/binary"
	"errors"
	"fmt"
	"net"
	"sort"
	"strconv"
	"strings"
	"time"
)

var quicV1Salt = []byte{0x38, 0x76, 0x2c, 0xf7, 0xf5, 0x59, 0x34, 0xb3, 0x4d, 0x17, 0x9a, 0xe6, 0xa4, 0xc8, 0x0c, 0xad, 0xcc, 0xbb, 0x7f, 0x0a}

// hkdfExpandLabel is TLS 1.3's HKDF-Expand-Label with an empty context.
func hkdfExpandLabel(secret []byte, label string, n int) []byte {
	l := "tls13 " + label
	info := make([]byte, 0, 4+len(l))
	info = append(info, byte(n>>8), byte(n), byte(len(l)))
	info = append(info, l...)
	info = append(info, 0)
	out, _ := hkdf.Expand(sha256.New, secret, string(info), n)
	return out
}

type quicKeys struct {
	aead cipher.AEAD
	iv   []byte
	hp   cipher.Block
}

// initialKeys derives the client and server Initial keys from the
// destination connection ID the client chose (RFC 9001 section 5.2).
func initialKeys(dcid []byte) (client, server quicKeys, rawClient [3][]byte) {
	initial, _ := hkdf.Extract(sha256.New, dcid, quicV1Salt)
	mk := func(label string) (quicKeys, [3][]byte) {
		secret := hkdfExpandLabel(initial, label, 32)
		key := hkdfExpandLabel(secret, "quic key", 16)
		iv := hkdfExpandLabel(secret, "quic iv", 12)
		hp := hkdfExpandLabel(secret, "quic hp", 16)
		blk, _ := aes.NewCipher(key)
		aead, _ := cipher.NewGCM(blk)
		hpb, _ := aes.NewCipher(hp)
		return quicKeys{aead: aead, iv: iv, hp: hpb}, [3][]byte{key, iv, hp}
	}
	client, rawClient = mk("client in")
	server, _ = mk("server in")
	return
}

func (k quicKeys) nonce(pn uint64) []byte {
	n := append([]byte(nil), k.iv...)
	for i := 0; i < 8; i++ {
		n[len(n)-1-i] ^= byte(pn >> (8 * i))
	}
	return n
}

func appendVarint(b []byte, v uint64) []byte {
	switch {
	case v < 1<<6:
		return append(b, byte(v))
	case v < 1<<14:
		return append(b, byte(v>>8)|0x40, byte(v))
	case v < 1<<30:
		return append(b, byte(v>>24)|0x80, byte(v>>16), byte(v>>8), byte(v))
	}
	return append(b, byte(v>>56)|0xc0, byte(v>>48), byte(v>>40), byte(v>>32), byte(v>>24), byte(v>>16), byte(v>>8), byte(v))
}

func readVarint(b []byte) (uint64, int, bool) {
	if len(b) == 0 {
		return 0, 0, false
	}
	n := 1 << (b[0] >> 6)
	if len(b) < n {
		return 0, 0, false
	}
	v := uint64(b[0] & 0x3f)
	for i := 1; i < n; i++ {
		v = v<<8 | uint64(b[i])
	}
	return v, n, true
}

// sealInitial builds one protected Initial packet carrying payload, padded
// so that the datagram is at least 1200 bytes, as QUIC requires.
func sealInitial(k quicKeys, dcid, scid, token []byte, pn uint32, payload []byte) []byte {
	const pnLen = 4
	hdr := []byte{0xc0 | (pnLen - 1), 0, 0, 0, 1}
	hdr = append(hdr, byte(len(dcid)))
	hdr = append(hdr, dcid...)
	hdr = append(hdr, byte(len(scid)))
	hdr = append(hdr, scid...)
	hdr = appendVarint(hdr, uint64(len(token)))
	hdr = append(hdr, token...)
	// pad the payload (PADDING frames are zero bytes)
	if need := 1200 - (len(hdr) + 2 + pnLen + len(payload) + 16); need > 0 {
		payload = append(payload, make([]byte, need)...)
	}
	length := pnLen + len(payload) + 16
	hdr = append(hdr, byte(length>>8)|0x40, byte(length)) // 2-byte varint
	pnOff := len(hdr)
	hdr = binary.BigEndian.AppendUint32(hdr, pn)
	pkt := k.aead.Seal(hdr, k.nonce(uint64(pn)), payload, hdr)
	mask := make([]byte, 16)
	k.hp.Encrypt(mask, pkt[pnOff+4:pnOff+20])
	pkt[0] ^= mask[0] & 0x0f
	for i := 0; i < pnLen; i++ {
		pkt[pnOff+i] ^= mask[1+i]
	}
	return pkt
}

// openLong removes protection from a long-header packet whose packet number
// starts at pnOff and whose Length field says the rest is n bytes long.
func openLong(k quicKeys, pkt []byte, pnOff, n int) ([]byte, error) {
	if pnOff+n > len(pkt) || pnOff+20 > len(pkt) || n < 20 {
		return nil, errors.New("short packet")
	}
	p := append([]byte(nil), pkt[:pnOff+n]...)
	mask := make([]byte, 16)
	k.hp.Encrypt(mask, p[pnOff+4:pnOff+20])
	p[0] ^= mask[0] & 0x0f
	pnLen := int(p[0]&3) + 1
	var pn uint64
	for i := 0; i < pnLen; i++ {
		p[pnOff+i] ^= mask[1+i]
		pn = pn<<8 | uint64(p[pnOff+i])
	}
	hdr := p[:pnOff+pnLen]
	return k.aead.Open(nil, k.nonce(pn), p[pnOff+pnLen:], hdr)
}

// quicTP encodes the one transport parameter QUIC v1 requires from a
// client: initial_source_connection_id.
func quicTP(scid []byte) []byte {
	b := appendVarint(nil, 0x0f)
	b = appendVarint(b, uint64(len(scid)))
	b = append(b, scid...)
	// Limits an HTTP/3 client would send: some servers reject a handshake
	// that leaves no room for the HTTP/3 control and QPACK streams.
	for _, kv := range [][2]uint64{
		{0x01, 10000},   // max_idle_timeout (ms)
		{0x04, 1 << 20}, // initial_max_data
		{0x05, 1 << 18}, // initial_max_stream_data_bidi_local
		{0x06, 1 << 18}, // initial_max_stream_data_bidi_remote
		{0x07, 1 << 18}, // initial_max_stream_data_uni
		{0x08, 100},     // initial_max_streams_bidi
		{0x09, 100},     // initial_max_streams_uni
	} {
		v := appendVarint(nil, kv[1])
		b = appendVarint(b, kv[0])
		b = appendVarint(b, uint64(len(v)))
		b = append(b, v...)
	}
	return b
}

var errQUICNoAnswer = errors.New("no QUIC answer (UDP may be blocked)")

// serverHelloGroup reads the key_share group from a ServerHello (or HRR).
// ok is false until the whole message has arrived.
func serverHelloGroup(b []byte) (group uint16, hrr, ok bool, err error) {
	if len(b) < 4 {
		return 0, false, false, nil
	}
	if b[0] != 2 {
		return 0, false, false, fmt.Errorf("unexpected TLS message %d", b[0])
	}
	n := int(b[1])<<16 | int(b[2])<<8 | int(b[3])
	if len(b) < 4+n {
		return 0, false, false, nil
	}
	m := b[4 : 4+n]
	if len(m) < 38 {
		return 0, false, false, errors.New("short ServerHello")
	}
	hrr = bytes.Equal(m[2:34], helloRetryRandom)
	off := 34
	off += 1 + int(m[off]) // session id
	off += 3               // cipher suite, compression
	if off+2 > len(m) {
		return 0, hrr, false, errors.New("ServerHello without extensions")
	}
	ext := m[off+2:]
	for len(ext) >= 4 {
		typ := binary.BigEndian.Uint16(ext)
		l := int(binary.BigEndian.Uint16(ext[2:]))
		if 4+l > len(ext) {
			break
		}
		if typ == 0x0033 && l >= 2 {
			return binary.BigEndian.Uint16(ext[4:]), hrr, true, nil
		}
		ext = ext[4+l:]
	}
	return 0, hrr, false, errors.New("ServerHello has no key_share")
}

// quicGroup sends a QUIC v1 ClientHello offering the given groups (nil =
// Go's defaults, like a browser) and returns the group the server picked.
func (c *Checker) quicGroup(ctx context.Context, host, port string, groups []tls.CurveID) (_ tls.CurveID, err error) {
	defer guard(&err)
	ctx, cancel := context.WithTimeout(ctx, 6*time.Second)
	defer cancel()
	dcid, scid := make([]byte, 8), make([]byte, 8)
	rand.Read(dcid)
	rand.Read(scid)

	cfg := &tls.Config{ServerName: host, MinVersion: tls.VersionTLS13, NextProtos: []string{"h3"},
		InsecureSkipVerify: true, CurvePreferences: groups}
	qc := tls.QUICClient(&tls.QUICConfig{TLSConfig: cfg})
	qc.SetTransportParameters(quicTP(scid))
	if err := qc.Start(ctx); err != nil {
		return 0, err
	}
	defer qc.Close()
	var hello []byte
	for {
		ev := qc.NextEvent()
		if ev.Kind == tls.QUICNoEvent {
			break
		}
		if ev.Kind == tls.QUICWriteData && ev.Level == tls.QUICEncryptionLevelInitial {
			hello = append(hello, ev.Data...)
		}
	}
	if len(hello) == 0 {
		return 0, errors.New("couldn't build a ClientHello")
	}

	conn, err := c.dialer.DialContext(ctx, "udp", net.JoinHostPort(host, port))
	if err != nil {
		return 0, err
	}
	defer conn.Close()
	if dl, ok := ctx.Deadline(); ok {
		conn.SetDeadline(dl)
	}

	send := func(dcid, token []byte) error {
		ck, _, _ := initialKeys(dcid)
		var pn uint32
		for off := 0; off < len(hello); {
			end := min(len(hello), off+1000)
			f := []byte{0x06}
			f = appendVarint(f, uint64(off))
			f = appendVarint(f, uint64(end-off))
			f = append(f, hello[off:end]...)
			if _, err := conn.Write(sealInitial(ck, dcid, scid, token, pn, f)); err != nil {
				return err
			}
			pn++
			off = end
		}
		return nil
	}
	if err := send(dcid, nil); err != nil {
		return 0, err
	}
	_, sk, _ := initialKeys(dcid)
	retried := false
	crypto := map[uint64][]byte{}
	buf := make([]byte, 65536)
	for {
		n, err := conn.Read(buf)
		if err != nil {
			var ne net.Error
			if errors.As(err, &ne) && ne.Timeout() {
				return 0, errQUICNoAnswer
			}
			return 0, err
		}
		d := buf[:n]
		for len(d) > 7 && d[0]&0x80 != 0 { // long-header packets, possibly coalesced
			ver := binary.BigEndian.Uint32(d[1:])
			if ver == 0 {
				return 0, errors.New("server doesn't support QUIC version 1")
			}
			off := 5
			dl := int(d[off])
			off += 1 + dl
			if off >= len(d) {
				break
			}
			sl := int(d[off])
			if off+1+sl > len(d) {
				break
			}
			newSCID := d[off+1 : off+1+sl]
			off += 1 + sl
			typ := (d[0] >> 4) & 3
			if typ == 3 { // Retry: send again with its token, once
				if retried || len(d) < off+16 {
					return 0, errors.New("unexpected QUIC Retry")
				}
				retried = true
				token := append([]byte(nil), d[off:len(d)-16]...)
				nd := append([]byte(nil), newSCID...)
				if err := send(nd, token); err != nil {
					return 0, err
				}
				_, sk, _ = initialKeys(nd)
				break
			}
			if typ == 0 { // Initial has a token field
				tl, k, ok := readVarint(d[off:])
				if !ok || tl > uint64(len(d)-off-k) {
					break
				}
				off += k + int(tl)
			}
			length, k, ok := readVarint(d[off:])
			if !ok {
				break
			}
			pnOff := off + k
			if typ == 0 {
				payload, err := openLong(sk, d, pnOff, int(length))
				if err == nil {
					if e := quicFrames(payload, crypto); e != nil {
						return 0, e
					}
					data := assemble(crypto)
					g, _, done, err := serverHelloGroup(data)
					if err != nil {
						return 0, err
					}
					if done {
						return tls.CurveID(g), nil
					}
				}
			}
			if pnOff+int(length) > len(d) {
				break
			}
			d = d[pnOff+int(length):]
		}
	}
}

// assemble returns the contiguous CRYPTO stream from offset 0.
func assemble(m map[uint64][]byte) []byte {
	offsets := make([]uint64, 0, len(m))
	for off := range m {
		offsets = append(offsets, off)
	}
	sort.Slice(offsets, func(i, j int) bool { return offsets[i] < offsets[j] })
	var out []byte
	for _, off := range offsets {
		if off > uint64(len(out)) {
			break
		}
		part := m[off]
		overlap := min(len(out)-int(off), len(part))
		if !bytes.Equal(out[off:int(off)+overlap], part[:overlap]) {
			return nil
		}
		out = append(out, part[overlap:]...)
	}
	return out
}

// quicFrames reads the frames of a server Initial packet: CRYPTO data is
// collected, a CONNECTION_CLOSE is returned as an error, the rest skipped.
func quicFrames(p []byte, crypto map[uint64][]byte) error {
	for len(p) > 0 {
		t, n, ok := readVarint(p)
		if !ok {
			return nil
		}
		p = p[n:]
		switch t {
		case 0x00, 0x01: // PADDING, PING
		case 0x02, 0x03: // ACK
			fields := 4
			var cnt uint64
			for i := 0; i < fields; i++ {
				v, n, ok := readVarint(p)
				if !ok {
					return nil
				}
				if i == 2 {
					cnt = v
				}
				p = p[n:]
			}
			extra := int(cnt) * 2
			if t == 0x03 {
				extra += 3
			}
			for i := 0; i < extra; i++ {
				_, n, ok := readVarint(p)
				if !ok {
					return nil
				}
				p = p[n:]
			}
		case 0x06: // CRYPTO
			off, n1, ok1 := readVarint(p)
			if !ok1 {
				return nil
			}
			l, n2, ok2 := readVarint(p[n1:])
			if !ok2 || l > uint64(len(p)-n1-n2) {
				return nil
			}
			frag := p[n1+n2 : n1+n2+int(l)]
			prev := crypto[off]
			common := min(len(frag), len(prev))
			if !bytes.Equal(frag[:common], prev[:common]) {
				return errors.New("conflicting CRYPTO data")
			}
			if len(frag) > len(prev) {
				held := len(frag)
				for _, part := range crypto {
					held += len(part)
				}
				if held > maxQUICHello || prev == nil && len(crypto) >= maxQUICPieces {
					return errTooLong
				}
				crypto[off] = append([]byte(nil), frag...)
			}
			p = p[n1+n2+int(l):]
		case 0x1c, 0x1d: // CONNECTION_CLOSE
			code, n, _ := readVarint(p)
			p = p[n:]
			if t == 0x1c { // frame type that caused it
				_, n, _ = readVarint(p)
				p = p[n:]
			}
			reason := ""
			if l, n, ok := readVarint(p); ok && n+int(l) <= len(p) {
				reason = string(p[n : n+int(l)])
			}
			if code >= 0x100 && code < 0x200 {
				return fmt.Errorf("server refused the handshake (TLS alert %d)", code-0x100)
			}
			if reason != "" {
				return fmt.Errorf("server closed the connection (QUIC error 0x%x: %.80s)", code, reason)
			}
			return fmt.Errorf("server closed the connection (QUIC error 0x%x)", code)
		default:
			return nil // anything else isn't expected in an Initial packet
		}
	}
	return nil
}

// h3Port reads the HTTP/3 port from an Alt-Svc header such as
// `h3=":443"; ma=86400, h3-29=":443"`.
func h3Port(info *httpInfo) (string, bool) {
	if info == nil {
		return "", false
	}
	for _, part := range strings.Split(info.altSvc, ",") {
		part = strings.TrimSpace(part)
		if !strings.HasPrefix(part, `h3=`) {
			continue
		}
		v := strings.Trim(strings.SplitN(strings.TrimPrefix(part, "h3="), ";", 2)[0], `" `)
		if i := strings.LastIndex(v, ":"); i >= 0 && strings.Trim(v[:i], "[]") == "" {
			// The tested site picks this port: allow 443 and the unprivileged
			// ones, not DNS, NTP and other system services.
			if n, err := strconv.ParseUint(v[i+1:], 10, 16); err == nil && (n == 443 || n >= 1024) {
				return v[i+1:], true
			}
		}
	}
	return "", false
}

// quicFacts tests the key exchange over HTTP/3 the way a browser offers it.
// A CDN can run a different TLS stack for QUIC than for TCP, so this is a
// separate result.
func (c *Checker) quicFacts(ctx context.Context, it *Item, host, port string, p tlsProbe) {
	g, err := c.quicGroup(ctx, host, port, nil)
	if err != nil {
		it.Facts["HTTP/3 (QUIC)"] = "Advertised, but the test handshake didn't finish: " + err.Error()
		return
	}
	if g == tls.X25519MLKEM768 {
		it.Facts["HTTP/3 (QUIC)"] = "X25519MLKEM768 (hybrid post-quantum)"
		if it.Status == StNotReady {
			it.Status = StPartial
			it.Summary = "HTTP/3 used hybrid key exchange. The TCP sample only showed classical exchange."
			it.Fix = append(it.Fix, "Enable hybrid key exchange on the TCP endpoint as well.")
		}
		return
	}
	it.Facts["HTTP/3 (QUIC)"] = "Chose " + groupName(g) + " (classical)"
	if p.preferred() {
		if it.Status == StReady {
			it.Status = StPartial
		}
		it.Summary += " Over HTTP/3 (QUIC), though, it picked " + groupName(g) + ", so browsers that use HTTP/3 get classical key exchange."
		it.Fix = append([]string{"Enable X25519MLKEM768 for HTTP/3 (QUIC) as well. The QUIC side often uses a different TLS library or setting than TCP; check your CDN's or server's QUIC configuration."}, it.Fix...)
	}
}
