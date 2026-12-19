// Copyright 2026 Mehmet Akcin
// SPDX-License-Identifier: Apache-2.0

package main

// Low-level probes that the standard library can't do for us:
//
//   - groupAccepted sends a hand-made TLS 1.3 ClientHello that offers a single
//     key-exchange group and no key share. A server that supports the group
//     must answer with a HelloRetryRequest naming it; one that doesn't sends
//     an alert. This lets us test groups Go's TLS client doesn't implement,
//     such as ML-KEM-1024 for CNSA 2.0, without completing a handshake.
//   - sshKex reads an SSH server's KEXINIT to see which key exchanges it offers.
//   - smtpStartTLS and plain line protocols bring a connection to the point
//     where TLS starts.

import (
	"bufio"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"strings"
	"time"
)

// TLS named groups we probe for. Values from the IANA TLS Supported Groups
// registry and draft-ietf-tls-ecdhe-mlkem / draft-ietf-tls-mlkem.
const (
	grpSecP256r1MLKEM768  uint16 = 0x11EB
	grpX25519MLKEM768     uint16 = 0x11EC
	grpSecP384r1MLKEM1024 uint16 = 0x11ED
	grpMLKEM768           uint16 = 0x0201
	grpMLKEM1024          uint16 = 0x0202
)

var groupNames = map[uint16]string{
	grpSecP256r1MLKEM768:  "SecP256r1MLKEM768",
	grpX25519MLKEM768:     "X25519MLKEM768",
	grpSecP384r1MLKEM1024: "SecP384r1MLKEM1024",
	grpMLKEM768:           "MLKEM768",
	grpMLKEM1024:          "MLKEM1024",
	0x001d:                "X25519",
	0x0017:                "P-256",
	0x0018:                "P-384",
}

// helloRetryRandom is SHA-256("HelloRetryRequest"), the fixed random value
// that marks a ServerHello as a HelloRetryRequest (RFC 8446, section 4.1.3).
var helloRetryRandom = func() []byte { h := sha256.Sum256([]byte("HelloRetryRequest")); return h[:] }()

func u16(b []byte, v uint16) []byte { return binary.BigEndian.AppendUint16(b, v) }

// withLen16 prefixes body with its 2-byte length.
func withLen16(body []byte) []byte { return append(u16(nil, uint16(len(body))), body...) }

func ext(typ uint16, body []byte) []byte { return append(u16(nil, typ), withLen16(body)...) }

// clientHello builds a TLS 1.3 ClientHello offering only the given groups and
// an empty key_share, so a server that accepts one must send HelloRetryRequest.
func clientHello(serverName string, groups ...uint16) []byte {
	return clientHelloShare(serverName, groups, nil)
}

// clientHelloShare is clientHello with the given key_share entries (group,
// length and key, as they appear on the wire); nil sends none.
func clientHelloShare(serverName string, groups []uint16, shares []byte) []byte {
	random := make([]byte, 32)
	sid := make([]byte, 32)
	rand.Read(random)
	rand.Read(sid)

	var exts []byte
	if serverName != "" && net.ParseIP(serverName) == nil {
		name := append([]byte{0}, withLen16([]byte(serverName))...)
		exts = append(exts, ext(0, withLen16(name))...) // server_name
	}
	var gl []byte
	for _, g := range groups {
		gl = u16(gl, g)
	}
	exts = append(exts, ext(10, withLen16(gl))...) // supported_groups
	var sa []byte
	for _, s := range []uint16{0x0403, 0x0503, 0x0603, 0x0804, 0x0805, 0x0806, 0x0807, 0x0401, 0x0501, 0x0601} {
		sa = u16(sa, s)
	}
	exts = append(exts, ext(13, withLen16(sa))...)                     // signature_algorithms
	exts = append(exts, ext(43, []byte{2, 0x03, 0x04})...)             // supported_versions: TLS 1.3
	exts = append(exts, ext(45, []byte{1, 1})...)                      // psk_key_exchange_modes: psk_dhe_ke
	exts = append(exts, ext(51, withLen16(shares))...)                 // key_share
	exts = append(exts, ext(16, withLen16([]byte("\x08http/1.1")))...) // ALPN, some servers insist

	var body []byte
	body = u16(body, 0x0303)
	body = append(body, random...)
	body = append(body, byte(len(sid)))
	body = append(body, sid...)
	body = append(body, withLen16([]byte{0x13, 0x01, 0x13, 0x02, 0x13, 0x03})...)
	body = append(body, 1, 0) // compression: null
	body = append(body, withLen16(exts)...)

	hs := []byte{1, byte(len(body) >> 16), byte(len(body) >> 8), byte(len(body))}
	hs = append(hs, body...)
	rec := []byte{22, 3, 1, byte(len(hs) >> 8), byte(len(hs))}
	return append(rec, hs...)
}

var errAlert = errors.New("server refused the group")

// parseServerHello reads the server's first handshake message and returns
// the group a HelloRetryRequest (or ServerHello) selected.
func parseServerHello(r io.Reader) (_ uint16, err error) {
	defer guard(&err)
	var hdr [5]byte
	if _, err := io.ReadFull(r, hdr[:]); err != nil {
		return 0, err
	}
	n := int(binary.BigEndian.Uint16(hdr[3:]))
	if n > 1<<14+256 {
		return 0, errors.New("oversized record")
	}
	rec := make([]byte, n)
	if _, err := io.ReadFull(r, rec); err != nil {
		return 0, err
	}
	switch hdr[0] {
	case 21:
		return 0, errAlert
	case 22:
	default:
		return 0, fmt.Errorf("unexpected record type %d", hdr[0])
	}
	if len(rec) < 4 || rec[0] != 2 {
		return 0, errors.New("not a ServerHello")
	}
	p := rec[4:]
	if len(p) < 2+32+1 {
		return 0, errors.New("short ServerHello")
	}
	p = p[2+32:] // legacy_version, random
	sl := int(p[0])
	if len(p) < 1+sl+3+2 {
		return 0, errors.New("short ServerHello")
	}
	p = p[1+sl+3:] // session id, cipher suite, compression
	el := int(binary.BigEndian.Uint16(p))
	p = p[2:]
	if el > len(p) {
		return 0, errors.New("short extensions")
	}
	p = p[:el]
	for len(p) >= 4 {
		t, l := binary.BigEndian.Uint16(p), int(binary.BigEndian.Uint16(p[2:]))
		if 4+l > len(p) {
			break
		}
		if t == 51 && l >= 2 {
			return binary.BigEndian.Uint16(p[4:]), nil
		}
		p = p[4+l:]
	}
	return 0, errors.New("no key_share in ServerHello")
}

// groupAccepted reports whether the server at host:port accepts a TLS 1.3
// key exchange using group. conn setup (plain TLS or STARTTLS) is done by pre.
func (c *Checker) groupAccepted(ctx context.Context, host, port string, group uint16, pre func(net.Conn, string) error) (bool, error) {
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	conn, err := c.dialer.DialContext(ctx, "tcp", net.JoinHostPort(host, port))
	if err != nil {
		return false, err
	}
	defer conn.Close()
	if dl, ok := ctx.Deadline(); ok {
		conn.SetDeadline(dl)
	}
	if pre != nil {
		if err := pre(conn, host); err != nil {
			return false, err
		}
	}
	if _, err := conn.Write(clientHello(host, group)); err != nil {
		return false, err
	}
	g, err := parseServerHello(conn)
	if errors.Is(err, errAlert) {
		return false, nil
	}
	if err != nil {
		// Some servers simply close the connection instead of alerting.
		if errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF) {
			return false, nil
		}
		return false, err
	}
	return g == group, nil
}

// ---------------- line protocols before TLS ----------------

func readSMTP(br *bufio.Reader) (string, error) {
	for range maxReplyLines {
		line, err := readLine(br)
		if err != nil {
			return "", err
		}
		if len(line) < 4 || line[3] != '-' {
			return line, nil
		}
	}
	return "", errTooLong
}

// smtpStartTLS takes a fresh SMTP connection up to the point where the
// server expects a TLS ClientHello. It returns the greeting banner.
func smtpStartTLS(conn net.Conn) (string, error) {
	br := bufio.NewReaderSize(conn, maxLine)
	banner, err := readSMTP(br)
	if err != nil {
		return "", err
	}
	if !strings.HasPrefix(banner, "220") {
		return banner, fmt.Errorf("unexpected greeting: %s", clip(strings.TrimSpace(banner), maxFact))
	}
	fmt.Fprintf(conn, "EHLO pq.check\r\n")
	if _, err := readSMTP(br); err != nil {
		return banner, err
	}
	fmt.Fprintf(conn, "STARTTLS\r\n")
	resp, err := readSMTP(br)
	if err != nil {
		return banner, err
	}
	if !strings.HasPrefix(resp, "220") {
		return banner, errNoStartTLS
	}
	if br.Buffered() > 0 {
		return banner, errors.New("server sent data before TLS")
	}
	return strings.TrimSpace(banner), nil
}

func smtpPre(conn net.Conn, _ string) error { _, err := smtpStartTLS(conn); return err }

// ---------------- SSH ----------------

type sshInfo struct {
	banner string
	kex    []string
}

// sshKex reads the server's identification line and KEXINIT. It sends our
// own identification but never completes a key exchange.
func (c *Checker) sshKex(ctx context.Context, host, port string) (_ *sshInfo, err error) {
	defer guard(&err)
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	conn, err := c.dialer.DialContext(ctx, "tcp", net.JoinHostPort(host, port))
	if err != nil {
		return nil, err
	}
	defer conn.Close()
	if dl, ok := ctx.Deadline(); ok {
		conn.SetDeadline(dl)
	}
	br := bufio.NewReaderSize(conn, maxLine)
	fmt.Fprintf(conn, "SSH-2.0-pq\r\n")
	var banner string
	for i := 0; i < 20; i++ { // servers may send other lines first (RFC 4253, 4.2)
		line, err := readLine(br)
		if err != nil {
			return nil, err
		}
		if strings.HasPrefix(line, "SSH-") {
			banner = strings.TrimSpace(line)
			break
		}
	}
	if banner == "" {
		return nil, errors.New("no SSH identification line")
	}
	var hdr [5]byte
	if _, err := io.ReadFull(br, hdr[:]); err != nil {
		return nil, err
	}
	plen := int(binary.BigEndian.Uint32(hdr[:]))
	if plen < 2 || plen > 35000 {
		return nil, errors.New("bad SSH packet length")
	}
	pkt := make([]byte, plen-1)
	if _, err := io.ReadFull(br, pkt); err != nil {
		return nil, err
	}
	pad := int(hdr[4])
	if pad >= len(pkt) {
		return nil, errors.New("bad SSH padding")
	}
	payload := pkt[:len(pkt)-pad]
	if len(payload) < 17+4 || payload[0] != 20 { // SSH_MSG_KEXINIT
		return nil, errors.New("server did not send KEXINIT")
	}
	p := payload[17:]
	l := int(binary.BigEndian.Uint32(p))
	if 4+l > len(p) {
		return nil, errors.New("short KEXINIT")
	}
	return &sshInfo{banner: banner, kex: strings.Split(string(p[4:4+l]), ",")}, nil
}

var sshPQKex = []string{"mlkem768x25519-sha256", "mlkem1024nistp384-sha384", "mlkem768nistp256-sha256",
	"sntrup761x25519-sha512", "sntrup761x25519-sha512@openssh.com"}

// ---------------- small helpers ----------------

func bannerProduct(banner string) string {
	b := strings.ToLower(banner)
	for _, p := range []struct{ key, name string }{
		{"postfix", "Postfix"}, {"exim", "Exim"}, {"microsoft esmtp", "Microsoft Exchange"},
		{"sendmail", "Sendmail"}, {"haraka", "Haraka"}, {"opensmtpd", "OpenSMTPD"},
		{"mx.google.com", "Google"}, {"outlook.com", "Microsoft 365"},
	} {
		if strings.Contains(b, p.key) {
			return p.name
		}
	}
	return ""
}

func containsFold(list []string, want ...string) string {
	for _, w := range want {
		for _, l := range list {
			if strings.EqualFold(strings.TrimSpace(l), w) {
				return w
			}
		}
	}
	return ""
}
