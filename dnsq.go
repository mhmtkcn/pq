// Copyright (c) 2026 Mehmet Akcin. All rights reserved.
// Use of this source code is governed by a BSD-style license
// that can be found in the LICENSE file.

package main

// A tiny DNS client, just enough to ask a validating resolver for a zone's
// DNSKEY records and read the algorithm numbers and the AD flag. Keeping it
// in-house means the binary has no third-party dependencies.

import (
	"context"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"strings"
	"time"
)

// Public validating resolvers (Google, Quad9).
var resolvers = []string{"8.8.8.8:53", "9.9.9.9:53"}

const typeDNSKEY = 48

type dnskeyResult struct {
	algs      []uint8
	validated bool
}

func buildQuery(name string, qtype uint16) ([]byte, uint16, error) {
	var idb [2]byte
	rand.Read(idb[:])
	id := binary.BigEndian.Uint16(idb[:])
	b := make([]byte, 12, 512)
	binary.BigEndian.PutUint16(b[0:], id)
	binary.BigEndian.PutUint16(b[2:], 0x0120) // RD + AD
	binary.BigEndian.PutUint16(b[4:], 1)      // QDCOUNT
	binary.BigEndian.PutUint16(b[10:], 1)     // ARCOUNT (OPT)
	for _, label := range strings.Split(strings.TrimSuffix(name, "."), ".") {
		if len(label) == 0 || len(label) > 63 {
			return nil, 0, errors.New("bad name")
		}
		b = append(b, byte(len(label)))
		b = append(b, label...)
	}
	b = append(b, 0)
	b = binary.BigEndian.AppendUint16(b, qtype)
	b = binary.BigEndian.AppendUint16(b, 1) // IN
	// EDNS0 OPT: root name, type 41, UDP size 1232, DO bit set.
	b = append(b, 0)
	b = binary.BigEndian.AppendUint16(b, 41)
	b = binary.BigEndian.AppendUint16(b, 1232)
	b = append(b, 0, 0)                          // ext RCODE, version
	b = binary.BigEndian.AppendUint16(b, 0x8000) // DO
	b = binary.BigEndian.AppendUint16(b, 0)      // RDLEN
	return b, id, nil
}

// skipName advances past a (possibly compressed) domain name.
func skipName(msg []byte, off int) (int, error) {
	for {
		if off >= len(msg) {
			return 0, errors.New("truncated name")
		}
		l := int(msg[off])
		switch {
		case l == 0:
			return off + 1, nil
		case l&0xC0 == 0xC0:
			return off + 2, nil
		default:
			off += 1 + l
		}
	}
}

func parseDNSKEY(msg []byte, id uint16) (dnskeyResult, bool, error) {
	var r dnskeyResult
	if len(msg) < 12 || binary.BigEndian.Uint16(msg) != id {
		return r, false, errors.New("bad response")
	}
	flags := binary.BigEndian.Uint16(msg[2:])
	if flags&0x0200 != 0 {
		return r, true, nil // truncated: retry over TCP
	}
	if flags&0x8000 == 0 {
		return r, false, errors.New("not a DNS response")
	}
	if rcode := flags & 0xF; rcode == 3 {
		return r, false, errors.New("the domain does not exist (NXDOMAIN)")
	} else if rcode != 0 {
		return r, false, errors.New("resolver returned an error (SERVFAIL often means broken DNSSEC)")
	}
	r.validated = flags&0x0020 != 0
	qd := int(binary.BigEndian.Uint16(msg[4:]))
	an := int(binary.BigEndian.Uint16(msg[6:]))
	off := 12
	var err error
	for i := 0; i < qd; i++ {
		if off, err = skipName(msg, off); err != nil {
			return r, false, err
		}
		off += 4
	}
	seen := map[uint8]bool{}
	for i := 0; i < an; i++ {
		if off, err = skipName(msg, off); err != nil {
			return r, false, err
		}
		if off+10 > len(msg) {
			return r, false, errors.New("truncated record")
		}
		typ := binary.BigEndian.Uint16(msg[off:])
		rdlen := int(binary.BigEndian.Uint16(msg[off+8:]))
		off += 10
		if off+rdlen > len(msg) {
			return r, false, errors.New("truncated rdata")
		}
		if typ == typeDNSKEY && rdlen >= 4 {
			alg := msg[off+3]
			if !seen[alg] {
				seen[alg] = true
				r.algs = append(r.algs, alg)
			}
		}
		off += rdlen
	}
	return r, false, nil
}

func exchange(ctx context.Context, server string, q []byte, overTCP bool) ([]byte, error) {
	d := net.Dialer{Timeout: 4 * time.Second}
	network := "udp"
	if overTCP {
		network = "tcp"
	}
	conn, err := d.DialContext(ctx, network, server)
	if err != nil {
		return nil, err
	}
	defer conn.Close()
	conn.SetDeadline(time.Now().Add(5 * time.Second))
	if overTCP {
		pkt := binary.BigEndian.AppendUint16(nil, uint16(len(q)))
		if _, err := conn.Write(append(pkt, q...)); err != nil {
			return nil, err
		}
		var lb [2]byte
		if _, err := io.ReadFull(conn, lb[:]); err != nil {
			return nil, err
		}
		buf := make([]byte, binary.BigEndian.Uint16(lb[:]))
		_, err = io.ReadFull(conn, buf)
		return buf, err
	}
	if _, err := conn.Write(q); err != nil {
		return nil, err
	}
	buf := make([]byte, 4096)
	n, err := conn.Read(buf)
	return buf[:n], err
}

func queryDNSKEY(ctx context.Context, zone string) (dnskeyResult, error) {
	var lastErr error
	for _, srv := range resolvers {
		q, id, err := buildQuery(zone, typeDNSKEY)
		if err != nil {
			return dnskeyResult{}, err
		}
		resp, err := exchange(ctx, srv, q, false)
		if err != nil {
			lastErr = err
			continue
		}
		r, trunc, err := parseDNSKEY(resp, id)
		if trunc {
			if resp, err = exchange(ctx, srv, q, true); err == nil {
				r, _, err = parseDNSKEY(resp, id)
			}
		}
		if err != nil {
			lastErr = err
			continue
		}
		return r, nil
	}
	return dnskeyResult{}, lastErr
}
