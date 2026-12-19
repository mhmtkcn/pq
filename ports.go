// Copyright 2026 Mehmet Akcin
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"context"
	"errors"
	"io"
	"net"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

// Common TLS services beyond web and mail. Companies tend to forget these,
// and they are often the last classical-only endpoints left.
var extraPorts = []struct{ port, label string }{
	{"8443", "HTTPS (alternate port)"},
	{"4443", "HTTPS (alternate port)"},
	{"636", "LDAPS (directory)"},
	{"990", "FTPS"},
	{"3389", "Remote Desktop (RDP)"},
	{"5061", "SIP over TLS (VoIP)"},
	{"5223", "XMPP over TLS (chat)"},
	{"8883", "MQTT over TLS (IoT)"},
}

// rdpNegotiate does the X.224 exchange RDP needs before its TLS handshake:
// a connection request asking for TLS (and CredSSP), then the server's
// confirm. Nothing is logged in.
func rdpNegotiate(conn net.Conn) error {
	req := []byte{
		0x03, 0x00, 0x00, 0x13, // TPKT, length 19
		0x0e, 0xe0, 0x00, 0x00, 0x00, 0x00, 0x00, // X.224 connection request
		0x01, 0x00, 0x08, 0x00, 0x03, 0x00, 0x00, 0x00, // RDP_NEG_REQ: TLS | CredSSP
	}
	if _, err := conn.Write(req); err != nil {
		return err
	}
	hdr := make([]byte, 4)
	if _, err := io.ReadFull(conn, hdr); err != nil {
		return err
	}
	n := int(hdr[2])<<8 | int(hdr[3])
	if hdr[0] != 3 || n < 11 || n > 512 {
		return errors.New("not an RDP server")
	}
	body := make([]byte, n-4)
	if _, err := io.ReadFull(conn, body); err != nil {
		return err
	}
	if body[1]&0xf0 != 0xd0 { // X.224 connection confirm
		return errors.New("not an RDP server")
	}
	if len(body) >= 15 && body[7] == 0x03 { // RDP_NEG_FAILURE
		return errors.New("RDP server refused TLS (it only allows the legacy RDP encryption)")
	}
	return nil
}

func (c *Checker) portOpen(ctx context.Context, host, port string) (bool, error) {
	ctx, cancel := context.WithTimeout(ctx, 3*time.Second)
	defer cancel()
	conn, err := c.dialer.DialContext(ctx, "tcp", net.JoinHostPort(host, port))
	if err != nil {
		return false, err
	}
	conn.Close()
	return true, nil
}

// checkOtherPorts tests the common TLS service ports on the domain, but only
// the ones that are open: closed ports are skipped without a TLS attempt.
func (c *Checker) checkOtherPorts(ctx context.Context, domain string) Section {
	s := Section{
		ID:    "otherports",
		Title: "Other TLS services",
		Why:   "Directory (LDAPS), remote desktop, VoIP, chat, IoT and alternate HTTPS ports carry sensitive traffic too, and are often forgotten when the website is upgraded. We first check which of " + itoa(len(extraPorts)) + " common ports are open, and only test those.",
	}
	if _, err := c.resolver.LookupHost(ctx, domain); err != nil {
		s.Status = StNA
		s.Items = []Item{{Target: domain, Status: StNA, Summary: "No address records for this name."}}
		return s
	}
	items := make([]*Item, len(extraPorts))
	var guarded atomic.Bool
	var wg sync.WaitGroup
	for i, e := range extraPorts {
		wg.Add(1)
		go func(i int, port, label string) {
			defer wg.Done()
			if open, err := c.portOpen(ctx, domain, port); !open {
				if errors.Is(err, errGuarded) {
					guarded.Store(true)
				}
				return
			}
			p := c.probe(ctx, domain, port, false)
			it := tlsItem(domain+":"+port+" ("+label+")", domain, p)
			it.Summary = strings.Replace(it.Summary, "a browser offers", "a client offers", 1)
			if it.Status == StError {
				it.Summary = "Port is open, but no TLS handshake completed: " + it.Summary
			} else if it.Status != StReady {
				it.Fix = append(it.Fix, "Upgrade the TLS library or server software on this port to one with hybrid ML-KEM (OpenSSL 3.5+, BoringSSL, Go 1.24+, rustls 0.23+, recent Windows/SChannel), and make sure TLS 1.3 is on.")
			}
			items[i] = &it
		}(i, e.port, e.label)
	}
	wg.Wait()
	for _, it := range items {
		if it != nil {
			s.Items = append(s.Items, *it)
		}
	}
	if len(s.Items) == 0 {
		s.Status = StNA
		s.Items = []Item{{Target: domain, Status: StNA, Summary: "None of the common TLS service ports are open on this name."}}
		if guarded.Load() {
			s.Items[0].Summary = friendlyErr(errGuarded)
		}
		return s
	}
	s.Status = rollup(s.Items)
	return s
}
