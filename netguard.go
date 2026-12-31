// Copyright 2026 Mehmet Akcin
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"errors"
	"fmt"
	"net"
	"net/netip"
	"slices"
	"strings"
	"sync"
	"time"
)

// Which addresses the checker may connect to, and on which ports.

// reservedNets are the special-purpose ranges that are never a public server
// (the IANA special-purpose address registries, plus multicast).
var reservedNets = mustPrefixes(
	"0.0.0.0/8", "10.0.0.0/8", "100.64.0.0/10", "127.0.0.0/8", "169.254.0.0/16", "172.16.0.0/12",
	"192.0.0.0/24", "192.0.2.0/24", "192.88.99.0/24", "192.168.0.0/16", "198.18.0.0/15",
	"198.51.100.0/24", "203.0.113.0/24", "224.0.0.0/4", "240.0.0.0/4",
	"2001::/23", "2001:db8::/32", "2002::/16", "3fff::/20",
)

var (
	globalV6 = netip.MustParsePrefix("2000::/3")     // the only public IPv6 space in use
	nat64    = netip.MustParsePrefix("64:ff9b::/96") // an IPv4 address in the last 32 bits
)

func mustPrefixes(list ...string) []netip.Prefix {
	out := make([]netip.Prefix, len(list))
	for i, s := range list {
		out[i] = netip.MustParsePrefix(s)
	}
	return out
}

func inNets(a netip.Addr, nets []netip.Prefix) bool {
	return slices.ContainsFunc(nets, func(p netip.Prefix) bool { return p.Contains(a) })
}

// plainAddr removes the IPv6 wrapping from an IPv4 address: ::ffff:a.b.c.d,
// and the NAT64 form that IPv6-only networks use to reach IPv4 servers.
func plainAddr(a netip.Addr) netip.Addr {
	a = a.Unmap()
	if nat64.Contains(a) {
		b := a.As16()
		return netip.AddrFrom4([4]byte(b[12:]))
	}
	return a
}

func publicAddr(a netip.Addr) bool {
	a = plainAddr(a)
	if !a.IsValid() || a.Zone() != "" || a.Is6() && !globalV6.Contains(a) {
		return false
	}
	return !inNets(a, reservedNets)
}

// errGuarded is returned for a port that isn't open to everyone on this
// checker's own machine or on a network that trusts it.
var errGuarded = errors.New("only the web and mail ports are tested on this network")

// guardedPorts are still tested there: the services that are public anyway.
var guardedPorts = []string{"443", "25"}

// netGuard protects this machine and the networks that trust it. Firewalls
// there let the checker's address through, so without it anyone could use the
// checker to look at ports they can't reach themselves.
type netGuard struct {
	nets []netip.Prefix
	mu   sync.Mutex
	own  []netip.Addr
	at   time.Time
}

func (g *netGuard) allow(a netip.Addr, port string) bool {
	if g == nil || slices.Contains(guardedPorts, port) {
		return true
	}
	a = plainAddr(a)
	return !a.IsLoopback() && !inNets(a, g.nets) && !slices.Contains(g.ownAddrs(), a)
}

// ownAddrs are this machine's addresses, looked up again every few minutes.
func (g *netGuard) ownAddrs() []netip.Addr {
	g.mu.Lock()
	defer g.mu.Unlock()
	if time.Since(g.at) > 5*time.Minute {
		if own := localAddrs(); len(own) > 0 {
			g.own = own
		}
		g.at = time.Now()
	}
	return g.own
}

// localAddrs lists the interface addresses. A sandboxed service may not be
// allowed to ask for those, so it also looks at which source address the
// system picks for the internet. Connecting a UDP socket sends nothing.
func localAddrs() (out []netip.Addr) {
	if ifs, err := net.InterfaceAddrs(); err == nil {
		for _, i := range ifs {
			if p, err := netip.ParsePrefix(i.String()); err == nil {
				out = append(out, p.Addr().Unmap())
			}
		}
	}
	for _, to := range []string{"8.8.8.8:53", "[2001:4860:4860::8888]:53"} {
		if c, err := net.Dial("udp", to); err == nil {
			out = append(out, c.LocalAddr().(*net.UDPAddr).AddrPort().Addr().Unmap())
			c.Close()
		}
	}
	return out
}

// GuardNetworks limits the checker to public ports on its own machine and on nets.
func (c *Checker) GuardNetworks(nets []netip.Prefix) { c.guard = &netGuard{nets: nets} }

// parseNets reads a comma-separated list of networks or single addresses.
func parseNets(s string) ([]netip.Prefix, error) {
	var out []netip.Prefix
	for _, f := range strings.FieldsFunc(s, func(r rune) bool { return r == ',' || r == ' ' }) {
		p, err := netip.ParsePrefix(f)
		if err != nil {
			a, aerr := netip.ParseAddr(f)
			if aerr != nil {
				return nil, fmt.Errorf("%q is not a network like 192.0.2.0/24", f)
			}
			p = netip.PrefixFrom(a, a.BitLen())
		}
		out = append(out, p.Masked())
	}
	return out, nil
}
