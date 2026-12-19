package main

import (
	"context"
	"crypto/tls"
	"errors"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"regexp"
	"runtime"
	"strings"
	"testing"
)

func TestPublicAddr(t *testing.T) {
	for a, want := range map[string]bool{
		"8.8.8.8": true, "2606:4700::1111": true, "64:ff9b::808:808": true, "::ffff:8.8.8.8": true,
		"0.1.2.3": false, "10.0.0.1": false, "100.64.0.1": false, "127.0.0.1": false, "169.254.169.254": false,
		"172.16.0.1": false, "192.168.1.1": false, "192.0.2.1": false, "224.0.0.1": false, "255.255.255.255": false,
		"::": false, "::1": false, "::127.0.0.1": false, "::ffff:10.0.0.1": false, "64:ff9b::a00:1": false,
		"64:ff9b::7f00:1": false, "2002:7f00:1::": false, "2001::1": false, "fc00::1": false, "fe80::1": false,
		"fe80::1%eth0": false, "fec0::1": false, "ff02::1": false, "100::1": false,
	} {
		if got := publicAddr(netip.MustParseAddr(a)); got != want {
			t.Errorf("publicAddr(%s) = %v, want %v", a, got, want)
		}
	}
}

func TestNetGuard(t *testing.T) {
	nets, err := parseNets("198.51.100.0/24, 2001:db8::/32,203.0.113.9")
	if err != nil || len(nets) != 3 {
		t.Fatal(nets, err)
	}
	if _, err := parseNets("example"); err == nil {
		t.Error("accepted a network that isn't one")
	}
	g := &netGuard{nets: nets}
	for _, c := range []struct {
		ip, port string
		want     bool
	}{
		{"198.51.100.7", "443", true}, {"198.51.100.7", "25", true}, {"198.51.100.7", "22", false},
		{"::ffff:198.51.100.7", "22", false}, {"64:ff9b::c633:6407", "22", false},
		{"203.0.113.9", "3389", false}, {"203.0.113.10", "3389", true}, {"2001:db8::1", "22", false},
		{"127.0.0.1", "22", false}, // this machine, without being listed
		{"8.8.8.8", "22", true},
	} {
		if got := g.allow(netip.MustParseAddr(c.ip), c.port); got != c.want {
			t.Errorf("allow(%s, %s) = %v, want %v", c.ip, c.port, got, c.want)
		}
	}
	// and through the dialer every probe uses
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	c := NewChecker(false)
	c.GuardNetworks(nil)
	if _, err := c.dialer.Dial("tcp", l.Addr().String()); !errors.Is(err, errGuarded) {
		t.Errorf("dialing our own machine: got %v, want errGuarded", err)
	}
}

// A server that never ends its line must not fill the checker's memory.
func TestEndlessLine(t *testing.T) {
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	go func() {
		chunk := []byte(strings.Repeat("A", 1<<20))
		for {
			conn, err := l.Accept()
			if err != nil {
				return
			}
			go func() {
				defer conn.Close()
				for range 100 {
					if _, err := conn.Write(chunk); err != nil {
						return
					}
				}
			}()
		}
	}()
	host, port, _ := net.SplitHostPort(l.Addr().String())
	c := NewChecker(false)
	for name, probe := range map[string]func() error{
		"SMTP": func() error {
			_, err := c.handshake(context.Background(), host, port, true, &tls.Config{InsecureSkipVerify: true})
			return err
		},
		"SSH": func() error { _, err := c.sshKex(context.Background(), host, port); return err },
	} {
		var before, after runtime.MemStats
		runtime.ReadMemStats(&before)
		err := probe()
		runtime.ReadMemStats(&after)
		if !errors.Is(err, errTooLong) {
			t.Errorf("%s: got %v, want errTooLong", name, err)
		}
		if mb := (after.TotalAlloc - before.TotalAlloc) >> 20; mb > 5 {
			t.Errorf("%s: used %d MB on an endless line", name, mb)
		}
	}
}

func TestHeadersBounded(t *testing.T) {
	size := 100 << 10
	s := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Server", strings.Repeat("B", size))
	}))
	defer s.Close()
	host := strings.TrimPrefix(s.URL, "https://")
	if i := NewChecker(false).httpFacts(context.Background(), host); i == nil || len(i.server) > maxFact+3 {
		t.Error("a long Server header was kept, or the reply was lost")
	}
	size = 2 << 20
	if NewChecker(false).httpFacts(context.Background(), host) != nil {
		t.Error("accepted 2 MB of headers")
	}
}

func TestQUICHelloBounded(t *testing.T) {
	held, n := map[uint64][]byte{}, 0
	var err error
	for ; err == nil && n < 1000; n++ {
		f := appendVarint([]byte{0x06}, uint64(n*1000))
		f = append(appendVarint(f, 1000), make([]byte, 1000)...)
		err = quicFrames(f, held)
	}
	if !errors.Is(err, errTooLong) || n > 100 {
		t.Errorf("kept %d KB of handshake data, err %v", n, err)
	}
}

// Every inline script must be in the policy, and nothing may need the
// 'unsafe-inline' that would let an injected script run too.
func TestScriptPolicy(t *testing.T) {
	s, err := newServer(serverConfig{})
	if err != nil {
		t.Fatal(err)
	}
	h := securityHeaders(s.routes(), s.pages.scripts, false)
	for p := range s.pages.files {
		if !strings.HasSuffix(p, ".html") {
			continue
		}
		for _, lang := range languages {
			w := httptest.NewRecorder()
			h.ServeHTTP(w, httptest.NewRequest("GET", p+"?lang="+lang, nil))
			csp := w.Header().Get("Content-Security-Policy")
			policy, _, _ := strings.Cut(csp[strings.Index(csp, "script-src"):], ";")
			if strings.Contains(policy, "unsafe") {
				t.Fatalf("script policy is open: %s", policy)
			}
			for _, sum := range strings.Fields(scriptHashes(map[string][]byte{"x.html": w.Body.Bytes()})) {
				if !strings.Contains(policy, sum) {
					t.Errorf("%s in %s: an inline script isn't in the policy", p, lang)
				}
			}
		}
		if m := regexp.MustCompile(`<[^>]+\son[a-z]+=["'][^>]*>`).Find(s.pages.files[p]); m != nil {
			t.Errorf("%s: the policy blocks inline handlers: %s", p, m)
		}
	}
}
