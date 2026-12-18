package main

import (
	"context"
	"net"
	"testing"
	"time"
)

// Replies that used to crash the whole server (slice out of range).

func TestRSABitsMalformed(t *testing.T) {
	for _, k := range [][]byte{{255, 1, 2, 3}, {0}, {0, 0}, {0, 0xff, 0xff, 1}, {3, 1, 0, 1}} {
		if got := rsaBits(k); got != 0 || panicsRecovered.Load() != 0 {
			t.Errorf("rsaBits(%x) = %d, want 0", k, got)
		}
	}
}

func TestQUICMalformedReply(t *testing.T) {
	for name, reply := range map[string][]byte{
		"long source connection ID": append([]byte{0xC0, 0, 0, 0, 1, 0, 255}, make([]byte, 20)...),
		"huge token length":         append([]byte{0xC0, 0, 0, 0, 1, 0, 0, 0x7f, 0xff}, make([]byte, 20)...),
		"8-byte token length":       append([]byte{0xC0, 0, 0, 0, 1, 0, 0, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff}, make([]byte, 20)...),
	} {
		t.Run(name, func(t *testing.T) {
			pc, err := net.ListenPacket("udp", "127.0.0.1:0")
			if err != nil {
				t.Fatal(err)
			}
			defer pc.Close()
			go func() {
				b := make([]byte, 2000)
				if _, a, err := pc.ReadFrom(b); err == nil {
					pc.WriteTo(reply, a)
				}
			}()
			_, port, _ := net.SplitHostPort(pc.LocalAddr().String())
			ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
			defer cancel()
			if _, err := NewChecker(false).quicGroup(ctx, "127.0.0.1", port, nil); err == nil {
				t.Error("want an error for a malformed reply")
			}
		})
	}
}

func FuzzParsers(f *testing.F) {
	f.Add([]byte{255, 1, 2, 3})
	f.Add([]byte{0, 1, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0})
	f.Add([]byte{2, 0, 0, 40})
	f.Fuzz(func(t *testing.T, b []byte) {
		before := panicsRecovered.Load()
		defer func() {
			if panicsRecovered.Load() != before {
				t.Fatalf("a parser panicked on %x", b)
			}
		}()
		rsaBits(b)
		parseRRs(b, 0)
		parseDNSKEY(b, 0)
		parseHTTPSRR(b)
		parseCAA(b)
		serverHelloGroup(b)
		quicFrames(b, map[uint64][]byte{})
	})
}
