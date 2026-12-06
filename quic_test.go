// Copyright 2026 Mehmet Akcin
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"bytes"
	"encoding/hex"
	"testing"
)

// RFC 9001 Appendix A.1: Initial keys for DCID 0x8394c8f03e515708.
func TestQUICInitialKeys(t *testing.T) {
	dcid, _ := hex.DecodeString("8394c8f03e515708")
	_, _, raw := initialKeys(dcid)
	want := []string{"1f369613dd76d5467730efcbe3b1a22d", "fa044b2f42a3fd3b46fb255c", "9f50449e04a0e810283a1e9933adedd2"}
	for i, w := range want {
		if got := hex.EncodeToString(raw[i]); got != w {
			t.Errorf("key %d = %s, want %s", i, got, w)
		}
	}
}

func TestQUICSealOpenRoundTrip(t *testing.T) {
	dcid := []byte{1, 2, 3, 4, 5, 6, 7, 8}
	ck, _, _ := initialKeys(dcid)
	payload := []byte{0x06, 0x00, 0x03, 'a', 'b', 'c'}
	pkt := sealInitial(ck, dcid, dcid, nil, 7, payload)
	if len(pkt) < 1200 {
		t.Fatalf("packet is %d bytes, want at least 1200", len(pkt))
	}
	// header: 1 + 4 + 1+8 + 1+8 + token len(1) + length(2)
	pnOff := 1 + 4 + 9 + 9 + 1 + 2
	length := int(pkt[pnOff-2]&0x3f)<<8 | int(pkt[pnOff-1])
	got, err := openLong(ck, pkt, pnOff, length)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.HasPrefix(got, payload) {
		t.Fatalf("payload = %x", got[:8])
	}
	crypto := map[uint64][]byte{}
	if err := quicFrames(got, crypto); err != nil || string(assemble(crypto)) != "abc" {
		t.Fatalf("frames: %v %q", err, assemble(crypto))
	}
}

func TestVarint(t *testing.T) {
	for _, v := range []uint64{0, 63, 64, 16383, 16384, 1 << 29, 1 << 40} {
		b := appendVarint(nil, v)
		got, n, ok := readVarint(b)
		if !ok || got != v || n != len(b) {
			t.Errorf("varint %d: got %d (%d bytes)", v, got, n)
		}
	}
}

func TestH3Port(t *testing.T) {
	for in, want := range map[string]string{`h3=":443"; ma=86400`: "443", `h2=":443", h3=":8443"`: "8443", `h3-29=":443"`: "", `h3="alt.example.com:443"`: ""} {
		got, _ := h3Port(&httpInfo{altSvc: in})
		if got != want {
			t.Errorf("h3Port(%q) = %q, want %q", in, got, want)
		}
	}
}
