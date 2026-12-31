package main

import (
	"testing"
	"time"
)

func TestRevisedNISTTimeline(t *testing.T) {
	for _, tc := range []struct {
		fact string
		want bool
	}{
		{"", false}, {"Certificate key: ECDSA P-256", true},
	} {
		f := map[string]string{"Key exchange": "X25519MLKEM768 (hybrid post-quantum)"}
		if tc.fact != "" {
			f[nistDeprecatedECC] = tc.fact
		}
		r := &Report{Sections: []Section{{ID: "web", Counted: true, Items: []Item{{Target: "example.com:443", Status: StReady, Facts: f}}}}}
		found := false
		for _, d := range buildDeadlines(r, time.Date(2028, 1, 1, 0, 0, 0, 0, time.UTC)) {
			if d.ID == "nist-ecc" {
				found = true
				if d.Status != "past" {
					t.Fatal(d)
				}
			}
			for _, m := range d.Milestones {
				if m.Source == srcNIST && m.Date == "2035" {
					t.Fatal("stale NIST date", m)
				}
			}
		}
		if found != tc.want {
			t.Fatalf("deprecated warning = %v, want %v", found, tc.want)
		}
	}
}
