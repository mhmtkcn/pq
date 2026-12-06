// Copyright 2026 Mehmet Akcin
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"bytes"
	"image/png"
	"os"
	"testing"
	"time"
)

func TestOGImage(t *testing.T) {
	r := &Report{Domain: "akcin.net", Overall: StPartial, CheckedAt: time.Date(2026, 12, 6, 0, 0, 0, 0, time.UTC), Score: Score{Value: 87, Grade: "A"}}
	for _, rep := range []*Report{r, nil} {
		b := ogImage(rep, "pq.akcin.net")
		img, err := png.Decode(bytes.NewReader(b))
		if err != nil || img.Bounds().Dx() != 1200 || img.Bounds().Dy() != 630 {
			t.Fatalf("share image: %v %v", err, img.Bounds())
		}
		if p := os.Getenv("OG_OUT"); p != "" && rep != nil {
			os.WriteFile(p, b, 0o644)
		}
	}
}
