// Copyright 2026 Mehmet Akcin
// SPDX-License-Identifier: Apache-2.0

package main

// Share images (Open Graph, 1200x630 PNG) for result links, drawn with the
// standard library only: a 5x7 pixel font, scaled up, and a score ring.

import (
	"bytes"
	"image"
	"image/color"
	"image/png"
	"math"
	"strings"
)

var font5x7 = map[rune][7]uint8{
	'0': {14, 17, 19, 21, 25, 17, 14}, '1': {4, 12, 4, 4, 4, 4, 14}, '2': {14, 17, 1, 2, 4, 8, 31}, '3': {30, 1, 1, 14, 1, 1, 30},
	'4': {2, 6, 10, 18, 31, 2, 2}, '5': {31, 16, 30, 1, 1, 17, 14}, '6': {6, 8, 16, 30, 17, 17, 14}, '7': {31, 1, 2, 4, 8, 8, 8},
	'8': {14, 17, 17, 14, 17, 17, 14}, '9': {14, 17, 17, 15, 1, 2, 12},
	'A': {14, 17, 17, 31, 17, 17, 17}, 'B': {30, 17, 17, 30, 17, 17, 30}, 'C': {14, 17, 16, 16, 16, 17, 14}, 'D': {28, 18, 17, 17, 17, 18, 28},
	'E': {31, 16, 16, 30, 16, 16, 31}, 'F': {31, 16, 16, 30, 16, 16, 16}, 'G': {14, 17, 16, 23, 17, 17, 15}, 'H': {17, 17, 17, 31, 17, 17, 17},
	'I': {14, 4, 4, 4, 4, 4, 14}, 'J': {7, 2, 2, 2, 2, 18, 12}, 'K': {17, 18, 20, 24, 20, 18, 17}, 'L': {16, 16, 16, 16, 16, 16, 31},
	'M': {17, 27, 21, 21, 17, 17, 17}, 'N': {17, 17, 25, 21, 19, 17, 17}, 'O': {14, 17, 17, 17, 17, 17, 14}, 'P': {30, 17, 17, 30, 16, 16, 16},
	'Q': {14, 17, 17, 17, 21, 18, 13}, 'R': {30, 17, 17, 30, 20, 18, 17}, 'S': {15, 16, 16, 14, 1, 1, 30}, 'T': {31, 4, 4, 4, 4, 4, 4},
	'U': {17, 17, 17, 17, 17, 17, 14}, 'V': {17, 17, 17, 17, 17, 10, 4}, 'W': {17, 17, 17, 21, 21, 21, 10}, 'X': {17, 17, 10, 4, 10, 17, 17},
	'Y': {17, 17, 10, 4, 4, 4, 4}, 'Z': {31, 1, 2, 4, 8, 16, 31},
	'.': {0, 0, 0, 0, 0, 12, 12}, '-': {0, 0, 0, 31, 0, 0, 0}, '+': {0, 4, 4, 31, 4, 4, 0}, '/': {1, 2, 2, 4, 8, 8, 16},
	':': {0, 12, 12, 0, 12, 12, 0}, '?': {14, 17, 1, 2, 4, 0, 4}, '\'': {4, 4, 8, 0, 0, 0, 0}, '(': {2, 4, 8, 8, 8, 4, 2},
	')': {8, 4, 2, 2, 2, 4, 8}, '·': {0, 0, 0, 12, 12, 0, 0}, ',': {0, 0, 0, 0, 12, 4, 8}, ' ': {},
}

var (
	ogBG    = color.RGBA{11, 18, 32, 255}
	ogPanel = color.RGBA{22, 32, 52, 255}
	ogInk   = color.RGBA{241, 245, 249, 255}
	ogMuted = color.RGBA{148, 163, 184, 255}
	ogBlue  = color.RGBA{96, 128, 255, 255}
)

func gradeColor(g string) color.RGBA {
	switch {
	case strings.HasPrefix(g, "A"):
		return color.RGBA{34, 197, 94, 255}
	case g == "B":
		return ogBlue
	case g == "C":
		return color.RGBA{245, 158, 11, 255}
	case g == "":
		return ogMuted
	}
	return color.RGBA{239, 68, 68, 255}
}

func fillRect(img *image.RGBA, x0, y0, x1, y1 int, c color.RGBA) {
	r := image.Rect(x0, y0, x1, y1).Intersect(img.Bounds())
	for y := r.Min.Y; y < r.Max.Y; y++ {
		for x := r.Min.X; x < r.Max.X; x++ {
			img.SetRGBA(x, y, c)
		}
	}
}

func textWidth(s string, scale int) int { return len([]rune(s))*6*scale - scale }

// drawText writes s in the pixel font; lowercase is drawn as capitals.
func drawText(img *image.RGBA, s string, x, y, scale int, c color.RGBA) {
	for _, r := range strings.ToUpper(s) {
		g, ok := font5x7[r]
		if !ok {
			g = font5x7['?']
		}
		for row := 0; row < 7; row++ {
			for col := 0; col < 5; col++ {
				if g[row]&(1<<(4-col)) != 0 {
					fillRect(img, x+col*scale, y+row*scale, x+(col+1)*scale, y+(row+1)*scale, c)
				}
			}
		}
		x += 6 * scale
	}
}

// fitScale is the largest scale (up to max) at which s fits in width.
func fitScale(s string, width, max int) int {
	for sc := max; sc > 1; sc-- {
		if textWidth(s, sc) <= width {
			return sc
		}
	}
	return 1
}

func blend(a, b color.RGBA, t float64) color.RGBA {
	m := func(x, y uint8) uint8 { return uint8(float64(x)*(1-t) + float64(y)*t) }
	return color.RGBA{m(a.R, b.R), m(a.G, b.G), m(a.B, b.B), 255}
}

// drawRing draws a score ring, filled clockwise from the top, with soft
// (anti-aliased) edges.
func drawRing(img *image.RGBA, cx, cy, r, w float64, frac float64, on, off color.RGBA) {
	for y := int(cy - r - 2); y <= int(cy+r+2); y++ {
		for x := int(cx - r - 2); x <= int(cx+r+2); x++ {
			dx, dy := float64(x)+.5-cx, float64(y)+.5-cy
			d := math.Hypot(dx, dy)
			cov := math.Min(1, math.Min(d-(r-w)+.5, r-d+.5))
			if cov <= 0 {
				continue
			}
			ang := math.Atan2(dx, -dy) // 0 at top, clockwise
			if ang < 0 {
				ang += 2 * math.Pi
			}
			c := off
			if ang/(2*math.Pi) <= frac {
				c = on
			}
			bg := img.RGBAAt(x, y)
			img.SetRGBA(x, y, blend(bg, c, math.Min(1, cov)))
		}
	}
}

// ogImage draws the share card for a result. With r nil it draws the
// generic card for the site.
func ogImage(r *Report, host string) []byte {
	const W, H = 1200, 630
	img := image.NewRGBA(image.Rect(0, 0, W, H))
	fillRect(img, 0, 0, W, H, ogBG)
	fillRect(img, 0, 0, W, 10, ogBlue)

	// brand
	fillRect(img, 70, 62, 118, 110, ogBlue)
	drawText(img, "PQ READY", 136, 66, 6, ogInk)

	if r == nil || r.Score.Incomplete {
		drawText(img, "IS YOUR BUSINESS", 70, 220, 12, ogInk)
		drawText(img, "QUANTUM-READY?", 70, 330, 12, ogInk)
		drawText(img, "Free 30-second quantum risk assessment", 70, 470, 4, ogMuted)
		drawText(img, host, 70, 540, 5, ogBlue)
	} else {
		gc := gradeColor(r.Score.Grade)
		cx, cy := 300.0, 360.0
		drawRing(img, cx, cy, 170, 26, float64(r.Score.Value)/100, gc, ogPanel)
		num := itoa(r.Score.Value)
		ns := 16
		drawText(img, num, int(cx)-textWidth(num, ns)/2, int(cy)-7*ns/2-18, ns, ogInk)
		g := r.Score.Grade
		drawText(img, "/100 · "+g, int(cx)-textWidth("/100 · "+g, 4)/2, int(cy)+7*ns/2-6, 4, gc)

		x := 540
		ds := fitScale(r.Domain, W-x-60, 10)
		drawText(img, r.Domain, x, 230, ds, ogInk)
		verdict := map[string]string{StReady: "Post-quantum ready", StPartial: "Partly ready", StNotReady: "Not ready", StError: "Couldn't check"}[r.Overall]
		vc := map[string]color.RGBA{StReady: gradeColor("A"), StPartial: gradeColor("C"), StNotReady: gradeColor("F")}[r.Overall]
		if vc.A == 0 {
			vc = ogMuted
		}
		drawText(img, verdict, x, 230+7*ds+40, fitScale(verdict, W-x-60, 6), vc)
		line := "checked " + r.CheckedAt.Format("2 Jan 2006")
		drawText(img, line, x, 470, 4, ogMuted)
		drawText(img, host, x, 540, 4, ogBlue)
	}
	var buf bytes.Buffer
	(&png.Encoder{CompressionLevel: png.BestCompression}).Encode(&buf, img)
	return buf.Bytes()
}

// iconPNG is the PQ Ready logo as a size x size PNG: the favicon for browsers
// and crawlers that ask for /favicon.ico, and (full-bleed, which iOS rounds
// itself) the home-screen icon. It mirrors web/icon.svg: a p and a q sharing
// one bowl, with a teal dot in the counter.
func iconPNG(size int, background bool) []byte {
	img := image.NewRGBA(image.Rect(0, 0, size, size))
	k := float64(size) / 256
	navy := color.RGBA{15, 42, 74, 255}
	white := color.RGBA{255, 255, 255, 255}
	teal := color.RGBA{20, 184, 184, 255}
	tile := func(x, y float64) bool { // 256-unit space; rounded corners unless full-bleed
		if background {
			return true
		}
		cx, cy := math.Min(math.Max(x, 56), 200), math.Min(math.Max(y, 56), 200)
		return math.Hypot(x-cx, y-cy) <= 56
	}
	glyph := func(x, y float64) bool {
		d := math.Hypot(x-128, y-100)
		if d >= 30 && d <= 60 {
			return true
		}
		return y >= 40 && y <= 216 && ((x >= 68 && x <= 98) || (x >= 158 && x <= 188))
	}
	for y := 0; y < size; y++ {
		for x := 0; x < size; x++ {
			var n, w, t int
			for sy := 0; sy < 4; sy++ {
				for sx := 0; sx < 4; sx++ {
					px, py := (float64(x)+(float64(sx)+.5)/4)/k, (float64(y)+(float64(sy)+.5)/4)/k
					if !tile(px, py) {
						continue
					}
					n++
					switch {
					case math.Hypot(px-128, py-100) <= 14:
						t++
					case glyph(px, py):
						w++
					}
				}
			}
			if n == 0 {
				continue
			}
			c := color.RGBA{}
			c = blend(c, navy, 1)
			c = blend(c, white, float64(w)/float64(n))
			c = blend(c, teal, float64(t)/float64(n))
			a := float64(n) / 16 // image.RGBA is premultiplied
			c = color.RGBA{uint8(float64(c.R) * a), uint8(float64(c.G) * a), uint8(float64(c.B) * a), uint8(255 * a)}
			img.SetRGBA(x, y, c)
		}
	}
	var buf bytes.Buffer
	png.Encode(&buf, img)
	return buf.Bytes()
}

// icoFile wraps PNG images in the .ico container browsers expect at /favicon.ico.
func icoFile(pngs map[int][]byte, sizes ...int) []byte {
	var b bytes.Buffer
	le16 := func(v int) { b.WriteByte(byte(v)); b.WriteByte(byte(v >> 8)) }
	le32 := func(v int) { le16(v & 0xffff); le16(v >> 16) }
	le16(0)
	le16(1)
	le16(len(sizes))
	off := 6 + 16*len(sizes)
	for _, sz := range sizes {
		b.WriteByte(byte(sz % 256)) // 256 is written as 0
		b.WriteByte(byte(sz % 256))
		b.WriteByte(0)
		b.WriteByte(0)
		le16(1)
		le16(32)
		le32(len(pngs[sz]))
		le32(off)
		off += len(pngs[sz])
	}
	for _, sz := range sizes {
		b.Write(pngs[sz])
	}
	return b.Bytes()
}
