// Copyright 2026 Mehmet Akcin
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"fmt"
	"time"
)

// A site owner pastes a small piece of HTML and their page shows this badge,
// linked to the full result. It is drawn from the latest standard check in
// the score history, so it survives restarts.
const (
	badgeRefresh = 7 * 24 * time.Hour  // a displayed badge older than this is checked again
	badgeMaxAge  = 30 * 24 * time.Hour // after this with no fresh check it stops showing a result
)

// badgeSVG draws the badge: the name on the left; on the right a white check
// mark and the score on green when the domain is ready, otherwise the
// verdict and score on amber or red. Any other status is drawn grey with
// the status as its text.
func badgeSVG(status string, score int, grade string) []byte {
	text, color := status, "#6b7280"
	switch status {
	case StReady:
		text, color = fmt.Sprintf("%d/100 · %s", score, grade), "#137a4b"
	case StPartial:
		text, color = fmt.Sprintf("partly ready · %d/100", score), "#9a6200"
	case StNotReady:
		text, color = fmt.Sprintf("not ready · %d/100", score), "#b3261e"
	}
	const lw, h = 96, 28
	tw := len([]rune(text)) * 7 // Verdana 11.5px is about 7px a character; textLength pins it
	tx := lw + 10
	check := ""
	if status == StReady {
		check = fmt.Sprintf(`<circle cx="%d" cy="14" r="8" fill="#fff"/><path d="m%d 14.2 2.6 2.6 5-5.4" fill="none" stroke="%s" stroke-width="2.2" stroke-linecap="round" stroke-linejoin="round"/>`, lw+18, lw+14, color)
		tx = lw + 32
	}
	w := tx + tw + 10
	label := "PQ Ready: " + text
	if status == StReady {
		label = "PQ Ready: post-quantum ready, " + text
	}
	return []byte(fmt.Sprintf(`<svg xmlns="http://www.w3.org/2000/svg" width="%d" height="%d" role="img" aria-label="%s"><title>%s</title>`+
		`<clipPath id="r"><rect width="%d" height="%d" rx="6"/></clipPath><g clip-path="url(#r)"><rect width="%d" height="%d" fill="#0f2a4a"/><rect x="%d" width="%d" height="%d" fill="%s"/></g>`+
		`<g transform="translate(8 6) scale(.0625)"><path fill="#fff" fill-rule="evenodd" d="M68 100a60 60 0 1 0 120 0a60 60 0 1 0 -120 0Z M98 100a30 30 0 1 0 60 0a30 30 0 1 0 -60 0Z"/><path fill="#fff" d="M68 40h30v176H68zM158 40h30v176h-30z"/><path fill="#14b8b8" d="M114 100a14 14 0 1 0 28 0a14 14 0 1 0 -28 0Z"/></g>`+
		`%s<g fill="#fff" font-family="Verdana,DejaVu Sans,Geneva,sans-serif" font-size="11.5"><text x="30" y="18" font-weight="bold" textLength="58">PQ Ready</text><text x="%d" y="18" textLength="%d">%s</text></g></svg>`,
		w, h, label, label, w, h, lw, h, lw, w-lw, h, color, check, tx, tw, text))
}
