// Copyright 2026 Mehmet Akcin
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"bufio"
	"errors"
	"strings"
	"unicode"
	"unicode/utf8"
)

// Limits on what a tested server can make the checker hold in memory or
// keep in a saved result.
const (
	maxLine       = 4 << 10   // one line of an SMTP or SSH greeting
	maxReplyLines = 100       // lines in one SMTP reply
	maxHeaders    = 256 << 10 // all HTTP response headers together
	maxFact       = 300       // characters of one header shown in a result
	maxText       = 4000      // characters of any other text in a result
	maxQUICHello  = 64 << 10  // handshake data in QUIC Initial packets
	maxQUICPieces = 256       // pieces that data may arrive in
	maxTLSRecords = 200       // TLS records one handshake message may take
)

var errTooLong = errors.New("the server sent more than this protocol allows")

// readLine reads one line of at most maxLine bytes, newline included. The
// reader must have a buffer of maxLine bytes.
func readLine(br *bufio.Reader) (string, error) {
	b, err := br.ReadSlice('\n')
	if errors.Is(err, bufio.ErrBufferFull) {
		return "", errTooLong
	}
	if err != nil {
		return "", err
	}
	return string(b), nil
}

// clip shortens s to n bytes without cutting a character in half.
func clip(s string, n int) string {
	if len(s) <= n {
		return s
	}
	for n > 0 && !utf8.RuneStart(s[n]) {
		n--
	}
	return strings.Clone(s[:n]) + "…" // Clone, so the long string can be freed
}

// cleanText makes text from a tested server safe to print: line breaks and
// tabs become a space, and other control characters go, along with the marks
// that reverse the direction of text. In a terminal or a CI log they could
// change what the reader sees.
func cleanText(s string) string {
	if !strings.ContainsFunc(s, unsafeRune) {
		return s
	}
	s = strings.NewReplacer("\r\n", " ", "\n", " ", "\r", " ", "\t", " ").Replace(s)
	return strings.Map(func(r rune) rune {
		if unsafeRune(r) {
			return -1
		}
		return r
	}, s)
}

func unsafeRune(r rune) bool { return unicode.IsControl(r) || unicode.Is(unicode.Bidi_Control, r) }

// clipSections cleans and bounds every piece of text in a result, whatever
// its source.
func clipSections(secs []Section) {
	for i := range secs {
		for j := range secs[i].Items {
			it := &secs[i].Items[j]
			it.Target, it.Summary = clip(cleanText(it.Target), maxFact), clip(cleanText(it.Summary), maxText)
			for k, v := range it.Facts {
				it.Facts[k] = clip(cleanText(v), maxText)
			}
			for k, v := range it.Fix {
				it.Fix[k] = clip(cleanText(v), maxText)
			}
		}
	}
}
