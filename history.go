// Copyright 2026 Mehmet Akcin
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"bufio"
	"encoding/json"
	"os"
	"path/filepath"
	"sync"
	"time"
)

// HistoryPoint is one past score for a domain.
type HistoryPoint struct {
	At      time.Time `json:"at"`
	Score   int       `json:"score"`
	Grade   string    `json:"grade"`
	Overall string    `json:"overall"`
}

const historyKeep = 60 // points kept per domain

// history keeps every domain's score over time, so a result can show its
// trend. It's an append-only JSON-lines file, read once at start.
type history struct {
	mu   sync.Mutex
	path string
	m    map[string][]HistoryPoint
}

type historyLine struct {
	Domain string `json:"d"`
	HistoryPoint
}

func openHistory(dir string) (*history, error) {
	h := &history{path: filepath.Join(dir, "history.jsonl"), m: map[string][]HistoryPoint{}}
	f, err := os.Open(h.path)
	if os.IsNotExist(err) {
		return h, nil
	}
	if err != nil {
		return nil, err
	}
	defer f.Close()
	lines := 0
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		var l historyLine
		if json.Unmarshal(sc.Bytes(), &l) == nil && l.Domain != "" {
			h.m[l.Domain] = append(h.m[l.Domain], l.HistoryPoint)
			lines++
		}
	}
	kept := 0
	for d, ps := range h.m {
		if len(ps) > historyKeep {
			h.m[d] = ps[len(ps)-historyKeep:]
		}
		kept += len(h.m[d])
	}
	if lines > 2*kept+100 {
		h.compact()
	}
	return h, nil
}

// compact rewrites the file with only the points still kept.
func (h *history) compact() {
	tmp := h.path + ".tmp"
	f, err := os.Create(tmp)
	if err != nil {
		return
	}
	enc := json.NewEncoder(f)
	for d, ps := range h.m {
		for _, p := range ps {
			enc.Encode(historyLine{d, p})
		}
	}
	if f.Close() == nil {
		os.Rename(tmp, h.path)
	}
}

// add records a finished check. Repeats of the same score within an hour
// aren't stored again.
func (h *history) add(domain string, r *Report) {
	if h == nil {
		return
	}
	p := HistoryPoint{At: r.CheckedAt, Score: r.Score.Value, Grade: r.Score.Grade, Overall: r.Overall}
	h.mu.Lock()
	defer h.mu.Unlock()
	ps := h.m[domain]
	if n := len(ps); n > 0 && ps[n-1].Score == p.Score && p.At.Sub(ps[n-1].At) < time.Hour {
		return
	}
	ps = append(ps, p)
	if len(ps) > historyKeep {
		ps = ps[len(ps)-historyKeep:]
	}
	h.m[domain] = ps
	f, err := os.OpenFile(h.path, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o644)
	if err != nil {
		return
	}
	json.NewEncoder(f).Encode(historyLine{domain, p})
	f.Close()
}

func (h *history) get(domain string) []HistoryPoint {
	if h == nil {
		return nil
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	return append([]HistoryPoint(nil), h.m[domain]...)
}

// latest returns the most recent point for a domain.
func (h *history) latest(domain string) (HistoryPoint, bool) {
	ps := h.get(domain)
	if len(ps) == 0 {
		return HistoryPoint{}, false
	}
	return ps[len(ps)-1], true
}
