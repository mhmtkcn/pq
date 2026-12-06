// Copyright 2026 Mehmet Akcin
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"encoding/json"
	"os"
	"path/filepath"
	"sync"
	"time"
)

// checkCounter counts the checks people have run (new scans, not cached
// results) and how many different domains, and keeps both on disk.
type checkCounter struct {
	mu      sync.Mutex
	path    string
	Total   int             `json:"total"`
	Since   time.Time       `json:"since"`
	Domains map[string]bool `json:"domains"`
	dirty   bool
}

func openCounter(dir string) *checkCounter {
	c := &checkCounter{Domains: map[string]bool{}, Since: time.Now().UTC()}
	if dir == "" {
		return c
	}
	c.path = filepath.Join(dir, "stats.json")
	if b, err := os.ReadFile(c.path); err == nil {
		json.Unmarshal(b, c)
		if c.Domains == nil {
			c.Domains = map[string]bool{}
		}
	}
	go func() { // save at most every 10 seconds
		for range time.Tick(10 * time.Second) {
			c.save()
		}
	}()
	return c
}

func (c *checkCounter) add(domain string) {
	c.mu.Lock()
	c.Total++
	c.Domains[domain] = true
	c.dirty = true
	c.mu.Unlock()
}

func (c *checkCounter) save() {
	c.mu.Lock()
	defer c.mu.Unlock()
	if !c.dirty || c.path == "" {
		return
	}
	b, err := json.Marshal(c)
	if err != nil {
		return
	}
	tmp := c.path + ".tmp"
	if os.WriteFile(tmp, b, 0o644) == nil && os.Rename(tmp, c.path) == nil {
		c.dirty = false
	}
}

// numbers returns the public figures.
func (c *checkCounter) numbers() map[string]any {
	c.mu.Lock()
	defer c.mu.Unlock()
	return map[string]any{"checks": c.Total, "domains": len(c.Domains), "since": c.Since}
}
