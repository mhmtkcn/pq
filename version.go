// Copyright 2026 Mehmet Akcin
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"runtime"
	"runtime/debug"
	"time"
)

// version is the release number. Release builds can set it with
// -ldflags "-X main.version=1.2.3"; the commit and build time come from the
// version-control stamp Go adds when building inside the git checkout.
var version = "1.5.0"

// BuildInfo says exactly which code produced a result.
type BuildInfo struct {
	Version  string `json:"version"`
	Commit   string `json:"commit,omitempty"`
	Time     string `json:"time,omitempty"`
	Modified bool   `json:"-"` // local only: the Go toolchain and build state are
	Go       string `json:"-"` // not published, so they can't help map known CVEs
	Source   string `json:"source"`
}

func buildInfo() BuildInfo {
	b := BuildInfo{Version: version, Go: runtime.Version(), Source: "https://github.com/mhmtkcn/pq"}
	if bi, ok := debug.ReadBuildInfo(); ok {
		for _, s := range bi.Settings {
			switch s.Key {
			case "vcs.revision":
				b.Commit = s.Value
			case "vcs.time":
				if t, err := time.Parse(time.RFC3339, s.Value); err == nil {
					b.Time = t.UTC().Format("2006-01-02")
				}
			case "vcs.modified":
				b.Modified = s.Value == "true"
			}
		}
	}
	if b.Commit != "" {
		b.Source += "/commit/" + b.Commit
	}
	return b
}
