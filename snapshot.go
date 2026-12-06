// Copyright 2026 Mehmet Akcin
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"compress/gzip"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"regexp"
	"sync"
)

// snapshots keeps results people chose to share under a permanent link.
// A normal result lasts five minutes, so a link to it runs a new check and
// may show something else; a snapshot is the result exactly as it was, with
// its date. Each is one gzipped JSON file named by its id.
type snapshots struct {
	dir string
	mu  sync.Mutex
	n   int // files on disk
}

const snapshotMax = 100000 // new links stop being made past this, to bound the disk

var snapshotID = regexp.MustCompile(`^[0-9a-f]{16}$`)

func openSnapshots(dataDir string) *snapshots {
	if dataDir == "" {
		return nil
	}
	s := &snapshots{dir: filepath.Join(dataDir, "snapshots")}
	if err := os.MkdirAll(s.dir, 0o755); err != nil {
		return nil
	}
	names, _ := os.ReadDir(s.dir)
	s.n = len(names)
	return s
}

// save stores a report and returns its id. The id comes from the domain,
// the options and the time of the check, so sharing the same result twice
// gives the same link.
func (s *snapshots) save(key string, rep *Report) (string, error) {
	if s == nil {
		return "", errors.New("Permanent links are off on this server.")
	}
	sum := sha256.Sum256([]byte(key + "|" + rep.CheckedAt.String()))
	id := hex.EncodeToString(sum[:8])
	s.mu.Lock()
	defer s.mu.Unlock()
	path := filepath.Join(s.dir, id+".json.gz")
	if _, err := os.Stat(path); err == nil {
		return id, nil
	}
	if s.n >= snapshotMax {
		return "", errors.New("No more permanent links can be made right now.")
	}
	f, err := os.Create(path + ".tmp")
	if err != nil {
		return "", errors.New("Couldn't save the result.")
	}
	zw := gzip.NewWriter(f)
	err = json.NewEncoder(zw).Encode(rep)
	if e := zw.Close(); err == nil {
		err = e
	}
	if e := f.Close(); err == nil {
		err = e
	}
	if err == nil {
		err = os.Rename(path+".tmp", path)
	}
	if err != nil {
		os.Remove(path + ".tmp")
		return "", errors.New("Couldn't save the result.")
	}
	s.n++
	return id, nil
}

// load returns a saved report, or nil when the id is unknown.
func (s *snapshots) load(id string) *Report {
	if s == nil || !snapshotID.MatchString(id) {
		return nil
	}
	f, err := os.Open(filepath.Join(s.dir, id+".json.gz"))
	if err != nil {
		return nil
	}
	defer f.Close()
	zr, err := gzip.NewReader(f)
	if err != nil {
		return nil
	}
	var rep Report
	if json.NewDecoder(zr).Decode(&rep) != nil {
		return nil
	}
	return &rep
}
