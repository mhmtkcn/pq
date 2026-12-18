// Copyright 2026 Mehmet Akcin
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func TestMemoCoalescesConcurrentRequests(t *testing.T) {
	m := newMemo()
	var calls atomic.Int32
	start := make(chan struct{})
	var wg sync.WaitGroup
	for i := 0; i < 32; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			<-start
			v := m.do("key", time.Minute, time.Minute, func() (any, bool) {
				calls.Add(1)
				return "value", true
			})
			if v != "value" {
				t.Errorf("got %v, want value", v)
			}
		}()
	}
	close(start)
	wg.Wait()
	if n := calls.Load(); n != 1 {
		t.Fatalf("computed %d times, want one", n)
	}
}
