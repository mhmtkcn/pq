package main

import (
	"errors"
	"log"
	"runtime/debug"
	"sync/atomic"
)

// errUnreadable is returned when a reply from a tested server could not be
// parsed at all.
var errUnreadable = errors.New("the server sent a reply that could not be read")

// panicsRecovered counts panics stopped by guard (tests check it stays 0).
var panicsRecovered atomic.Int64

// guard stops a panic in code that reads bytes sent by a tested server.
// Checks run in their own goroutines, so without it one malformed reply
// would take down the whole process. Use as `defer guard(&err)`; pass nil
// when the function has no error result.
func guard(err *error) {
	if r := recover(); r != nil {
		panicsRecovered.Add(1)
		log.Printf("recovered from panic: %v\n%s", r, debug.Stack())
		if err != nil {
			*err = errUnreadable
		}
	}
}
