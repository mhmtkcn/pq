module github.com/mhmtkcn/pq

go 1.26.0

toolchain go1.27.5

require golang.org/x/net v0.65.0

// Newer Go versions offer more key-exchange groups by default. The checker
// names every group it tests, so keep the defaults it was written for.
godebug default=go1.25
