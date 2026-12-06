// Copyright 2026 Mehmet Akcin
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"crypto/rsa"
	"crypto/x509"
	"encoding/asn1"
	"fmt"
	"strings"
	"time"
)

// Post-quantum signature algorithm OIDs (FIPS 204 ML-DSA, FIPS 205 SLH-DSA)
// and the IETF composite (hybrid) arc. Go's x509 doesn't know them yet, so
// we read the OID from the raw certificate.
var pqSigOIDs = map[string]string{
	"2.16.840.1.101.3.4.3.17": "ML-DSA-44",
	"2.16.840.1.101.3.4.3.18": "ML-DSA-65",
	"2.16.840.1.101.3.4.3.19": "ML-DSA-87",
}

func pqSigName(oid string) (string, bool) {
	if n, ok := pqSigOIDs[oid]; ok {
		return n, true
	}
	if strings.HasPrefix(oid, "2.16.840.1.101.3.4.3.") {
		var n int
		fmt.Sscanf(strings.TrimPrefix(oid, "2.16.840.1.101.3.4.3."), "%d", &n)
		if n >= 20 && n <= 35 {
			return "SLH-DSA", true
		}
	}
	if strings.HasPrefix(oid, "1.3.6.1.5.5.7.6.") {
		return "composite ML-DSA (hybrid)", true
	}
	return "", false
}

// sigOID returns the outer signature algorithm OID of a DER certificate.
func sigOID(der []byte) string {
	var c struct {
		TBS    asn1.RawValue
		SigAlg struct {
			Algorithm  asn1.ObjectIdentifier
			Parameters asn1.RawValue `asn1:"optional"`
		}
		Sig asn1.BitString
	}
	if _, err := asn1.Unmarshal(der, &c); err != nil {
		return ""
	}
	return c.SigAlg.Algorithm.String()
}

func certName(c *x509.Certificate) string {
	if c.Subject.CommonName != "" {
		return c.Subject.CommonName
	}
	if len(c.Subject.Organization) > 0 {
		return c.Subject.Organization[0]
	}
	return "unnamed"
}

func certKeyName(c *x509.Certificate) string {
	if c.PublicKeyAlgorithm == x509.UnknownPublicKeyAlgorithm {
		return "unknown key"
	}
	return keyDesc(c)
}

// Public TLS certificate lifetime limits (CA/Browser Forum ballot SC-081).
var lifetimeSteps = []struct {
	from time.Time
	days int
}{
	{time.Date(2026, 3, 15, 0, 0, 0, 0, time.UTC), 200},
	{time.Date(2027, 3, 15, 0, 0, 0, 0, time.UTC), 100},
	{time.Date(2029, 3, 15, 0, 0, 0, 0, time.UTC), 47},
}

// chainFacts describes the whole certificate chain (leaf to root): its
// algorithms, whether any part is post-quantum, weak links, and lifetime.
func chainFacts(it *Item, chain []*x509.Certificate, now time.Time) {
	if len(chain) == 0 {
		return
	}
	var parts, pq, weak []string
	for i, c := range chain {
		name := certName(c)
		if i == 0 {
			name = "leaf"
		}
		parts = append(parts, name+" ("+certKeyName(c)+")")
		if n, ok := pqSigName(sigOID(c.Raw)); ok {
			pq = append(pq, n)
		}
		selfSigned := i == len(chain)-1 && c.Subject.String() == c.Issuer.String()
		if k, ok := c.PublicKey.(*rsa.PublicKey); ok && k.N.BitLen() < 2048 {
			weak = append(weak, fmt.Sprintf("%s has a %d-bit RSA key", certName(c), k.N.BitLen()))
		}
		if !selfSigned {
			switch c.SignatureAlgorithm {
			case x509.SHA1WithRSA, x509.ECDSAWithSHA1, x509.MD5WithRSA, x509.DSAWithSHA1:
				weak = append(weak, certName(c)+" is signed with "+c.SignatureAlgorithm.String())
			}
		}
	}
	it.Facts["Certificate chain"] = strings.Join(parts, " ← ")
	if len(pq) > 0 {
		it.Facts["Post-quantum certificate"] = "Yes: " + strings.Join(pq, ", ")
	} else {
		it.Facts["Post-quantum certificate"] = "No (classical signatures; browsers don't accept ML-DSA certificates yet)"
	}
	if len(weak) > 0 {
		it.Facts["Weak link in chain"] = strings.Join(weak, "; ")
		it.Fix = append(it.Fix, "Replace the weak certificate in the chain ("+strings.Join(weak, "; ")+"). Ask your CA for a chain with RSA 2048+ or ECDSA keys and SHA-256 signatures.")
	}
	leaf := chain[0]
	days := int(leaf.NotAfter.Sub(leaf.NotBefore).Hours()/24 + 0.5)
	life := fmt.Sprintf("%d days", days)
	next := 0
	var nextAt time.Time
	for _, s := range lifetimeSteps {
		if now.Before(s.from) {
			next, nextAt = s.days, s.from
			break
		}
	}
	if next > 0 && days > next {
		life += fmt.Sprintf(" (public certificates are capped at %d days from %s)", next, nextAt.Format("Jan 2006"))
	}
	it.Facts["Certificate lifetime"] = life
	if days > 100 {
		it.Fix = append(it.Fix, "Automate certificate renewal (ACME). Public certificate lifetimes drop to 100 days in March 2027 and 47 days in March 2029, and switching to post-quantum certificates later will be a renewal, not a project, if renewals are already automatic.")
	}
}
