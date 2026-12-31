// Copyright 2026 Mehmet Akcin
// SPDX-License-Identifier: Apache-2.0

package main

// A Cryptography Bill of Materials (CBOM) in CycloneDX 1.6: every algorithm,
// protocol and certificate the check found, in the format security and
// compliance tools read.

import (
	"crypto/rand"
	"fmt"
	"sort"
	"strings"
)

type cdxAlgorithm struct {
	Primitive      string   `json:"primitive,omitempty"`
	ParameterSet   string   `json:"parameterSetIdentifier,omitempty"`
	Curve          string   `json:"curve,omitempty"`
	Functions      []string `json:"cryptoFunctions,omitempty"`
	ClassicalLevel int      `json:"classicalSecurityLevel,omitempty"`
	QuantumLevel   int      `json:"nistQuantumSecurityLevel"`
}

type cdxCipherSuite struct {
	Name       string   `json:"name"`
	Algorithms []string `json:"algorithms,omitempty"`
}

type cdxProtocol struct {
	Type         string           `json:"type"`
	Version      string           `json:"version,omitempty"`
	CipherSuites []cdxCipherSuite `json:"cipherSuites,omitempty"`
}

type cdxCertificate struct {
	SubjectName  string `json:"subjectName,omitempty"`
	NotValidAft  string `json:"notValidAfter,omitempty"`
	SigAlgRef    string `json:"signatureAlgorithmRef,omitempty"`
	PublicKeyRef string `json:"subjectPublicKeyRef,omitempty"`
	Format       string `json:"certificateFormat"`
}

type cdxCrypto struct {
	AssetType   string          `json:"assetType"`
	Algorithm   *cdxAlgorithm   `json:"algorithmProperties,omitempty"`
	Protocol    *cdxProtocol    `json:"protocolProperties,omitempty"`
	Certificate *cdxCertificate `json:"certificateProperties,omitempty"`
}

type cdxComponent struct {
	Type   string     `json:"type"`
	Ref    string     `json:"bom-ref"`
	Name   string     `json:"name"`
	Crypto *cdxCrypto `json:"cryptoProperties,omitempty"`
}

type cdxDependency struct {
	Ref       string   `json:"ref"`
	DependsOn []string `json:"dependsOn,omitempty"`
}

// CBOM is a CycloneDX document.
type CBOM struct {
	Format       string          `json:"bomFormat"`
	SpecVersion  string          `json:"specVersion"`
	Serial       string          `json:"serialNumber"`
	Version      int             `json:"version"`
	Metadata     any             `json:"metadata"`
	Components   []cdxComponent  `json:"components"`
	Dependencies []cdxDependency `json:"dependencies"`
}

// algorithmFor describes a named algorithm; ok is false for names we can't
// classify (they're still listed, without properties).
func algorithmFor(name string) cdxAlgorithm {
	n := strings.ToUpper(name)
	switch {
	case strings.Contains(n, "MLKEM1024"):
		return cdxAlgorithm{Primitive: "kem", ParameterSet: "1024", Functions: []string{"keygen", "encapsulate", "decapsulate"}, QuantumLevel: 5}
	case strings.Contains(n, "MLKEM768"), strings.Contains(n, "ML-KEM-768"):
		return cdxAlgorithm{Primitive: "kem", ParameterSet: "768", Functions: []string{"keygen", "encapsulate", "decapsulate"}, QuantumLevel: 3}
	case strings.Contains(n, "SNTRUP761"):
		return cdxAlgorithm{Primitive: "kem", ParameterSet: "761", Functions: []string{"encapsulate", "decapsulate"}, QuantumLevel: 2}
	case n == "X25519", strings.HasPrefix(n, "CURVE25519"):
		return cdxAlgorithm{Primitive: "key-agree", Curve: "Curve25519", Functions: []string{"keygen", "keyderive"}, ClassicalLevel: 128}
	case strings.HasPrefix(n, "P-256"), strings.HasPrefix(n, "SECP256R1"), strings.HasPrefix(n, "CURVEP256"):
		return cdxAlgorithm{Primitive: "key-agree", Curve: "P-256", Functions: []string{"keygen", "keyderive"}, ClassicalLevel: 128}
	case strings.HasPrefix(n, "P-384"), strings.HasPrefix(n, "SECP384R1"), strings.HasPrefix(n, "CURVEP384"):
		return cdxAlgorithm{Primitive: "key-agree", Curve: "P-384", Functions: []string{"keygen", "keyderive"}, ClassicalLevel: 192}
	case strings.HasPrefix(n, "ECDSA P-256"), strings.HasPrefix(n, "ECDSA-SHA256"):
		return cdxAlgorithm{Primitive: "signature", Curve: "P-256", Functions: []string{"sign", "verify"}, ClassicalLevel: 128}
	case strings.HasPrefix(n, "ECDSA P-384"), strings.HasPrefix(n, "ECDSA-SHA384"):
		return cdxAlgorithm{Primitive: "signature", Curve: "P-384", Functions: []string{"sign", "verify"}, ClassicalLevel: 192}
	case strings.HasPrefix(n, "ML-DSA-"):
		set := strings.TrimPrefix(n, "ML-DSA-")
		return cdxAlgorithm{Primitive: "signature", ParameterSet: set, Functions: []string{"sign", "verify"}, QuantumLevel: map[string]int{"44": 2, "65": 3, "87": 5}[set]}
	case strings.HasPrefix(n, "RSA "):
		bits := strings.Fields(n)[1]
		return cdxAlgorithm{Primitive: "signature", ParameterSet: bits, Functions: []string{"sign", "verify"}, ClassicalLevel: 112}
	case strings.HasPrefix(n, "SHA256-RSA"), strings.HasPrefix(n, "SHA384-RSA"), strings.HasPrefix(n, "SHA512-RSA"), strings.Contains(n, "RSAPSS"):
		return cdxAlgorithm{Primitive: "signature", Functions: []string{"sign", "verify"}, ClassicalLevel: 112}
	case strings.HasPrefix(n, "ED25519"):
		return cdxAlgorithm{Primitive: "signature", Curve: "Ed25519", Functions: []string{"sign", "verify"}, ClassicalLevel: 128}
	case strings.Contains(n, "AES_128_GCM"):
		return cdxAlgorithm{Primitive: "ae", ParameterSet: "128", Functions: []string{"encrypt", "decrypt"}, ClassicalLevel: 128, QuantumLevel: 1}
	case strings.Contains(n, "AES_256_GCM"):
		return cdxAlgorithm{Primitive: "ae", ParameterSet: "256", Functions: []string{"encrypt", "decrypt"}, ClassicalLevel: 256, QuantumLevel: 5}
	case strings.Contains(n, "CHACHA20"):
		return cdxAlgorithm{Primitive: "ae", ParameterSet: "256", Functions: []string{"encrypt", "decrypt"}, ClassicalLevel: 256, QuantumLevel: 5}
	}
	return cdxAlgorithm{Primitive: "unknown"}
}

// kexName returns the group an endpoint was seen using, or "" when the check
// didn't learn which one. An inventory must not guess.
func kexName(f map[string]string) string {
	fact := f["Key exchange"]
	switch {
	case fact == "":
		return ""
	case strings.HasPrefix(fact, "X25519MLKEM768"):
		return "X25519MLKEM768"
	case strings.HasPrefix(fact, "Supports X25519MLKEM768, but chose "):
		return strings.Fields(strings.TrimPrefix(fact, "Supports X25519MLKEM768, but chose "))[0]
	case fact == "Classical only":
		return f[factClassicalGroup]
	}
	return strings.Fields(fact)[0]
}

// BuildCBOM turns a report into a CycloneDX 1.6 CBOM.
func BuildCBOM(r *Report) CBOM {
	u := make([]byte, 16)
	rand.Read(u)
	u[6] = u[6]&0x0f | 0x40
	u[8] = u[8]&0x3f | 0x80
	b := CBOM{Format: "CycloneDX", SpecVersion: "1.6", Version: 1,
		Serial: fmt.Sprintf("urn:uuid:%x-%x-%x-%x-%x", u[0:4], u[4:6], u[6:8], u[8:10], u[10:]),
		Metadata: map[string]any{
			"timestamp": r.CheckedAt.Format("2006-01-02T15:04:05Z"),
			"tools":     map[string]any{"components": []map[string]string{{"type": "application", "name": "pq", "version": version}}},
			"component": map[string]string{"type": "application", "bom-ref": "domain:" + r.Domain, "name": r.Domain},
		},
		Dependencies: []cdxDependency{},
		Components:   []cdxComponent{},
	}
	algs := map[string]bool{}
	alg := func(name string) string {
		if name == "" {
			return ""
		}
		ref := "alg:" + name
		if !algs[ref] {
			algs[ref] = true
			a := algorithmFor(name)
			b.Components = append(b.Components, cdxComponent{Type: "cryptographic-asset", Ref: ref, Name: name, Crypto: &cdxCrypto{AssetType: "algorithm", Algorithm: &a}})
		}
		return ref
	}
	var top []string
	for _, s := range r.Sections {
		for _, it := range s.Items {
			f := it.Facts
			if it.Flag || f == nil || (f["TLS version"] == "" && f["Key exchange"] == "") {
				continue
			}
			ep := it.Target
			pref := "proto:" + ep
			var deps []string
			kx := alg(kexName(f))
			if kx != "" {
				deps = append(deps, kx)
			}
			ptype := "tls"
			if s.ID == "ssh" {
				ptype = "ssh"
			}
			p := &cdxProtocol{Type: ptype, Version: strings.TrimPrefix(f["TLS version"], "TLS ")}
			if cs := f["Cipher"]; cs != "" {
				ca := alg(cs)
				deps = append(deps, ca)
				used := []string{ca}
				if kx != "" {
					used = []string{kx, ca}
				}
				p.CipherSuites = []cdxCipherSuite{{Name: cs, Algorithms: used}}
			}
			b.Components = append(b.Components, cdxComponent{Type: "cryptographic-asset", Ref: pref, Name: ptype + " at " + ep, Crypto: &cdxCrypto{AssetType: "protocol", Protocol: p}})
			if k := f["Certificate key"]; k != "" {
				name, _, _ := strings.Cut(k, " (")
				key := alg(name)
				sig := alg(f["Certificate signed with"])
				cref := "cert:" + ep
				b.Components = append(b.Components, cdxComponent{Type: "cryptographic-asset", Ref: cref, Name: "certificate for " + strings.Split(ep, ":")[0],
					Crypto: &cdxCrypto{AssetType: "certificate", Certificate: &cdxCertificate{SubjectName: strings.Split(ep, ":")[0], NotValidAft: f["Certificate expires"], SigAlgRef: sig, PublicKeyRef: key, Format: "X.509"}}})
				deps = append(deps, cref)
			}
			sort.Strings(deps)
			b.Dependencies = append(b.Dependencies, cdxDependency{Ref: pref, DependsOn: deps})
			top = append(top, pref)
		}
	}
	b.Dependencies = append([]cdxDependency{{Ref: "domain:" + r.Domain, DependsOn: top}}, b.Dependencies...)
	return b
}
