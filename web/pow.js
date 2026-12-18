// Copyright 2026 Mehmet Akcin
// SPDX-License-Identifier: Apache-2.0
//
// Shared by the PQ Ready pages: the proof-of-work puzzle a browser solves
// before starting a new check, and a helper that runs one check.

// SHA-256 for the proof-of-work puzzle (sync, so the loop stays fast).
const K = new Uint32Array([0x428a2f98,0x71374491,0xb5c0fbcf,0xe9b5dba5,0x3956c25b,0x59f111f1,0x923f82a4,0xab1c5ed5,0xd807aa98,0x12835b01,0x243185be,0x550c7dc3,0x72be5d74,0x80deb1fe,0x9bdc06a7,0xc19bf174,0xe49b69c1,0xefbe4786,0x0fc19dc6,0x240ca1cc,0x2de92c6f,0x4a7484aa,0x5cb0a9dc,0x76f988da,0x983e5152,0xa831c66d,0xb00327c8,0xbf597fc7,0xc6e00bf3,0xd5a79147,0x06ca6351,0x14292967,0x27b70a85,0x2e1b2138,0x4d2c6dfc,0x53380d13,0x650a7354,0x766a0abb,0x81c2c92e,0x92722c85,0xa2bfe8a1,0xa81a664b,0xc24b8b70,0xc76c51a3,0xd192e819,0xd6990624,0xf40e3585,0x106aa070,0x19a4c116,0x1e376c08,0x2748774c,0x34b0bcb5,0x391c0cb3,0x4ed8aa4a,0x5b9cca4f,0x682e6ff3,0x748f82ee,0x78a5636f,0x84c87814,0x8cc70208,0x90befffa,0xa4506ceb,0xbef9a3f7,0xc67178f2]);
const W = new Uint32Array(64);
function sha256first(bytes){ // returns the first 32 bits of the hash
  const len = bytes.length, nb = ((len + 9 + 63) >> 6) << 6, m = new Uint8Array(nb);
  m.set(bytes); m[len] = 0x80;
  const bl = len * 8; m[nb - 4] = bl >>> 24; m[nb - 3] = bl >>> 16; m[nb - 2] = bl >>> 8; m[nb - 1] = bl;
  let h0=0x6a09e667,h1=0xbb67ae85,h2=0x3c6ef372,h3=0xa54ff53a,h4=0x510e527f,h5=0x9b05688c,h6=0x1f83d9ab,h7=0x5be0cd19;
  for (let o = 0; o < nb; o += 64) {
    for (let i = 0; i < 16; i++) W[i] = (m[o+4*i]<<24)|(m[o+4*i+1]<<16)|(m[o+4*i+2]<<8)|m[o+4*i+3];
    for (let i = 16; i < 64; i++) { const a=W[i-15], b=W[i-2]; W[i] = (((a>>>7|a<<25)^(a>>>18|a<<14)^(a>>>3)) + W[i-7] + ((b>>>17|b<<15)^(b>>>19|b<<13)^(b>>>10)) + W[i-16]) | 0; }
    let a=h0,b=h1,c=h2,d=h3,e=h4,f=h5,g=h6,h=h7;
    for (let i = 0; i < 64; i++) {
      const t1 = (h + ((e>>>6|e<<26)^(e>>>11|e<<21)^(e>>>25|e<<7)) + ((e&f)^(~e&g)) + K[i] + W[i]) | 0;
      const t2 = (((a>>>2|a<<30)^(a>>>13|a<<19)^(a>>>22|a<<10)) + ((a&b)^(a&c)^(b&c))) | 0;
      h=g; g=f; f=e; e=(d+t1)|0; d=c; c=b; b=a; a=(t1+t2)|0;
    }
    h0=(h0+a)|0; h1=(h1+b)|0; h2=(h2+c)|0; h3=(h3+d)|0; h4=(h4+e)|0; h5=(h5+f)|0; h6=(h6+g)|0; h7=(h7+h)|0;
  }
  return h0 >>> 0;
}
async function solvePow(challenge, bits){
  const enc = new TextEncoder(), prefix = challenge + ":", limit = 2 ** (32 - bits);
  for (let n = 0; ; n++) {
    if (sha256first(enc.encode(prefix + n.toString(36))) < limit) return n.toString(36);
    if (n % 20000 === 0) await new Promise(r => setTimeout(r)); // keep the page responsive
  }
}


// pqCheck runs /api/check with these query parameters, solving the puzzle
// if the server asks for one. onNote gets progress text; onSolved is called
// when the puzzle is done and the check itself starts.
async function pqCheck(q, onNote, onSolved){
  let res = await fetch("/api/check?" + q);
  let j = await res.json();
  // The puzzle gets harder as a visitor runs more checks, so an answer can
  // fall short if another check started meanwhile. The server then sends a
  // fresh puzzle: solve that one, up to three times.
  for (let i = 0; i < 3 && res.status === 428 && j.challenge; i++) {
    onNote && onNote("Running a short calculation to limit automated requests…");
    q.set("challenge", j.challenge);
    q.set("nonce", await solvePow(j.challenge, j.bits));
    onSolved && onSolved();
    res = await fetch("/api/check?" + q);
    j = await res.json();
  }
  if (!res.ok) throw new Error(j.error || "Something went wrong.");
  return j;
}
