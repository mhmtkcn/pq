// Copyright 2026 Mehmet Akcin
// SPDX-License-Identifier: Apache-2.0
//
// Shared by every PQ Ready page: two small helpers and the version line.

const $ = (s, r = document) => r.querySelector(s);

// esc makes text safe to place inside HTML.
const esc = s => String(s ?? "").replace(/[&<>"']/g, c => ({"&":"&amp;","<":"&lt;",">":"&gt;",'"':"&quot;","'":"&#39;"}[c]));

// version, commit and build date of the running checker, in the footer
fetch("/api/version").then(r => r.json()).then(v => {
  const c = (v.commit || "").slice(0, 7);
  $("#ver").innerHTML = `${t("Version")} <a href="${esc(v.source)}" rel="noopener">${esc(v.version)}${c ? ` · ${esc(c)}` : ""}</a>${v.time ? ` · ${esc(v.time)}` : ""}`;
}).catch(() => {});
