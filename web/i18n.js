// Page translations. English is the default; ?lang= or the visitor's earlier
// choice in the language menu switches to another, and only that language's
// file (/lang/xx.js) is downloaded. Static text is translated by matching an
// element's English content against that file, so pages need no markup
// changes; text built in scripts goes through t(). The checker translates
// its own business text when asked with lang=; engineering findings stay in
// English.
(() => {
// code: [name in the language menu, locale for dates and numbers]
const LANGS = {en: ["English"], pt: ["Português", "pt-BR"], es: ["Español", "es"], tr: ["Türkçe", "tr"], fr: ["Français", "fr"]};
const qp = new URLSearchParams(location.search).get("lang");
let lang = qp in LANGS ? qp : localStorage.getItem("pqlang");
if (qp in LANGS) localStorage.setItem("pqlang", qp);
if (!(lang in LANGS)) lang = "en";
window.LANG = lang;
// English keeps the browser's own date and number format.
window.LOCALE = LANGS[lang][1];
document.documentElement.lang = LOCALE || "en";
// The language file loads before the rest of the page is parsed, with the
// same ?v= as this script so it is cached just as long.
if (lang !== "en") document.write(`<script src="/lang/${lang}.js${new URL(document.currentScript.src).search}"><\/script>`);

const norm = s => String(s).replace(/\s+/g, " ").trim();
// tr looks one English string up; undefined when there is no translation.
const tr = k => window.I18N && Object.hasOwn(I18N, k) ? I18N[k] : undefined;

// t translates one English string and fills {name} placeholders.
window.t = (s, vars) => {
  let out = tr(norm(s)) ?? s;
  if (vars) out = out.replace(/\{(\w+)\}/g, (m, k) => k in vars ? vars[k] : m);
  return out;
};

// translateTree replaces any element, text node or attribute whose English
// content is in the language file.
const SKIP = /^(SCRIPT|STYLE|SVG|TEMPLATE|TEXTAREA|PRE|CODE|INPUT|SELECT)$/;
window.translateTree = root => {
  if (lang === "en" || !root) return;
  const walk = el => {
    for (const a of ["placeholder", "aria-label", "title"]) { const v = el.getAttribute(a), x = v && tr(norm(v)); if (x) el.setAttribute(a, x); }
    const h = el.innerHTML, whole = h.length < 1600 ? tr(norm(h)) : undefined;
    if (whole !== undefined) { el.innerHTML = whole; return; }
    for (const n of [...el.childNodes]) {
      if (n.nodeType === 3) { const x = tr(norm(n.textContent)); if (x !== undefined) n.textContent = n.textContent.replace(n.textContent.trim(), x); }
      else if (n.nodeType === 1 && !SKIP.test(n.tagName.toUpperCase())) walk(n);
      else if (n.nodeType === 1 && n.tagName === "SELECT") for (const o of n.options) o.text = tr(norm(o.text)) ?? o.text;
    }
  };
  walk(root);
};

// Language switcher: a globe button at the end of the header nav that opens
// a short menu of native names, plus a plain line of links in the footer.
// Each choice is a real link to the same page with ?lang=, so it works with
// a middle click and keeps the domain being viewed.
const NAMES = Object.entries(LANGS).map(([v, l]) => [v, l[0]]);
const hrefFor = v => { const u = new URL(location.href); u.searchParams.set("lang", v); return u.pathname + u.search + u.hash; };
const GLOBE = `<svg viewBox="0 0 24 24" aria-hidden="true" fill="none" stroke="currentColor" stroke-width="1.7" stroke-linecap="round"><circle cx="12" cy="12" r="9"/><path d="M3 12h18M12 3c2.5 2.7 3.8 5.7 3.8 9s-1.3 6.3-3.8 9c-2.5-2.7-3.8-5.7-3.8-9S9.5 5.7 12 3z"/></svg>`;
function picker(){
  const nav = document.querySelector("header.top nav");
  if (nav && !nav.querySelector(".lang")) {
    const box = document.createElement("div");
    box.className = "lang";
    box.innerHTML = `<button type="button" class="lang-btn" aria-haspopup="true" aria-expanded="false" aria-label="${t("Language")}: ${LANGS[lang][0]}" title="${t("Language")}">${GLOBE}<span>${lang.toUpperCase()}</span><svg class="chev" viewBox="0 0 12 12" aria-hidden="true"><path d="M3 4.5 6 7.5 9 4.5" fill="none" stroke="currentColor" stroke-width="1.5" stroke-linecap="round" stroke-linejoin="round"/></svg></button>
      <ul class="lang-menu" hidden>${NAMES.map(([v, n]) => `<li><a href="${hrefFor(v)}" hreflang="${v}" lang="${v}"${v === lang ? ' aria-current="true"' : ""}>${n}</a></li>`).join("")}</ul>`;
    nav.append(box);
    const btn = box.querySelector("button"), menu = box.querySelector("ul");
    const open = on => { menu.hidden = !on; btn.setAttribute("aria-expanded", String(on)); if (on) (menu.querySelector("[aria-current]") || menu.querySelector("a")).focus(); };
    btn.addEventListener("click", () => open(menu.hidden));
    document.addEventListener("click", e => { if (!box.contains(e.target)) open(false); });
    box.addEventListener("keydown", e => {
      const links = [...menu.querySelectorAll("a")], i = links.indexOf(document.activeElement);
      if (e.key === "Escape") { open(false); btn.focus(); }
      else if (e.key === "ArrowDown" && !menu.hidden) { e.preventDefault(); links[(i + 1) % links.length].focus(); }
      else if (e.key === "ArrowUp" && !menu.hidden) { e.preventDefault(); links[(i - 1 + links.length) % links.length].focus(); }
    });
  }
  const foot = document.querySelector("footer");
  if (foot && !foot.querySelector(".langfoot")) {
    const s = document.createElement("span");
    s.className = "langfoot";
    s.innerHTML = GLOBE + NAMES.map(([v, n]) => v === lang ? `<b>${n}</b>` : `<a href="${hrefFor(v)}" hreflang="${v}" lang="${v}">${n}</a>`).join("");
    foot.append(s);
  }
}
const ready = () => { document.title = t(document.title); picker(); translateTree(document.body); };
if (document.readyState === "loading") document.addEventListener("DOMContentLoaded", ready); else ready();
})();
