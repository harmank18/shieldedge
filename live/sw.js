// Keeps a copy of the page and the model, so ShieldEdge Live opens and works with no internet.
// Network first: a new version shows up as soon as there is a connection.
const CACHE = "shieldedge-live";
const FILES = ["./", "style.css", "app.js", "detector.js", "house.js", "text.js", "icon.svg",
  "model/meta.json", "model/vocab.json", "model/rules.json", "model/coef.f32",
  ...["baloo-2", "mukta"].flatMap((f) => ["latin", "devanagari"].map((s) => `fonts/${f}-${s}-700.woff2`)),
  "fonts/mukta-latin-400.woff2", "fonts/mukta-devanagari-400.woff2"];

self.addEventListener("install", (e) => e.waitUntil(caches.open(CACHE).then((c) => c.addAll(FILES)).then(() => self.skipWaiting())));
self.addEventListener("activate", (e) => e.waitUntil(self.clients.claim()));
self.addEventListener("fetch", (e) => {
  if (e.request.method !== "GET" || new URL(e.request.url).origin !== location.origin) return;
  e.respondWith(fetch(e.request).then((r) => {
    if (r.ok) { const copy = r.clone(); e.waitUntil(caches.open(CACHE).then((c) => c.put(e.request, copy))); }
    return r;
  }).catch(() => caches.match(e.request, { ignoreSearch: true }).then((r) => r || Response.error())));
});
