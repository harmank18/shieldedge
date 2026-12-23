// Minimal service worker: makes the page installable. It caches nothing, so every check goes to
// the ShieldEdge device and answers are never stale.
self.addEventListener("install", () => self.skipWaiting());
self.addEventListener("activate", (e) => e.waitUntil(self.clients.claim()));
self.addEventListener("fetch", () => {});
