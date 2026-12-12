// Perceel App – service worker
// - De app start altijd meteen uit de opslag (ook zonder wifi of 4G). Is er internet, dan haalt hij op de achtergrond
//   de nieuwste versie op; die staat er de volgende keer (of meteen na "Bijwerken", dat gaat altijd eerst naar internet).
// - Kaartbibliotheken en bekeken kaarttegels worden bewaard, zodat de kaart ook zonder bereik werkt.
const CACHE = 'perceel-v393', TEGELS = 'perceel-tegels', APP = 'perceel-app', MAX_TEGELS = 4000;   // APP: de laatst bekende app (blijft bij een nieuwe versie)
self.addEventListener('install', e => {
  e.waitUntil(caches.open(CACHE).then(c => c.addAll(['offline.html', 'icon-192.png', 'icon-512.png'])));
  self.skipWaiting();
});
self.addEventListener('activate', e => e.waitUntil(
  caches.keys().then(k => Promise.all(k.filter(n => n !== CACHE && n !== TEGELS && n !== APP).map(n => caches.delete(n)))).then(() => self.clients.claim())));
const isCdn = u => /unpkg\.com|cdn\.jsdelivr\.net|cdnjs\.cloudflare\.com/.test(u.hostname);
const isTegel = u => /arcgisonline\.com|tile\.openstreetmap\.org|service\.pdok\.nl/.test(u.hostname);
let teller = 0;
async function tegelsOpruimen() {
  const c = await caches.open(TEGELS), k = await c.keys();
  for (let i = 0; i < k.length - MAX_TEGELS; i++) await c.delete(k[i]);
}
self.addEventListener('fetch', e => {
  const r = e.request; if (r.method !== 'GET') return;
  const u = new URL(r.url);
  // waakhond: de app hangt (geen hartslag meer) → het venster opnieuw laden, vers van internet
  if (u.pathname.endsWith('/__herstart')) {
    e.respondWith((async () => {
      const l = await self.clients.matchAll({type: 'window', includeUncontrolled: true});
      for (const c of l) { try { const n = new URL(c.url); n.searchParams.set('v', Date.now()); await c.navigate(n.href); } catch {} }
      return new Response('ok', {headers: {'content-type': 'text/plain'}});
    })());
    return;
  }
  if (r.mode === 'navigate') {
    const vers = fetch(r.url, {cache: 'no-store', credentials: 'same-origin'})
      .then(resp => { if (resp.ok) { const kopie = resp.clone(); caches.open(APP).then(c => c.put('laatste-app', kopie)); } return resp; });
    e.waitUntil(vers.catch(() => {}));   // op de achtergrond bijwerken, ook als we uit de opslag starten
    const expliciet = /[?&]v=\d+/.test(u.search);   // "Bijwerken" gedrukt: eerst internet
    e.respondWith((async () => {
      const oud = (await caches.match('laatste-app', {cacheName: APP})) || (await caches.match('laatste-app'));
      if (oud && !expliciet) return oud;                       // meteen starten, ook zonder bereik
      try { return await vers; } catch { return oud || (await caches.match('offline.html')) || Response.error(); }
    })());
    return;
  }
  if (isCdn(u)) {   // eerst uit de opslag (snel), op de achtergrond verversen
    e.respondWith(caches.open(CACHE).then(async c => {
      const oud = await c.match(r);
      const vers = fetch(r).then(resp => { if (resp.ok || resp.type === 'opaque') c.put(r, resp.clone()); return resp; }).catch(() => oud);
      return oud || vers;
    }));
    return;
  }
  if (isTegel(u)) {
    e.respondWith(caches.open(TEGELS).then(async c => {
      const oud = await c.match(r); if (oud) return oud;
      try { const resp = await fetch(r); if (resp.ok || resp.type === 'opaque') { c.put(r, resp.clone()); if (++teller % 200 === 0) tegelsOpruimen(); } return resp; }
      catch { return new Response('', {status: 504}); }
    }));
    return;
  }
  if (u.origin === location.origin && !u.pathname.endsWith('version.json')) {   // eigen bestanden (config.js, iconen): eerst internet, anders de opslag
    e.respondWith(fetch(r).then(resp => { if (resp.ok) { const k = resp.clone(); caches.open(CACHE).then(c => c.put(r, k)); } return resp; }).catch(() => caches.match(r)));
  }
});
self.addEventListener('notificationclick', e => {
  e.notification.close();
  e.waitUntil(self.clients.matchAll({type: 'window'}).then(l => l.length ? l[0].focus() : self.clients.openWindow('./')));
});
