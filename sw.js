/* NEBULA service worker: уведомления (положите рядом с index.html) */
self.addEventListener("install", () => self.skipWaiting());
self.addEventListener("activate", e => e.waitUntil(self.clients.claim()));
self.addEventListener("notificationclick", e => {
  e.notification.close();
  e.waitUntil((async () => {
    const all = await self.clients.matchAll({ type: "window", includeUncontrolled: true });
    for (const c of all) { if ("focus" in c) { await c.focus(); c.postMessage({ type: "notif-click", tag: e.notification.tag }); return; } }
    if (self.clients.openWindow) await self.clients.openWindow(self.registration.scope);
  })());
});
self.addEventListener("push", e => {
  let d = {}; try { d = e.data.json(); } catch (_) { d = { title: "NEBULA", body: e.data ? e.data.text() : "" }; }
  e.waitUntil(self.registration.showNotification(d.title || "NEBULA", {
    body: d.body || "", tag: d.tag || "nebula", renotify: true, requireInteraction: !!d.call,
    vibrate: d.call ? [400, 200, 400, 200, 400] : [120]
  }));
});
