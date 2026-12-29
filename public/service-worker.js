/* SEX-CHAT PWA: cache only app shell branding and install metadata. */
'use strict';
const CACHE='sex-chat-pwa-static-v1';
const ASSETS=['/manifest.webmanifest','/assets/sex-chat-pwa-192.png','/assets/sex-chat-pwa-512.png','/assets/sex-chat-apple-touch-icon.png'];
self.addEventListener('install',event=>event.waitUntil(caches.open(CACHE).then(cache=>cache.addAll(ASSETS)).then(()=>self.skipWaiting())));
self.addEventListener('activate',event=>event.waitUntil(caches.keys().then(keys=>Promise.all(keys.filter(key=>key.startsWith('sex-chat-pwa-')&&key!==CACHE).map(key=>caches.delete(key)))).then(()=>self.clients.claim())));
self.addEventListener('fetch',event=>{const req=event.request;if(req.method!=='GET')return;const url=new URL(req.url);if(url.origin!==self.location.origin||!ASSETS.includes(url.pathname))return;event.respondWith(caches.match(req).then(hit=>hit||fetch(req)));});
