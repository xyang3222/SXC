/* SEX-CHAT PWA update policy: revalidate app shell metadata on each launch. */
'use strict';
const CACHE='sex-chat-pwa-static-v2.4';
const ASSETS=['/manifest.webmanifest','/assets/sex-chat-pwa-192.png','/assets/sex-chat-pwa-512.png','/assets/sex-chat-apple-touch-icon.png'];
self.addEventListener('install',event=>event.waitUntil(caches.open(CACHE).then(cache=>cache.addAll(ASSETS)).then(()=>self.skipWaiting())));
self.addEventListener('activate',event=>event.waitUntil(caches.keys().then(keys=>Promise.all(keys.filter(key=>key.startsWith('sex-chat-pwa-static-')&&key!==CACHE).map(key=>caches.delete(key)))).then(()=>self.clients.claim())));
self.addEventListener('fetch',event=>{const req=event.request;if(req.method!=='GET')return;const url=new URL(req.url);if(url.origin!==self.location.origin||!ASSETS.includes(url.pathname))return;event.respondWith(fetch(req,{cache:'no-store'}).then(response=>{if(response&&response.ok){const copy=response.clone();caches.open(CACHE).then(cache=>cache.put(req,copy)).catch(()=>{});}return response;}).catch(()=>caches.match(req)));});
