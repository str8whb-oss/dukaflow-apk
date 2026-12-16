/*
 * DukaFlow service worker.
 *
 * - Precaches the app shell assets and the offline page.
 * - Uses network-first for page navigations, falling back to the cached page
 *   or the offline screen.
 * - Uses cache-first for same-origin static assets.
 * - Never handles POST requests and never intercepts admin, ledger, credit,
 *   login, API or Master Control URLs, so private pages are not written to the
 *   cache.
 */

'use strict';

const CACHE_VERSION = 'dukaflow-v3';
const PRECACHE_URLS = [
  '/offline',
  '/static/manifest.json',
  '/static/icons/icon-192.png',
  '/static/icons/icon-512.png',
  '/static/icons/maskable-512.png',
  '/static/icons/apple-touch-icon.png'
];

self.addEventListener('install', (event) => {
  event.waitUntil(
    caches.open(CACHE_VERSION)
      .then((cache) => cache.addAll(PRECACHE_URLS))
      .then(() => self.skipWaiting())
  );
});

self.addEventListener('activate', (event) => {
  event.waitUntil(
    caches.keys()
      .then((keys) => Promise.all(
        keys
          .filter((key) => key !== CACHE_VERSION && key.startsWith('dukaflow-'))
          .map((key) => caches.delete(key))
      ))
      .then(() => self.clients.claim())
  );
});

function isPrivatePath(pathname) {
  if (pathname.startsWith('/master-control')) return true;
  if (pathname.startsWith('/static/sw.js')) return true;
  if (pathname.startsWith('/api/')) return true;
  // /shop/<slug>/admin..., /ledger..., /credit..., /login, /logout, /api...
  return /^\/shop\/[^/]+\/(admin|ledger|credit|login|logout|api)(\/|$)/.test(pathname);
}

self.addEventListener('fetch', (event) => {
  const request = event.request;

  // Only GET requests can be served from the cache.
  if (request.method !== 'GET') return;

  let url;
  try {
    url = new URL(request.url);
  } catch (error) {
    return;
  }

  // Leave cross-origin requests (for example the Tailwind CDN) to the browser.
  if (url.origin !== self.location.origin) return;

  // Never cache or intercept private admin, ledger, login or API routes.
  if (isPrivatePath(url.pathname)) return;

  // Page navigations: network first, then cache, then offline page.
  if (request.mode === 'navigate') {
    event.respondWith(
      fetch(request)
        .then((response) => {
          if (response && response.ok) {
            const copy = response.clone();
            caches.open(CACHE_VERSION).then((cache) => cache.put(request, copy));
          }
          return response;
        })
        .catch(async () => {
          const cachedPage = await caches.match(request);
          if (cachedPage) return cachedPage;
          const offlinePage = await caches.match('/offline');
          if (offlinePage) return offlinePage;
          return new Response(
            '<!doctype html><html lang="en-KE"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1"><title>Offline</title></head><body style="font-family:system-ui,sans-serif;padding:2rem;text-align:center"><h1>You are offline</h1><p>Check your connection and try again.</p></body></html>',
            { status: 503, headers: { 'Content-Type': 'text/html; charset=utf-8' } }
          );
        })
    );
    return;
  }

  // Same-origin static assets: cache first, then network and cache the copy.
  if (url.pathname.startsWith('/static/')) {
    event.respondWith(
      caches.match(request).then((cached) => {
        if (cached) return cached;
        return fetch(request).then((response) => {
          if (response && response.ok) {
            const copy = response.clone();
            caches.open(CACHE_VERSION).then((cache) => cache.put(request, copy));
          }
          return response;
        });
      })
    );
  }
});
