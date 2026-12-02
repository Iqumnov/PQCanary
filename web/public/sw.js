/**
 * PQCanary Enterprise Service Worker
 * Provides offline capabilities, asset caching, and PWA installation support.
 */

const CACHE_NAME = 'pqcanary-pwa-v1.4';

const STATIC_PRECACHE = [
  '/',
  '/manifest.webmanifest',
  '/PQCanary.svg',
  '/favicon.png',
  '/icons/icon-192.png',
  '/icons/icon-512.png',
  '/icons/icon-maskable-512.png',
  '/icons/apple-touch-icon.png',
  '/wasm/pqcanary_core.js',
  '/wasm/pqcanary_core.d.ts',
  '/docs',
  '/docs/installation',
  '/docs/fips-203',
  '/docs/cbom-attestation',
  '/docs/cli-reference'
];

self.addEventListener('install', (event) => {
  event.waitUntil(
    caches.open(CACHE_NAME).then((cache) => {
      return cache.addAll(STATIC_PRECACHE).catch((err) => {
        console.warn('SW: Precache partial warning:', err);
      });
    }).then(() => self.skipWaiting())
  );
});

self.addEventListener('activate', (event) => {
  event.waitUntil(
    caches.keys().then((cacheNames) => {
      return Promise.all(
        cacheNames
          .filter((name) => name !== CACHE_NAME)
          .map((name) => caches.delete(name))
      );
    }).then(() => self.clients.claim())
  );
});

self.addEventListener('fetch', (event) => {
  const request = event.request;
  const url = new URL(request.url);

  // Skip non-GET requests, non-http protocols, and third-party origins
  if (
    request.method !== 'GET' ||
    !url.protocol.startsWith('http') ||
    url.origin !== self.location.origin
  ) {
    return;
  }

  // Pass through Vite & Vinxi dev server internals and HMR directly (keep /_build/assets cached for production PWA)
  if (
    url.pathname.startsWith('/@vite') ||
    url.pathname.startsWith('/@fs') ||
    url.pathname.includes('node_modules') ||
    url.pathname.includes('.vinxi') ||
    url.searchParams.has('v')
  ) {
    return;
  }

  // Network-only for all dynamic REST API & health/metrics endpoints
  const apiPrefixes = [
    '/api', '/scan', '/concolic', '/thermodynamics', '/hott', '/patch', '/cbom', '/sarif',
    '/probe', '/report', '/qramm', '/audit', '/binary', '/hndl', '/runtime', '/mesh',
    '/cloud-kms', '/baseline', '/diff', '/classify', '/cognitive', '/sandbox', '/qpu',
    '/bio', '/decoherence', '/metrics', '/rules', '/health', '/version'
  ];
  if (apiPrefixes.some((p) => url.pathname === p || url.pathname.startsWith(p + '/'))) {
    return;
  }

  // Navigation requests (HTML pages): Network-first with offline cache fallback
  if (request.mode === 'navigate') {
    event.respondWith(
      fetch(request)
        .then((response) => {
          if (response && response.status === 200) {
            const clone = response.clone();
            caches.open(CACHE_NAME).then((cache) => cache.put(request, clone));
          }
          return response;
        })
        .catch(async () => {
          const cached = await caches.match(request);
          if (cached) return cached;
          const rootCached = await caches.match('/');
          if (rootCached) return rootCached;
          return new Response('PQCanary is offline. Reconnect to access live services.', {
            status: 503,
            statusText: 'Service Unavailable',
            headers: { 'Content-Type': 'text/plain; charset=utf-8' }
          });
        })
    );
    return;
  }

  // Static Assets (JS chunks, CSS, SVG, PNG, fonts, wasm): Cache-First with stale-while-revalidate
  event.respondWith(
    caches.match(request).then((cachedResponse) => {
      const canCache = (resp) => {
        if (!resp || resp.status !== 200) return false;
        const cc = (resp.headers.get('cache-control') || '').toLowerCase();
        return !cc.includes('no-store');
      };

      if (cachedResponse) {
        fetch(request)
          .then((networkResponse) => {
            if (canCache(networkResponse)) {
              const clone = networkResponse.clone();
              caches.open(CACHE_NAME).then((cache) => cache.put(request, clone));
            }
          })
          .catch(() => {});
        return cachedResponse;
      }

      return fetch(request)
        .then((networkResponse) => {
          if (canCache(networkResponse)) {
            const responseToCache = networkResponse.clone();
            caches.open(CACHE_NAME).then((cache) => cache.put(request, responseToCache));
          }
          return networkResponse;
        })
        .catch(() => {
          return new Response('PQCanary asset unavailable offline.', {
            status: 503,
            statusText: 'Service Unavailable',
            headers: { 'Content-Type': 'text/plain; charset=utf-8' }
          });
        });
    })
  );
});
