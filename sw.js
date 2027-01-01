
'use strict';

const CACHE_PREFIX = 'sehtak-sihtak-pwa-';
const CACHE_NAME = CACHE_PREFIX + 'v7';

const BASE_URL = new URL(self.registration.scope);
const BASE_PATH = BASE_URL.pathname;

const STATIC_ASSETS = [
  './',
  './index.html',
  './manifest.json'
].map(path => new URL(path, BASE_URL).href);

function isSensitive(url, request) {
  return (
    request.headers.has('authorization') ||
    url.hostname.endsWith('supabase.co') ||
    url.hostname.endsWith('supabase.in') ||
    /\/(auth|rest|realtime|storage|functions)(\/|$)/i.test(url.pathname)
  );
}

function isStatic(request, url) {
  return (
    ['script', 'style', 'image', 'font'].includes(request.destination) ||
    /\.(css|js|mjs|png|jpg|jpeg|webp|svg|ico|woff2?)$/i.test(url.pathname)
  );
}

self.addEventListener('install', event => {
  event.waitUntil(
    (async () => {
      const cache = await caches.open(CACHE_NAME);
      await Promise.allSettled(
        STATIC_ASSETS.map(asset => cache.add(asset))
      );
      await self.skipWaiting();
    })()
  );
});

self.addEventListener('activate', event => {
  event.waitUntil(
    (async () => {
      const keys = await caches.keys();

      await Promise.all(
        keys
          .filter(key =>
            key.startsWith(CACHE_PREFIX) && key !== CACHE_NAME
          )
          .map(key => caches.delete(key))
      );

      await self.clients.claim();
    })()
  );
});

self.addEventListener('message', event => {
  if (event.data === 'SKIP_WAITING') {
    event.waitUntil(self.skipWaiting());
  }
});

self.addEventListener('fetch', event => {
  const request = event.request;

  if (request.method !== 'GET') return;

  const url = new URL(request.url);

  if (url.origin !== BASE_URL.origin) return;
  if (!url.pathname.startsWith(BASE_PATH)) return;
  if (isSensitive(url, request)) return;

  const navigation = request.mode === 'navigate';

  if (!navigation && !isStatic(request, url)) return;

  event.respondWith((async () => {
    const cache = await caches.open(CACHE_NAME);

    try {
      const response = await fetch(request);

      if (
        response &&
        response.status === 200 &&
        response.type === 'basic' &&
        !/no-store|private/i.test(
          response.headers.get('Cache-Control') || ''
        )
      ) {
        try {
          await cache.put(request, response.clone());
        } catch (error) {
          // Continue using the network response.
        }
      }

      return response;
    } catch (error) {
      const cached = await cache.match(request);

      if (cached) return cached;

      if (navigation) {
        const fallback = await cache.match(
          new URL('index.html', BASE_URL).href
        );

        if (fallback) return fallback;
      }

      return new Response('لا يوجد اتصال بالإنترنت', {
        status: 503,
        headers: {
          'Content-Type': 'text/plain; charset=utf-8'
        }
      });
    }
  })());
});
