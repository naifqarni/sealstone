// Sealstone download service worker. Its only job: turn a stream of file
// bytes that this site's own key-holding worker has already checked into an
// ordinary browser download, so a large file goes to disk as it arrives
// instead of being held in memory first (the way Proton Drive's web client
// saves large files).
//
// * Scope is /dl/ only: it never sees the app's pages, scripts or API calls.
// * It holds no keys and checks nothing itself. Bytes reach it only after
//   their chunk passed its checks in the worker; if the whole-file check at
//   the end fails, the worker sends an error and the download fails (the
//   browser drops the partial file). Content-Length is the file's real
//   size, so a stream that ends early fails too.
// * A download is announced by a page of this site with a random id and a
//   message port, used once, and forgotten after 60 s if never fetched.
'use strict';

const pending = new Map(); // id -> { name, size, port, timer }

self.addEventListener('install', () => self.skipWaiting());
self.addEventListener('activate', e => e.waitUntil(self.clients.claim()));

self.addEventListener('message', e => {
  const d = e.data;
  // Only windows of this origin can message this worker; check the shape.
  if (!d || d.t !== 'dl' || typeof d.id !== 'string' || !/^[0-9a-f]{32}$/.test(d.id)) return;
  if (typeof d.name !== 'string' || !Number.isSafeInteger(d.size) || d.size < 0) return;
  const [port, ack] = e.ports;
  if (!port || !ack) return;
  const timer = setTimeout(() => { pending.delete(d.id); port.postMessage({ t: 'cancel' }); port.close(); }, 60000);
  pending.set(d.id, { name: d.name, size: d.size, port, timer });
  ack.postMessage({ t: 'ok' });
  ack.close();
});

// RFC 6266 / RFC 8187: a plain ASCII fallback and the exact UTF-8 name.
function disposition(name) {
  const clean = name.replace(/[\u0000-\u001f\u007f/\\]/g, '_') || 'download';
  const ascii = clean.replace(/[^\x20-\x7e]/g, '_').replace(/["%;]/g, '_');
  const utf8 = encodeURIComponent(clean).replace(/['()*]/g, c => '%' + c.charCodeAt(0).toString(16).toUpperCase());
  return `attachment; filename="${ascii}"; filename*=UTF-8''${utf8}`;
}

self.addEventListener('fetch', e => {
  const url = new URL(e.request.url);
  if (url.origin !== self.location.origin || !url.pathname.startsWith('/dl/')) return;
  const id = url.pathname.slice(4);
  const job = pending.get(id);
  if (!job || e.request.method !== 'GET') {
    // 204: a navigation to an unknown id leaves the page as it is.
    e.respondWith(new Response(null, { status: 204 }));
    return;
  }
  pending.delete(id);
  clearTimeout(job.timer);
  const { port } = job;
  const stream = new ReadableStream({
    start(c) {
      port.onmessage = m => {
        const d = m.data || {};
        if (d.t === 'chunk' && d.b instanceof ArrayBuffer) c.enqueue(new Uint8Array(d.b));
        else if (d.t === 'end') { c.close(); port.close(); }
        else { c.error(new Error('download failed')); port.close(); }
      };
    },
    // One chunk at a time: the worker sends the next only when asked, so
    // nothing piles up here if the disk is slower than the network.
    pull() { port.postMessage({ t: 'more' }); },
    cancel() { port.postMessage({ t: 'cancel' }); port.close(); },
  }, { highWaterMark: 1 });
  e.respondWith(new Response(stream, {
    headers: {
      'Content-Type': 'application/octet-stream',
      'Content-Length': String(job.size),
      'Content-Disposition': disposition(job.name),
      'X-Content-Type-Options': 'nosniff',
      'Content-Security-Policy': "default-src 'none'; sandbox",
      'Cache-Control': 'no-store',
      'Referrer-Policy': 'no-referrer',
    },
  }));
});
