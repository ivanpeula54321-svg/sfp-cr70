// Service worker de la app privada SFP CR 70.
// El contenido (página, datos, dibujos y modelos) está cifrado con AES-256-GCM en e/*.bin.
// La clave sale de la contraseña (PBKDF2-SHA256) y se guarda solo en este teléfono (IndexedDB, como bytes).
// Con la clave, este worker descifra cada archivo al pedirlo; sin ella, solo se ve la pantalla de contraseña.
// Los nombres de los .bin dependen del contenido: al actualizar solo se descargan los archivos que cambian.
const VERSION = 'p68';
const PUB = ["index.html", "e/index.bin", "manifest.webmanifest", "icons/icon-192.png", "icons/icon-512.png", "icons/apple-touch-icon.png", "lib/three.min.js", "lib/OrbitControls.js", "lib/GLTFLoader.js", "lib/meshopt_decoder.js", "lib/RoomEnvironment.js"];                                  // públicos: pantalla de contraseña, iconos, three.js, índice cifrado
const PUBC = 'sfp-cr70-priv-pub-' + VERSION;          // públicos de esta versión
const BLOBC = 'sfp-cr70-priv-blobs';                  // cifrados, compartidos entre versiones
const TYPES = { html: 'text/html; charset=utf-8', js: 'text/javascript', json: 'application/json', png: 'image/png', mp3: 'audio/mpeg', jpg: 'image/jpeg', txt: 'text/plain; charset=utf-8' };
const SCOPE = new URL(self.registration.scope).pathname;
const enc = (s) => new TextEncoder().encode(s);

function db() {
  return new Promise((ok, ko) => {
    const r = indexedDB.open('sfp-cr70', 1);
    r.onupgradeneeded = () => r.result.createObjectStore('k');
    r.onsuccess = () => ok(r.result);
    r.onerror = () => ko(r.error);
  });
}
let why = '';
async function readKey() {
  try {
    const d = await db();
    const v = await new Promise((ok) => { const q = d.transaction('k').objectStore('k').get('key'); q.onsuccess = () => ok(q.result); q.onerror = () => ok(null); });
    d.close();
    if (!v) { why = 'sin clave'; return null; }
    if (v instanceof ArrayBuffer || ArrayBuffer.isView(v)) return await crypto.subtle.importKey('raw', v, 'AES-GCM', false, ['decrypt']);
    if (typeof CryptoKey !== 'undefined' && v instanceof CryptoKey) return v;   // versiones anteriores de la página
    why = 'formato'; return null;
  } catch (e) { why = 'idb'; return null; }
}
async function forget() {
  try {
    const d = await db();
    await new Promise((ok) => { const t = d.transaction('k', 'readwrite'); t.objectStore('k').delete('key'); t.oncomplete = ok; t.onerror = ok; t.onabort = ok; });
    d.close();
  } catch (e) {}
  index = null;
}
const dec = (key, buf, aad) => crypto.subtle.decrypt({ name: 'AES-GCM', iv: buf.slice(0, 12), additionalData: enc(aad) }, key, buf.slice(12));

// Índice cifrado de esta versión: ruta original -> nombre del blob. Sin clave no se sabe ni qué archivos hay.
let index = null;
async function getIndex() {
  if (index) return index;
  const key = await readKey();
  if (!key) return null;
  try {
    const c = await caches.open(PUBC);
    let r = await c.match('e/index.bin');
    if (!r) { r = await fetch('e/index.bin', { cache: 'reload' }); if (!r.ok) { why = 'indice ' + r.status; return null; } await c.put('e/index.bin', r.clone()); }
    const j = JSON.parse(new TextDecoder().decode(await dec(key, await r.arrayBuffer(), 'index:' + VERSION)));
    index = { key, map: j.m || j, gz: new Set(j.z || []) };
    return index;
  } catch (e) { why = e && e.name === 'OperationError' ? 'descifrar' : 'red'; return null; }
}

// Los textos van comprimidos con gzip dentro del cifrado: se descomprimen con el navegador.
const unzip = (ix, path, buf) => ix.gz && ix.gz.has(path) ? new Response(new Blob([buf]).stream().pipeThrough(new DecompressionStream('gzip'))).arrayBuffer() : buf;

// Un archivo descifrado. Solo se guarda en caché lo que descifra bien; una copia dañada se borra y se vuelve a pedir.
async function file(ix, path) {
  const name = ix.map[path], u = 'e/' + name + '.bin';
  const c = await caches.open(BLOBC);
  const hit = await c.match(u);
  if (hit) {
    try { return await unzip(ix, path, await dec(ix.key, await hit.arrayBuffer(), path)); } catch (e) { await c.delete(u); }
  }
  const r = await fetch(u, { cache: 'reload' });
  if (!r.ok) throw new Error('falta ' + u);
  const buf = await r.arrayBuffer();
  const plain = await unzip(ix, path, await dec(ix.key, buf, path));
  await c.put(u, new Response(buf));
  return plain;
}

async function tell(msg) {
  for (const c of await self.clients.matchAll({ includeUncontrolled: true })) c.postMessage(msg);
}

// Descarga los archivos que faltan. strict: falla si falta alguno (se usa al instalar una versión nueva).
let saving = null;
function saveAll(strict) {
  if (saving) return saving;
  saving = (async () => {
    const ix = await getIndex();
    if (!ix) { if (!strict) tell({ type: 'locked', why }); return; }
    const c = await caches.open(BLOBC);
    const have = new Set((await c.keys()).map((r) => new URL(r.url).pathname));
    const todo = Object.keys(ix.map).filter((p) => !have.has(SCOPE + 'e/' + ix.map[p] + '.bin'));
    let ok = 0, bad = 0;
    for (let i = 0; i < todo.length; i += 4) {
      const res = await Promise.allSettled(todo.slice(i, i + 4).map((p) => file(ix, p)));
      res.forEach((x) => (x.status === 'fulfilled' ? ok++ : bad++));
      tell({ type: 'progress', done: ok + bad, total: todo.length });
    }
    if (bad && strict) throw new Error(bad + ' archivos sin descargar');
    if (bad) tell({ type: 'partial', missing: bad });
    else if (todo.length) tell({ type: 'ready' });
  })().finally(() => { saving = null; });
  return saving;
}

self.addEventListener('install', (e) => {
  e.waitUntil((async () => {
    const c = await caches.open(PUBC);
    await c.addAll(PUB.map((u) => new Request(u, { cache: 'reload' })));
    // Versión nueva en un teléfono ya desbloqueado: se descarga entera antes de sustituir a la anterior.
    // Si algo falla, la instalación falla, la versión anterior sigue funcionando y el navegador lo reintenta.
    index = null;
    await saveAll(true);
    await self.skipWaiting();
  })());
});

self.addEventListener('activate', (e) => {
  e.waitUntil((async () => {
    // Solo se borran cachés de esta app (el dominio github.io lo comparten todas las páginas de la cuenta).
    for (const k of await caches.keys()) if (k.startsWith('sfp-cr70-') && k !== PUBC && k !== BLOBC) await caches.delete(k);
    await self.clients.claim();
    index = null;
    const ix = await getIndex();
    if (ix) {   // borra los cifrados que ya no usa esta versión
      const keep = new Set(Object.values(ix.map).map((n) => SCOPE + 'e/' + n + '.bin'));
      const c = await caches.open(BLOBC);
      for (const r of await c.keys()) if (!keep.has(new URL(r.url).pathname)) await c.delete(r);
    }
  })());
});

self.addEventListener('message', (e) => {
  const d = e.data || {};
  if (d.type === 'unlock') { index = null; e.waitUntil(saveAll(false)); }
  if (d.type === 'sync') e.waitUntil(saveAll(false));     // la app lo pide al abrirse: completa lo que falte
  if (d.type === 'lock') e.waitUntil(forget().then(() => tell({ type: 'locked', why: 'bloqueada' })));
});

self.addEventListener('fetch', (e) => {
  const req = e.request;
  if (req.method !== 'GET') return;
  const url = new URL(req.url);
  if (url.origin !== location.origin || !url.pathname.startsWith(SCOPE)) {
    if (url.origin === location.origin) return;           // otras páginas del mismo dominio: no se tocan
    // tipografías de Google: se guardan para usarlas sin conexión
    e.respondWith(caches.open(PUBC).then(async (c) => (await c.match(req)) || fetch(req).then((r) => { if (r.ok || r.type === 'opaque') c.put(req, r.clone()); return r; })));
    return;
  }
  let rel = url.pathname.slice(SCOPE.length);
  if ((rel === '' || rel === 'index.html') && req.mode === 'navigate') rel = 'app.html';
  e.respondWith((async () => {
    const ix = await getIndex();
    if (ix && ix.map[rel]) {
      try {
        const body = await file(ix, rel);
        return new Response(body, { headers: { 'Content-Type': TYPES[rel.split('.').pop()] || 'application/octet-stream' } });
      } catch (err) {
        if (req.mode !== 'navigate') return new Response('', { status: 503 });
      }
    }
    if (rel === 'app.html' || rel === '' || (req.mode === 'navigate' && rel.endsWith('.html'))) rel = 'index.html';        // sin clave: pantalla de contraseña
    const c = await caches.open(PUBC);
    if (rel === 'e/index.bin') {                                       // la pantalla de contraseña comprueba con el índice publicado
      try { const r = await fetch(req); if (r.ok) return r; } catch (err) {}
    }
    if (rel === 'index.html') {
      try { const r = await fetch('index.html', { cache: 'no-cache' }); if (r.ok) { c.put('index.html', r.clone()); return r; } } catch (err) {}
    }
    const hit = await c.match(rel);
    if (hit) return hit;
    try {
      return await fetch(req);
    } catch (err) {
      return (req.mode === 'navigate' && (await c.match('index.html'))) || Response.error();
    }
  })());
});
