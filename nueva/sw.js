// Service worker de la app nueva cifrada (sfp-cr70/nueva/). Lo escribe scripts/publicar/cifrar_nueva.py.
// Cada fichero de la app está cifrado con AES-256-GCM en e/<nombre>.bin; el índice cifrado e/index.bin da ruta -> nombre.
// La clave (bytes) está en IndexedDB 'sfp-cr70', la misma ranura que la app antigua: con la clave, este worker descifra cada petición.
// Precarga (página, JavaScript, estilos, fuentes): se guarda cifrada en 'nueva-blobs' al desbloquear y en cada versión.
// Al desbloquear baja primero lo de la primera pantalla (ix.shell), abre la app y sigue con el resto.
// Portadas, miniaturas, dibujos, hojas, modelos CAD y locuciones: se guardan descifrados al abrirse en 'dibujos', 'modelos-cad' y 'locuciones',
// las cachés que lee «Guardar para usar sin conexión» de la app.
const VERSION = 'ne42fbc1ba6';
const PUB = ["index.html", "e/index.bin", "manifest.webmanifest"];
const PUBC = 'nueva-pub-' + VERSION;
const BLOBC = 'nueva-blobs';
const TYPES = { html: 'text/html; charset=utf-8', js: 'text/javascript', mjs: 'text/javascript', css: 'text/css', json: 'application/json', webmanifest: 'application/manifest+json',
  png: 'image/png', jpg: 'image/jpeg', jpeg: 'image/jpeg', svg: 'image/svg+xml', webp: 'image/webp', woff2: 'font/woff2', woff: 'font/woff', mp3: 'audio/mpeg',
  pdf: 'application/pdf', txt: 'text/plain; charset=utf-8', wasm: 'application/wasm' };
const SCOPE = new URL(self.registration.scope).pathname;
const enc = (s) => new TextEncoder().encode(s);
const tipo = (p) => TYPES[p.split('.').pop().toLowerCase()] || 'application/octet-stream';
const cacheDe = (p) => (/^(img|mir|elec|maquinas)\/.+\.(png|jpg)$/i.test(p) ? 'dibujos' : /^cad\/.+\.json$/i.test(p) ? 'modelos-cad' : /^audio\/.+\.mp3$/i.test(p) ? 'locuciones' : null);

function db() {
  return new Promise((ok, ko) => {
    const r = indexedDB.open('sfp-cr70', 1);
    r.onupgradeneeded = () => r.result.createObjectStore('k');
    r.onsuccess = () => ok(r.result);
    r.onerror = () => ko(r.error);
  });
}
async function get(d, k) {
  return new Promise((ok) => { const q = d.transaction('k').objectStore('k').get(k); q.onsuccess = () => ok(q.result); q.onerror = () => ok(null); });
}
const raw = (v) => (v instanceof ArrayBuffer || ArrayBuffer.isView(v) ? v : null);
// Dibujos, modelos y locuciones están descifrados en estas cachés: se borran al olvidar la clave o al caducar la sesión de 12 horas
const borrarDescifrado = () => Promise.all(['dibujos', 'modelos-cad', 'locuciones'].map((n) => caches.delete(n))).catch(() => {});
async function readKey() {
  try {
    const d = await db();
    let v = await get(d, 'key'), caducada = false;
    if (!v) { const t = await get(d, 'nueva-tmp'); if (t && t.exp > Date.now()) v = t.raw; else caducada = !!t; }
    d.close();
    if (caducada) await borrarDescifrado();
    if (!v) return null;
    if (typeof CryptoKey !== 'undefined' && v instanceof CryptoKey) return v;
    return raw(v) ? await crypto.subtle.importKey('raw', v, 'AES-GCM', false, ['decrypt']) : null;
  } catch (e) { return null; }
}
async function forget() {
  try {
    const d = await db();
    await new Promise((ok) => { const t = d.transaction('k', 'readwrite'); t.objectStore('k').delete('nueva-tmp'); t.objectStore('k').delete('key'); t.oncomplete = ok; t.onerror = ok; t.onabort = ok; });
    d.close();
  } catch (e) {}
  await borrarDescifrado();
  index = null;
}
const dec = (key, buf, aad) => crypto.subtle.decrypt({ name: 'AES-GCM', iv: buf.slice(0, 12), additionalData: enc(aad) }, key, buf.slice(12));

let index = null;
async function getIndex() {
  if (index) return index;
  const key = await readKey();
  if (!key) return null;
  try {
    const c = await caches.open(PUBC);
    let r = await c.match('e/index.bin');
    if (!r) { r = await fetch('e/index.bin', { cache: 'reload' }); if (!r.ok) return null; await c.put('e/index.bin', r.clone()); }
    let b = await dec(key, await r.arrayBuffer(), 'nueva-index:' + VERSION);
    const u8 = new Uint8Array(b, 0, 2);
    if (u8[0] === 0x1f && u8[1] === 0x8b) b = await gunzip(b);          // índice comprimido
    const j = JSON.parse(new TextDecoder().decode(b));
    index = { key, map: j.m, gz: new Set(j.z), pre: j.p, shell: j.s || j.p };
    return index;
  } catch (e) { return null; }
}
const gunzip = (buf) => new Response(new Blob([buf]).stream().pipeThrough(new DecompressionStream('gzip'))).arrayBuffer();
const unzip = (ix, path, buf) => ix.gz.has(path) ? gunzip(buf) : buf;

// Bytes cifrados de un fichero: de la caché si es de la precarga, si no de la red
async function cifrado(ix, path) {
  const u = 'e/' + ix.map[path] + '.bin';
  const pre = ix.pre.includes(path);
  const c = pre ? await caches.open(BLOBC) : null;
  const hit = c && (await c.match(u));
  if (hit) return { buf: await hit.arrayBuffer(), c, u, hit: true };
  const r = await fetch(u, { cache: pre ? 'reload' : 'default' });
  if (!r.ok) throw new Error('falta ' + u);
  return { buf: await r.arrayBuffer(), c, u };
}
async function file(ix, path) {
  let x = await cifrado(ix, path);
  let plain;
  try { plain = await dec(ix.key, x.buf, 'nueva/' + path); }
  catch (e) {                                           // copia dañada en la caché: se borra y se pide otra vez
    if (!x.hit) throw e;
    await x.c.delete(x.u); x = await cifrado(ix, path); plain = await dec(ix.key, x.buf, 'nueva/' + path);
  }
  if (x.c && !x.hit) await x.c.put(x.u, new Response(x.buf));
  return unzip(ix, path, plain);
}

// Respuesta descifrada. Dibujos, modelos y locuciones se guardan descifrados en la caché de la app (cabecera x-n: el blob de origen).
async function servir(ix, path, req) {
  const cn = cacheDe(path), name = ix.map[path];
  const h = { 'Content-Type': tipo(path), 'x-n': name };
  let body = null;
  if (cn) {
    const c = await caches.open(cn);
    const hit = await c.match(req.url, { ignoreSearch: true });
    if (hit && hit.headers.get('x-n') === name) body = await hit.arrayBuffer();
    else {
      try {
        body = await file(ix, path);
        await c.put(req.url.split('?')[0], new Response(body.slice(0), { headers: h }));
      } catch (e) {
        if (!hit) throw e;
        body = await hit.arrayBuffer();               // sin red: la copia de una versión anterior
      }
    }
  } else body = await file(ix, path);
  const range = req.headers.get('range');
  const m = range && /bytes=(\d*)-(\d*)/.exec(range);
  if (m) {                                             // audio y vídeo piden trozos (206)
    const n = body.byteLength;
    let a = m[1] === '' ? n - +m[2] : +m[1], b = m[1] === '' || m[2] === '' ? n - 1 : Math.min(+m[2], n - 1);
    if (a < 0) a = 0;
    return new Response(body.slice(a, b + 1), { status: 206, headers: { ...h, 'Content-Range': `bytes ${a}-${b}/${n}`, 'Content-Length': String(b - a + 1), 'Accept-Ranges': 'bytes' } });
  }
  return new Response(body, { headers: h });
}

async function tell(msg) {
  for (const c of await self.clients.matchAll({ includeUncontrolled: true })) c.postMessage(msg);
}

// Baja y guarda cifrados los ficheros de la lista que faltan, 8 a la vez. Devuelve cuántos fallaron.
async function bajar(ix, lista, have, avisar) {
  const todo = lista.filter((p) => !have.has(SCOPE + 'e/' + ix.map[p] + '.bin'));
  let ok = 0, bad = 0, i = 0;
  const obrero = async () => {
    while (i < todo.length) {
      const p = todo[i++];
      try { await file(ix, p); have.add(SCOPE + 'e/' + ix.map[p] + '.bin'); ok++; } catch (e) { bad++; }
      if (avisar) tell({ type: 'progress', done: ok + bad, total: todo.length });
    }
  };
  await Promise.all(Array.from({ length: 8 }, obrero));
  return bad;
}

// Guarda la precarga cifrada: primero la primera pantalla (ix.shell) y avisa (ready), luego el resto.
// strict: falla si falta algún fichero (al instalar una versión nueva).
let saving = null;
function saveAll(strict, avisar) {
  if (saving) return saving;
  saving = (async () => {
    const ix = await getIndex();
    if (!ix) { if (avisar) tell({ type: 'locked' }); return; }
    const c = await caches.open(BLOBC);
    const have = new Set((await c.keys()).map((r) => new URL(r.url).pathname));
    const malos = await bajar(ix, ix.shell, have, avisar);
    if (avisar) tell(malos ? { type: 'partial', missing: malos } : { type: 'ready' });
    const bad = await bajar(ix, ix.pre, have, false);           // vuelve a probar los que fallaron
    if (bad && strict) throw new Error(bad + ' archivos sin descargar');
  })().finally(() => { saving = null; });
  return saving;
}

self.addEventListener('install', (e) => {
  e.waitUntil((async () => {
    const c = await caches.open(PUBC);
    await c.addAll(PUB.map((u) => new Request(u, { cache: 'reload' })));
    // Versión nueva en un móvil ya desbloqueado: la precarga se descarga entera antes de sustituir a la anterior
    index = null;
    await saveAll(true, false);
    await self.skipWaiting();
  })());
});

self.addEventListener('activate', (e) => {
  e.waitUntil((async () => {
    // Solo cachés de esta app: el dominio lo comparte la app antigua (sfp-cr70-*)
    for (const k of await caches.keys()) if (k.startsWith('nueva-') && k !== PUBC && k !== BLOBC) await caches.delete(k);
    await self.clients.claim();
    index = null;
    const ix = await getIndex();
    if (ix) {
      const keep = new Set(ix.pre.map((p) => SCOPE + 'e/' + ix.map[p] + '.bin'));
      const c = await caches.open(BLOBC);
      for (const r of await c.keys()) if (!keep.has(new URL(r.url).pathname)) await c.delete(r);
    }
  })());
});

self.addEventListener('message', (e) => {
  const d = e.data || {};
  if (d.type === 'unlock') { index = null; e.waitUntil(saveAll(false, true)); }
  if (d.type === 'lock') e.waitUntil(forget().then(() => tell({ type: 'locked' })));
});

self.addEventListener('fetch', (e) => {
  const req = e.request;
  if (req.method !== 'GET') return;
  const url = new URL(req.url);
  if (url.origin !== location.origin || !url.pathname.startsWith(SCOPE)) return;
  let rel = decodeURIComponent(url.pathname.slice(SCOPE.length));
  if (req.mode === 'navigate' && (rel === '' || rel === 'index.html')) rel = 'index.html';
  if (rel === 'sw.js') return;
  // Al abrir la app: si la primera vez se cortó la descarga del resto de la precarga, sigue en segundo plano
  if (req.mode === 'navigate') e.waitUntil(new Promise((ok) => setTimeout(ok, 3000)).then(() => saveAll(false, false)).catch(() => {}));
  e.respondWith((async () => {
    const ix = await getIndex();
    if (ix && ix.map[rel] && !(rel === 'index.html' && req.mode !== 'navigate')) {
      try { return await servir(ix, rel, req); }
      catch (err) { if (req.mode !== 'navigate') return new Response('', { status: 503 }); }
    }
    const c = await caches.open(PUBC);
    if (req.mode === 'navigate') rel = 'index.html';  // sin clave: pantalla de contraseña
    if (rel === 'index.html' || rel === 'e/index.bin') {
      try { const r = await fetch(rel, { cache: 'no-cache' }); if (r.ok) { c.put(rel, r.clone()); return r; } } catch (err) {}
    }
    const hit = await c.match(rel);
    if (hit) return hit;
    try { return await fetch(req); } catch (err) { return Response.error(); }
  })());
});
