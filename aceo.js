/* Agent CEO web: password gate, decryption and a fetch shim so the laptop dashboards run from GitHub Pages.
   Page HTML and data are AES-256-CBC + HMAC-SHA256 encrypted with a key derived from the password (PBKDF2-SHA256).
   GET requests are answered from the latest encrypted snapshot the laptop uploads.
   Changes (PUT / DELETE / POST) are encrypted and queued on GitHub; the laptop runs them within about a minute. */
(function () {
  'use strict';
  var C = window.__ACEO;                    // {app, salt, iter, page, cfg}
  var te = new TextEncoder(), td = new TextDecoder();
  var KEYNAME = 'aceo.key.' + C.salt.slice(0, 8);
  var realFetch = window.fetch.bind(window);
  var keys = null, CFG = null, DATA = null, dataLoaded = null;

  function b64d(s) { var b = atob(s), u = new Uint8Array(b.length); for (var i = 0; i < b.length; i++) u[i] = b.charCodeAt(i); return u; }
  function b64e(u) { var s = ''; for (var i = 0; i < u.length; i += 0x8000) s += String.fromCharCode.apply(null, u.subarray(i, i + 0x8000)); return btoa(s); }

  async function importKeys(raw) {
    return {
      enc: await crypto.subtle.importKey('raw', raw.slice(0, 32), 'AES-CBC', false, ['encrypt', 'decrypt']),
      mac: await crypto.subtle.importKey('raw', raw.slice(32, 64), { name: 'HMAC', hash: 'SHA-256' }, false, ['sign', 'verify']),
      raw: raw
    };
  }
  async function derive(pw) {
    var base = await crypto.subtle.importKey('raw', te.encode(pw), 'PBKDF2', false, ['deriveBits']);
    var bits = await crypto.subtle.deriveBits({ name: 'PBKDF2', salt: b64d(C.salt), iterations: C.iter, hash: 'SHA-256' }, base, 512);
    return importKeys(new Uint8Array(bits));
  }
  async function decrypt(blob) {
    var p = String(blob).trim().split('.');
    if (p[0] !== 'v1') throw new Error('bad format');
    var iv = b64d(p[1]), ct = b64d(p[2]), mac = b64d(p[3]);
    var signed = new Uint8Array(iv.length + ct.length); signed.set(iv); signed.set(ct, iv.length);
    if (!(await crypto.subtle.verify('HMAC', keys.mac, mac, signed))) throw new Error('wrong password');
    return td.decode(await crypto.subtle.decrypt({ name: 'AES-CBC', iv: iv }, keys.enc, ct));
  }
  async function encrypt(text) {
    var iv = crypto.getRandomValues(new Uint8Array(16));
    var ct = new Uint8Array(await crypto.subtle.encrypt({ name: 'AES-CBC', iv: iv }, keys.enc, te.encode(text)));
    var signed = new Uint8Array(16 + ct.length); signed.set(iv); signed.set(ct, 16);
    var mac = new Uint8Array(await crypto.subtle.sign('HMAC', keys.mac, signed));
    return 'v1.' + b64e(iv) + '.' + b64e(ct) + '.' + b64e(mac);
  }

  function gh(path, opt) {
    opt = opt || {};
    var h = Object.assign({ 'Authorization': 'Bearer ' + CFG.token, 'X-GitHub-Api-Version': '2022-11-28' }, opt.headers || {});
    return realFetch('https://api.github.com/repos/' + CFG.owner + '/' + CFG.repo + path, Object.assign({}, opt, { headers: h, cache: 'no-store' }));
  }
  async function loadData() {
    var r = await gh('/contents/data.enc?ref=' + CFG.data, { headers: { 'Accept': 'application/vnd.github.raw' } });
    if (!r.ok) throw new Error('data HTTP ' + r.status);
    DATA = JSON.parse(await decrypt(await r.text()));
    stamp();
  }

  // ---- fetch shim -------------------------------------------------------
  function json(body, status) { return new Response(body, { status: status || 200, headers: { 'Content-Type': 'application/json; charset=utf-8' } }); }
  function appData() { return (DATA && DATA.apps && DATA.apps[C.app]) || {}; }
  function applyLocal(method, path, body) {
    // Optimistic update for "collection/<id>" style endpoints (Daily Board ticks, Mango progress).
    var i = path.lastIndexOf('/'); if (i < 0) return;
    var coll = path.slice(0, i), id = decodeURIComponent(path.slice(i + 1)), d = appData();
    if (typeof d[coll] !== 'string') return;
    try {
      var o = JSON.parse(d[coll]); if (!o || typeof o !== 'object' || Array.isArray(o)) return;
      if (method === 'PUT') o[id] = body ? JSON.parse(body) : true; else if (method === 'DELETE') delete o[id]; else return;
      d[coll] = JSON.stringify(o);
    } catch (e) { }
  }
  async function queue(cmd) {
    var name = 'cmd/' + Date.now() + '-' + Math.random().toString(36).slice(2, 8) + '.json';
    var content = btoa(await encrypt(JSON.stringify(cmd)));
    var r = await gh('/contents/' + name, { method: 'PUT', headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ message: 'queue ' + cmd.method + ' ' + cmd.path, content: content, branch: CFG.cmd }) });
    toast(r.ok ? 'Sent to your laptop. It runs within about a minute.' : 'Could not send (HTTP ' + r.status + ').');
    return r.ok;
  }
  window.fetch = async function (input, init) {
    init = init || {};
    var url = typeof input === 'string' ? input : (input && input.url) || String(input);
    var u = new URL(url, location.href);
    if (u.origin !== location.origin) return realFetch(input, init);
    var base = new URL('.', location.href).pathname, p = u.pathname;
    p = p.indexOf(base) === 0 ? p.slice(base.length) : p.replace(/^\/+/, '');
    if (p === '' || p === 'index.html' || /\.(svg|png|jpe?g|webp|css|js|ico)$/i.test(p) && !/^data\//.test(p)) return realFetch(input, init);
    var method = (init.method || (typeof input !== 'string' && input.method) || 'GET').toUpperCase();
    if (method === 'GET' || method === 'HEAD') {
      await dataLoaded;
      var v = appData()[p];
      return v == null ? json('{"error":"not available on the web version"}', 404) : json(v);
    }
    if (p === 'api/ask') return json('{"error":"no_cli"}', 501);   // pages fall back to claude.ai
    var body = typeof init.body === 'string' ? init.body : null;
    applyLocal(method, p, body);
    var ok = await queue({ app: C.app, method: method, path: '/' + p, body: body });
    return ok ? json('{"ok":true,"queued":true}') : json('{"error":"queue failed"}', 502);
  };

  // ---- small UI bits ----------------------------------------------------
  function toast(msg) {
    var t = document.createElement('div');
    t.textContent = msg;
    t.style.cssText = 'position:fixed;left:50%;bottom:24px;transform:translateX(-50%);background:#111827;color:#fff;font:500 14px system-ui,sans-serif;padding:10px 16px;border-radius:10px;z-index:2147483647;box-shadow:0 6px 24px rgba(0,0,0,.25);max-width:90vw;text-align:center';
    (document.body || document.documentElement).appendChild(t);
    setTimeout(function () { t.remove(); }, 3500);
  }
  function stamp() {
    if (window.top !== window || !document.body) return;
    var s = document.getElementById('aceo-stamp');
    if (!s) {
      s = document.createElement('div'); s.id = 'aceo-stamp';
      s.style.cssText = 'position:fixed;left:10px;bottom:10px;font:500 11px system-ui,sans-serif;color:#6b7280;background:rgba(255,255,255,.85);border:1px solid #e5e7eb;border-radius:8px;padding:4px 8px;z-index:2147483646';
      document.body.appendChild(s);
    }
    var g = DATA && DATA.generated ? new Date(DATA.generated) : null;
    s.innerHTML = (g ? 'Laptop data ' + g.toLocaleString([], { month: 'short', day: 'numeric', hour: 'numeric', minute: '2-digit' }) + ' · ' : '') +
      '<a href="#" style="color:#2563eb;text-decoration:none">Lock</a>';
    s.querySelector('a').onclick = function (e) { e.preventDefault(); localStorage.removeItem(KEYNAME); sessionStorage.removeItem(KEYNAME); location.reload(); };
  }

  // ---- unlock + render --------------------------------------------------
  async function open(remember) {
    var html = await decrypt(C.page);                 // throws on wrong password
    CFG = JSON.parse(await decrypt(C.cfg));
    var store = remember ? localStorage : sessionStorage;
    try { store.setItem(KEYNAME, b64e(keys.raw)); } catch (e) { }
    dataLoaded = loadData().catch(function (e) { console.error(e); DATA = DATA || { apps: {} }; });
    await dataLoaded;
    setInterval(function () { if (!document.hidden) loadData().catch(function () { }); }, 60000);
    document.open(); document.write(html); document.close();
    window.addEventListener('load', stamp); setTimeout(stamp, 1500);
  }
  async function tryStored() {
    var s = null;
    try { s = sessionStorage.getItem(KEYNAME) || localStorage.getItem(KEYNAME); } catch (e) { }
    if (!s) return false;
    try { keys = await importKeys(b64d(s)); await open(!!localStorage.getItem(KEYNAME)); return true; }
    catch (e) { try { localStorage.removeItem(KEYNAME); sessionStorage.removeItem(KEYNAME); } catch (x) { } return false; }
  }
  function showLogin() {
    var f = document.getElementById('aceo-login'); f.style.display = '';
    var pw = document.getElementById('aceo-pw'), msg = document.getElementById('aceo-msg'), btn = document.getElementById('aceo-go');
    pw.focus();
    f.onsubmit = async function (e) {
      e.preventDefault(); msg.textContent = ''; btn.disabled = true; btn.textContent = 'Unlocking…';
      try { keys = await derive(pw.value); await open(document.getElementById('aceo-rem').checked); }
      catch (err) { msg.textContent = /password/.test(err.message) ? 'Wrong password.' : 'Could not load: ' + err.message; btn.disabled = false; btn.textContent = 'Unlock'; }
    };
  }
  tryStored().then(function (ok) { if (!ok) showLogin(); });
})();
