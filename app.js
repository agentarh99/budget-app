/* Budget: a private, encrypted, offline budget app.
 *
 * Security model
 * - All budget data is stored as one AES-256-GCM encrypted blob in IndexedDB.
 * - The key is derived from your passphrase with PBKDF2-SHA256 (600,000 rounds) and a random salt.
 *   The key is non-extractable and lives only in memory while the app is unlocked.
 * - The app locks (wipes the key and decrypted data from memory) as soon as it is hidden,
 *   and after a period of inactivity. While locked, only ciphertext exists anywhere.
 * - The page cannot talk to any server: Content-Security-Policy sets connect-src 'none'.
 * - Every code file is pinned by hash (SRI in index.html, SHA-256 in sw.js); altered files are refused.
 * - The app refuses to run inside a frame on another page (clickjacking guard).
 * - Every save passes a guard that refuses card numbers, sort codes, account numbers and IBANs.
 * - Sync between devices is by encrypted backup file (for example via iCloud Drive). It is never decrypted outside the app.
 */
'use strict';

const APP_VERSION = '2.5.1';
const DB_NAME = 'vault-budget';
const KDF_ITER = 600000;
const COLLECTIONS = ['settings', 'categories', 'payments', 'transactions', 'debts', 'subscriptions', 'sinking', 'history', 'log', 'paid', 'accounts'];
const GROUPS = ['Income', 'Fixed', 'Variable essentials', 'Discretionary', 'Debt & BNPL', 'Sinking funds', 'Savings & investing', 'Excluded'];
const ACCOUNTS = ['Barclays', 'Amex'];
// Vaults made before v2.5 have Barclays and Amex built in. A blank vault (v2.5+) sets builtinAccounts: false
// and has only the accounts its owner adds.
const legacyAccts = () => settings().builtinAccounts !== false;
const acctNames = () => legacyAccts() ? ACCOUNTS : ((D().accounts || []).map(r => r.name).filter(Boolean).concat(['Cash']));

/* ---------- small helpers ---------- */
const $ = s => document.querySelector(s);
const enc = new TextEncoder(), dec = new TextDecoder();
const esc = v => String(v ?? '').replace(/[&<>"']/g, c => ({'&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;'}[c]));
const gbp = new Intl.NumberFormat('en-GB', {style: 'currency', currency: 'GBP'});
const money = v => (v === null || v === undefined || v === '' || isNaN(v)) ? '' : gbp.format(v);
const num = v => { if (v === '' || v === null || v === undefined) return null; const n = Number(String(v).replace(/[£,\s]/g, '')); return isFinite(n) ? Math.round(n * 100) / 100 : null; };
const nowIso = () => new Date().toISOString();
const newId = () => [...crypto.getRandomValues(new Uint8Array(6))].map(b => b.toString(16).padStart(2, '0')).join('');
const b64 = buf => btoa(String.fromCharCode(...new Uint8Array(buf)));
const unb64 = s => Uint8Array.from(atob(s), c => c.charCodeAt(0));
const todayStr = () => { const d = new Date(); return `${d.getFullYear()}-${String(d.getMonth() + 1).padStart(2, '0')}-${String(d.getDate()).padStart(2, '0')}`; };
const monthLabel = m => { const [y, mo] = m.split('-').map(Number); return new Date(y, mo - 1, 1).toLocaleDateString('en-GB', {month: 'long', year: 'numeric'}); };
const addMonths = (m, k) => { const [y, mo] = m.split('-').map(Number); const d = new Date(y, mo - 1 + k, 1); return `${d.getFullYear()}-${String(d.getMonth() + 1).padStart(2, '0')}`; };
const daysBetween = (a, b) => Math.abs((new Date(a) - new Date(b)) / 86400000);
function toast(msg) { const t = $('#toast'); t.textContent = msg; t.classList.add('show'); clearTimeout(toast.t); toast.t = setTimeout(() => t.classList.remove('show'), 2600); }

/* ---------- sensitive data: strip and guard ---------- */
function luhn(d) { let s = 0, alt = false; for (let i = d.length - 1; i >= 0; i--) { let n = +d[i]; if (alt) { n *= 2; if (n > 9) n -= 9; } s += n; alt = !alt; } return s % 10 === 0; }
// Returns a reason string if the text looks like it holds bank or card details.
function sensitiveReason(text) {
  const s = String(text);
  if (/\b\d{2}[- ]\d{2}[- ]\d{2}\b/.test(s) && !/\b20\d{2}-\d{2}-\d{2}\b/.test(s)) return 'a sort code';
  if (/\bGB\d{2}\s?[A-Z]{4}(\s?\d){14}\b/i.test(s)) return 'an IBAN';
  for (const m of s.matchAll(/(?:\d[ -]?){13,19}/g)) { const d = m[0].replace(/\D/g, ''); if (d.length >= 13 && d.length <= 19 && luhn(d)) return 'a card number'; }
  if (/(?<!\d)\d{8}(?!\d)/.test(s) && !/\b20\d{6}\b/.test(s)) return 'an account number';
  if (/(?<!\d)\d{6}(?!\d)/.test(s) && /sort/i.test(s)) return 'a sort code';
  if (/\b(cvv|cvc|security code|passcode|password|pin)\b\s*[:=]?\s*\d/i.test(s)) return 'a security code';
  return null;
}
// Cleans a statement description down to the merchant and a harmless reference.
function cleanDescription(text) {
  let s = String(text ?? '');
  s = s.replace(/sort\s*code\s*\d{2}[- ]?\d{2}[- ]?\d{2}/gi, '').replace(/\b\d{2}-\d{2}-\d{2}\b/g, '').replace(/\baccount\s*(no\.?|number)?\s*\d{4,}/gi, '');
  const out = [];
  for (let p of s.split('|').map(x => x.trim())) {
    const m = p.match(/^(.*?)\bref(?::|\s)\s*(.*)$/i);
    if (m) {
      if (m[1].trim()) out.push(m[1].trim());
      const ref = m[2].trim();
      if (ref && !/\d/.test(ref)) out.push('Ref ' + ref);
    } else out.push(p);
  }
  s = out.filter(Boolean).join(' | ');
  s = s.replace(/(?:\d[ -]?){4,}/g, '').replace(/\b(?=\w*\d)(?=\w*[A-Za-z])\w{6,}\b/g, '');
  return s.replace(/\s{2,}/g, ' ').replace(/^[\s|-]+|[\s|-]+$/g, '');
}
function guardData(data) {
  for (const c of COLLECTIONS) for (const r of data[c] || []) for (const [k, v] of Object.entries(r)) {
    if (typeof v !== 'string' || k === 'id' || k === 'updatedAt' || /date|month|lastPayment|finalPayment|balancesAsAt|createdAt/i.test(k)) continue;
    const why = sensitiveReason(v);
    if (why) return `Blocked: "${v.slice(0, 40)}" looks like ${why}. This app never stores bank or card details.`;
  }
  return null;
}

/* ---------- IndexedDB (stores ciphertext only) ---------- */
function idb() {
  return new Promise((res, rej) => { const r = indexedDB.open(DB_NAME, 1); r.onupgradeneeded = () => r.result.createObjectStore('kv'); r.onsuccess = () => res(r.result); r.onerror = () => rej(r.error); });
}
async function kvGet(k) { const db = await idb(); return new Promise((res, rej) => { const t = db.transaction('kv').objectStore('kv').get(k); t.onsuccess = () => res(t.result); t.onerror = () => rej(t.error); }); }
async function kvPut(k, v) { const db = await idb(); return new Promise((res, rej) => { const tx = db.transaction('kv', 'readwrite'); tx.objectStore('kv').put(v, k); tx.oncomplete = () => res(); tx.onerror = () => rej(tx.error); }); }
async function kvDel(k) { const db = await idb(); return new Promise((res, rej) => { const tx = db.transaction('kv', 'readwrite'); tx.objectStore('kv').delete(k); tx.oncomplete = () => res(); tx.onerror = () => rej(tx.error); }); }

/* ---------- crypto ----------
 * Envelope encryption (v2): a random 256-bit data key encrypts the vault. That data key is stored twice,
 * each copy encrypted ("wrapped"): once with a key from your passphrase, once with a key from your recovery key.
 * Either one opens the vault. Neither the data key nor the recovery key is ever stored in readable form.
 */
const RK_ALPHABET = 'ABCDEFGHJKLMNPQRSTUVWXYZ23456789'; // no 0/O or 1/I
const RK_ITER = 200000;
async function deriveKey(secret, salt, iter = KDF_ITER) {
  const base = await crypto.subtle.importKey('raw', enc.encode(secret.normalize('NFKC')), 'PBKDF2', false, ['deriveKey']);
  return crypto.subtle.deriveKey({name: 'PBKDF2', hash: 'SHA-256', salt, iterations: iter}, base, {name: 'AES-GCM', length: 256}, false, ['encrypt', 'decrypt']);
}
const normRK = k => String(k).toUpperCase().replace(/[^A-Z0-9]/g, '').replace(/O/g, '0').replace(/I/g, '1');
function newRecoveryKey() {
  const b = crypto.getRandomValues(new Uint8Array(25));
  const k = [...b].map(x => RK_ALPHABET[x & 31]).join(''); // 25 x 5 bits = 125 bits
  return k.match(/.{5}/g).join('-');
}
async function wrapRaw(secret, raw, iter) {
  const salt = crypto.getRandomValues(new Uint8Array(16)), iv = crypto.getRandomValues(new Uint8Array(12));
  const kek = await deriveKey(secret, salt, iter);
  const ct = await crypto.subtle.encrypt({name: 'AES-GCM', iv, additionalData: enc.encode('vault-budget:wrap')}, kek, raw);
  return {kdf: 'PBKDF2-SHA256', iter, salt: b64(salt), iv: b64(iv), ct: b64(ct)};
}
async function unwrapRaw(secret, w) {
  const kek = await deriveKey(secret, unb64(w.salt), w.iter);
  return new Uint8Array(await crypto.subtle.decrypt({name: 'AES-GCM', iv: unb64(w.iv), additionalData: enc.encode('vault-budget:wrap')}, kek, unb64(w.ct)));
}
const importDataKey = raw => crypto.subtle.importKey('raw', raw, {name: 'AES-GCM'}, false, ['encrypt', 'decrypt']);
async function sealWith(key, wraps, obj) {
  const iv = crypto.getRandomValues(new Uint8Array(12));
  const ct = await crypto.subtle.encrypt({name: 'AES-GCM', iv, additionalData: enc.encode('vault-budget:v2')}, key, enc.encode(JSON.stringify(obj)));
  return {format: 'vault-budget', v: 2, wraps, iv: b64(iv), ct: b64(ct)};
}
async function unsealWith(key, rec) {
  const aad = enc.encode(rec.v === 1 ? 'vault-budget:v1' : 'vault-budget:v2');
  return JSON.parse(dec.decode(await crypto.subtle.decrypt({name: 'AES-GCM', iv: unb64(rec.iv), additionalData: aad}, key, unb64(rec.ct))));
}
// Opens any vault record (v1 or v2) with a passphrase or recovery key. Returns {raw, key, state} or throws.
async function openRecord(rec, secret, useRecovery = false) {
  if (rec.v === 1) {
    if (useRecovery) throw new Error('No recovery key exists for this older vault.');
    const key = await deriveKey(secret, unb64(rec.salt), rec.iter);
    return {raw: null, key, state: await unsealWith(key, rec)};
  }
  const raw = await unwrapRaw(useRecovery ? normRK(secret) : secret, useRecovery ? rec.wraps.rec : rec.wraps.pass);
  const key = await importDataKey(raw);
  return {raw, key, state: await unsealWith(key, rec)};
}
// Creates a fresh data key, wraps it with the passphrase and a new recovery key.
async function newEnvelope(pass) {
  const raw = crypto.getRandomValues(new Uint8Array(32)), rk = newRecoveryKey();
  const wraps = {pass: await wrapRaw(pass, raw, KDF_ITER), rec: await wrapRaw(normRK(rk), raw, RK_ITER)};
  return {raw, key: await importDataKey(raw), wraps, rk};
}

/* ---------- Touch ID / Face ID (WebAuthn passkey with the PRF extension) ----------
 * The passkey never leaves the Secure Enclave. After Touch ID or Face ID, it returns a secret (PRF output)
 * that only that passkey can produce. That secret locks a third copy of the data key. No server is involved.
 */
const bioAvailable = () => !!window.PublicKeyCredential && window.isSecureContext && location.protocol !== 'file:';
const bioName = () => /iPhone|iPad/.test(navigator.userAgent) ? 'Face ID' : 'Touch ID';
async function prfKey(out) {
  const base = await crypto.subtle.importKey('raw', out, 'HKDF', false, ['deriveKey']);
  return crypto.subtle.deriveKey({name: 'HKDF', hash: 'SHA-256', salt: enc.encode('vault-budget:bio'), info: new Uint8Array()}, base, {name: 'AES-GCM', length: 256}, false, ['encrypt', 'decrypt']);
}
async function bioAssert(credId, prfSalt) {
  const cred = await navigator.credentials.get({publicKey: {challenge: crypto.getRandomValues(new Uint8Array(32)),
    allowCredentials: [{type: 'public-key', id: credId}], userVerification: 'required', timeout: 60000, extensions: {prf: {eval: {first: prfSalt}}}}});
  const r = cred.getClientExtensionResults().prf?.results?.first;
  if (!r) throw new Error(`This browser cannot unlock with ${bioName()}. Use your passphrase.`);
  return new Uint8Array(r);
}
async function enrollBio() {
  const prfSalt = crypto.getRandomValues(new Uint8Array(32));
  const cred = await navigator.credentials.create({publicKey: {rp: {name: 'Budget'},
    user: {id: crypto.getRandomValues(new Uint8Array(16)), name: 'Budget vault', displayName: 'Budget vault'},
    challenge: crypto.getRandomValues(new Uint8Array(32)), pubKeyCredParams: [{type: 'public-key', alg: -7}, {type: 'public-key', alg: -257}],
    authenticatorSelection: {authenticatorAttachment: 'platform', residentKey: 'required', userVerification: 'required'},
    timeout: 60000, extensions: {prf: {eval: {first: prfSalt}}}}});
  const ext = cred.getClientExtensionResults().prf;
  if (!ext || ext.enabled === false) throw new Error(`This browser or device does not support ${bioName()} unlock for web apps yet.`);
  const out = ext.results?.first ? new Uint8Array(ext.results.first) : await bioAssert(new Uint8Array(cred.rawId), prfSalt);
  const iv = crypto.getRandomValues(new Uint8Array(12));
  const ct = await crypto.subtle.encrypt({name: 'AES-GCM', iv, additionalData: enc.encode('vault-budget:wrap')}, await prfKey(out), session.raw);
  out.fill(0);
  return {credId: b64(cred.rawId), prfSalt: b64(prfSalt), iv: b64(iv), ct: b64(ct)};
}
async function openWithBio(rec) {
  const w = rec.wraps.bio, out = await bioAssert(unb64(w.credId), unb64(w.prfSalt));
  const raw = new Uint8Array(await crypto.subtle.decrypt({name: 'AES-GCM', iv: unb64(w.iv), additionalData: enc.encode('vault-budget:wrap')}, await prfKey(out), unb64(w.ct)));
  out.fill(0);
  const key = await importDataKey(raw);
  return {raw, key, state: await unsealWith(key, rec)};
}

/* ---------- session state (memory only, wiped on lock) ---------- */
let session = null; // {raw, key, wraps, state:{data, deleted}}
let view = 'home', subview = {};
let lastActivity = Date.now();

function emptyState() { const data = {}; COLLECTIONS.forEach(c => data[c] = []); return {data, deleted: {}}; }
const D = () => session.state.data;
const settings = () => D().settings[0] || {};

async function persist() {
  const why = guardData(D());
  if (why) throw new Error(why);
  await kvPut('vault', await sealWith(session.key, session.wraps, session.state));
}
async function mutate(fn, msg) {
  const before = JSON.stringify(session.state);
  try { fn(D()); await persist(); if (msg) toast(msg); }
  catch (e) { session.state = JSON.parse(before); toast(e.message); }
  render();
}
function touch(r) { r.updatedAt = nowIso(); return r; }
function removeRecord(coll, id) { D()[coll] = D()[coll].filter(r => r.id !== id); session.state.deleted[id] = nowIso(); }

/* ---------- lock / unlock ---------- */
function lock(reason) {
  if (session) { if (session.raw) session.raw.fill(0); session.raw = null; session.key = null; session.state = null; }
  session = null; ui.pop = null; ui.drawer = false; ui.glide = null;
  document.body.classList.remove('unlocked');
  $('#root').innerHTML = '';
  renderLock(reason);
}
async function failDelay() {
  const n = (await kvGet('fails')) || 0;
  return n >= 3 ? Math.min(2 ** (n - 3), 300) * 1000 : 0;
}
async function noteFail() { await kvPut('fails', ((await kvGet('fails')) || 0) + 1); await kvPut('failAt', Date.now()); }
async function throttled() {
  const until = (await kvGet('failAt') || 0) + await failDelay();
  return Date.now() < until ? `Too many attempts. Try again in ${Math.ceil((until - Date.now()) / 1000)} seconds.` : null;
}
/* ---------- account: invite-only sign-in (Cloudflare Access) with name and username only ---------- */
// signedIn: false = no account server (single-user mode, e.g. GitHub Pages or a file), else {email, isAdmin, profile}.
// Budget data never goes to the server: each person's vault stays encrypted on their own devices.
let signedIn = false;
const admin = {users: null, busy: false, err: '', accessOk: true, invited: null};
const RX_NAME = /^[\p{L}][\p{L}' .-]{0,58}[\p{L}.]$/u, RX_USER = /^[a-z][a-z0-9_.]{2,23}$/, RX_EMAIL = /^[a-z0-9._%+-]{1,64}@[a-z0-9-]+(\.[a-z0-9-]+)+$/;
async function api(method, path, body) {
  let r;
  try { r = await fetch(path, {method, credentials: 'same-origin', cache: 'no-store', redirect: 'error', headers: body ? {'Content-Type': 'application/json'} : {}, body: body ? JSON.stringify(body) : undefined}); }
  catch { throw Object.assign(new Error('Could not reach the server. Your sign-in may have expired: reload the page to sign in again.'), {status: 0}); }
  const j = (r.headers.get('Content-Type') || '').includes('application/json') ? await r.json().catch(() => ({})) : {};
  if (!r.ok) throw Object.assign(new Error(j.error || `Request failed (${r.status}).`), {status: r.status, fields: j.fields || {}});
  return j;
}
async function loadAccount() {
  try { const me = await api('GET', '/api/me'); if (me && me.email) signedIn = me; } catch { signedIn = false; }
}
function profileCheck(name, username) {
  const e = {}; name = String(name || '').trim().replace(/\s+/g, ' '); username = String(username || '').trim().toLowerCase();
  if (!RX_NAME.test(name)) e.name = 'Use 2 to 60 letters. Spaces, hyphens and apostrophes are fine. No numbers.';
  if (!RX_USER.test(username)) e.username = 'Use 3 to 24 characters: letters, numbers, dots or underscores, starting with a letter.';
  else if ((username.match(/\d/g) || []).length > 4) e.username = 'Use no more than 4 numbers.';
  return {e, name, username};
}
const profileFields = p => `<label class="pfl">Your name<input name="name" maxlength="60" autocomplete="name" value="${esc(p?.name || '')}" required><span class="err" data-ferr="name"></span></label>
  <label class="pfl">Preferred username<input name="username" maxlength="24" autocomplete="username" autocapitalize="off" autocorrect="off" spellcheck="false" value="${esc(p?.username || '')}" required><span class="err" data-ferr="username"></span></label>
  <p class="small muted">That is all Budget keeps about you, with the email you signed in with. Never enter bank, card or address details here.</p>`;
async function saveProfile(f) {
  f.querySelectorAll('[data-ferr]').forEach(x => x.textContent = '');
  const {e, name, username} = profileCheck(f.elements.namedItem('name').value, f.elements.namedItem('username').value);
  const show = errs => Object.entries(errs).forEach(([k, v]) => { const x = f.querySelector(`[data-ferr="${k}"]`); if (x) x.textContent = v; });
  if (Object.keys(e).length) { show(e); return false; }
  const btn = f.querySelector('button'); btn.disabled = true;
  try { signedIn = await api('PUT', '/api/me', {name, username}); return true; }
  catch (err) { show(err.fields || {}); if (!Object.keys(err.fields || {}).length) toast(err.message); return false; }
  finally { btn.disabled = false; }
}
function renderProfileSetup() {
  $('#root').innerHTML = `<div class="lock"><div class="panel"><h1>Welcome to Budget</h1>
    <p class="muted">You are signed in as <b>${esc(signedIn.email)}</b>. Tell us what to call you, then set up your own encrypted budget on this device. Nobody else can see it.</p>
    <form id="profileSetup" class="form" autocomplete="off" novalidate>${profileFields(signedIn.profile)}<button class="primary">Continue</button></form></div></div>`;
  const f = $('#profileSetup'); f.elements.namedItem('name').focus();
  f.onsubmit = async e => { e.preventDefault(); if (await saveProfile(f)) renderLock(); };
}
async function loadUsers() {
  admin.busy = true; admin.err = '';
  try { const j = await api('GET', '/api/admin/users'); admin.users = j.users; admin.accessOk = j.accessOk; }
  catch (e) { admin.err = e.message; admin.users = admin.users || []; }
  admin.busy = false; if (session && view === 'more' && subview.more === 'users') render();
}
function inviteText(email) {
  const url = location.origin + '/';
  return `Hi,\n\nI've invited you to Budget, a private budgeting app.\n\n1. Open ${url}\n2. Enter this email address: ${email}\n3. Type in the one-time code you're sent by email.\n\nThen choose a name and username and set your own passphrase. Your budget is encrypted on your own device. Nobody else can see it, including me.\n\nNever put bank, card or address details into your profile.`;
}
const INVITE_SUBJECT = "You're invited to Budget";
const inviteMail = email => `mailto:${encodeURIComponent(email)}?subject=${encodeURIComponent(INVITE_SUBJECT)}&body=${encodeURIComponent(inviteText(email))}`;
const inviteGmail = email => `https://mail.google.com/mail/?view=cm&fs=1&to=${encodeURIComponent(email)}&su=${encodeURIComponent(INVITE_SUBJECT)}&body=${encodeURIComponent(inviteText(email))}`;
async function start() { await loadAccount(); signedIn && !signedIn.profile?.username ? renderProfileSetup() : renderLock(); }

function enterApp() { navigator.storage?.persist?.().catch(() => {}); lastActivity = Date.now(); document.body.classList.add('unlocked'); view = pendingAdd ? 'add' : 'home'; render(); }
function setSession(o) {
  COLLECTIONS.forEach(c => o.state.data[c] = o.state.data[c] || []);
  // Default settings carry an old timestamp so imported or synced settings always win the merge.
  if (!o.state.data.settings.length) o.state.data.settings.push({id: 'settings', updatedAt: '1970-01-01T00:00:00.000Z', month: todayStr().slice(0, 7), status: 'Provisional', threshold: 50, tolerance: 1, matchWindow: 3, efMonths: 3});
  session = o;
}

// Shows a new recovery key once, and asks for the last group back so we know it was saved.
function showRecoveryKey(rk, then) {
  session.showingRecovery = true;
  $('#root').innerHTML = `<div class="lock"><div class="panel"><h1>Save your recovery key</h1>
    <p>If you forget your passphrase, this key is the only way back in. It is shown once and never stored readably.</p>
    <p class="rk">${esc(rk)}</p>
    <p class="small muted">Save it in the Passwords app (or iCloud Keychain) as a note, or write it down and keep it somewhere safe. Do not email it to yourself: that makes your inbox the weak point. Anyone with this key and a copy of your data can open it.</p>
    <form id="rkForm" autocomplete="off"><label class="small muted">Type the last five characters to confirm you saved it
      <input id="rkLast" autocapitalize="characters" autocorrect="off" spellcheck="false" maxlength="5" required></label>
      <div class="row"><button type="button" id="rkCopy">Copy</button><button class="primary">I have saved it</button></div>
      <div class="err" id="rkErr"></div></form></div></div>`;
  $('#rkCopy').onclick = async () => { try { await navigator.clipboard.writeText(rk); toast('Copied. Paste it into Passwords, then copy something else to clear the clipboard.'); } catch { toast('Copy failed. Select and copy it by hand.'); } };
  $('#rkForm').onsubmit = e => {
    e.preventDefault();
    if (normRK($('#rkLast').value) !== normRK(rk).slice(-5)) { $('#rkErr').textContent = 'That does not match the last five characters.'; return; }
    session.showingRecovery = false; then();
  };
}

async function renderLock(msg, mode) {
  const rec = await kvGet('vault'), exists = !!rec;
  const recovering = mode === 'recover';
  const root = $('#root');
  const passFields = (ph1, ph2) => `<input type="password" id="pass" placeholder="${ph1}" autocomplete="new-password" autocapitalize="off" autocorrect="off" spellcheck="false" required>
      <input type="password" id="pass2" placeholder="${ph2}" autocomplete="new-password" required><p class="muted small">At least 14 characters. Four or more random words works well, for example: lantern copper otter frost.</p>`;
  root.innerHTML = `<div class="lock"><div class="panel">
    <h1>${recovering ? 'Reset your passphrase' : exists ? 'Budget is locked' : 'Set up Budget'}</h1>
    <p class="muted">${recovering ? 'Enter your recovery key and choose a new passphrase. You will be given a new recovery key afterwards.'
      : exists ? 'Your data is encrypted on this device. Enter your passphrase to open it.'
      : 'Choose a passphrase. It encrypts everything on this device and in your backups. Next you will get a recovery key: it is the only way back in if you forget the passphrase.'}</p>
    <form id="lockForm" autocomplete="off">
      ${recovering ? `<input id="rkIn" placeholder="Recovery key (XXXXX-XXXXX-...)" autocapitalize="characters" autocorrect="off" spellcheck="false" required>${passFields('New passphrase', 'Repeat new passphrase')}`
        : exists ? '<input type="password" id="pass" placeholder="Passphrase" autocomplete="current-password" autocapitalize="off" autocorrect="off" spellcheck="false" required>'
        : passFields('Passphrase', 'Repeat passphrase')}
      <button class="primary" id="go">${recovering ? 'Reset passphrase' : exists ? 'Unlock' : 'Create encrypted vault'}</button>
      ${exists && !recovering && rec.wraps?.bio && bioAvailable() ? `<button type="button" id="bioGo">Unlock with ${bioName()}</button>` : ''}
      <div class="err" id="err">${esc(msg || '')}</div>
    </form>
    ${recovering ? '<button class="link" id="back">Back to unlock</button>' : exists ? `<details><summary class="small">Forgotten passphrase</summary>
      ${rec.v === 1 ? '<p class="small muted">This vault was created before recovery keys existed, so there is no recovery. Unlock it once with your passphrase to get a recovery key.</p>'
        : '<p class="small muted">Use the recovery key you saved when you set up the app.</p><button id="useRk">Use recovery key</button>'}
      <p class="small muted">Without either, the only option is to erase this device and restore from a backup.</p><button class="danger" id="erase">Erase this device</button></details>` : ''}
  </div><p class="muted small">Version ${APP_VERSION}. No data leaves this device unless you export an encrypted backup.</p></div>`;
  (recovering ? $('#rkIn') : $('#pass')).focus();
  const newPass = () => {
    const p = $('#pass').value;
    if (p.length < 14) throw new Error('Use at least 14 characters.');
    if (p !== $('#pass2').value) throw new Error('The two passphrases do not match.');
    return p;
  };
  $('#lockForm').onsubmit = async e => {
    e.preventDefault();
    const err = $('#err'), btn = $('#go');
    const t = await throttled(); if (t) { err.textContent = t; return; }
    btn.disabled = true; err.textContent = 'Working…';
    try {
      if (!exists) {
        const env = await newEnvelope(newPass());
        setSession({raw: env.raw, key: env.key, wraps: env.wraps, state: emptyState()});
        await persist();
        showRecoveryKey(env.rk, enterApp);
      } else if (recovering) {
        const p = newPass();
        let o; try { o = await openRecord(rec, $('#rkIn').value, true); } catch { await noteFail(); throw new Error('That recovery key does not open this vault.'); }
        await kvPut('fails', 0);
        const rk = newRecoveryKey();
        const wraps = {pass: await wrapRaw(p, o.raw, KDF_ITER), rec: await wrapRaw(normRK(rk), o.raw, RK_ITER)};
        setSession({raw: o.raw, key: o.key, wraps, state: o.state});
        await persist();
        showRecoveryKey(rk, enterApp);
      } else {
        const p = $('#pass').value;
        let o; try { o = await openRecord(rec, p); } catch { await noteFail(); throw new Error('Wrong passphrase.'); }
        await kvPut('fails', 0);
        if (rec.v === 1) { // upgrade older vault to the recovery-key format
          const env = await newEnvelope(p);
          setSession({raw: env.raw, key: env.key, wraps: env.wraps, state: o.state});
          await persist();
          return showRecoveryKey(env.rk, enterApp);
        }
        setSession({raw: o.raw, key: o.key, wraps: rec.wraps, state: o.state});
        enterApp();
      }
    } catch (ex) { err.textContent = ex.message; btn.disabled = false; }
  };
  if ($('#bioGo')) $('#bioGo').onclick = async () => {
    const err = $('#err'); err.textContent = '';
    try { const o = await openWithBio(rec); setSession({raw: o.raw, key: o.key, wraps: rec.wraps, state: o.state}); enterApp(); }
    catch (ex) { err.textContent = ex.name === 'NotAllowedError' ? 'Cancelled. Use your passphrase or try again.' : ex.message; }
  };
  if ($('#useRk')) $('#useRk').onclick = () => renderLock('', 'recover');
  if ($('#back')) $('#back').onclick = () => renderLock();
  const er = $('#erase');
  if (er) er.onclick = async () => {
    if (prompt('This permanently deletes the encrypted data on this device. Type ERASE to confirm.') !== 'ERASE') return;
    await kvDel('vault'); await kvDel('fails'); await kvDel('failAt'); renderLock('Device erased.');
  };
}
// Lock whenever the app is hidden (app switcher, other tab, screen off) and after inactivity.
document.addEventListener('visibilitychange', () => {
  if (!session) return;
  const grace = (settings().lockGraceSeconds ?? 0) * 1000;
  if (session.showingRecovery || session.suspendLock) return; // the Touch ID / Face ID sheet or Passwords app can briefly hide the page
  if (document.hidden) { if (!grace) lock('Locked because the app was hidden.'); else session.hiddenAt = Date.now(); }
  else if (session.hiddenAt && Date.now() - session.hiddenAt > grace) lock('Locked because the app was hidden.');
});
window.addEventListener('pagehide', () => session && lock());
['pointerdown', 'keydown', 'touchstart', 'scroll'].forEach(ev => addEventListener(ev, () => lastActivity = Date.now(), {passive: true}));
setInterval(() => { if (session && Date.now() - lastActivity > (settings().autoLockMinutes ?? 5) * 60000) lock('Locked after inactivity.'); }, 15000);

/* ---------- calculations ---------- */
function catByName(n) { return D().categories.find(c => c.name === n); }
function mondaysIn(m) { const [y, mo] = m.split('-').map(Number); let n = 0; for (let d = 1; d <= 31; d++) { const x = new Date(y, mo - 1, d); if (x.getMonth() !== mo - 1) break; if (x.getDay() === 1) n++; } return n; }
function dueThisMonth() {
  const m = settings().month;
  const live = p => p.frequency !== 'Complete' && (!p.finalPayment || p.finalPayment >= m) && (catByName(p.category)?.status !== 'Complete');
  const monthly = D().payments.filter(p => p.day && live(p) && !/weekly/i.test(p.frequency || '')).sort((a, b) => a.day - b.day);
  const weekly = D().payments.filter(p => live(p) && /weekly/i.test(p.frequency || '')).map(p => ({...p, day: 'Mon', amount: Math.round(p.amount * mondaysIn(m) * 100) / 100, item: `${p.item} × ${mondaysIn(m)}`}));
  return [...monthly, ...weekly];
}
const paidId = (m, pid) => `paid:${m}:${pid}`;
function paidRec(pid) { const id = paidId(settings().month, pid); return D().paid.find(r => r.id === id); }
function isPaid(pid) { return !!paidRec(pid)?.paid; }
// What actually went out for a ticked payment: the amount you keyed in, else the forecast.
function paidAmount(p) { const r = paidRec(p.id); return r?.actual ?? p.amount; }
function monthLog() { const m = settings().month; return D().log.filter(r => (r.date || '').startsWith(m)); }
// Month to date by category: ticked scheduled payments (actual if keyed) plus logged one-off spends.
function mtdByCategory(ms = monthSummary()) {
  const by = {};
  ms.due.filter(p => isPaid(p.id)).forEach(p => by[p.category] = (by[p.category] || 0) + paidAmount(p));
  monthLog().forEach(l => by[l.category] = (by[l.category] || 0) + l.amount);
  return by;
}
const budgetCats = () => D().categories.filter(c => !['Income', 'Excluded'].includes(c.group) && c.status !== 'Complete');
// Budget position for Home. Pace = scheduled bills due by today at forecast, plus the unscheduled budget pro rata.
function budgetPosition() {
  const s = settings(), ms = monthSummary(), by = mtdByCategory(ms), cats = budgetCats();
  const names = new Set(cats.map(c => c.name));
  const budget = cats.reduce((a, c) => a + (c.budget || 0), 0);
  const logged = Object.entries(by).filter(([k]) => names.has(k)).reduce((a, [, v]) => a + v, 0);
  const unlogged = Math.max(0, ms.unloggedB) + Math.max(0, ms.unloggedA);
  const [y, mo] = s.month.split('-').map(Number), dim = new Date(y, mo, 0).getDate(), t = todayStr();
  const inMonth = t.slice(0, 7) === s.month, day = inMonth ? +t.slice(8) : (t.slice(0, 7) > s.month ? dim : 0);
  const sched = ms.due.filter(p => names.has(p.category));
  const schedAll = sched.reduce((a, p) => a + p.amount, 0);
  const schedDue = sched.filter(p => typeof p.day === 'number' ? p.day <= day : day > 0).reduce((a, p) => a + (typeof p.day === 'number' ? p.amount : p.amount * day / dim), 0);
  const pace = Math.min(budget, schedDue + Math.max(0, budget - schedAll) * day / dim);
  // Scheduled bills that land on budget are noise here: show them only when they run over by more than the tolerance.
  const tol = s.tolerance ?? 1, schedCats = new Set(sched.map(p => p.category));
  const top = cats.filter(c => c.budget > 0 && by[c.name] > 0 && (!schedCats.has(c.name) || by[c.name] - c.budget > tol)).map(c => ({c, so: by[c.name], pct: by[c.name] / c.budget}))
    .sort((a, b) => b.pct - a.pct).slice(0, 5);
  return {tol, budget, logged, unlogged, total: logged + unlogged, pace, day, dim, inMonth, top, stale: !s.balancesAsAt || daysBetween(s.balancesAsAt, t) > 2 || ms.unloggedB < -1 || ms.unloggedA < -1};
}
function vHomeBudget() {
  const b = budgetPosition();
  if (!b.budget) return '';
  const scale = Math.max(b.budget, b.total) || 1, over = b.total > b.budget, ahead = b.total - b.pace;
  const tone = r => r.so - r.c.budget > b.tol ? 'over' : r.pct >= 0.9 ? 'near' : '';
  const verdict = over ? `<b class="neg">${money(b.total - b.budget)} over</b> your monthly budget.`
    : b.inMonth && b.stale ? 'Update your balances to see if you are on track.'
    : b.inMonth && Math.abs(ahead) >= 25 ? (ahead > 0 ? `<b class="warn">${money(ahead)} ahead</b> of where you'd expect by day ${b.day}.` : `<b class="pos">${money(-ahead)} under</b> where you'd expect by day ${b.day}.`)
    : b.inMonth ? `On track for day ${b.day} of ${b.dim}.` : '';
  return `<h2>Budget this month</h2>
  <div class="panel">
    <div class="row between"><span><b>${money(b.total)}</b> <span class="muted">of ${money(b.budget)}</span></span><span class="small">${verdict}</span></div>
    <div class="stack" role="img" aria-label="${esc(`${money(b.logged)} logged, ${money(b.unlogged)} unlogged, of ${money(b.budget)} budget`)}">
      <i data-w="${b.logged / scale * 100}" class="${over ? 'over' : ''}"></i><i data-w="${b.unlogged / scale * 100}" class="unl"></i>
      ${over ? `<s data-l="${b.budget / scale * 100}" class="limit"></s>` : ''}${b.inMonth ? `<s data-l="${b.pace / scale * 100}" class="pace"></s>` : ''}</div>
    <p class="small muted legend"><span class="key k-log"></span>Logged ${money(b.logged)} <span class="key k-unl"></span>Unlogged ${money(b.unlogged)}${b.inMonth ? ' <span class="key k-pace"></span>Expected by today ' + money(b.pace) : ''}</p>
    ${b.stale ? `<p class="small warn">Unlogged spend comes from your balances, which look out of date (more than 2 days old, or lower than what you've ticked and logged). Update them for a true picture.</p>` : ''}
    ${b.top.length ? `<table class="small topcats">${b.top.map(r => `<tr><td>${esc(r.c.name)}</td><td class="num ${{over: 'neg', near: 'warn'}[tone(r)] || ''}">${money(r.so)} / ${money(r.c.budget)}</td><td width="40%"><div class="bar"><i data-w="${r.pct * 100}" class="${tone(r)}"></i></div></td></tr>`).join('')}</table>` : '<p class="small muted">No day-to-day spending logged yet, and no bills over their budget.</p>'}
    <p class="small muted">Unlogged spend isn't split by category until the statement is in, so category bars can read low mid-month. <button class="link" data-tab="log">All categories</button></p>
  </div>`;
}
function monthSummary() {
  const s = settings(), due = dueThisMonth();
  const paidList = due.filter(p => isPaid(p.id)), paid = paidList.reduce((a, p) => a + paidAmount(p), 0);
  const paidForecast = paidList.reduce((a, p) => a + p.amount, 0);
  const outstanding = due.filter(p => !isPaid(p.id)).reduce((a, p) => a + p.amount, 0);
  const log = monthLog();
  const logB = log.filter(r => r.account === 'Barclays').reduce((a, r) => a + r.amount, 0);
  const logA = log.filter(r => r.account === 'Amex').reduce((a, r) => a + r.amount, 0);
  const amexPaid = paidList.filter(p => /amex/i.test(p.item)).reduce((a, p) => a + paidAmount(p), 0);
  const expB = (s.barclaysStart || 0) + (s.incomeReceived || 0) - paid - logB;
  const expA = (s.amexStart || 0) + logA - amexPaid;
  return {due, paid, paidForecast, outstanding, logB, logA, expB, expA,
    unloggedB: Math.round((expB - (s.barclaysBalance || 0)) * 100) / 100,
    unloggedA: Math.round(((s.amexBalance || 0) - expA) * 100) / 100,
    available: (s.barclaysBalance || 0) - outstanding,
    monthEnd: (s.barclaysBalance || 0) - outstanding + (salaryIn() ? salaryNotInBalance() : (s.income || 0)), amexAvail: (s.amexLimit || 0) - (s.amexBalance || 0)};
}
// Statement periods used for averages: the latest 3 per account, leaving out the current month until it is reconciled.
function periodsBySource() {
  const st = settings(), cur = st.month ? new Date(st.month + '-01').toLocaleDateString('en-GB', {month: 'short'}) : null;
  const last = {}; for (const t of D().transactions) { const k = t.account + '|' + t.period; if (!last[k] || t.date > last[k]) last[k] = t.date; }
  const m = {};
  for (const [k, d] of Object.entries(last)) { const [a, p] = k.split('|'); if (p === cur && st.status !== 'Reconciled') continue; (m[a] ||= []).push([p, d]); }
  for (const a in m) m[a] = new Set(m[a].sort((x, y) => x[1].localeCompare(y[1])).slice(-3).map(x => x[0]));
  return m;
}
function budgetRows() {
  const per = periodsBySource(), allPeriods = [...new Set(Object.values(per).flatMap(x => [...x]))];
  const order = ['Jan', 'Feb', 'Mar', 'Apr', 'May', 'Jun', 'Jul', 'Aug', 'Sep', 'Oct', 'Nov', 'Dec'];
  allPeriods.sort((a, b) => (order.indexOf(a) - order.indexOf(b)) || a.localeCompare(b));
  const tol = settings().tolerance ?? 1;
  return D().categories.map(c => {
    const tx = D().transactions.filter(t => t.category === c.name && per[t.account]?.has(t.period));
    const sign = c.group === 'Income' ? -1 : 1;
    const byPeriod = {}; tx.forEach(t => byPeriod[t.period] = (byPeriod[t.period] || 0) + sign * t.amount);
    let avg = 0; const srcs = [...new Set(tx.map(t => t.account))];
    srcs.forEach(s => avg += tx.filter(t => t.account === s).reduce((a, t) => a + sign * t.amount, 0) / (per[s]?.size || 1));
    const variance = avg - (c.budget || 0);
    const flag = Math.abs(variance) > 50 && Math.abs(variance) > 0.1 * Math.abs(c.budget || 0);
    const checks = (c.expected && c.status !== 'Complete') ? allPeriods.filter(p => per.Barclays?.has(p)).map(p => {
      const a = byPeriod[p] || 0, d = a - c.expected;
      return {p, s: a === 0 ? 'Missing' : Math.abs(d) <= tol ? 'OK' : d > 0 ? `Over ${money(d)}` : `Under ${money(-d)}`};
    }) : [];
    return {c, byPeriod, avg, variance, flag, checks};
  });
}
function reconcile() {
  const s = settings(), m = s.month, tol = s.tolerance ?? 1, win = s.matchWindow ?? 3;
  const log = monthLog(), stmt = D().transactions.filter(t => (t.date || '').startsWith(m));
  const used = new Set(), matched = [], unmatched = [];
  for (const l of log) {
    const hit = stmt.find(t => !used.has(t.id) && t.account === l.account && Math.abs(t.amount - l.amount) <= tol && daysBetween(t.date, l.date) <= win);
    if (hit) { used.add(hit.id); matched.push([l, hit]); } else unmatched.push(l);
  }
  const scheduledCats = new Set(D().payments.map(p => p.category).filter(Boolean));
  const notLogged = stmt.filter(t => !used.has(t.id) && t.amount >= (s.threshold ?? 50) && ['Discretionary', 'Variable essentials'].includes(t.group) && !scheduledCats.has(t.category));
  return {log, stmt, matched, unmatched, notLogged, hasStatement: stmt.length > 0};
}

/* ---------- payday and safe to spend (v1.5) ---------- */
const ymd = d => `${d.getFullYear()}-${String(d.getMonth() + 1).padStart(2, '0')}-${String(d.getDate()).padStart(2, '0')}`;
const fmtShort = s => new Date(s + 'T12:00').toLocaleDateString('en-GB', {day: 'numeric', month: 'short', year: '2-digit'});
const fmtDay = s => new Date(s + 'T12:00').toLocaleDateString('en-GB', {weekday: 'short', day: 'numeric', month: 'short'});
function mondayDates(m) { const [y, mo] = m.split('-').map(Number), out = []; for (let d = 1; d <= 31; d++) { const x = new Date(y, mo - 1, d); if (x.getMonth() !== mo - 1) break; if (x.getDay() === 1) out.push(ymd(x)); } return out; }
// Payday day of the month: your setting, else the usual day your salary has landed on.
function paydayDay() {
  const s = settings(); if (s.paydayDay) return s.paydayDay;
  const days = D().transactions.filter(t => t.category === 'Salary').sort((a, b) => b.date.localeCompare(a.date)).slice(0, 3).map(t => +t.date.slice(8, 10)).sort((a, b) => a - b);
  return days.length ? days[Math.floor(days.length / 2)] : 28;
}
// England and Wales bank holidays (GOV.UK). Extend this list each year.
const BANK_HOLIDAYS = new Set(['2026-01-01', '2026-04-03', '2026-04-06', '2026-05-04', '2026-05-25', '2026-08-31', '2026-12-25', '2026-12-28',
  '2027-01-01', '2027-03-26', '2027-03-29', '2027-05-03', '2027-05-31', '2027-08-30', '2027-12-27', '2027-12-28',
  '2028-01-03', '2028-04-14', '2028-04-17', '2028-05-01', '2028-05-29', '2028-08-28', '2028-12-25', '2028-12-26']);
// Payday in month m. A one-off date set for that month wins; otherwise a weekend or bank holiday payday moves to the working day before.
function paydayIn(m) {
  const s = settings(); if (s.paydayOverride && s.paydayOverride.startsWith(m)) return s.paydayOverride;
  const [y, mo] = m.split('-').map(Number), last = new Date(y, mo, 0).getDate();
  const d = new Date(y, mo - 1, Math.min(paydayDay(), last));
  while (d.getDay() === 0 || d.getDay() === 6 || BANK_HOLIDAYS.has(ymd(d))) d.setDate(d.getDate() - 1);
  return ymd(d);
}
const salaryIn = () => { const v = settings().incomeReceived; return v !== null && v !== undefined && v > 0; };
// Salary ticked but the balance was keyed in before payday: the balance does not include it yet.
const salaryNotInBalance = () => salaryIn() && (settings().balancesAsAt || '') < paydayIn(settings().month) ? settings().incomeReceived : 0;
const nextPayday = () => { const m = settings().month; return salaryIn() ? paydayIn(addMonths(m, 1)) : paydayIn(m); };
// Bills still to leave the current account before a date. This month's ticks count as paid;
// later months use the payment calendar. Weekly items are ticked once for the whole month.
function billsBefore(end) {
  const m = settings().month, today = todayStr(), out = [];
  const live = (p, mm) => p.frequency !== 'Complete' && (!p.finalPayment || p.finalPayment >= mm) && catByName(p.category)?.status !== 'Complete';
  for (let mm = m, n = 0; mm <= end.slice(0, 7) && n < 3; mm = addMonths(mm, 1), n++) {
    const [y, mo] = mm.split('-').map(Number), last = new Date(y, mo, 0).getDate();
    for (const p of D().payments) {
      if (!live(p, mm) || (mm === m && isPaid(p.id))) continue;
      const weekly = /weekly/i.test(p.frequency || '');
      const dates = weekly ? mondayDates(mm) : p.day ? [ymd(new Date(y, mo - 1, Math.min(p.day, last)))] : [];
      for (const d of dates) if (d < end) out.push({p, date: d, amount: p.amount, overdue: d < today && mm === m});
    }
  }
  return out.sort((a, b) => a.date.localeCompare(b.date));
}
function safeToSpend() {
  const s = settings(), today = todayStr(), payday = nextPayday();
  const bills = billsBefore(payday), billTotal = bills.reduce((a, b) => a + b.amount, 0);
  const buffer = s.safeBuffer || 0, bal = s.barclaysBalance || 0, pending = salaryNotInBalance();
  const safe = Math.round((bal + pending - billTotal - buffer) * 100) / 100;
  const days = Math.max(1, Math.round((new Date(payday + 'T12:00') - new Date(today + 'T12:00')) / 86400000));
  const late = !salaryIn() && payday < today;
  const stale = !s.balancesAsAt || daysBetween(s.balancesAsAt, today) > 2;
  return {payday, bills, billTotal, buffer, bal, pending, safe, days, perDay: safe / days, late, stale, overdue: bills.filter(b => b.overdue)};
}
function vSafe() {
  const s = settings(), x = safeToSpend();
  return `<div class="hero panel">
    <div class="label">Safe to spend until payday</div>
    <div class="big ${x.safe < 0 ? 'neg' : ''}">${money(x.safe)}</div>
    <div class="small">${x.safe > 0 ? `About <b>${money(Math.floor(x.perDay * 100) / 100)} a day</b> for ${x.days} day${x.days === 1 ? '' : 's'}. ` : ''}Payday ${esc(fmtDay(x.payday))}.</div>
    ${x.late ? `<p class="small warn">Salary was due ${esc(fmtDay(x.payday))}. Tick it in the list below when it lands.</p>` : ''}
    ${x.overdue.length ? `<p class="small warn">${x.overdue.length} bill${x.overdue.length === 1 ? '' : 's'} due before today ${x.overdue.length === 1 ? 'is' : 'are'} not ticked, so ${x.overdue.length === 1 ? 'it is' : 'they are'} still taken off. Tick ${x.overdue.length === 1 ? 'it' : 'them'} below if ${x.overdue.length === 1 ? 'it has' : 'they have'} gone out.</p>` : ''}
    <details><summary>How this is worked out</summary><table class="small">
      <tr><td>Barclays balance${s.balancesAsAt ? ` (as at ${esc(fmtDay(s.balancesAsAt))})` : ''}</td><td class="num">${money(x.bal)}</td></tr>
      ${x.pending ? `<tr><td>Salary ticked after that balance</td><td class="num">+${money(x.pending)}</td></tr>` : ''}
      <tr><td>Bills still to go out before payday (${x.bills.length})</td><td class="num">−${money(x.billTotal)}</td></tr>
      ${x.buffer ? `<tr><td>Buffer you keep back</td><td class="num">−${money(x.buffer)}</td></tr>` : ''}
      ${x.bills.map(b => `<tr class="muted"><td>${esc(fmtDay(b.date))} ${esc(b.p.item)}</td><td class="num">${money(b.amount)}</td></tr>`).join('')}
    </table><p class="muted small">Amex spending is not taken off until its payment is due from Barclays. Set your payday and a buffer in More, Settings.</p></details>
    <form id="balForm" class="row hero-bal" autocomplete="off">
      <label class="small ${x.stale ? 'warn' : 'muted'}">${x.stale ? 'Balance is out of date. ' : ''}Barclays today<input name="barclaysBalance" inputmode="decimal" value="${s.barclaysBalance ?? ''}"></label><button>Update</button></form>
  </div>`;
}
function salaryRow() {
  const s = settings(), got = salaryIn(), pd = paydayIn(s.month);
  return `<tr class="salary"><td>${esc(+pd.slice(8))}</td><td>Salary<div class="small muted">${got ? 'Received' : 'Expected'}</div></td><td class="num pos">+${money(s.income)}</td>
    <td><input type="checkbox" data-act="salary" ${got ? 'checked' : ''} aria-label="Salary received"></td>
    <td class="num"><input class="n" data-salary="1" inputmode="decimal" placeholder="${got ? '' : '£'}" value="${got ? Number(s.incomeReceived).toFixed(2) : ''}" aria-label="Salary received amount"></td></tr>`;
}

/* ---------- quick add (v1.5) ---------- */
let pendingAdd = null;
function readAddLink() {
  const h = location.hash || '';
  if (!h.startsWith('#add')) return false;
  const q = new URLSearchParams(h.slice(h.indexOf('?') + 1 || h.length));
  const card = (q.get('card') || q.get('account') || '').toLowerCase();
  const merchant = cleanDescription(String(q.get('merchant') || q.get('item') || '').slice(0, 80)).trim();
  pendingAdd = {amount: num(q.get('amount')), item: sensitiveReason(merchant) ? '' : merchant, account: /amex|american/.test(card) ? 'Amex' : card ? 'Barclays' : null};
  history.replaceState(null, '', location.pathname + location.search);
  return true;
}
addEventListener('hashchange', () => { if (readAddLink() && session) { view = 'add'; render(); } });
function recentMerchants() {
  const seen = new Set(), out = [];
  for (const l of [...D().log].sort((a, b) => (b.date + b.updatedAt).localeCompare(a.date + a.updatedAt))) {
    const k = (l.item || '').toLowerCase(); if (!k || seen.has(k)) continue; seen.add(k); out.push(l); if (out.length >= 8) break;
  }
  return out;
}
function topCategories() {
  const since = addMonths(todayStr().slice(0, 7), -3), score = {};
  D().log.filter(l => l.date >= since).forEach(l => score[l.category] = (score[l.category] || 0) + 3);
  D().transactions.filter(t => t.date >= since && t.amount > 0 && ['Variable essentials', 'Discretionary'].includes(t.group)).forEach(t => score[t.category] = (score[t.category] || 0) + 1);
  const names = D().categories.filter(c => !['Income', 'Excluded'].includes(c.group) && c.status !== 'Complete').map(c => c.name);
  return names.filter(n => score[n]).sort((a, b) => score[b] - score[a]).slice(0, 8);
}
function guessFor(item, amount) {
  const k = (item || '').trim().toLowerCase(); if (!k) return null;
  const hit = [...D().log].sort((a, b) => b.date.localeCompare(a.date)).find(l => (l.item || '').toLowerCase() === k);
  if (hit) return {category: hit.category, account: hit.account};
  const [c] = categorise(item, amount || 0, item, todayStr());
  return c && c !== 'Uncategorised' && catByName(c) ? {category: c} : null;
}
function vAdd() {
  const p = pendingAdd || {}, s = settings();
  const last = [...D().log].sort((a, b) => (b.updatedAt || '').localeCompare(a.updatedAt || ''))[0];
  const g = p.item ? guessFor(p.item, p.amount) : null;
  const account = p.account || g?.account || last?.account || 'Barclays';
  const top = topCategories(), cat = g?.category || '';
  const all = D().categories.filter(c => !['Income', 'Excluded'].includes(c.group)).map(c => c.name);
  const inTop = top.includes(cat);
  const today = monthLog().filter(l => l.date === todayStr());
  return `<h1>Add a spend</h1>
  <form id="quickForm" class="quick panel" autocomplete="off">
    <input name="amount" class="amount" inputmode="decimal" placeholder="£0.00" aria-label="Amount" value="${p.amount ?? ''}" required>
    <input name="item" list="merchants" placeholder="Where, e.g. Tesco" maxlength="80" aria-label="Where" autocorrect="off" value="${esc(p.item || '')}" required>
    <datalist id="merchants">${recentMerchants().map(l => `<option value="${esc(l.item)}">`).join('')}</datalist>
    ${recentMerchants().length ? `<div class="chips">${recentMerchants().slice(0, 6).map(l => `<button type="button" class="chip-btn" data-act="qMerchant" data-item="${esc(l.item)}" data-cat="${esc(l.category)}" data-acct="${esc(l.account)}">${esc(l.item)}</button>`).join('')}</div>` : ''}
    <div class="label small muted">Category</div>
    <div class="chips" id="qCats">${top.map(c => `<label class="opt"><input type="radio" name="category" value="${esc(c)}" ${c === cat ? 'checked' : ''}><span title="${esc(c)}">${esc(c.replace(/\s*\(.*\)\s*$/, ''))}</span></label>`).join('')}
      <label class="opt other"><input type="radio" name="category" value="__other" ${cat && !inTop ? 'checked' : ''}><span>Other</span>
      <select name="categoryOther" aria-label="Other category"><option value="">Choose</option>${all.map(c => `<option ${c === cat && !inTop ? 'selected' : ''}>${esc(c)}</option>`).join('')}</select></label></div>
    <div class="label small muted">Paid with</div>
    <div class="chips">${acctNames().map(a => `<label class="opt"><input type="radio" name="account" value="${a}" ${a === account ? 'checked' : ''}><span>${a}</span></label>`).join('')}</div>
    <details><summary class="small">Date: today</summary><input type="date" name="date" value="${todayStr()}"></details>
    <button class="primary wide">Add</button>
  </form>
  <div class="row"><button data-act="qPaste">Paste amount and place</button><span class="muted small">Under ${money(s.threshold)}? Optional: the statement picks it up.</span></div>
  ${today.length ? `<h2>Added today</h2><div class="panel"><table>${today.map(l => `<tr><td>${esc(l.item)}<div class="small muted">${esc(l.category)}, ${esc(l.account)}</div></td><td class="num">${money(l.amount)}</td><td><button class="link" data-act="delLog" data-id="${l.id}" aria-label="Undo">Undo</button></td></tr>`).join('')}</table></div>` : ''}`;
}
function applyGuess(form, g) {
  if (!g) return;
  if (g.account) { const r = form.querySelector(`input[name=account][value="${g.account}"]`); if (r) r.checked = true; }
  if (g.category) {
    const r = [...form.querySelectorAll('input[name=category]')].find(x => x.value === g.category);
    if (r) r.checked = true; else { form.querySelector('input[value="__other"]').checked = true; form.categoryOther.value = g.category; }
  }
}
function parseClip(text) {
  const t = String(text || '').replace(/\s+/g, ' ').trim().slice(0, 160);
  const m = t.match(/£?\s?(\d{1,6}(?:,\d{3})*\.\d{2})\b/) || t.match(/£\s?(\d{1,6})\b/);
  if (!m) return null;
  const item = cleanDescription(t.replace(m[0], ' ').replace(/\b(GBP|paid|at|to|with|card)\b/gi, ' ').replace(/[|:;-]+/g, ' ')).replace(/\s+/g, ' ').trim().slice(0, 80);
  return {amount: num(m[1]), item: sensitiveReason(item) ? '' : item};
}

/* ---------- close the month (v1.5) ---------- */
// Payments on the statement that look like a scheduled bill not yet ticked: same category, or same amount, within a few days.
function billMatches() {
  const s = settings(), m = s.month, tol = s.tolerance ?? 1, used = new Set(), out = [];
  const stmt = D().transactions.filter(t => t.account === 'Barclays' && t.amount > 0 && (t.date || '').startsWith(m));
  for (const p of dueThisMonth().filter(p => !isPaid(p.id))) {
    if (/weekly/i.test(p.frequency || '')) {
      const hits = stmt.filter(t => !used.has(t.id) && t.category === p.category);
      if (hits.length) { hits.forEach(t => used.add(t.id)); out.push({p, amount: Math.round(hits.reduce((a, t) => a + t.amount, 0) * 100) / 100, date: hits[hits.length - 1].date, n: hits.length}); }
      continue;
    }
    const near = t => Math.abs(+t.date.slice(8, 10) - p.day) <= 4;
    const amex = t => /amex/i.test(p.item) && /^Amex payment/.test(t.category || '');
    const hit = stmt.find(t => !used.has(t.id) && near(t) && (p.category ? t.category === p.category : amex(t))) || stmt.find(t => !used.has(t.id) && near(t) && Math.abs(t.amount - p.amount) <= tol);
    if (hit) { used.add(hit.id); out.push({p, amount: hit.amount, date: hit.date, n: 1}); }
  }
  return out;
}
function vClose() {
  const s = settings(), m = s.month, r = reconcile(), label = monthLabel(m), next = monthLabel(addMonths(m, 1));
  const tx = D().transactions.filter(t => (t.date || '').startsWith(m));
  const counts = acctNames().map(a => [a, tx.filter(t => t.account === a).length]);
  const unpaid = dueThisMonth().filter(p => !isPaid(p.id)), found = billMatches(), foundIds = new Set(found.map(f => f.p.id));
  const uncats = tx.filter(t => t.category === 'Uncategorised');
  const unmatched = r.hasStatement ? r.unmatched : [];
  const cats = D().categories.map(c => c.name);
  const step = (n, title, done, body, optional) => `<div class="panel step ${done ? 'done' : ''}"><h2><span class="chip ${done ? 'ok' : optional ? '' : 'warn'}">${done ? 'Done' : optional ? 'Check' : 'To do'}</span> ${n}. ${esc(title)}</h2>${body}</div>`;
  const justClosed = subview.closed ? `<div class="panel hero"><b>${esc(subview.closed)} is closed.</b><p class="small">Export a backup now so your other device and iCloud Drive have the closed month.</p><button class="primary" data-act="export">Export encrypted backup</button></div>` : '';
  return `${justClosed}<h1>Close ${esc(label)}</h1>
  <p class="muted small">Work down the list once the statements for ${esc(label)} are in. Nothing here is final until the last step, and you can come back at any time.</p>
  ${step(1, 'Import the statements', counts.every(([, n]) => n > 0),
    `<p class="small">${counts.map(([a, n]) => `${a}: ${n ? `${n} lines dated in ${esc(label)}` : '<b class="warn">none yet</b>'}`).join('. ')}.</p><button data-sub="import">Import a statement PDF</button>`)}
  ${step(2, 'Tick the bills that went out', !unpaid.length,
    `${found.length ? `<p class="small">${found.length} of ${unpaid.length} unticked bills are on the statement.</p>
      <table class="small">${found.map(f => `<tr><td>${esc(f.p.item)}</td><td class="muted">${esc(fmtDay(f.date))}${f.n > 1 ? ` (${f.n} payments)` : ''}</td><td class="num">${money(f.amount)}${Math.abs(f.amount - f.p.amount) > (s.tolerance ?? 1) ? `<div class="muted">forecast ${money(f.p.amount)}</div>` : ''}</td></tr>`).join('')}</table>
      <button class="primary" data-act="tickFound">Tick these ${found.length} with the statement amounts</button>` : ''}
     ${unpaid.filter(p => !foundIds.has(p.id)).length ? `<p class="small">${found.length ? 'Not found on the statement' : 'Not ticked yet'}. Tick any that did go out, or leave them if they moved to next month.</p>
      <table class="small">${unpaid.filter(p => !foundIds.has(p.id)).map(p => `<tr><td>${esc(p.day)}</td><td>${esc(p.item)}</td><td class="num">${money(p.amount)}</td><td><input type="checkbox" data-act="paid" data-id="${p.id}" aria-label="Paid"></td></tr>`).join('')}</table>` : ''}
     ${!unpaid.length ? '<p class="small muted">All bills ticked.</p>' : ''}`)}
  ${step(3, 'Give every line a category', !uncats.length,
    uncats.length ? `<p class="small">${uncats.length} line${uncats.length === 1 ? '' : 's'} still Uncategorised.</p><table class="small">${uncats.slice(0, 40).map(t => `<tr><td>${esc(t.date.slice(8))}/${esc(t.date.slice(5, 7))}</td><td>${esc(t.description)}</td><td class="num">${money(t.amount)}</td>
      <td><select data-edit="transactions" data-id="${t.id}" data-f="category">${['Uncategorised', ...cats].map(c => `<option ${c === t.category ? 'selected' : ''}>${esc(c)}</option>`).join('')}</select></td></tr>`).join('')}</table>` : '<p class="small muted">Nothing left to categorise.</p>')}
  ${step(4, 'Check your log against the statement', r.hasStatement && !unmatched.length,
    !r.hasStatement ? '<p class="small muted">Waiting for a statement.</p>'
      : `<p class="small">${r.log.length ? `${r.matched.length} of ${r.log.length} logged spends found on the statement.` : 'Nothing was logged this month.'}${r.notLogged.length ? ` ${r.notLogged.length} spends over ${money(s.threshold)} were not logged: nothing to do, the statement already has them.` : ''}</p>
      ${unmatched.length ? `<p class="small">Logged but not on the statement. Delete it if it was a mistake or a duplicate; keep it if it will show on next month's statement.</p><table class="small">${unmatched.map(l => `<tr><td>${esc(l.date)}</td><td>${esc(l.account)}</td><td>${esc(l.item)}</td><td class="num">${money(l.amount)}</td><td><button class="link" data-act="delLog" data-id="${l.id}">Delete</button></td></tr>`).join('')}</table>` : ''}`, true)}
  ${step(5, 'Confirm closing balances', (s.balancesAsAt || '') >= m + '-25',
    `<p class="small">These become the opening balances for ${esc(next)}. Importing a statement can fill them in for you.</p>
    ${!legacyAccts() ? '<p class="small">Update each account on All accounts.</p><button data-tab="accounts">Go to All accounts</button>' : `<form id="closeBal" class="form" autocomplete="off"><label>Barclays<input name="barclaysBalance" inputmode="decimal" value="${s.barclaysBalance ?? ''}"></label>
    <label>Amex<input name="amexBalance" inputmode="decimal" value="${s.amexBalance ?? ''}"></label>
    <label>As at<input type="date" name="balancesAsAt" value="${esc(s.balancesAsAt || '')}"></label><button>Save</button></form>`}`)}
  <div class="panel"><h2>6. Close ${esc(label)} and start ${esc(next)}</h2>
    <p class="small">Marks ${esc(label)} reconciled, carries the balances forward, and starts ${esc(next)} with no bills ticked. Everything from ${esc(label)} is kept.</p>
    <button class="primary" data-act="closeMonth">Close ${esc(label)}</button></div>`;
}
function closeTodo() {
  const s = settings(), m = s.month, tx = D().transactions.filter(t => (t.date || '').startsWith(m)), out = [];
  acctNames().filter(a => a !== 'Cash').forEach(a => { if (!tx.some(t => t.account === a)) out.push(`no ${a} statement lines`); });
  const u = dueThisMonth().filter(p => !isPaid(p.id)).length; if (u) out.push(`${u} bill${u === 1 ? '' : 's'} not ticked`);
  const c = tx.filter(t => t.category === 'Uncategorised').length; if (c) out.push(`${c} uncategorised line${c === 1 ? '' : 's'}`);
  return out;
}

/* ---------- rendering ---------- */
/* ---------- accounts by type (v2.1) ----------
 * Barclays and Amex are built in and keep their figures on the settings record, as before.
 * Other accounts live in the optional 'accounts' collection. Debts can point at one with `account`.
 * For credit, the payment due comes from the statement (cards) or the plan instalments (retail credit, loans),
 * never from the available credit. */
const ACCT_TYPES = {
  'Current account': {tile: 's-blue', i: 'card', credit: false, fields: [['balance', 'Balance']]},
  'Savings': {tile: 's-green', i: 'sinking', credit: false, fields: [['balance', 'Balance'], ['rate', 'Interest rate (AER %)']]},
  'Credit card': {tile: 's-ink', i: 'card', credit: true, revolving: true, fields: [['balance', 'Balance owed'], ['limit', 'Credit limit'], ['statementBalance', 'Statement balance'], ['minPayment', 'Minimum payment'], ['dueDay', 'Payment due day'], ['rate', 'Interest rate (APR %)'], ['promoEndDate', '0% offer ends', 'date']]},
  'Retail credit': {tile: 's-orange', i: 'tag', credit: true, revolving: true, fields: [['balance', 'Balance owed'], ['limit', 'Credit limit'], ['minPayment', 'Monthly payment'], ['dueDay', 'Payment due day'], ['rate', 'Interest rate (APR %)'], ['promoEndDate', '0% ends (pay in full by)', 'date']]},
  'BNPL': {tile: 's-pink', i: 'wallet', credit: true, revolving: true, fields: [['balance', 'Balance owed'], ['limit', 'Spending limit'], ['minPayment', 'Monthly payment'], ['dueDay', 'Payment due day'], ['promoEndDate', '0% ends (pay in full by)', 'date'], ['rate', 'Rate after 0% (APR %)']]},
  'Loan': {tile: 's-violet', i: 'debts', credit: true, fields: [['balance', 'Balance owed'], ['minPayment', 'Monthly payment'], ['dueDay', 'Payment due day'], ['rate', 'Interest rate (APR %)'], ['endMonth', 'Final payment (YYYY-MM)', 'text']]},
};
const BUILTIN_FIELDS = {Barclays: {balance: 'barclaysBalance'},
  Amex: {balance: 'amexBalance', limit: 'amexLimit', statementBalance: 'amexStatement', minPayment: 'amexMin', dueDay: 'amexDueDay', rate: 'amexRate'}};
function nextDue(day) {
  if (!day) return null;
  const t = new Date(todayStr() + 'T12:00'); let y = t.getFullYear(), m = t.getMonth();
  const at = (yy, mm) => new Date(yy, mm, Math.min(day, new Date(yy, mm + 1, 0).getDate()), 12);
  let d = at(y, m); if (d < t) d = at(y, m + 1);
  return `${d.getFullYear()}-${String(d.getMonth() + 1).padStart(2, '0')}-${String(d.getDate()).padStart(2, '0')}`;
}
function allAccounts() {
  const s = settings(), out = [];
  const mk = (base, src, fmap) => {
    const a = {...base}; Object.entries(fmap).forEach(([k, f]) => a[k] = src[f] ?? null);
    const T = ACCT_TYPES[a.type] || ACCT_TYPES['Current account'], allPlans = D().debts.filter(d => d.account && d.account === a.id), plans = allPlans.filter(d => d.status !== 'Closed'), closedPlans = allPlans.filter(d => d.status === 'Closed');
    const planBal = plans.some(p => p.balance != null) ? plans.reduce((x, p) => x + (p.balance || 0), 0) : null;
    const planPay = plans.some(p => p.monthly) ? plans.reduce((x, p) => x + (p.monthly || 0), 0) : null;
    const balance = a.balance ?? (T.credit ? planBal : null), monthly = a.minPayment ?? planPay;
    const available = T.revolving && a.limit ? a.limit - (balance || 0) : null, util = T.revolving && a.limit ? (balance || 0) / a.limit : null;
    const dueDate = nextDue(a.dueDay ?? plans.find(p => p.dueDay)?.dueDay);
    const dueFull = a.type === 'Credit card' ? a.statementBalance : (T.credit ? monthly : null);
    return {...a, T, plans, closedPlans, balance, balFromPlans: a.balance == null && planBal != null, monthly, payFromPlans: a.minPayment == null && planPay != null, available, util, dueDate, dueFull, fmap};
  };
  if (legacyAccts()) out.push(mk({id: 'settings', builtin: true, name: 'Barclays', type: 'Current account', coll: 'settings'}, s, BUILTIN_FIELDS.Barclays));
  if (legacyAccts()) out.push(mk({id: 'settings', builtin: true, name: 'Amex', type: 'Credit card', coll: 'settings'}, s, BUILTIN_FIELDS.Amex));
  (D().accounts || []).forEach(r => { const f = {}; ['balance', 'limit', 'statementBalance', 'minPayment', 'dueDay', 'rate', 'endMonth', 'promoEndDate'].forEach(k => f[k] = k);
    out.push(mk({id: r.id, name: r.name || 'Account', type: r.type || 'Current account', note: r.note, coll: 'accounts'}, r, f)); });
  return out;
}
function accountTotals(list = allAccounts()) {
  const cash = list.filter(a => !a.T.credit).reduce((x, a) => x + (a.balance || 0), 0);
  const owed = list.filter(a => a.T.credit).reduce((x, a) => x + (a.balance || 0), 0);
  const rev = list.filter(a => a.T.revolving && a.limit);
  const limit = rev.reduce((x, a) => x + a.limit, 0), used = rev.reduce((x, a) => x + (a.balance || 0), 0);
  const in30 = d => d && daysBetween(d, todayStr()) <= 30;
  const due = list.filter(a => a.dueFull && in30(a.dueDate)).reduce((x, a) => x + a.dueFull, 0);
  return {cash, owed, limit, used, available: limit - used, util: limit ? used / limit : null, due};
}
// 0% deadline check: what the planned payments clear before the date, and what would be left to pay in full.
function promoCheck(end, balance, monthly) {
  if (!end) return null;
  const days = Math.round((new Date(end + 'T12:00') - new Date(todayStr() + 'T12:00')) / 86400000);
  const months = Math.max(0, Math.floor(days / 30.44)), cleared = Math.min(balance || 0, (monthly || 0) * months);
  const short = balance != null ? Math.max(0, Math.round((balance - cleared) * 100) / 100) : null;
  const tone = days < 0 ? 'red' : days <= 30 ? 'red' : days <= 60 ? 'amber' : (short > 0 ? 'amber' : 'green');
  return {end, days, months, cleared, short, tone};
}
function promoText(pc, balance) {
  if (!pc) return '';
  if (pc.days < 0) return `0% ended ${fmtDay(pc.end)}. Interest may now apply${balance ? ` on ${money(balance)}` : ''}.`;
  const when = `0% ends ${new Date(pc.end + 'T12:00').toLocaleDateString('en-GB', {day: 'numeric', month: 'short', year: 'numeric'})} (${pc.days} day${pc.days === 1 ? '' : 's'})`;
  if (balance == null) return `${when}. Add the balance to check it will be cleared.`;
  return pc.short > 0 ? `${when}. Planned payments clear ${money(pc.cleared)}, leaving <b>${money(pc.short)}</b> to pay in full by then.` : `${when}. Planned payments clear it in time.`;
}
const utilTone = u => u == null ? '' : u >= 0.75 ? 'over' : u >= 0.3 ? 'near' : '';
function acctSummary(a) {
  if (!a.T.credit) return money(a.balance);
  if (a.available != null) return `${money(a.available)} left`;
  return a.balance != null ? `${money(a.balance)} owed` : '';
}
function lenderSuggestions() {
  const names = new Set(allAccounts().map(a => a.name.toLowerCase())), by = {};
  D().debts.filter(d => !d.account && d.lender).forEach(d => {
    const l = d.lender.replace(/\s*\(.*?\)\s*/g, ' ').trim(); if (!l || /^not\b/i.test(l) || names.has(l.toLowerCase())) return;
    (by[l] ||= []).push(d);
  });
  return Object.entries(by);
}
const planPaid = p => (p.payments || []).reduce((x, r) => x + (r.amount || 0), 0);
function planCard(p) {
  const pc = promoCheck(p.promoEndDate, p.balance, p.monthly), paid = planPaid(p), pays = [...(p.payments || [])].map((r, i) => ({...r, i})).reverse();
  const prog = p.original ? Math.min(1, Math.max(0, (p.original - (p.balance || 0)) / p.original)) : null;
  const left = p.balance && p.monthly ? Math.ceil(p.balance / p.monthly - 1e-9) : null;
  const f = (k, l, num = true) => `<label>${l}<input ${num ? 'class="n" inputmode="decimal" data-t="num"' : ''} data-edit="debts" data-id="${p.id}" data-f="${k}" value="${esc(p[k] ?? '')}"></label>`;
  return `<div class="plan">
    <div class="row between"><input class="aname" data-edit="debts" data-id="${p.id}" data-f="name" value="${esc(p.name)}" aria-label="Plan name">
      <button class="link small" data-act="closePlan" data-id="${p.id}">Close plan</button></div>
    ${prog !== null ? `<div class="stack"><i data-w="${prog * 100}"></i></div><p class="small">${money(p.original - (p.balance || 0))} repaid of ${money(p.original)} · ${Math.round(prog * 100)}%</p>` : ''}
    <div class="form aform">${f('original', 'Plan amount')}${f('balance', 'Balance left')}${f('monthly', 'Monthly')}${f('dueDay', 'Due day')}
      <label>0% ends<input type="date" data-edit="debts" data-id="${p.id}" data-f="promoEndDate" value="${esc(p.promoEndDate || '')}"></label></div>
    <p class="small muted">${left ? `${left} payment${left === 1 ? '' : 's'} left at ${money(p.monthly)}. ` : ''}${paid ? `Logged ${money(paid)} in ${(p.payments || []).length} payment${(p.payments || []).length === 1 ? '' : 's'}.` : 'No payments logged yet.'}</p>
    ${pc ? `<p class="small promo p-${pc.tone}">${ic('alert')} <span>${promoText(pc, p.balance)}</span></p>` : ''}
    <div class="row paylog"><input class="n" id="pp-${p.id}" inputmode="decimal" value="${p.monthly ?? ''}" aria-label="Payment amount for ${esc(p.name)}"><button class="primary" data-act="planPay" data-id="${p.id}">Log payment</button></div>
    ${pays.length ? `<details class="small"><summary>Payment history</summary><table>${pays.map(r => `<tr><td>${esc(fmtDay(r.date))}</td><td class="num">${money(r.amount)}</td><td><button class="link" data-act="planUndo" data-id="${p.id}" data-i="${r.i}" aria-label="Undo this payment">${ic('x')}</button></td></tr>`).join('')}</table></details>` : ''}
  </div>`;
}
function vAccounts() {
  const list = allAccounts(), t = accountTotals(list), sug = lenderSuggestions();
  const field = (a, k, label, kind) => {
    const f = a.fmap[k]; if (!f) return '';
    if (kind === 'date') return `<label>${esc(label)}<input type="date" data-edit="${a.coll}" data-id="${a.id}" data-f="${f}" value="${esc((D().accounts.find(r => r.id === a.id) || {})[k] || '')}"></label>`;
    const v = a.builtin ? settings()[f] : (D().accounts.find(r => r.id === a.id) || {})[k];
    const ph = k === 'balance' && a.T.credit && a.plans.length ? 'from plans' : k === 'minPayment' && a.plans.length ? 'from plans' : '';
    return `<label>${esc(label)}<input ${kind === 'text' ? '' : 'class="n" inputmode="decimal" data-t="num"'} data-edit="${a.coll}" data-id="${a.id}" data-f="${f}" value="${esc(v ?? '')}" placeholder="${ph}"></label>`;
  };
  const dueLine = a => {
    if (a.type === 'Credit card') return a.statementBalance != null && a.dueDate
      ? `Pay <b>${money(a.statementBalance)}</b> by <b>${esc(fmtDay(a.dueDate))}</b> to avoid interest${a.minPayment != null ? `. The minimum is ${money(a.minPayment)}` : ''}.`
      : 'Add the statement balance and due day from your latest statement to see what is due.';
    if (a.T.credit) return a.monthly != null ? `<b>${money(a.monthly)}</b> due${a.dueDate ? ` by <b>${esc(fmtDay(a.dueDate))}</b>` : ''}${a.payFromPlans ? `, the total of ${a.plans.length} plan${a.plans.length === 1 ? '' : 's'}` : ''}.`
      : 'Add the monthly payment, or link its plans on the Debts page.';
    if (a.type === 'Savings' && a.rate && a.balance) return `About ${money(a.balance * a.rate / 100)} a year in interest at ${a.rate}% AER.`;
    return a.builtin ? `As at ${esc(settings().balancesAsAt ? fmtDay(settings().balancesAsAt) : 'never')}.` : '';
  };
  const card = a => `<div class="panel acard ${a.T.credit && !a.builtin ? 'wide' : ''}">
    <div class="ah"><span class="tile ${a.T.tile}">${ic(a.T.i)}</span>
      <span class="pt">${a.builtin ? `<b>${esc(a.name)}</b>` : `<input class="aname" data-edit="accounts" data-id="${a.id}" data-f="name" value="${esc(a.name)}" aria-label="Account name">`}
        ${a.builtin ? `<span class="tchip ${a.T.tile}">${esc(a.type)}</span>` : `<label class="tchip ${a.T.tile}">Type <select data-edit="accounts" data-id="${a.id}" data-f="type" aria-label="Account type">${Object.keys(ACCT_TYPES).map(k => `<option ${k === a.type ? 'selected' : ''}>${k}</option>`).join('')}</select></label>`}</span>
      <span class="abig ${a.T.credit ? '' : (a.balance || 0) < 0 ? 'neg' : ''}">${a.balance == null ? '<span class="muted">not set</span>' : money(a.balance)}<small>${a.T.credit ? (a.balFromPlans ? 'owed, from plans' : 'owed') : 'balance'}</small></span>
      ${a.builtin ? '' : `<button class="link" data-act="del" data-coll="accounts" data-id="${a.id}" aria-label="Delete account">${ic('x')}</button>`}</div>
    ${a.util != null ? `<div class="stack"><i data-w="${a.util * 100}" class="${utilTone(a.util)}"></i></div>
      <p class="small"><b>${money(a.available)}</b> available of ${money(a.limit)} · <span class="${{over: 'neg', near: 'warn'}[utilTone(a.util)] || 'pos'}">${Math.round(a.util * 100)}% used</span></p>` : ''}
    <div class="form aform">${a.T.fields.map(([k, l, kind]) => field(a, k, l, kind)).join('')}</div>
    <p class="small due">${dueLine(a)}</p>
    ${(() => { const pc = promoCheck(a.promoEndDate, a.balance, a.monthly); return pc ? `<p class="small promo p-${pc.tone}">${ic('alert')} <span>${promoText(pc, a.balance)}</span></p>` : ''; })()}
    ${a.T.credit && !a.builtin ? `<div class="plans"><div class="row between"><b class="small">Plans${a.plans.length ? ` (${a.plans.length})` : ''}</b><button class="chip-btn" data-act="addPlan" data-acct="${a.id}">${ic('plus')} Add plan</button></div>
      ${a.plans.map(planCard).join('') || '<p class="small muted">No plans yet. Add one for each purchase or agreement on this account.</p>'}
      ${a.closedPlans.length ? `<details class="small"><summary>${a.closedPlans.length} closed plan${a.closedPlans.length === 1 ? '' : 's'}</summary>${a.closedPlans.map(p => `<div class="row between closed"><span>${esc(p.name)}, closed ${p.closedAt ? esc(fmtDay(p.closedAt)) : ''}, ${money(planPaid(p))} paid</span><button class="link" data-act="reopenPlan" data-id="${p.id}">Reopen</button></div>`).join('')}</details>` : ''}</div>` : ''}
  </div>`;
  return `<h1>Accounts</h1>
  <p class="muted small">Figures you type in, stored only in your encrypted vault. Never enter account, card or agreement numbers.</p>
  <div class="grid">${kpi('Cash (current + savings)', money(t.cash))}${kpi('Owed on credit', money(t.owed))}${t.limit ? kpi('Available credit', money(t.available)) : ''}
    ${t.util != null ? kpi('Credit used', Math.round(t.util * 100) + '%', {over: 'neg', near: 'warn'}[utilTone(t.util)] || 'pos') : ''}${kpi('Payments due in 30 days', money(t.due))}</div>
  ${sug.length ? `<div class="panel"><p class="small">These lenders are on your Debts page but have no account yet. Add one to see its limit and plans together.</p>
    <div class="chips">${sug.map(([l, ds]) => `<button class="chip-btn" data-act="acctFromLender" data-lender="${esc(l)}">${ic('plus')} ${esc(l)} <span class="muted">${ds.length} plan${ds.length === 1 ? '' : 's'}</span></button>`).join('')}</div></div>` : ''}
  <div class="acards">${list.map(card).join('')}</div>
  <details class="panel"><summary>Add an account</summary><form id="acctForm" class="form" autocomplete="off">
    <label>Name<input name="name" required maxlength="40" placeholder="e.g. Easy saver"></label>
    <label>Type<select name="type">${Object.keys(ACCT_TYPES).map(k => `<option>${k}</option>`).join('')}</select></label><button class="primary">Add</button></form></details>
  <details class="panel"><summary>How payments are worked out</summary><p class="small">Available credit is what you can still spend. It doesn't set what you owe this month.
    A credit card asks for the statement balance by the due date. Pay that in full and there's no interest, or pay at least the minimum.
    Retail credit, BNPL and loans take the agreed monthly instalments, so the payment is the total of the plans. Where a 0% offer ends, the app checks whether those instalments clear the balance by then and shows what would be left to pay in full.
    Credit used over 30% is shown amber and over 75% red, the bands lenders tend to look at.</p></details>`;
}

/* ---------- v2 shell: glass sidebar, quick-action rail, pop-overs, phone dock ---------- */
const ICON = {
  user: '<circle cx="12" cy="8.5" r="3.8"/><path d="M4.5 20.5c.8-3.9 3.8-6 7.5-6s6.7 2.1 7.5 6"/>',
  users: '<circle cx="9" cy="8.5" r="3.3"/><path d="M2.8 19.5c.7-3.4 3.2-5.2 6.2-5.2s5.5 1.8 6.2 5.2"/><path d="M15.5 5.6a3.2 3.2 0 0 1 0 6.1M17.6 14.6c2 .7 3.3 2.4 3.7 4.9"/>',
  spark: '<path d="M12 2.5v19M2.5 12h19M5.3 5.3l13.4 13.4M18.7 5.3 5.3 18.7"/>',
  home: '<path d="M3.5 10.5 12 3.5l8.5 7V20a1 1 0 0 1-1 1H15v-6H9v6H4.5a1 1 0 0 1-1-1z"/>',
  month: '<rect x="3.5" y="4.5" width="17" height="16" rx="2.5"/><path d="M3.5 9.5h17M8 2.5v4M16 2.5v4M9 15l2 2 4-4"/>',
  tx: '<path d="M4 7.5h14M4 7.5l3.5-3.5M4 7.5 7.5 11M20 16.5H6m14 0-3.5-3.5m3.5 3.5L16.5 20"/>',
  budget: '<path d="M11 3.5a8.5 8.5 0 1 0 9.5 9.5H11z"/><path d="M14.5 2.8a8.5 8.5 0 0 1 6.7 6.7h-6.7z"/>',
  debts: '<path d="M3 7l6 6 4-4 8 8"/><path d="M21 11.5V17h-5.5"/>',
  payments: '<rect x="3.5" y="4.5" width="17" height="16" rx="2.5"/><path d="M3.5 9.5h17M8 2.5v4M16 2.5v4M8 14h2M14 14h2M8 17.5h2"/>',
  subs: '<path d="M17 2.5l3 3-3 3"/><path d="M4 11V9.5a4 4 0 0 1 4-4h12"/><path d="M7 21.5l-3-3 3-3"/><path d="M20 13v1.5a4 4 0 0 1-4 4H4"/>',
  sinking: '<circle cx="12" cy="12" r="8.5"/><circle cx="12" cy="12" r="4.5"/><circle cx="12" cy="12" r=".8"/>',
  history: '<path d="M3.5 12a8.5 8.5 0 1 0 2.5-6"/><path d="M3.5 3.5V8H8"/><path d="M12 7.5V12l3 2"/>',
  close: '<circle cx="12" cy="12" r="8.5"/><path d="M8 12.5l2.7 2.7L16 9.8"/>',
  import: '<path d="M12 15V3.5m0 0-4 4m4-4 4 4"/><path d="M4 16v2.5A2.5 2.5 0 0 0 6.5 21h11a2.5 2.5 0 0 0 2.5-2.5V16"/>',
  download: '<path d="M12 3.5V15m0 0-4-4m4 4 4-4"/><path d="M4 16v2.5A2.5 2.5 0 0 0 6.5 21h11a2.5 2.5 0 0 0 2.5-2.5V16"/>',
  sync: '<path d="M7 18.5a4.5 4.5 0 0 1-.7-8.95A6 6 0 0 1 17.8 8a4.75 4.75 0 0 1-.3 10.5z"/>',
  settings: '<circle cx="12" cy="12" r="3"/><path d="M12 2.5v2.5M12 19v2.5M2.5 12H5M19 12h2.5M5.3 5.3l1.8 1.8M16.9 16.9l1.8 1.8M5.3 18.7l1.8-1.8M16.9 7.1l1.8-1.8"/>',
  security: '<path d="M12 3l7.5 3v5.5c0 4.6-3.2 8.4-7.5 9.5-4.3-1.1-7.5-4.9-7.5-9.5V6z"/><path d="M9 12l2 2 4-4"/>',
  lock: '<rect x="4.5" y="10.5" width="15" height="10.5" rx="2.5"/><path d="M8 10.5V7.5a4 4 0 0 1 8 0v3"/>',
  plus: '<path d="M12 5v14M5 12h14"/>',
  x: '<path d="M6.5 6.5l11 11M17.5 6.5l-11 11"/>',
  balance: '<path d="M7.5 20V4m0 0L4 7.5M7.5 4 11 7.5M16.5 4v16m0 0 3.5-3.5M16.5 20 13 16.5"/>',
  bell: '<path d="M6 9a6 6 0 0 1 12 0c0 6.5 2.5 8.5 2.5 8.5h-17S6 15.5 6 9"/><path d="M10.3 20.5a2 2 0 0 0 3.4 0"/>',
  chevL: '<path d="M14.5 6l-6 6 6 6"/>',
  menu: '<path d="M4 7h16M4 12h16M4 17h10"/>',
  card: '<rect x="2.5" y="5" width="19" height="14" rx="2.5"/><path d="M2.5 10h19M6 15h4"/>',
  wallet: '<path d="M4 7.5V7a2 2 0 0 1 2-2h11v2.5"/><rect x="3" y="7.5" width="18" height="12.5" rx="2.5"/><path d="M16 13.8h2"/>',
  pen: '<path d="M12 20.5h8.5"/><path d="M16.5 3.8a2.1 2.1 0 0 1 3 3L7.3 19 3.5 20l1-3.8z"/>',
  tag: '<path d="M20.4 13.6l-6.8 6.8a2 2 0 0 1-2.8 0L3.5 13.1V3.5h9.6l7.3 7.3a2 2 0 0 1 0 2.8z"/><circle cx="8" cy="8" r="1.5"/>',
  file: '<path d="M14 3H6.5A2.5 2.5 0 0 0 4 5.5v13A2.5 2.5 0 0 0 6.5 21h11a2.5 2.5 0 0 0 2.5-2.5V9z"/><path d="M14 3v6h6M8.5 13.5h7M8.5 17h5"/>',
  alert: '<path d="M12 3.5 2.5 20h19z"/><path d="M12 10v4.5M12 17.3v.2"/>',
};
const ic = (k, cls = '') => `<svg class="ic ${cls}" viewBox="0 0 24 24" aria-hidden="true" focusable="false">${ICON[k] || ''}</svg>`;
const ui = {collapsed: (() => { try { return localStorage.getItem('budget.ui.mini') === '1'; } catch { return false; } })(), pop: null, drawer: false, glide: null, glideKey: null, navScroll: 0};
const isDesk = () => matchMedia('(min-width: 900px)').matches;

function activeKey() { return view === 'more' ? 'more:' + (subview.more === 'reconcile' ? 'close' : (subview.more || 'close')) : view; }
function navModel() {
  const s = settings(), ms = monthSummary(), x = safeToSpend(), ended = todayStr().slice(0, 7) > s.month;
  const unticked = ms.due.filter(p => !isPaid(p.id)).length, uncat = D().transactions.filter(t => t.category === 'Uncategorised').length;
  return [
    {items: [{k: 'home', tab: 'home', l: 'Home', i: 'home', dot: x.overdue.length > 0}, {k: 'log', tab: 'log', l: 'This month', i: 'month', n: monthLog().length || ''}]},
    {h: 'Money', items: [{k: 'tx', tab: 'tx', l: 'Transactions', i: 'tx', n: uncat || ''}, {k: 'budget', tab: 'budget', l: 'Budget', i: 'budget'}, {k: 'debts', tab: 'debts', l: 'Debts', i: 'debts'}]},
    {h: 'Accounts', items: [{k: 'accounts', tab: 'accounts', l: 'All accounts', i: 'wallet'}], accounts: [
      ...allAccounts().map(a => ({tile: a.T.tile, i: a.T.i, l: a.name, v: acctSummary(a), attr: 'data-tab="accounts"',
        dot: (a.name === 'Barclays' && a.builtin && ms.unloggedB > 1) || (a.name === 'Amex' && a.builtin && ms.unloggedA > 1) || (a.util != null && a.util >= 0.9)})),
      ...(legacyAccts() ? [{tile: x.safe < 0 ? 's-red' : 's-green', i: 'wallet', l: 'Safe to spend', v: money(x.safe), attr: 'data-tab="home"'}] : [])]},
    {h: 'Planning', items: [{k: 'more:payments', sub: 'payments', l: 'Payment calendar', i: 'payments', n: unticked || ''}, {k: 'more:subs', sub: 'subs', l: 'Subscriptions', i: 'subs'},
      {k: 'more:sinking', sub: 'sinking', l: 'Sinking funds', i: 'sinking'}, {k: 'more:history', sub: 'history', l: 'History', i: 'history'}]},
    {h: 'Month end', items: [{k: 'more:close', sub: 'close', l: 'Close the month', i: 'close', dot: ended}, {k: 'more:import', sub: 'import', l: 'Import statements', i: 'import'}]},
    {h: 'Vault', items: [{k: 'more:sync', sub: 'sync', l: 'Backup and sync', i: 'sync'}, {k: 'more:settings', sub: 'settings', l: 'Settings', i: 'settings'}, {k: 'more:security', sub: 'security', l: 'Security', i: 'security'},
      ...(signedIn ? [{k: 'more:profile', sub: 'profile', l: 'Your profile', i: 'user'}] : [])]},
    ...(signedIn && signedIn.isAdmin ? [{h: 'Admin', items: [{k: 'more:users', sub: 'users', l: 'Users', i: 'users'}]}] : []),
  ];
}
function quickButtons(nAlerts, skipAdd) {
  const q = (k, i, l) => `<button class="rb ${k === 'add' ? 'rb-add' : ''} ${ui.pop === k ? 'on' : ''}" data-pop="${k}" aria-label="${l}" title="${l}" aria-expanded="${ui.pop === k}">${ic(k === 'add' && ui.pop === 'add' ? 'x' : i)}${k === 'alerts' && nAlerts ? `<i class="pip">${nAlerts}</i>` : ''}</button>`;
  return (skipAdd ? '' : q('add', 'plus', 'Quick add')) + q('bal', 'balance', 'Update balances') + q('alerts', 'bell', 'Notifications') + q('export', 'download', 'Export a backup');
}
function vSide(key, nAlerts) {
  const model = navModel(); let label = 'Home';
  const item = it => { const on = it.k === key; if (on) label = it.l;
    return `<button class="ni ${on ? 'on' : ''}" ${it.sub ? `data-sub="${it.sub}"` : `data-tab="${it.tab}"`} title="${esc(it.l)}"${on ? ' aria-current="page"' : ''}>${ic(it.i)}<span class="lbl">${esc(it.l)}</span>${it.n ? `<span class="cnt">${esc(it.n)}</span>` : ''}${it.dot ? '<i class="dot" aria-label="needs attention"></i>' : ''}</button>`; };
  const acct = a => `<button class="ni acct" ${a.attr} title="${esc(`${a.l} ${a.v}`)}"><span class="tile ${a.tile}">${ic(a.i)}</span><span class="lbl">${esc(a.l)}</span><span class="amt">${esc(a.v)}</span>${a.dot ? '<i class="dot" aria-label="unlogged spend"></i>' : ''}</button>`;
  const secs = model.map(sec => `${sec.h ? `<div class="sh">${esc(sec.h)}</div>` : ''}${(sec.items || []).map(item).join('')}${(sec.accounts || []).map(acct).join('')}`).join('');
  return `<aside class="side ${ui.collapsed ? 'mini' : ''} ${ui.drawer ? 'open' : ''}" aria-label="Main menu">
    <div class="nav">
      <div class="brand"><button class="logo" data-ui="${ui.collapsed ? 'collapse' : 'none'}" aria-label="${ui.collapsed ? 'Expand menu' : 'Budget'}" title="${ui.collapsed ? 'Expand (⌘B)' : 'Budget'}">${ic('spark')}</button><b>Budget</b>
        <button class="chev desk" data-ui="collapse" aria-label="Collapse menu" title="Collapse (⌘B)">${ic('chevL')}</button>
        <button class="chev mobx" data-ui="close" aria-label="Close menu">${ic('x')}</button></div>
      <div class="miniq">${quickButtons(nAlerts)}</div>
      <div class="navscroll"><span class="glide" aria-hidden="true"></span>${secs}</div>
      <div class="foot"><span class="avatar">${ic('security')}</span><span class="who"><b>${signedIn && signedIn.profile?.username ? esc('@' + signedIn.profile.username) : 'Encrypted'}</b><span>Version ${APP_VERSION}</span></span>
        <button class="rb lockb" data-act="lock" aria-label="Lock now" title="Lock now">${ic('lock')}</button></div>
    </div>
    <div class="rail">${quickButtons(nAlerts)}<span class="railtext">${esc(label)}</span></div>
  </aside>`;
}
function vDock(key) {
  const d = (k, i, l) => `<button class="di ${key === k ? 'on' : ''}" data-tab="${k}" aria-label="${l}">${ic(i)}<span>${l}</span></button>`;
  return `<nav class="dock mob" aria-label="Sections">${d('home', 'home', 'Home')}${d('log', 'month', 'This month')}
    <button class="di di-add ${ui.pop === 'add' ? 'on' : ''}" data-pop="add" aria-label="Quick add" aria-expanded="${ui.pop === 'add'}">${ic(ui.pop === 'add' ? 'x' : 'plus')}</button>
    ${d('budget', 'budget', 'Budget')}<button class="di ${ui.drawer || key.startsWith('more:') || ['tx', 'debts'].includes(key) ? 'on' : ''}" data-ui="drawer" aria-label="Menu">${ic('menu')}<span>More</span></button></nav>`;
}
function exportAge() {
  const m = /(\d{1,2})\/(\d{1,2})\/(\d{4})/.exec(settings().lastExport || '');
  return m ? daysBetween(`${m[3]}-${m[2].padStart(2, '0')}-${m[1].padStart(2, '0')}`, todayStr()) : Infinity;
}
function alertsList() {
  const s = settings(), out = [], t = todayStr(), ms = monthSummary(), x = safeToSpend(), b = budgetPosition();
  if (t.slice(0, 7) > s.month) out.push({tone: 'amber', i: 'close', h: `${monthLabel(s.month)} has ended`, p: 'Close it when both statements are in.', go: 'data-sub="close"', b: 'Close'});
  if (x.overdue.length) out.push({tone: 'red', i: 'payments', h: `${x.overdue.length} bill${x.overdue.length === 1 ? '' : 's'} not ticked`, p: 'Due before today, so still counted as going out.', go: 'data-tab="home"', b: 'Review'});
  if (x.late) out.push({tone: 'amber', i: 'wallet', h: 'Salary not ticked', p: `It was due ${fmtDay(x.payday)}.`, go: 'data-tab="home"', b: 'Tick'});
  if (legacyAccts() && x.stale) out.push({tone: 'amber', i: 'balance', h: 'Balances out of date', p: s.balancesAsAt ? `Last updated ${fmtDay(s.balancesAsAt)}.` : 'Never updated.', go: 'data-pop="bal"', b: 'Update'});
  const unl = Math.max(0, ms.unloggedB) + Math.max(0, ms.unloggedA);
  if (legacyAccts() && !x.stale && unl > 1) out.push({tone: 'blue', i: 'pen', h: `${money(unl)} not logged`, p: 'Gone from your accounts but not in a category yet.', go: 'data-tab="log"', b: 'Log'});
  b.top.filter(r => r.so - r.c.budget > b.tol).slice(0, 3).forEach(r => out.push({tone: 'red', i: 'budget', h: `${r.c.name} over budget`, p: `${money(r.so)} of ${money(r.c.budget)} so far.`, go: 'data-tab="home"', b: 'View'}));
  allAccounts().forEach(a => {
    if (a.dueFull && a.dueDate && daysBetween(a.dueDate, t) <= 5) out.push({tone: 'amber', i: 'payments', h: `${a.name} payment due ${fmtDay(a.dueDate)}`, p: `${money(a.dueFull)}${a.type === 'Credit card' && a.minPayment != null ? `, minimum ${money(a.minPayment)}` : ''}.`, go: 'data-tab="accounts"', b: 'View'});
    const pc = promoCheck(a.promoEndDate, a.balance, a.monthly);
    if (pc && (a.balance == null || a.balance > 0) && pc.days <= 60) out.push({tone: pc.tone === 'green' ? 'amber' : pc.tone, i: 'alert', h: pc.days < 0 ? `${a.name}: 0% has ended` : `${a.name}: 0% ends in ${pc.days} days`, p: pc.short ? `${money(pc.short)} to clear by ${fmtDay(pc.end)}.` : `Ends ${fmtDay(a.promoEndDate)}.`, go: 'data-tab="accounts"', b: 'View'});
    if (a.util != null && a.util >= 0.9) out.push({tone: 'red', i: 'card', h: `${a.name} is ${Math.round(a.util * 100)}% used`, p: `${money(a.available)} of ${money(a.limit)} left.`, go: 'data-tab="accounts"', b: 'View'});
  });
  D().debts.filter(d => d.status !== 'Closed').forEach(d => { const pc = promoCheck(d.promoEndDate, d.balance, d.monthly);
    if (pc && (d.balance == null || d.balance > 0) && pc.days <= 60) out.push({tone: pc.days <= 30 ? 'red' : 'amber', i: 'alert', h: pc.days < 0 ? `${d.name}: 0% has ended` : `${d.name}: 0% ends in ${pc.days} days`, p: pc.short ? `${money(pc.short)} to clear by ${fmtDay(pc.end)}.` : `Pay in full by ${fmtDay(pc.end)}.`, go: d.account ? 'data-tab="accounts"' : 'data-tab="debts"', b: 'View'}); });
  const uncat = D().transactions.filter(t => t.category === 'Uncategorised').length;
  if (uncat) out.push({tone: 'blue', i: 'tag', h: `${uncat} line${uncat === 1 ? '' : 's'} to categorise`, p: 'From your imported statements.', go: 'data-tab="tx"', b: 'Sort'});
  const age = exportAge();
  if (age > 7) out.push({tone: 'amber', i: 'download', h: 'Back up your vault', p: age === Infinity ? 'No backup exported yet.' : `Last backup ${Math.round(age)} days ago.`, go: 'data-pop="export"', b: 'Export'});
  return out;
}
function vPop(k, alerts) {
  const s = settings();
  const item = (tone, i, h, p, attr) => `<button class="pi" ${attr}><span class="tile t-${tone}">${ic(i)}</span><span class="pt"><b>${h}</b><span>${p}</span></span></button>`;
  let inner;
  if (k === 'add') inner = `<div class="ph">Quick add</div>
    ${item('green', 'pen', 'Add a spend', 'Card or cash, in a couple of taps', 'data-tab="add"')}
    ${item('blue', 'month', 'Log a one-off', 'On This month, with date and account', 'data-tab="log"')}
    ${legacyAccts() ? item('orange', 'file', 'Import a statement', 'Barclays or Amex PDF', 'data-sub="import"') : ''}
    ${item('slate', 'payments', 'Add a scheduled bill', 'Goes into the payment calendar', 'data-sub="payments"')}
    ${item('violet', 'tag', 'Add a category', 'With a monthly budget', 'data-tab="budget"')}
    ${item('blue', 'wallet', 'Add an account', 'Current, savings, card, store credit, BNPL or loan', 'data-tab="accounts"')}`;
  else if (k === 'bal' && !legacyAccts()) inner = `<div class="ph">Update balances</div><p class="small">Update each account's balance on All accounts.</p><button class="primary wide" data-tab="accounts">Go to All accounts</button>`;
  else if (k === 'bal') { const x = safeToSpend();
    inner = `<div class="ph">Update balances</div>
    <form id="popBal" class="pform" autocomplete="off">
      <label class="acctrow"><span class="tile s-blue">${ic('card')}</span><span class="pt"><b>Barclays</b><span>Current account</span></span><input name="barclaysBalance" inputmode="decimal" value="${s.barclaysBalance ?? ''}" aria-label="Barclays balance"></label>
      <div class="swap">${ic('balance')}</div>
      <label class="acctrow"><span class="tile s-ink">${ic('card')}</span><span class="pt"><b>Amex</b><span>Amount owed</span></span><input name="amexBalance" inputmode="decimal" value="${s.amexBalance ?? ''}" aria-label="Amex balance"></label>
      <div class="safe"><span>Safe to spend until payday</span><b class="${x.safe < 0 ? 'neg' : ''}">${money(x.safe)}</b></div>
      <button class="primary wide">Save balances</button>
      <p class="small muted">Last updated ${s.balancesAsAt ? esc(fmtDay(s.balancesAsAt)) : 'never'}.</p></form>`; }
  else if (k === 'alerts') inner = `<div class="ph">Notifications ${alerts.length ? `<span class="pc">${alerts.length}</span>` : ''}</div>
    ${alerts.map(a => `<div class="pa"><span class="tile t-${a.tone}">${ic(a.i)}</span><span class="pt"><b>${esc(a.h)}</b><span>${esc(a.p)}</span></span><button class="pbtn" ${a.go}>${esc(a.b)}</button></div>`).join('') || '<p class="empty">All clear. Nothing needs you right now.</p>'}`;
  else inner = `<div class="ph">Export</div>
    <div class="opt1"><span class="tile t-blue">${ic('security')}</span><span class="pt"><b>Encrypted backup</b><span>Opens only with your passphrase or recovery key</span></span><span class="radio" aria-hidden="true"></span></div>
    <p class="small muted">Last export: ${esc(s.lastExport || 'never')}. Save it to iCloud Drive, then import it on your other device.</p>
    <button class="primary wide" data-act="export">${ic('download')} Download backup</button>
    <button class="link wide" data-sub="sync">How backup and sync work</button>`;
  return `<div class="pop pop-${k}" role="dialog" aria-label="${{add: 'Quick add', bal: 'Update balances', alerts: 'Notifications', export: 'Export'}[k]}">${inner}</div>`;
}
function placeChrome(key) {
  const ns = $('.navscroll'); if (ns) ns.scrollTop = ui.navScroll;
  const g = $('.side .glide'), on = $('.side .navscroll .ni.on');
  if (g) {
    if (!on) { g.style.opacity = 0; ui.glide = null; }
    else {
      const top = on.offsetTop, h = on.offsetHeight;
      g.style.height = h + 'px'; g.style.opacity = 1;
      if (ui.glide !== null && ui.glideKey !== key) { g.style.transition = 'none'; g.style.transform = `translateY(${ui.glide}px)`; void g.offsetHeight; g.style.transition = ''; }
      g.style.transform = `translateY(${top}px)`; ui.glide = top; ui.glideKey = key;
    }
  }
  const pop = $('.pop');
  if (pop && isDesk()) {
    const a = [...document.querySelectorAll(`.side [data-pop="${ui.pop}"].rb`)].find(el => el.offsetParent);
    if (a) { const r = a.getBoundingClientRect(); pop.style.left = `${r.right + 14}px`; pop.style.top = `${Math.max(16, Math.min(r.top - 6, innerHeight - pop.offsetHeight - 16))}px`; }
    pop.querySelector('input')?.focus();
  }
}
addEventListener('keydown', e => {
  if (!session || !D().categories.length) return;
  if ((e.metaKey || e.ctrlKey) && !e.shiftKey && !e.altKey && e.key.toLowerCase() === 'b') { e.preventDefault(); ui.collapsed = !ui.collapsed; try { localStorage.setItem('budget.ui.mini', ui.collapsed ? '1' : '0'); } catch {} render(); }
  else if (e.key === 'Escape' && (ui.pop || ui.drawer)) { ui.pop = null; ui.drawer = false; render(); }
});
addEventListener('resize', () => { if (ui.pop && session) placeChrome(activeKey()); });


function render() {
  if (!session) return;
  const s = settings();
  const statusChip = s.month ? `<span class="chip ${s.status === 'Reconciled' ? 'ok' : 'warn'} status"><span class="cm">${esc(monthLabel(s.month))}: </span>${esc(s.status || 'Provisional')}</span>` : '';
  const body = {home: vHome, add: vAdd, log: vLog, budget: vBudget, tx: vTx, debts: vDebts, accounts: vAccounts, more: vMore}[view]();
  const ns = $('.navscroll'); if (ns) ui.navScroll = ns.scrollTop;
  if (!D().categories.length) {
    $('#root').innerHTML = `<div class="wrap solo"><header class="top"><div>${statusChip}</div><button class="link" data-act="lock">Lock</button></header>${body}</div>`;
  } else {
    const key = activeKey(), alerts = alertsList();
    $('#root').innerHTML = `<div class="shell ${ui.collapsed ? 'is-mini' : ''}">
      ${vSide(key, alerts.length)}
      <div class="wrap"><header class="top"><div class="row"><button class="qb mob" data-ui="drawer" aria-label="Open menu">${ic('menu')}</button>${statusChip}</div>
        <div class="row mob qrow">${quickButtons(alerts.length, true)}</div></header>${body}</div>
      ${vDock(key)}
      ${ui.pop || ui.drawer ? '<div class="scrim" data-ui="close"></div>' : ''}
      ${ui.pop ? vPop(ui.pop, alerts) : ''}</div>`;
    placeChrome(key);
  }
  if (view === 'add') { const f = $('#quickForm'); if (f && !pendingAdd?.amount) f.amount.focus(); pendingAdd = null; }
  document.querySelectorAll('.bar > i[data-w], .stack > i[data-w]').forEach(i => i.style.width = Math.min(100, Math.max(0, +i.dataset.w)) + '%');
  document.querySelectorAll('.stack > s[data-l]').forEach(i => i.style.left = Math.min(100, Math.max(0, +i.dataset.l)) + '%');
}

function kpi(label, value, cls = '') { return `<div class="kpi"><div class="label">${esc(label)}</div><div class="value ${cls}">${esc(value)}</div></div>`; }

function dueRow(p) { const r = paidRec(p.id), paid = !!r?.paid, act = r?.actual, diff = paid && act != null ? act - p.amount : 0;
    return `<tr><td>${esc(p.day)}</td><td>${esc(p.item)}${Math.abs(diff) > (settings().tolerance ?? 1) ? `<div class="small ${diff > 0 ? 'neg' : 'pos'}">${diff > 0 ? 'Over' : 'Under'} forecast by ${money(Math.abs(diff))}</div>` : ''}</td>
    <td class="num">${money(p.amount)}</td>
    <td><input type="checkbox" data-act="paid" data-id="${p.id}" ${paid ? 'checked' : ''} aria-label="Paid"></td>
    <td class="num"><input class="n" data-actual="${p.id}" inputmode="decimal" placeholder="${paid ? '' : '£'}" value="${act != null ? Number(act).toFixed(2) : ''}" aria-label="Actual amount paid"></td></tr>`; }
function vHome() {
  const s = settings();
  if (!D().categories.length) return `<h1>Welcome</h1><div class="panel"><p>Your vault is empty. Start with a blank budget and fill in your own figures, or import a starting data file or an encrypted backup from your other device.</p>
    <div class="row"><button class="primary" data-act="startBlank">Start with a blank budget</button><button data-act="goImport">Import data</button></div></div>`;
  const ms = monthSummary(), rows = budgetRows();
  const spendGroups = ['Fixed', 'Variable essentials', 'Discretionary', 'Debt & BNPL', 'Sinking funds'];
  const spend = rows.filter(r => spendGroups.includes(r.c.group)).reduce((a, r) => a + r.avg, 0);
  const saved = rows.filter(r => r.c.group === 'Savings & investing').reduce((a, r) => a + r.avg, 0);
  const income = rows.filter(r => r.c.group === 'Income').reduce((a, r) => a + r.avg, 0);
  const debt = D().debts.filter(d => d.status !== 'Closed').reduce((a, d) => a + (d.balance || 0), 0);
  const essentials = rows.filter(r => ['Fixed', 'Variable essentials'].includes(r.c.group)).reduce((a, r) => a + r.avg, 0);
  const ef = essentials ? (s.rainyDay || 0) / essentials : 0;
  const ended = todayStr().slice(0, 7) > s.month;
  return `<h1>${esc(monthLabel(s.month))}</h1>
  ${ended ? `<div class="panel banner"><b>${esc(monthLabel(s.month))} has ended.</b> Close it when the statements are in. <button data-sub="close">Close the month</button></div>` : ''}
  ${!legacyAccts() ? (() => { const at = accountTotals(); return `${(D().accounts || []).length ? '' : '<div class="panel banner"><b>Add your accounts.</b> Your current account, savings and any cards, so Budget can track balances. <button data-tab="accounts">Add an account</button></div>'}
  <div class="grid">${kpi('In your accounts', money(at.cash))}${kpi('Owed on cards and credit', money(at.owed))}${kpi('Still to go out', money(ms.outstanding))}</div>`; })() : `${vSafe()}
  <p class="muted small">Balances as at ${esc(s.balancesAsAt || 'not set')}. Update them in More, Settings.</p>
  <div class="grid">${kpi('Barclays balance', money(s.barclaysBalance))}${kpi('Still to go out', money(ms.outstanding))}
    ${kpi('Month end, after bills and salary', money(ms.monthEnd), ms.monthEnd < 0 ? 'neg' : 'pos')}${kpi('Amex balance', money(s.amexBalance))}
    ${kpi('Unlogged spend (Barclays)', money(ms.unloggedB), Math.abs(ms.unloggedB) > 1 ? 'warn' : '')}${kpi('Unlogged spend (Amex)', money(ms.unloggedA), Math.abs(ms.unloggedA) > 1 ? 'warn' : '')}</div>`}
  ${vHomeBudget()}
  <h2>Due this month</h2>
  <div class="panel scroll"><table class="due"><tr><th>Day</th><th>Item</th><th class="num">Forecast</th><th>Paid</th><th class="num">Actual</th></tr>
  ${(() => { const pd = +paydayIn(s.month).slice(8); let done = false; const rows = ms.due.map(p => { const row = dueRow(p); if (!done && typeof p.day === 'number' && p.day > pd) { done = true; return salaryRow() + row; } return row; }); return rows.join('') + (done ? '' : salaryRow()); })()}
  <tr><th></th><th>Total</th><th class="num">${money(ms.paidForecast + ms.outstanding)}</th><th></th><th class="num">${money(ms.paid)}</th></tr></table>
  <p class="small muted">Paid ${money(ms.paid)} against ${money(ms.paidForecast)} forecast for those lines. Still to go out ${money(ms.outstanding)}. Ticking Paid fills in the forecast; overwrite it with what actually left the account.</p></div>
  <h2>Monthly picture (average of statement months)</h2>
  <div class="grid">${kpi('Net income', money(income))}${kpi('Spending', money(spend))}${kpi('Saved', money(saved))}
    ${kpi('Savings rate', income ? Math.round(saved / income * 1000) / 10 + '%' : '')}${kpi('Debt left (known)', money(debt))}${kpi('Emergency fund (months of fixed + essentials)', ef.toFixed(1), ef < (s.efMonths || 3) ? 'warn' : 'pos')}</div>`;
}

function vLog() {
  const s = settings(), ms = monthSummary(), log = monthLog().sort((a, b) => a.date.localeCompare(b.date));
  const cats = D().categories.filter(c => c.group !== 'Income').map(c => c.name);
  const mtd = mtdByCategory(ms);
  return `<h1>This month</h1><p class="muted small">Log one-off spends over ${money(s.threshold)}. Scheduled payments are ticked on Home. Smaller spends are picked up from the statement.</p>
  <div class="panel"><form id="logForm" class="form" autocomplete="off">
    <label>Date<input type="date" name="date" value="${todayStr()}" required></label>
    <label>Account<select name="account">${acctNames().map(a => `<option>${a}</option>`).join('')}</select></label>
    <label>Item<input name="item" placeholder="e.g. Christmas gifts, John Lewis" maxlength="80" required autocorrect="off"></label>
    <label>Amount (£)<input name="amount" inputmode="decimal" placeholder="85.00" required></label>
    <label>Category<select name="category">${cats.map(c => `<option ${c === 'Shopping' ? 'selected' : ''}>${esc(c)}</option>`).join('')}</select></label>
    <button class="primary">Add</button></form></div>
  <div class="panel scroll"><table><tr><th>Date</th><th>Account</th><th>Item</th><th class="num">Amount</th><th>Category</th><th></th></tr>
  ${log.map(l => `<tr><td>${esc(l.date.slice(8))}/${esc(l.date.slice(5, 7))}</td><td>${esc(l.account)}</td><td>${esc(l.item)}</td><td class="num">${money(l.amount)}</td><td class="small">${esc(l.category)}</td><td><button class="link" data-act="delLog" data-id="${l.id}" aria-label="Delete">✕</button></td></tr>`).join('') || '<tr><td colspan="6" class="muted">Nothing logged yet.</td></tr>'}</table></div>
  <h2>Balance check</h2>
  <div class="panel"><form id="balForm" class="form" autocomplete="off">
    <label>Barclays balance today<input name="barclaysBalance" inputmode="decimal" value="${s.barclaysBalance ?? ''}"></label>
    <label>Amex balance today<input name="amexBalance" inputmode="decimal" value="${s.amexBalance ?? ''}"></label>
    <label>Income received this month<input name="incomeReceived" inputmode="decimal" value="${s.incomeReceived ?? ''}"></label>
    <button>Update</button></form>
    <p class="small">Barclays: expected ${money(ms.expB)}, unlogged <b class="${Math.abs(ms.unloggedB) > 1 ? 'warn' : ''}">${money(ms.unloggedB)}</b>. Amex: expected ${money(ms.expA)}, unlogged <b class="${Math.abs(ms.unloggedA) > 1 ? 'warn' : ''}">${money(ms.unloggedA)}</b>.</p>
    <p class="muted small">Unlogged spend is money gone that neither a ticked payment nor your log explains. A negative figure usually means the balance above has not been updated since you logged or ticked something.</p></div>
  <h2>Month to date by category</h2>
  <div class="panel scroll"><table><tr><th>Category</th><th class="num">Budget</th><th class="num">So far</th><th class="num">Left</th><th></th></tr>
  ${D().categories.filter(c => !['Income', 'Excluded'].includes(c.group) && (c.budget || mtd[c.name])).map(c => {
    const so = mtd[c.name] || 0, left = (c.budget || 0) - so;
    return `<tr><td>${esc(c.name)}</td><td class="num">${money(c.budget)}</td><td class="num">${money(so)}</td><td class="num ${left < 0 ? 'neg' : ''}">${money(left)}</td><td><div class="bar"><i data-w="${c.budget ? so / c.budget * 100 : 0}" class="${left < 0 ? 'over' : c.budget && so / c.budget >= 0.9 ? 'near' : ''}"></i></div></td></tr>`;
  }).join('')}</table></div>`;
}

function vBudget() {
  const rows = budgetRows(), periods = [...new Set(rows.flatMap(r => Object.keys(r.byPeriod)))];
  const order = ['Jan', 'Feb', 'Mar', 'Apr', 'May', 'Jun', 'Jul', 'Aug', 'Sep', 'Oct', 'Nov', 'Dec']; periods.sort((a, b) => order.indexOf(a) - order.indexOf(b));
  const totals = {}; rows.forEach(r => { const t = totals[r.c.group] ||= {b: 0, a: 0}; t.b += r.c.status === 'Complete' ? 0 : (r.c.budget || 0); t.a += r.avg; });
  return `<h1>Budget vs actual</h1><p class="muted small">Average uses the statement months held for each account. Flag means more than 10% and more than £50 off budget. Edit budget, expected and status directly.</p>
  <div class="panel scroll"><table><tr><th>Category</th><th class="num">Budget</th><th class="num">Expected</th><th>Status</th>${periods.map(p => `<th class="num">${esc(p)}</th>`).join('')}<th class="num">Avg</th><th class="num">Var</th><th>Checks</th></tr>
  ${GROUPS.filter(g => rows.some(r => r.c.group === g)).map(g => `<tr><th colspan="${7 + periods.length}">${esc(g)}</th></tr>` + rows.filter(r => r.c.group === g).map(r => `<tr>
    <td>${esc(r.c.name)}${r.c.note ? `<div class="muted small">${esc(r.c.note)}</div>` : ''}</td>
    <td class="num"><input class="n" data-edit="categories" data-id="${r.c.id}" data-f="budget" data-t="num" value="${r.c.budget ?? ''}" inputmode="decimal"></td>
    <td class="num"><input class="n" data-edit="categories" data-id="${r.c.id}" data-f="expected" data-t="num" value="${r.c.expected ?? ''}" inputmode="decimal"></td>
    <td><select data-edit="categories" data-id="${r.c.id}" data-f="status">${['Active', 'Complete'].map(o => `<option ${r.c.status === o ? 'selected' : ''}>${o}</option>`).join('')}</select></td>
    ${periods.map(p => `<td class="num">${r.byPeriod[p] !== undefined ? money(r.byPeriod[p]) : ''}</td>`).join('')}
    <td class="num">${money(r.avg)}</td><td class="num ${r.flag ? 'warn' : ''}">${money(r.variance)}</td>
    <td>${r.checks.map(k => `<span class="chip ${k.s === 'OK' ? 'ok' : k.s === 'Missing' ? 'bad' : 'warn'}">${esc(k.p)} ${esc(k.s)}</span>`).join(' ')}</td></tr>`).join('')).join('')}
  </table></div>
  <h2>Totals by group</h2><div class="panel scroll"><table><tr><th>Group</th><th class="num">Budget</th><th class="num">Avg actual</th><th class="num">Variance</th></tr>
  ${Object.entries(totals).map(([g, t]) => `<tr><td>${esc(g)}</td><td class="num">${money(t.b)}</td><td class="num">${money(t.a)}</td><td class="num">${money(t.a - t.b)}</td></tr>`).join('')}</table></div>
  <details class="panel"><summary>Add a category</summary><form id="catForm" class="form" autocomplete="off">
    <label>Name<input name="name" required maxlength="60"></label><label>Group<select name="group">${GROUPS.map(g => `<option>${g}</option>`).join('')}</select></label>
    <label>Monthly budget<input name="budget" inputmode="decimal"></label><button>Add</button></form></details>`;
}

function vTx() {
  const f = subview.tx || {period: '', q: ''};
  const periods = [...new Set(D().transactions.map(t => t.period))];
  const cats = D().categories.map(c => c.name);
  let list = D().transactions.filter(t => (!f.period || t.period === f.period) && (!f.q || (t.description + ' ' + t.category).toLowerCase().includes(f.q.toLowerCase())));
  list = list.sort((a, b) => b.date.localeCompare(a.date));
  return `<h1>Transactions</h1><p class="muted small">Positive is money out, negative is money in. Change a category and the budget updates. Descriptions are stripped of account numbers and references on import.</p>
  <div class="row"><select id="fPeriod"><option value="">All months</option>${periods.map(p => `<option ${f.period === p ? 'selected' : ''}>${esc(p)}</option>`).join('')}</select>
  <input id="fQ" placeholder="Search" value="${esc(f.q)}" autocorrect="off"><span class="muted small">${list.length} shown</span></div>
  <div class="panel scroll"><table><tr><th>Date</th><th>Acct</th><th>Description</th><th class="num">Amount</th><th>Category</th></tr>
  ${list.slice(0, 400).map(t => `<tr><td class="small">${esc(t.date)}</td><td class="small">${esc(t.account)}</td><td>${esc(t.description)}</td><td class="num">${money(t.amount)}</td>
    <td><select data-edit="transactions" data-id="${t.id}" data-f="category">${(cats.includes(t.category) ? cats : [t.category, ...cats]).map(c => `<option ${c === t.category ? 'selected' : ''}>${esc(c)}</option>`).join('')}</select></td></tr>`).join('')}</table></div>`;
}

function vDebts() {
  const m = settings().month;
  const rows = D().debts.filter(d => d.status !== 'Closed').map(d => {
    const left = d.balance && d.monthly ? Math.ceil(d.balance / d.monthly - 1e-9) : null;
    return {d, left, last: left ? addMonths(m, left - 1) : null};
  });
  const horizon = 12, proj = [];
  for (let i = 0; i < horizon; i++) proj.push(rows.reduce((a, r) => a + (r.d.balance && r.d.monthly ? Math.max(0, r.d.balance - r.d.monthly * (i + 1)) : (r.d.balance || 0)), 0));
  const max = Math.max(...proj, 1);
  return `<h1>Debts and finance plans</h1><p class="muted small">Balances you key in. Projection assumes 0% interest and the monthly amount shown. Never enter agreement or account numbers here.</p>
  <div class="panel scroll"><table><tr><th>Debt</th><th>Paid from</th><th>Account</th><th class="num">Monthly</th><th class="num">Due day</th><th class="num">Balance</th><th>0% ends</th><th class="num">Left</th><th>Final</th><th></th></tr>
  ${rows.map(({d, left, last}) => `<tr><td><input data-edit="debts" data-id="${d.id}" data-f="name" value="${esc(d.name)}">${d.note ? `<div class="muted small">${esc(d.note)}</div>` : ''}</td>
    <td><input data-edit="debts" data-id="${d.id}" data-f="lender" value="${esc(d.lender)}"></td>
    <td><select data-edit="debts" data-id="${d.id}" data-f="account" aria-label="Account"><option value="">None</option>${(D().accounts || []).map(a => `<option value="${a.id}" ${d.account === a.id ? 'selected' : ''}>${esc(a.name)}</option>`).join('')}</select></td>
    <td class="num"><input class="n" data-edit="debts" data-id="${d.id}" data-f="monthly" data-t="num" value="${d.monthly ?? ''}" inputmode="decimal"></td>
    <td class="num"><input class="n" data-edit="debts" data-id="${d.id}" data-f="dueDay" data-t="num" value="${d.dueDay ?? ''}" inputmode="numeric"></td>
    <td class="num"><input class="n" data-edit="debts" data-id="${d.id}" data-f="balance" data-t="num" value="${d.balance ?? ''}" placeholder="needed" inputmode="decimal"></td>
    <td><input type="date" data-edit="debts" data-id="${d.id}" data-f="promoEndDate" value="${esc(d.promoEndDate || '')}" aria-label="0% ends"></td>
    <td class="num">${left ?? ''}</td><td>${last ? esc(monthLabel(last)) : ''}</td><td><button class="link" data-act="del" data-coll="debts" data-id="${d.id}" aria-label="Delete">✕</button></td></tr>`).join('')}
  <tr><th colspan="5">Total</th><th class="num">${money(rows.reduce((a, r) => a + (r.d.balance || 0), 0))}</th><th colspan="4"></th></tr></table>
  <button data-act="add" data-coll="debts">Add debt</button></div>
  <h2>Projected total balance</h2><div class="panel"><table>${proj.map((v, i) => `<tr><td class="small">${esc(monthLabel(addMonths(m, i)))}</td><td class="num">${money(v)}</td><td width="60%"><div class="bar"><i data-w="${v / max * 100}"></i></div></td></tr>`).join('')}</table></div>`;
}

function simpleTable(coll, cols, addLabel) {
  return `<div class="panel scroll"><table><tr>${cols.map(c => `<th class="${c.t === 'num' ? 'num' : ''}">${esc(c.l)}</th>`).join('')}<th></th></tr>
  ${D()[coll].map(r => `<tr>${cols.map(c => `<td class="${c.t === 'num' ? 'num' : ''}">${c.ro ? esc(c.ro(r)) : c.opts ? `<select data-edit="${coll}" data-id="${r.id}" data-f="${c.f}">${c.opts.map(o => `<option ${r[c.f] === o ? 'selected' : ''}>${esc(o)}</option>`).join('')}</select>` : `<input class="${c.t === 'num' ? 'n' : ''}" data-edit="${coll}" data-id="${r.id}" data-f="${c.f}" ${c.t ? `data-t="${c.t}" inputmode="decimal"` : ''} value="${esc(r[c.f] ?? '')}">`}</td>`).join('')}
  <td><button class="link" data-act="del" data-coll="${coll}" data-id="${r.id}" aria-label="Delete">✕</button></td></tr>`).join('')}</table>
  <button data-act="add" data-coll="${coll}">${esc(addLabel)}</button></div>`;
}

function vMore() {
  const sv = subview.more === 'reconcile' ? 'close' : (subview.more || 'close');
  const tabs = [['close', 'Close the month'], ['payments', 'Payment calendar'], ['subs', 'Subscriptions'], ['sinking', 'Sinking funds'], ['history', 'History'], ['import', 'Import'], ['sync', 'Backup and sync'], ['settings', 'Settings'], ['security', 'Security'],
    ...(signedIn ? [['profile', 'Your profile']] : []), ...(signedIn && signedIn.isAdmin ? [['users', 'Users']] : [])];
  const head = `<div class="sub">${tabs.map(([k, l]) => `<button data-sub="${k}" class="${sv === k ? 'on' : ''}">${l}</button>`).join('')}</div>`;
  return head + ({close: vClose, payments: vPayments, subs: vSubs, sinking: vSinking, history: vHistory, import: vImport, sync: vSync, settings: vSettings, security: vSecurity, profile: signedIn ? vProfile : vClose, users: signedIn && signedIn.isAdmin ? vUsers : vClose}[sv])();
}
function vReconcile() {
  const s = settings(), r = reconcile();
  const tbl = (rows, f) => rows.length ? `<table>${rows.map(f).join('')}</table>` : '<p class="muted small">None.</p>';
  return `<h1>Reconcile ${esc(monthLabel(s.month))}</h1>
  <p class="muted small">When the statement for this month is imported, your log is matched to it: same account, amount within ${money(s.tolerance ?? 1)}, date within ${s.matchWindow ?? 3} days.</p>
  <div class="grid">${kpi('One-offs logged', r.log.length)}${kpi('Matched', r.matched.length, 'pos')}${kpi(r.hasStatement ? 'Logged, not on statement' : 'Awaiting statement', r.unmatched.length, r.hasStatement && r.unmatched.length ? 'warn' : '')}${kpi('On statement, not logged', r.notLogged.length, r.notLogged.length ? 'warn' : '')}${kpi('Statement lines this month', r.stmt.length)}</div>
  <h2>Logged but not on the statement</h2><div class="panel">${tbl(r.hasStatement ? r.unmatched : [], l => `<tr><td>${esc(l.date)}</td><td>${esc(l.account)}</td><td>${esc(l.item)}</td><td class="num">${money(l.amount)}</td></tr>`)}</div>
  <h2>On the statement, not logged (over ${money(s.threshold)})</h2><div class="panel">${tbl(r.notLogged, t => `<tr><td>${esc(t.date)}</td><td>${esc(t.account)}</td><td>${esc(t.description)}</td><td class="num">${money(t.amount)}</td></tr>`)}</div>
  <div class="row"><button data-act="setStatus" data-v="${s.status === 'Reconciled' ? 'Provisional' : 'Reconciled'}">Mark ${s.status === 'Reconciled' ? 'Provisional' : 'Reconciled'}</button>
  <button data-act="rollover">Start ${esc(monthLabel(addMonths(s.month, 1)))}</button></div>
  <p class="muted small">Starting the next month carries today's balances forward as the opening balances and clears the Paid ticks for the new month. The old month's log and ticks are kept.</p>`;
}
const vPayments = () => `<h1>Payment calendar</h1><p class="muted small">What leaves the current account each month. Items with a day show on Home. Final payment is a month (YYYY-MM).</p>` +
  simpleTable('payments', [{l: 'Day', f: 'day', t: 'num'}, {l: 'Item', f: 'item'}, {l: 'Amount', f: 'amount', t: 'num'}, {l: 'Frequency', f: 'frequency', opts: ['Monthly', 'Weekly (Mon)', 'Complete']}, {l: 'Final payment', f: 'finalPayment'}, {l: 'Category', f: 'category', opts: ['', ...D().categories.map(c => c.name)]}], 'Add payment');
const vSubs = () => { const t = D().subscriptions.reduce((a, s) => a + (s.monthly || 0), 0); return `<h1>Subscriptions</h1><p class="muted small">${money(t)} a month, ${money(t * 12)} a year.</p>` +
  simpleTable('subscriptions', [{l: 'Item', f: 'name'}, {l: 'Paid by', f: 'paidBy'}, {l: 'Monthly', f: 'monthly', t: 'num'}, {l: 'Annual', ro: r => money((r.monthly || 0) * 12)}, {l: 'Keep?', f: 'keep', opts: ['', 'Y', 'N']}], 'Add subscription'); };
const vSinking = () => `<h1>Sinking funds</h1><p class="muted small">Irregular and annual costs spread monthly.</p>` +
  simpleTable('sinking', [{l: 'Item', f: 'name'}, {l: 'Annual', f: 'annual', t: 'num'}, {l: 'Monthly', f: 'monthly', t: 'num'}, {l: 'Note', f: 'note'}], 'Add fund');
const vHistory = () => `<h1>History</h1><p class="muted small">From your original tracker, corrected.</p>` +
  simpleTable('history', [{l: 'Month', f: 'month'}, {l: 'Outgoings', f: 'outgoings', t: 'num'}, {l: 'Savings', f: 'savings', t: 'num'}, {l: 'Note', f: 'note'}], 'Add month');

function vImport() {
  return `<h1>Import</h1>
  <div class="panel"><h2>Starting data or encrypted backup</h2><p class="small">Pick the seed file (budget-seed.json) or an encrypted backup from your other device. Records are merged: the newer edit wins.</p>
    <input type="file" id="fileImport" accept=".json,application/json"></div>
  <div class="panel"><h2>Statement PDF</h2><p class="small">Barclays current account or American Express statements. The PDF is read on this device: nothing is uploaded, and the file itself is not kept. Only date, merchant, amount and category are saved, and the totals are checked against the statement.</p>
    <input type="file" id="pdfFile" accept="application/pdf,.pdf"><div id="pdfPreview"></div></div>
  <div class="panel"><h2>Statement CSV</h2><p class="small">For a bank or Amex CSV export. Only date, description, amount and category are kept. Account numbers, sort codes, card numbers and references are stripped before anything is saved, and a row that still looks sensitive is refused.</p>
    <div class="form"><label>Account<select id="csvAcct">${acctNames().map(a => `<option>${a}</option>`).join('')}</select></label>
    <label>Statement month label<input id="csvPeriod" placeholder="e.g. Dec"></label>
    <label>File<input type="file" id="csvFile" accept=".csv,text/csv"></label></div>
    <div id="csvPreview"></div></div>
`;
}
function vSync() {
  const s = settings();
  return `<h1>Backup and sync</h1>
  <div class="panel"><p><b>How sync works in this version.</b> Export an encrypted backup on one device, save it to iCloud Drive, then Import it on the other device. The two copies are merged record by record and the newer edit wins. The file is encrypted with your passphrase, so iCloud only ever holds ciphertext.</p>
    <p class="small muted">Last export: ${esc(s.lastExport || 'never')}.</p>
    <button class="primary" data-act="export">Export encrypted backup</button></div>
  <div class="panel"><h2>Restore or merge</h2><p class="small">Use Import, then pick the backup file. If it was made with a different passphrase you will be asked for it.</p><button data-sub="import">Go to Import</button></div>`;
}
function vSettings() {
  const s = settings();
  const f = (l, k, t = 'num') => `<label>${esc(l)}<input name="${k}" ${t === 'num' ? 'inputmode="decimal"' : ''} value="${esc(s[k] ?? '')}"></label>`;
  return `<h1>Settings</h1><div class="panel"><form id="setForm" class="form" autocomplete="off">
    ${f('Net monthly income', 'income')}${legacyAccts() ? `${f('Barclays balance', 'barclaysBalance')}${f('Amex balance', 'amexBalance')}${f('Amex credit limit', 'amexLimit')}
    <label>Balances as at<input type="date" name="balancesAsAt" value="${esc(s.balancesAsAt || '')}"></label>
    ${f('Barclays at start of month', 'barclaysStart')}${f('Amex at start of month', 'amexStart')}` : ''}${f('Rainy Day Saver balance', 'rainyDay')}
    <label>Payday (day of month)<input name="paydayDay" inputmode="numeric" value="${esc(s.paydayDay ?? '')}" placeholder="${paydayDay()} (from your salary history)"></label>
    <label>Payday this month, if different<input type="date" name="paydayOverride" value="${esc(s.paydayOverride || '')}"></label>
    ${f('Keep back as a buffer (£)', 'safeBuffer')}
    ${f('Log one-offs over (£)', 'threshold')}${f('Payment check tolerance (£)', 'tolerance')}${f('Match window (days)', 'matchWindow')}${f('Emergency fund target (months)', 'efMonths')}
    <button class="primary">Save</button></form></div>`;
}
function vProfile() {
  return `<h1>Your profile</h1>
  <div class="panel"><p class="small">Signed in as <b>${esc(signedIn.email)}</b>${signedIn.isAdmin ? ' (admin)' : ''}. Your email is set by your invitation and can't be changed here.</p>
    <form id="profileEdit" class="form" autocomplete="off" novalidate>${profileFields(signedIn.profile)}<button class="primary">Save profile</button></form></div>
  <p class="small muted">Your profile is the only thing stored on the server. Your budget stays encrypted on your devices.</p>`;
}
function vUsers() {
  if (admin.users === null && !admin.busy) setTimeout(loadUsers);
  const u = admin.users || [], inv = admin.invited;
  const rows = u.map(r => `<tr><td>${r.name ? `<b>${esc(r.name)}</b><div class="small muted">@${esc(r.username)}</div>` : '<span class="muted">Not signed in yet</span>'}</td>
    <td class="small">${esc(r.email)}${r.admin ? ' <span class="chip ok">Admin</span>' : ''}${r.access === false ? ' <span class="chip bad">Not on access list</span>' : ''}</td>
    <td class="small">${r.joined_at ? 'Joined ' + esc(fmtDay(r.joined_at.slice(0, 10))) : 'Invited ' + esc(fmtDay(r.invited_at.slice(0, 10)))}</td>
    <td>${r.admin ? '' : `${r.joined_at ? '' : `<a class="link small" href="${esc(inviteGmail(r.email))}" target="_blank" rel="noopener noreferrer">Send invite</a> `}<button class="link danger-link small" data-act="rmUser" data-email="${esc(r.email)}">Remove</button>`}</td></tr>`).join('');
  return `<h1>Users</h1>
  ${inv ? `<div class="panel hero step2"><div class="label">Step 2 of 2: send the invite</div>
    <p><b>${esc(inv)}</b> can sign in now, but <b>hasn't been told yet</b>. Budget doesn't send emails itself, so send the invite from your own email.</p>
    <div class="row"><a class="primary btnlink" href="${esc(inviteGmail(inv))}" target="_blank" rel="noopener noreferrer">Open the invite in Gmail</a>
      <a class="link" href="${esc(inviteMail(inv))}">Use another mail app</a><button class="link" data-act="copyInvite">Copy the invite text</button><button class="link" data-act="inviteDone">Done</button></div></div>` : ''}
  <div class="panel"><h2>${inv ? 'Invite someone else' : 'Step 1 of 2: add their email'}</h2>
    <form id="inviteForm" class="form" autocomplete="off" novalidate><label>Email address<input name="email" type="email" inputmode="email" autocapitalize="off" autocorrect="off" spellcheck="false" maxlength="254" required></label><button class="primary">Add to access list</button></form>
    <p class="small muted">Only people on this list can open Budget. Each person gets their own private, encrypted budget. You can't see theirs and they can't see yours.</p></div>
  ${admin.err ? `<div class="panel banner"><b>Problem:</b> ${esc(admin.err)}</div>` : ''}
  ${!admin.accessOk ? '<div class="panel banner"><b>Couldn’t read the Cloudflare access list.</b> The list below is from Budget’s records and may not match who can actually sign in.</div>' : ''}
  <div class="panel scroll">${admin.busy && !u.length ? '<p class="muted">Loading…</p>' : u.length ? `<table><tr><th>Person</th><th>Email</th><th>Status</th><th></th></tr>${rows}</table>` : '<p class="muted">Nobody invited yet.</p>'}
    <p class="small muted">Removing someone takes them off the access list and signs them out everywhere. Their own budget stays on their devices; they lose access to the app.</p></div>`;
}
function vSecurity() {
  const s = settings();
  return `<h1>Security</h1>
  <div class="panel"><p class="small">Encryption: AES-256-GCM. A random data key is locked by your passphrase (PBKDF2-SHA256, ${KDF_ITER.toLocaleString()} rounds) and separately by your recovery key. Your budget data never leaves your devices.${signedIn ? ' The app only talks to its own server for your name and username.' : ''} It locks when hidden and after inactivity, wiping the key and decrypted data from memory.</p>
  <form id="lockSet" class="form"><label>Auto-lock after (minutes)<input name="autoLockMinutes" inputmode="numeric" value="${s.autoLockMinutes ?? 5}"></label>
    <label>Grace when switching apps (seconds, 0 = lock immediately)<input name="lockGraceSeconds" inputmode="numeric" value="${s.lockGraceSeconds ?? 0}"></label><button>Save</button></form></div>
  <div class="panel"><h2>Change passphrase</h2><form id="pwForm" class="form" autocomplete="off">
    <label>Current<input type="password" name="cur" autocomplete="current-password" required></label>
    <label>New (14+ characters)<input type="password" name="n1" autocomplete="new-password" required></label>
    <label>Repeat new<input type="password" name="n2" autocomplete="new-password" required></label><button>Change</button></form>
    <p class="muted small">Backups made before the change still open with the old passphrase or your recovery key. Export a fresh backup afterwards.</p></div>
  <div class="panel"><h2>${bioAvailable() ? bioName() : 'Touch ID / Face ID'}</h2>
    ${!bioAvailable() ? '<p class="small">Available when the app is opened from its web address, not from a file.</p>'
      : session.wraps.bio ? `<p class="small">On. ${bioName()} unlocks this device. Your passphrase still works.</p><button data-act="bioOff">Turn off</button>`
      : `<p class="small">Unlock with ${bioName()} instead of typing your passphrase on this device. This makes your device passcode, and your Apple Account if passkeys sync through iCloud Keychain, as strong as your protection here.</p><button data-act="bioOn">Turn on</button>`}</div>
  <div class="panel"><h2>Recovery key</h2><p class="small">Lost it, or think someone has seen it? Make a new one. The old one stops working on this device straight away, and in new backups. Older backup files still open with the old key.</p>
    <button data-act="newRk">Make a new recovery key</button></div>
  <div class="panel"><h2>Erase</h2><p class="small">Delete the encrypted vault from this device.</p><button class="danger" data-act="wipe">Erase this device</button></div>`;
}

/* ---------- import / export / merge ---------- */
function merge(incoming) {
  const st = session.state, inDel = incoming.deleted || {};
  for (const [id, ts] of Object.entries(inDel)) if (!st.deleted[id] || st.deleted[id] < ts) st.deleted[id] = ts;
  let added = 0, updated = 0;
  for (const c of COLLECTIONS) {
    const map = new Map(st.data[c].map(r => [r.id, r]));
    for (const r of incoming.data[c] || []) {
      if (c === 'transactions' && typeof r.description === 'string') r.description = cleanDescription(r.description);
      const cur = map.get(r.id);
      if (!cur) { map.set(r.id, r); added++; } else if ((r.updatedAt || '') > (cur.updatedAt || '')) { map.set(r.id, r); updated++; }
    }
    st.data[c] = [...map.values()].filter(r => !(st.deleted[r.id] && st.deleted[r.id] >= (r.updatedAt || '')));
  }
  return {added, updated};
}
async function importFile(file) {
  const text = await file.text();
  let obj; try { obj = JSON.parse(text); } catch { return toast('That file is not a seed or backup file.'); }
  let incoming;
  if (obj.format === 'vault-budget-seed') incoming = {data: obj.data, deleted: {}};
  else if (obj.format === 'vault-budget') {
    try { incoming = await unsealWith(session.key, obj); }
    catch {
      const p = prompt('This backup was made with a different passphrase (for example on your other device). Enter that passphrase, or its recovery key.');
      if (!p) return;
      try { incoming = (await openRecord(obj, p)).state; }
      catch { try { incoming = (await openRecord(obj, p, true)).state; } catch { return toast('That does not open this backup.'); } }
    }
  } else return toast('Unrecognised file.');
  const before = JSON.stringify(session.state);
  try {
    const r = merge(incoming); await persist();
    toast(`Imported: ${r.added} new, ${r.updated} updated.${obj.format === 'vault-budget-seed' ? ' Now delete the seed file: it is not encrypted.' : ''}`);
  } catch (e) { session.state = JSON.parse(before); toast(e.message); }
  view = 'home'; render();
}
async function exportBackup() {
  settings().lastExport = new Date().toLocaleString('en-GB'); touch(settings());
  await persist();
  const rec = await sealWith(session.key, session.wraps, session.state);
  const name = `budget-backup-${todayStr()}.json`;
  const blob = new Blob([JSON.stringify(rec)], {type: 'application/json'});
  const file = new File([blob], name, {type: 'application/json'});
  if (navigator.canShare && navigator.canShare({files: [file]}) && /iPhone|iPad|Android/i.test(navigator.userAgent)) {
    try { await navigator.share({files: [file], title: 'Budget backup'}); return render(); } catch (e) { if (e.name === 'AbortError') return; }
  }
  const a = document.createElement('a'); a.href = URL.createObjectURL(blob); a.download = name; document.body.appendChild(a); a.click();
  setTimeout(() => { URL.revokeObjectURL(a.href); a.remove(); }, 1000);
  toast('Encrypted backup saved. Move it to iCloud Drive to sync.'); render();
}

/* CSV statement import */
function parseCSV(text) {
  const rows = []; let row = [], cell = '', q = false;
  for (let i = 0; i < text.length; i++) {
    const ch = text[i];
    if (q) { if (ch === '"') { if (text[i + 1] === '"') { cell += '"'; i++; } else q = false; } else cell += ch; }
    else if (ch === '"') q = true; else if (ch === ',') { row.push(cell); cell = ''; }
    else if (ch === '\n' || ch === '\r') { if (ch === '\r' && text[i + 1] === '\n') i++; row.push(cell); rows.push(row); row = []; cell = ''; }
    else cell += ch;
  }
  if (cell || row.length) { row.push(cell); rows.push(row); }
  return rows.filter(r => r.some(c => c.trim()));
}
function parseDate(s) {
  s = s.trim(); let m;
  if ((m = s.match(/^(\d{4})-(\d{2})-(\d{2})/))) return `${m[1]}-${m[2]}-${m[3]}`;
  if ((m = s.match(/^(\d{1,2})[/.-](\d{1,2})[/.-](\d{2,4})$/))) { const y = m[3].length === 2 ? '20' + m[3] : m[3]; return `${y}-${m[2].padStart(2, '0')}-${m[1].padStart(2, '0')}`; }
  const d = new Date(s); return isNaN(d) ? null : `${d.getFullYear()}-${String(d.getMonth() + 1).padStart(2, '0')}-${String(d.getDate()).padStart(2, '0')}`;
}
let csvPending = null, stmtPending = null;

/* Categorise an imported line: first from what you have already categorised (same description,
   nearest amount wins), then from keyword rules, else Uncategorised. */
// Generic keyword rules only. Anything specific to you is learned from your own categorised history,
// which stays encrypted on the device, so this public code holds nothing personal.
const RULES = [
  [/PAYMENT RECEIVED|Bill Payment to American Express/i, 'Amex payment (spend shown line by line)', 'Excluded'],
  [/Ref Expenses/i, 'Work expense refunds', 'Excluded'],
  [/Ref Salary|\bSALARY\b/i, 'Salary', 'Income'],
  [/Dividend/i, 'Investment income', 'Income'],
  [/APPLE\.COM\/BILL|PRIMEVIDEO|DISNEY|NETFLIX|SPOTIFY|CHATGPT|OPENAI/i, 'Subscriptions', 'Fixed'],
  [/\bTFL\b|\bRAIL\b|\bLNR\b|LONDON NORTH WESTERN|EUSTON|TRAINLINE|AVANTI/i, 'Work travel (reimbursable)', 'Excluded'],
  [/CO-OP|TESCO|SAINSBURY|ASDA|WAITROSE|BOOKER|MARKS&SPENCER|ALDI|LIDL/i, 'Groceries', 'Variable essentials'],
  [/AMAZON|AMZN|ARGOS|JOHN LEWIS/i, 'Shopping', 'Discretionary'],
  [/UBER|HOTEL|AIRPORT|LOUNGE|STARBUCKS|COFFEE/i, 'Travel & leisure', 'Discretionary'],
];
function categorise(desc, amount, raw, date) {
  const known = D().transactions.filter(t => t.category && t.category !== 'Uncategorised');
  // Nearest earlier example: similar amount and similar day of the month (tells e.g. two direct debits to one payee apart).
  const pick = list => list.reduce((a, t) => score(t) < score(a) ? t : a);
  const day = d => +String(d || '').slice(8, 10) || 0;
  const score = t => Math.abs(t.amount - amount) + 10 * Math.abs(day(t.date) - day(date));
  const head = x => x.split(' | ')[0].toLowerCase();
  let same = known.filter(t => t.description.toLowerCase() === desc.toLowerCase());
  if (!same.length) same = known.filter(t => head(t.description) === head(desc) && Math.sign(t.amount) === Math.sign(amount));
  if (same.length) { const b = pick(same); return [b.category, b.group]; }
  for (const [re, c, g] of RULES) if (re.test(raw) || re.test(desc)) return [c, catByName(c)?.group || g];
  return ['Uncategorised', 'Discretionary'];
}
// Shared by CSV and PDF import: strip bank details, refuse anything still sensitive, skip duplicates, categorise.
function prepareLines(account, period, rows) {
  const counts = new Map();
  D().transactions.filter(t => t.account === account).forEach(t => { const k = `${t.date}|${t.amount}`; counts.set(k, (counts.get(k) || 0) + 1); });
  const refused = [], out = []; let dupes = 0;
  for (const r of rows) {
    const description = cleanDescription(r.desc);
    if (sensitiveReason(description)) { refused.push(r); continue; }
    const k = `${r.date}|${r.amount}`;
    if (counts.get(k)) { counts.set(k, counts.get(k) - 1); dupes++; continue; }
    const [category, group] = categorise(description, r.amount, r.raw || r.desc, r.date);
    out.push({id: newId(), updatedAt: nowIso(), date: r.date, account, period: period || MONTH_SHORT[+r.date.slice(5, 7) - 1], description, amount: r.amount, category, group});
  }
  return {out, refused, dupes};
}
const previewTable = out => `<div class="scroll"><table>${out.slice(0, 12).map(t => `<tr><td class="small">${esc(t.date.slice(8))}/${esc(t.date.slice(5, 7))}</td><td>${esc(t.description)}<div class="small ${t.category === 'Uncategorised' ? 'warn' : 'muted'}">${esc(t.category)}</div></td><td class="num">${money(t.amount)}</td></tr>`).join('')}</table></div>${out.length > 12 ? `<p class="muted small">and ${out.length - 12} more.</p>` : ''}`;

async function previewCSV(file) {
  const rows = parseCSV(await file.text()), head = rows[0].map(h => h.toLowerCase().trim());
  const find = (...ks) => head.findIndex(h => ks.some(k => h.includes(k)));
  const iDate = find('date'), iDesc = find('description', 'memo', 'merchant', 'details', 'narrative', 'name'),
    iAmt = find('amount', 'value'), iOut = find('paid out', 'debit', 'money out'), iIn = find('paid in', 'credit', 'money in');
  if (iDate < 0 || iDesc < 0 || (iAmt < 0 && iOut < 0)) return $('#csvPreview').innerHTML = '<p class="err">Could not find date, description and amount columns.</p>';
  let rows2 = rows.slice(1).map(r => ({date: parseDate(r[iDate] || ''), desc: r[iDesc] || '', amount: iAmt >= 0 ? num(r[iAmt]) : (num(r[iOut]) || 0) - (num(r[iIn]) || 0)}))
    .filter(t => t.date && t.amount !== null);
  // Barclays-style files show spend as negative; this app stores spend as positive.
  if (iAmt >= 0 && rows2.filter(t => t.amount < 0).length / (rows2.length || 1) > 0.5) rows2.forEach(t => t.amount = -t.amount);
  const r = prepareLines($('#csvAcct').value, $('#csvPeriod').value.trim(), rows2);
  csvPending = r.out;
  $('#csvPreview').innerHTML = `<p class="small">${r.out.length} new lines ready, ${r.out.filter(t => t.category === 'Uncategorised').length} uncategorised, ${r.dupes} already held${r.refused.length ? `, ${r.refused.length} refused as sensitive` : ''}.</p>
    ${previewTable(r.out)}<button class="primary" data-act="csvCommit">Add ${r.out.length} lines</button>`;
}

/* PDF statements: read on this device by the bundled pdf.js. Nothing is uploaded and the file is not stored. */
let pdfjsLib = null;
async function loadPdfJs() {
  if (pdfjsLib) return pdfjsLib;
  pdfjsLib = await import('./vendor/pdf.min.js');
  pdfjsLib.GlobalWorkerOptions.workerSrc = new URL('vendor/pdf.worker.min.js', location.href).href;
  return pdfjsLib;
}
async function previewPDF(file) {
  const box = $('#pdfPreview'); box.innerHTML = '<p class="small muted">Reading the statement on this device…</p>';
  let doc;
  try {
    const lib = await loadPdfJs();
    const data = new Uint8Array(await file.arrayBuffer());
    doc = await lib.getDocument({data, isEvalSupported: false, disableFontFace: true, useSystemFonts: false, enableXfa: false, stopAtErrors: false}).promise;
    const pages = [];
    for (let i = 1; i <= doc.numPages; i++) pages.push((await (await doc.getPage(i)).getTextContent()).items);
    // The PDF bytes were handed to the reader's worker (the buffer is now detached) and are dropped with it.
    const st = parseStatement(pages);
    const rows = st.tx.map(t => ({date: t.date, desc: tidyMerchant(t.raw, st.account), raw: t.raw, amount: t.amount}));
    const r = prepareLines(st.account, st.period, rows);
    const s = settings();
    const newer = st.endBalance !== null && (!s.balancesAsAt || st.endDate >= s.balancesAsAt);
    stmtPending = {...r, account: st.account, endBalance: st.endBalance, endDate: st.endDate, updateBal: newer};
    const allOk = st.checks.length && st.checks.every(c => c.ok);
    box.innerHTML = `<p><b>${esc(st.account === 'Amex' ? 'American Express' : 'Barclays current account')}</b>, statement to ${esc(st.endDate)} (filed under ${esc(st.period)}). ${st.tx.length} lines found.</p>
      ${st.checks.map(c => `<p class="small ${c.ok ? 'pos' : 'neg'}">${c.ok ? '✓' : '✗'} ${esc(c.label)}</p>`).join('')}
      ${!allOk ? '<p class="small neg">The totals do not reconcile, so some lines may have been missed. Check before adding, or send me the statement.</p>' : ''}
      <p class="small">${r.out.length} new, ${r.out.filter(t => t.category === 'Uncategorised').length} uncategorised, ${r.dupes} already held${r.refused.length ? `, ${r.refused.length} refused as sensitive` : ''}. Account numbers, sort codes and references are removed.</p>
      ${previewTable(r.out)}
      ${st.endBalance !== null ? `<label class="small check"><input type="checkbox" id="stmtBal" ${newer ? 'checked' : ''}> Set the ${esc(st.account)} balance to ${money(st.endBalance)} (statement closing balance)</label>` : ''}
      <button class="primary" data-act="stmtCommit" ${r.out.length ? '' : 'disabled'}>Add ${r.out.length} lines</button>`;
  } catch (e) {
    box.innerHTML = `<p class="err">${esc(e.name === 'PasswordException' ? 'This PDF is password-protected. Save an unprotected copy and try again.' : e.message)}</p>`;
  } finally { if (doc) doc.destroy(); }
}

/* Paid ticks: one record per payment per month. actual = what went out (null = use the forecast). */
function setPaid(d, pid, paid, actual) {
  const id = paidId(settings().month, pid), p = dueThisMonth().find(x => x.id === pid);
  let r = d.paid.find(x => x.id === id);
  if (!r) { r = {id, month: settings().month, paymentId: pid}; d.paid.push(r); }
  r.paid = paid;
  if (actual !== undefined) r.actual = actual;
  if (paid && r.actual == null && p) r.actual = p.amount;   // ticking fills in the forecast as the starting actual
  if (!paid) r.actual = null;
  touch(r);
}

/* ---------- events ---------- */
document.addEventListener('click', async e => {
  if (!session) return;
  const u = e.target.closest('[data-pop],[data-ui]');
  if (u) {
    if (u.dataset.pop) { ui.pop = ui.pop === u.dataset.pop ? null : u.dataset.pop; ui.drawer = false; }
    else if (u.dataset.ui === 'collapse') { ui.collapsed = !ui.collapsed; try { localStorage.setItem('budget.ui.mini', ui.collapsed ? '1' : '0'); } catch {} }
    else if (u.dataset.ui === 'drawer') { ui.drawer = !ui.drawer; ui.pop = null; }
    else if (u.dataset.ui === 'close') { ui.pop = null; ui.drawer = false; }
    else return;
    return render();
  }
  const t = e.target.closest('[data-tab],[data-sub],[data-act]');
  if (ui.pop && !e.target.closest('.pop')) { ui.pop = null; render(); if (!t) return; }
  if (!t) return;
  if (t.dataset.tab) { view = t.dataset.tab; subview.closed = null; ui.pop = null; ui.drawer = false; render(); scrollTo(0, 0); return; }
  if (t.dataset.sub) { if (t.dataset.sub === 'users') admin.users = null; view = 'more'; subview.more = t.dataset.sub; ui.pop = null; ui.drawer = false; render(); scrollTo(0, 0); return; }
  const a = t.dataset.act, id = t.dataset.id;
  if (t.closest('.pop')) ui.pop = null;
  if (a === 'lock') lock('Locked.');
  else if (a === 'inviteDone') { admin.invited = null; render(); }
  else if (a === 'copyInvite') { try { await navigator.clipboard.writeText(`${INVITE_SUBJECT}\n\n${inviteText(admin.invited)}`); toast('Invite text copied.'); } catch { toast('Copy failed.'); } }
  else if (a === 'rmUser') {
    const em = t.dataset.email; if (!confirm(`Remove ${em}? They will be signed out and lose access to Budget.`)) return;
    t.disabled = true;
    try { await api('DELETE', '/api/admin/users/' + encodeURIComponent(em)); if (admin.invited === em) admin.invited = null; toast(`${em} removed.`); }
    catch (err) { toast(err.message); }
    return loadUsers();
  }
  else if (a === 'startBlank') mutate(d => {
    const G = {'Income': ['Salary', 'Other income'], 'Fixed': ['Rent or mortgage', 'Council tax', 'Energy', 'Water', 'Phone and broadband', 'Insurance', 'Subscriptions'],
      'Variable essentials': ['Groceries', 'Transport'], 'Discretionary': ['Eating out', 'Shopping', 'Travel and leisure'], 'Debt & BNPL': ['Loan and card repayments'],
      'Sinking funds': ['Irregular costs'], 'Savings & investing': ['Emergency fund', 'Savings']};
    const t = nowIso();
    Object.entries(G).forEach(([group, names]) => names.forEach(name => d.categories.push({id: newId(), updatedAt: t, group, name, budget: 0, expected: null, status: 'Active', lastPayment: null, note: ''})));
    if (!d.settings.length) d.settings.push({id: 'settings', updatedAt: t, income: 0, month: todayStr().slice(0, 7), status: 'Provisional', barclaysBalance: 0, amexBalance: 0, balancesAsAt: todayStr(), barclaysStart: 0, amexStart: 0, rainyDay: 0, threshold: 50, tolerance: 1, matchWindow: 3, efMonths: 3});
    Object.assign(d.settings[0], {builtinAccounts: false, updatedAt: t});
  }, 'Blank budget ready. Set your monthly figures on Budget.');
  else if (a === 'goImport') { view = 'more'; subview.more = 'import'; render(); }
  else if (a === 'salary') mutate(() => { const s = settings(); s.incomeReceived = t.checked ? (s.income || 0) : null; touch(s); }, t.checked ? 'Salary ticked. Update your Barclays balance when it shows.' : null);
  else if (a === 'qMerchant') { const f = $('#quickForm'); f.item.value = t.dataset.item; applyGuess(f, {category: t.dataset.cat, account: t.dataset.acct}); if (!f.amount.value) f.amount.focus(); }
  else if (a === 'qPaste') {
    let txt = ''; try { txt = await navigator.clipboard.readText(); } catch { return toast('Could not read the clipboard.'); }
    const c = parseClip(txt); if (!c) return toast('No amount found in what you copied.');
    const f = $('#quickForm'); if (c.amount !== null) f.amount.value = c.amount.toFixed(2); if (c.item) { f.item.value = c.item; applyGuess(f, guessFor(c.item, c.amount)); }
  }
  else if (a === 'tickFound') { const found = billMatches(); mutate(d => found.forEach(f => setPaid(d, f.p.id, true, f.amount)), `Ticked ${found.length} bills.`); }
  else if (a === 'closeMonth') {
    const s = settings(), cur = s.month, next = addMonths(cur, 1), todo = closeTodo();
    if (!confirm(`${todo.length ? `Still open: ${todo.join(', ')}.\n\n` : ''}Close ${monthLabel(cur)} and start ${monthLabel(next)}? ${legacyAccts() ? `Opening balances become Barclays ${money(s.barclaysBalance)} and Amex ${money(s.amexBalance)}.` : ''}`)) return;
    await mutate(() => Object.assign(s, {month: next, status: 'Provisional', barclaysStart: s.barclaysBalance, amexStart: s.amexBalance, incomeReceived: null,
      closed: [...(s.closed || []), {month: cur, at: nowIso()}], updatedAt: nowIso()}), `Closed ${monthLabel(cur)}. Started ${monthLabel(next)}.`);
    subview.closed = monthLabel(cur); render(); scrollTo(0, 0);
  }
  else if (a === 'paid') mutate(d => setPaid(d, id, t.checked, t.checked ? undefined : null));
  else if (a === 'delLog') mutate(() => removeRecord('log', id), 'Removed.');
  else if (a === 'del') { if (confirm('Delete this row?')) mutate(() => removeRecord(t.dataset.coll, id), 'Deleted.'); }
  else if (a === 'add') mutate(d => d[t.dataset.coll].push({id: newId(), updatedAt: nowIso(), name: '', item: ''}));
  else if (a === 'addPlan') { const acc = D().accounts.find(r => r.id === t.dataset.acct); mutate(d => d.debts.push({id: newId(), updatedAt: nowIso(), name: 'New plan', lender: acc?.name || '', account: t.dataset.acct}), 'Plan added. Name it and add its figures.'); }
  else if (a === 'planPay') {
    const amt = num($(`#pp-${id}`)?.value); if (!amt || amt <= 0) return toast('Enter the payment amount.');
    mutate(d => { const r = d.debts.find(x => x.id === id); if (!r) return; (r.payments ||= []).push({date: todayStr(), amount: amt}); if (r.balance != null) r.balance = Math.max(0, Math.round((r.balance - amt) * 100) / 100); touch(r); },
      `Logged ${money(amt)}.`);
  }
  else if (a === 'planUndo') mutate(d => { const r = d.debts.find(x => x.id === id), i = +t.dataset.i; if (!r?.payments?.[i]) return; const [x] = r.payments.splice(i, 1); if (r.balance != null) r.balance = Math.round((r.balance + x.amount) * 100) / 100; touch(r); }, 'Payment removed.');
  else if (a === 'closePlan') { if (confirm('Close this plan? It moves to closed plans and stops counting. You can reopen it.')) mutate(d => { const r = d.debts.find(x => x.id === id); if (r) { r.status = 'Closed'; r.closedAt = todayStr(); touch(r); } }, 'Plan closed.'); }
  else if (a === 'reopenPlan') mutate(d => { const r = d.debts.find(x => x.id === id); if (r) { r.status = ''; r.closedAt = null; touch(r); } }, 'Plan reopened.');
  else if (a === 'acctFromLender') {
    const l = t.dataset.lender, ds = lenderSuggestions().find(([k]) => k === l)?.[1] || [], nid = newId();
    mutate(d => { d.accounts.push({id: nid, updatedAt: nowIso(), name: l, type: 'Retail credit'}); ds.forEach(x => { const r = d.debts.find(y => y.id === x.id); if (r) { r.account = nid; touch(r); } }); }, `Added ${l} with ${ds.length} plan${ds.length === 1 ? '' : 's'}. Set its type and limit.`);
  }
  else if (a === 'export') { await exportBackup(); render(); }
  else if (a === 'bioOn') {
    session.suspendLock = true;
    try { const w = await enrollBio(); session.wraps = {...session.wraps, bio: w}; await persist(); toast(`${bioName()} unlock is on.`); }
    catch (ex) { toast(ex.name === 'NotAllowedError' ? 'Cancelled.' : ex.message); }
    finally { if (session) session.suspendLock = false; }
    render();
  }
  else if (a === 'bioOff') { const {bio, ...rest} = session.wraps; session.wraps = rest; await persist(); toast(`${bioName()} unlock is off.`); render(); }
  else if (a === 'newRk') {
    if (!confirm('Make a new recovery key? The old one will stop working.')) return;
    const rk = newRecoveryKey();
    session.wraps = {...session.wraps, rec: await wrapRaw(normRK(rk), session.raw, RK_ITER)};
    await persist();
    showRecoveryKey(rk, () => { toast('New recovery key saved. Export a fresh backup.'); render(); });
  }
  else if (a === 'stmtCommit') {
    const p = stmtPending, n = p?.out.length || 0, upd = $('#stmtBal')?.checked;
    mutate(d => {
      d.transactions.push(...p.out);
      if (upd && p.endBalance !== null) { const s = d.settings[0]; if (p.account === 'Amex') s.amexBalance = p.endBalance; else s.barclaysBalance = p.endBalance; s.balancesAsAt = p.endDate; touch(s); }
      stmtPending = null;
    }, `Added ${n} lines.${upd ? ' Balance updated.' : ''} Check any Uncategorised lines under Transactions.`);
  }
  else if (a === 'csvCommit') { const n = csvPending?.length || 0; mutate(d => { d.transactions.push(...csvPending); csvPending = null; }, `Added ${n} lines.`); }
  else if (a === 'setStatus') mutate(() => { settings().status = t.dataset.v; touch(settings()); });
  else if (a === 'rollover') {
    const s = settings(), next = addMonths(s.month, 1);
    if (!confirm(`Start ${monthLabel(next)}? ${legacyAccts() ? `Opening balances become Barclays ${money(s.barclaysBalance)} and Amex ${money(s.amexBalance)}.` : ''}`)) return;
    mutate(() => Object.assign(s, {month: next, status: 'Provisional', barclaysStart: s.barclaysBalance, amexStart: s.amexBalance, incomeReceived: null, updatedAt: nowIso()}), `Started ${monthLabel(next)}.`);
  }
  else if (a === 'wipe') {
    if (prompt('This permanently deletes the encrypted data on this device. Export a backup first if you need one. Type ERASE to confirm.') !== 'ERASE') return;
    await kvDel('vault'); lock('Device erased.');
  }
});
document.addEventListener('change', e => {
  if (!session) return;
  const el = e.target;
  if (el.dataset.edit) {
    const v = el.dataset.t === 'num' ? num(el.value) : el.value.trim();
    return mutate(d => { const r = d[el.dataset.edit].find(x => x.id === el.dataset.id); if (r) { r[el.dataset.f] = v; touch(r); if (el.dataset.edit === 'settings' && /^(barclays|amex)Balance$/.test(el.dataset.f)) r.balancesAsAt = todayStr(); if (el.dataset.f === 'category' && el.dataset.edit === 'transactions') { const c = catByName(v); if (c) r.group = c.group; } } });
  }
  if (el.name === 'item' && el.form?.id === 'quickForm' && !el.form.querySelector('input[name=category]:checked')) return applyGuess(el.form, guessFor(el.value, num(el.form.amount.value)));
  if (el.dataset.salary) {
    const v = num(el.value);
    return mutate(() => { const s = settings(); s.incomeReceived = v; touch(s); });
  }
  if (el.dataset.actual) {
    const v = num(el.value);
    return mutate(d => setPaid(d, el.dataset.actual, v !== null ? true : isPaid(el.dataset.actual), v));
  }
  if (el.id === 'fPeriod') { subview.tx = {...(subview.tx || {q: ''}), period: el.value}; render(); }
  if (el.id === 'fileImport' && el.files[0]) importFile(el.files[0]);
  if (el.id === 'csvFile' && el.files[0]) previewCSV(el.files[0]);
  if (el.id === 'pdfFile' && el.files[0]) { previewPDF(el.files[0]); el.value = ''; }
});
document.addEventListener('input', e => {
  if (e.target.name === 'item' && e.target.form?.id === 'quickForm') { const f = e.target.form, opt = [...f.querySelectorAll('#merchants option')].some(o => o.value === e.target.value); if (opt) applyGuess(f, guessFor(e.target.value, num(f.amount.value))); }
  if (e.target.name === 'categoryOther') e.target.form.querySelector('input[value="__other"]').checked = true;
  if (e.target.id === 'fQ') { subview.tx = {...(subview.tx || {period: ''}), q: e.target.value}; clearTimeout(vTx.t); vTx.t = setTimeout(() => { render(); const q = $('#fQ'); q.focus(); q.setSelectionRange(q.value.length, q.value.length); }, 250); }
});
document.addEventListener('submit', async e => {
  if (!session) return;
  const f = e.target; if (f.id === 'lockForm') return;
  e.preventDefault();
  if (f.id === 'profileEdit') { if (await saveProfile(f)) { toast('Profile saved.'); render(); } return; }
  if (f.id === 'inviteForm') {
    const email = String(f.elements.namedItem('email').value || '').trim().toLowerCase();
    if (!RX_EMAIL.test(email)) return toast('Enter a valid email address.');
    const btn = f.querySelector('button'); btn.disabled = true;
    try { const j = await api('POST', '/api/admin/users', {email}); admin.invited = email; toast(j.already ? `${email} was already on the list. Send the invite below.` : `Added. Now send the invite.`); scrollTo(0, 0); }
    catch (err) { toast(err.message); }
    btn.disabled = false; return loadUsers();
  }
  const fd = Object.fromEntries(new FormData(f));
  if (f.id === 'logForm') {
    const amount = num(fd.amount); if (amount === null) return toast('Enter an amount.');
    const item = fd.item.trim();
    return mutate(d => d.log.push({id: newId(), updatedAt: nowIso(), date: fd.date, account: fd.account, item, amount, category: fd.category, group: catByName(fd.category)?.group || ''}), 'Logged.');
  }
  if (f.closest('.pop')) ui.pop = null;
  if (['balForm', 'popBal', 'setForm', 'lockSet', 'closeBal'].includes(f.id)) {
    return mutate(d => {
      if (!d.settings.length) d.settings.push({id: 'settings'});
      const s = d.settings[0];
      for (const [k, v] of Object.entries(fd)) s[k] = ['balancesAsAt', 'paydayOverride'].includes(k) ? (v || null) : num(v);
      if (f.id === 'balForm' || f.id === 'popBal') s.balancesAsAt = todayStr();
      touch(s);
    }, 'Saved.');
  }
  if (f.id === 'quickForm') {
    const amount = num(fd.amount); if (amount === null || amount === 0) return toast('Enter an amount.');
    const category = fd.category === '__other' ? fd.categoryOther : fd.category;
    if (!category) return toast('Pick a category.');
    const item = fd.item.trim(), date = fd.date || todayStr(), account = fd.account || 'Barclays';
    if (!date.startsWith(settings().month)) toast(`That date is outside ${monthLabel(settings().month)}.`);
    return mutate(d => d.log.push({id: newId(), updatedAt: nowIso(), date, account, item, amount, category, group: catByName(category)?.group || ''}), `Logged ${money(amount)}, ${item}.`);
  }
  if (f.id === 'acctForm') return mutate(d => d.accounts.push({id: newId(), updatedAt: nowIso(), name: fd.name.trim(), type: fd.type}), `Added ${fd.name.trim()}.`);
  if (f.id === 'catForm') return mutate(d => d.categories.push({id: newId(), updatedAt: nowIso(), name: fd.name.trim(), group: fd.group, budget: num(fd.budget) || 0, status: 'Active'}), 'Category added.');
  if (f.id === 'pwForm') {
    if (fd.n1.length < 14) return toast('Use at least 14 characters.');
    if (fd.n1 !== fd.n2) return toast('New passphrases do not match.');
    const rec = await kvGet('vault');
    try { await openRecord(rec, fd.cur); } catch { return toast('Current passphrase is wrong.'); }
    session.wraps = {...session.wraps, pass: await wrapRaw(fd.n1, session.raw, KDF_ITER)};
    await persist(); f.reset(); toast('Passphrase changed. Your recovery key still works. Export a fresh backup.');
  }
});

/* ---------- start ---------- */
if ('serviceWorker' in navigator && location.protocol === 'https:') navigator.serviceWorker.register('sw.js').catch(() => {});
if (window.top !== window.self) $('#root').innerHTML = '<div class="lock"><div class="panel"><h1>Opened inside another page</h1><p>For your safety Budget only runs in its own window. Open it directly from its address.</p></div></div>';
else if (!window.isSecureContext || !crypto.subtle) $('#root').innerHTML = '<div class="lock"><div class="panel"><h1>Cannot start securely</h1><p>This browser context has no secure crypto. Open the app over HTTPS.</p></div></div>';
else { readAddLink(); start(); }
