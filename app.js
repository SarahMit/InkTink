// ── Storage (browser-local, no server) ──
// Working state lives in localStorage so a reload keeps your place.
// Named projects also live in appStorage. Moving work between devices
// is done with explicit Export/Import to a .json file (images embedded).
//
// window.inktinkDesktop is injected by the desktop app's (Electron) preload
// script and backs the same keys with .json files on disk (no quota). Absent
// (web): rawStorage IS localStorage — behavior identical to a plain browser.
// appStorage (below) sits on top and adds the optional encryption.
const IS_DESKTOP = !!window.inktinkDesktop;
const rawStorage = IS_DESKTOP ? window.inktinkDesktop.storage : localStorage;
const LS_CURRENT = 'inktink.current';
const LS_PROJECTS = 'inktink.projects'; // { [name]: { data, modified } }
const LS_CURRENT_NAME = 'inktink.currentName'; // which named project is open

// ── Encryption at rest (optional, per device) ──
// When switched on, the keys that hold writing (VAULT_KEYS) are stored as
// AES-GCM ciphertext. The key is derived from a passphrase (PBKDF2-SHA256)
// and exists only in memory while InkTink is open; the passphrase itself is
// never stored, so forgetting it makes the data unrecoverable.
//
// Web Crypto is async, but the rest of app.js reads and writes storage
// synchronously. So appStorage keeps a plaintext copy of the vault keys in
// memory (filled once at unlock) and seals writes in the background, in the
// order they were made; vaultIdle() resolves once everything is stored.
//
// Stored form ("envelope"), self-describing so it decrypts anywhere the
// passphrase is known:   { inktinkEncrypted: 1, salt, iter, iv, ct }  (base64)
// LS_PROJECTS keeps its { [name]: { data, modified } } shape with each `data`
// sealed on its own — the desktop DiskStore still writes one file per project.
// Project names and dates stay readable (they are file names on desktop).
const LS_VAULT = 'inktink.vault'; // { v: 1, salt, iter, check: envelope } — no secrets
const VAULT_KEYS = new Set([LS_CURRENT, LS_PROJECTS, 'inktink.snapshots', 'inktink.ideapool']);
const VAULT_ITER = 600000;
const VAULT_CHECK = 'inktink-vault-ok';
const VAULT_SUPPORTED = !!(window.crypto && crypto.subtle && window.TextEncoder);
const vault = {
  cfg: null,           // parsed LS_VAULT; null = encryption off
  key: null,           // CryptoKey while unlocked
  cache: new Map(),    // vault key → plaintext string (the synchronous view)
  dirty: new Set(),    // keys waiting to be sealed, in write order
  pumping: false,
  waiters: [],
  sealed: new Map(),   // project name → { plain, env }: unchanged projects keep their ciphertext
  keys: new Map(),     // salt → CryptoKey (this device's key + passphrases typed for imports)
};

function vaultB64(bytes) {
  let s = '';
  for (let i = 0; i < bytes.length; i += 0x8000) s += String.fromCharCode.apply(null, bytes.subarray(i, i + 0x8000));
  return btoa(s);
}
function vaultUnb64(str) {
  const s = atob(str);
  const out = new Uint8Array(s.length);
  for (let i = 0; i < s.length; i++) out[i] = s.charCodeAt(i);
  return out;
}
function isEnvelope(o) {
  return !!o && typeof o === 'object' && o.inktinkEncrypted === 1 &&
    typeof o.salt === 'string' && typeof o.iv === 'string' && typeof o.ct === 'string';
}

async function vaultDeriveKey(passphrase, salt, iter) {
  // Files may come from anywhere: refuse absurd work factors instead of hanging.
  if (!Number.isInteger(iter) || iter < 10000 || iter > 10000000) throw new Error('bad iteration count');
  const base = await crypto.subtle.importKey('raw', new TextEncoder().encode(passphrase), 'PBKDF2', false, ['deriveKey']);
  return crypto.subtle.deriveKey(
    { name: 'PBKDF2', hash: 'SHA-256', salt: vaultUnb64(salt), iterations: iter },
    base, { name: 'AES-GCM', length: 256 }, false, ['encrypt', 'decrypt']);
}
async function vaultSeal(key, salt, iter, text) {
  const iv = crypto.getRandomValues(new Uint8Array(12));
  const ct = new Uint8Array(await crypto.subtle.encrypt({ name: 'AES-GCM', iv }, key, new TextEncoder().encode(text)));
  return { inktinkEncrypted: 1, salt, iter, iv: vaultB64(iv), ct: vaultB64(ct) };
}
// Throws on a wrong key or damaged data (AES-GCM authenticates).
async function vaultOpen(key, env) {
  const pt = await crypto.subtle.decrypt({ name: 'AES-GCM', iv: vaultUnb64(env.iv) }, key, vaultUnb64(env.ct));
  return new TextDecoder().decode(pt);
}
// Opens an envelope with a key already known for its salt (null if none).
async function vaultOpenKnown(env) {
  const key = vault.keys.get(env.salt);
  return key ? vaultOpen(key, env) : null;
}
// Seals text with this device's key — for files outside appStorage (desktop snapshots, exports).
async function vaultSealText(text) {
  return JSON.stringify(await vaultSeal(vault.key, vault.cfg.salt, vault.cfg.iter, text));
}

// Finds the vault config. If LS_VAULT is missing or damaged but sealed data
// exists, the config is rebuilt from that data (every envelope carries its
// salt) — never fall back to "off" while ciphertext is stored.
function vaultDetect() {
  try {
    const cfg = JSON.parse(rawStorage.getItem(LS_VAULT) || 'null');
    if (cfg && isEnvelope(cfg.check)) return cfg;
  } catch {}
  for (const k of VAULT_KEYS) {
    const raw = rawStorage.getItem(k);
    if (!raw || !raw.includes('"inktinkEncrypted"')) continue;
    try {
      const v = JSON.parse(raw);
      const env = k === LS_PROJECTS ? Object.values(v || {}).map(e => e && e.data).find(isEnvelope) : (isEnvelope(v) ? v : null);
      if (env) return { v: 1, salt: env.salt, iter: env.iter, check: env };
    } catch {}
  }
  return null;
}
vault.cfg = vaultDetect();

async function vaultSealValue(k, plain) {
  const { salt, iter } = vault.cfg;
  if (k === LS_PROJECTS) {
    const store = JSON.parse(plain) || {};
    const out = {};
    const sealed = new Map();
    for (const [name, entry] of Object.entries(store)) {
      if (!entry || typeof entry !== 'object') continue;
      const dataStr = JSON.stringify(entry.data ?? null);
      const prev = vault.sealed.get(name);
      const env = (prev && prev.plain === dataStr) ? prev.env : await vaultSeal(vault.key, salt, iter, dataStr);
      sealed.set(name, { plain: dataStr, env });
      out[name] = { ...entry, data: env };
    }
    vault.sealed = sealed;
    return JSON.stringify(out);
  }
  return JSON.stringify(await vaultSeal(vault.key, salt, iter, plain));
}

// raw → plaintext. `legacy` = some of it was still unencrypted (stored before
// encryption was switched on, or interrupted) and should be sealed now.
async function vaultOpenValue(k, raw) {
  if (k === LS_PROJECTS) {
    const store = JSON.parse(raw) || {};
    let legacy = false;
    vault.sealed = new Map();
    for (const [name, entry] of Object.entries(store)) {
      if (!entry || !isEnvelope(entry.data)) { legacy = true; continue; }
      const env = entry.data;
      const plain = await vaultOpenKnown(env);
      if (plain == null) throw new Error('no key for project ' + name);
      entry.data = JSON.parse(plain);
      if (env.salt === vault.cfg.salt) vault.sealed.set(name, { plain, env });
      else legacy = true;
    }
    return { plain: JSON.stringify(store), legacy };
  }
  let parsed = null;
  try { parsed = JSON.parse(raw); } catch {}
  if (!isEnvelope(parsed)) return { plain: raw, legacy: true };
  const plain = await vaultOpenKnown(parsed);
  if (plain == null) throw new Error('no key for ' + k);
  return { plain, legacy: parsed.salt !== vault.cfg.salt };
}

// Decrypts every vault key into the in-memory view and returns the keys that
// still need sealing. Throws if anything can't be decrypted — the app must
// then stay locked rather than overwrite it.
async function vaultLoadCache() {
  const cache = new Map();
  const legacy = [];
  for (const k of VAULT_KEYS) {
    const raw = rawStorage.getItem(k);
    if (raw == null) continue;
    const r = await vaultOpenValue(k, raw);
    cache.set(k, r.plain);
    if (r.legacy) legacy.push(k);
  }
  vault.cache = cache;
  return legacy;
}

// true = unlocked; false = wrong passphrase. Throws if the passphrase is right
// but stored data is damaged.
async function vaultUnlock(passphrase) {
  const { salt, iter, check } = vault.cfg;
  const key = await vaultDeriveKey(passphrase, salt, iter);
  try { await vaultOpen(key, check); } catch { return false; }
  vault.keys.set(salt, key);
  const legacy = await vaultLoadCache();
  vault.key = key;
  if (!rawStorage.getItem(LS_VAULT)) rawStorage.setItem(LS_VAULT, JSON.stringify(vault.cfg)); // rebuilt config
  legacy.forEach(vaultMarkDirty);
  return true;
}

// Switches encryption on: config first (sealed data must never exist without
// it), then every vault key is re-written sealed. Plaintext that is still
// stored when this is interrupted gets sealed at the next unlock.
async function vaultEnable(passphrase) {
  const salt = vaultB64(crypto.getRandomValues(new Uint8Array(16)));
  const key = await vaultDeriveKey(passphrase, salt, VAULT_ITER);
  const check = await vaultSeal(key, salt, VAULT_ITER, VAULT_CHECK);
  const cache = new Map();
  for (const k of VAULT_KEYS) {
    const v = rawStorage.getItem(k);
    if (v != null) cache.set(k, v);
  }
  vault.cfg = { v: 1, salt, iter: VAULT_ITER, check };
  vault.key = key;
  vault.keys.set(salt, key);
  vault.cache = cache;
  vault.sealed = new Map();
  rawStorage.setItem(LS_VAULT, JSON.stringify(vault.cfg));
  for (const k of cache.keys()) vaultMarkDirty(k);
  await vaultIdle();
  await vaultRewriteDiskSnapshots(true);
  if (IS_DESKTOP) window.inktinkDesktop.flushSync();
}

// Switches encryption off: everything is written back as plaintext, and the
// config goes last (until then, a restart still asks for the passphrase and
// simply reads whatever is already plain).
async function vaultDisable() {
  await vaultIdle();
  await vaultRewriteDiskSnapshots(false);
  for (const k of VAULT_KEYS) {
    if (vault.cache.has(k)) rawStorage.setItem(k, vault.cache.get(k));
    else rawStorage.removeItem(k);
  }
  rawStorage.removeItem(LS_VAULT);
  vault.cfg = null;
  vault.key = null;
  vault.cache = new Map();
  vault.sealed = new Map();
  if (IS_DESKTOP) window.inktinkDesktop.flushSync();
}

// Desktop snapshot files live outside appStorage (see desktop/snapshots.js),
// so switching encryption on/off re-writes them here. Files that can't be
// opened (sealed with another passphrase) are left as they are.
async function vaultRewriteDiskSnapshots(seal) {
  const snaps = IS_DESKTOP && window.inktinkDesktop.snapshots;
  if (!snaps || typeof snaps.files !== 'function') return;
  let files = [];
  try { files = snaps.files() || []; } catch { return; }
  for (const { dir, file } of files) {
    try {
      const json = snaps.readFile(dir, file);
      if (json == null) continue;
      let parsed = null;
      try { parsed = JSON.parse(json); } catch { continue; }
      if (seal && !isEnvelope(parsed)) snaps.rewriteFile(dir, file, await vaultSealText(json));
      if (!seal && isEnvelope(parsed)) {
        const plain = await vaultOpenKnown(parsed);
        if (plain != null) snaps.rewriteFile(dir, file, plain);
      }
    } catch (e) { console.warn('Snapshot re-write failed:', dir, file, e); }
  }
}

async function vaultCheckPassphrase(passphrase) {
  const { salt, iter, check } = vault.cfg;
  try { await vaultOpen(await vaultDeriveKey(passphrase, salt, iter), check); return true; }
  catch { return false; }
}

function vaultMarkDirty(k) {
  vault.dirty.delete(k);
  vault.dirty.add(k);
  vaultPump();
}
async function vaultPump() {
  if (vault.pumping) return;
  vault.pumping = true;
  try {
    while (vault.dirty.size) {
      const k = vault.dirty.values().next().value;
      vault.dirty.delete(k);
      try {
        if (vault.cache.has(k)) rawStorage.setItem(k, await vaultSealValue(k, vault.cache.get(k)));
        else rawStorage.removeItem(k);
      } catch (e) {
        console.warn('Encrypted save failed:', e);
        showSaveWarning(); // usually the quota: ciphertext is base64, ~⅓ larger
      }
    }
  } finally {
    vault.pumping = false;
    vault.waiters.splice(0).forEach(r => r());
  }
}
function vaultBusy() { return vault.pumping || vault.dirty.size > 0; }
function vaultIdle() { return vaultBusy() ? new Promise(r => vault.waiters.push(r)) : Promise.resolve(); }

// The storage every other part of app.js uses. Vault keys go through the
// in-memory view while encryption is on; everything else passes straight
// through. Locked (before unlock): reads return null and writes throw, so
// nothing can overwrite the encrypted data with empty defaults.
const appStorage = {
  getItem(k) {
    if (vault.cfg && VAULT_KEYS.has(k)) return vault.cache.has(k) ? vault.cache.get(k) : null;
    return rawStorage.getItem(k);
  },
  setItem(k, v) {
    if (vault.cfg && VAULT_KEYS.has(k)) {
      if (!vault.key) throw new Error('InkTink storage is locked');
      vault.cache.set(k, String(v));
      vaultMarkDirty(k);
      return;
    }
    rawStorage.setItem(k, v);
  },
  removeItem(k) {
    if (vault.cfg && VAULT_KEYS.has(k)) {
      if (!vault.key) throw new Error('InkTink storage is locked');
      vault.cache.delete(k);
      vaultMarkDirty(k); // queued too, so it stays ordered after earlier writes
      return;
    }
    rawStorage.removeItem(k);
  },
  get length() { return rawStorage.length; },
  key(i) { return rawStorage.key(i); },
};

// Named projects live only in LS_PROJECTS; LS_CURRENT_NAME points at the open
// one. Unnamed work-in-progress lives in LS_CURRENT instead. Storing the open
// project once (not twice) doubles the room before the localStorage quota hits.
function setCurrentProjectName(name) {
  currentProjectName = name || null;
  try {
    if (currentProjectName) appStorage.setItem(LS_CURRENT_NAME, currentProjectName);
    else appStorage.removeItem(LS_CURRENT_NAME);
  } catch {}
}

function collectProjectData() {
  return { beats, characters, moodboard: moodImages, blurb: projectBlurb, cover: bookCover, settings: projectSettings, writing, brainstorm, plotNotes, promises, timeline, inspiration, todos, writingGoal, wordHistory, sprints, selectedStructure, worldbuilding, ideaMap, redThread, storyTheme, ideaWorkshops };
}

function readProjectsStore() {
  try { return JSON.parse(appStorage.getItem(LS_PROJECTS) || '{}'); }
  catch { return {}; }
}
function writeProjectsStore(store) {
  appStorage.setItem(LS_PROJECTS, JSON.stringify(store));
}

// Boot loader. Prefers the v2 layout (pointer + named store). Falls back to the
// old v1 layout where LS_CURRENT always held the freshest copy; migration is
// non-destructive — nothing is deleted here, LS_CURRENT is only removed by the
// save functions after a verified write to the named store.
async function loadInitialProject() {
  const store = readProjectsStore();

  // v2: pointer to a named project
  try {
    const pointer = appStorage.getItem(LS_CURRENT_NAME);
    if (pointer && store[pointer] && store[pointer].data) {
      currentProjectName = pointer;
      return store[pointer].data;
    }
    if (pointer) appStorage.removeItem(LS_CURRENT_NAME); // dangling pointer
  } catch {}

  // v1: full data in LS_CURRENT; adopt the matching name if one exists
  try {
    const raw = appStorage.getItem(LS_CURRENT);
    if (raw) {
      const data = JSON.parse(raw);
      for (const name of Object.keys(store)) {
        if (JSON.stringify(store[name].data) === JSON.stringify(data)) {
          setCurrentProjectName(name);
          return data;
        }
      }
      return data; // newer unsynced work — keep it as the unnamed working copy
    }
  } catch {}

  return { beats: [], characters: [], moodboard: [] };
}

function snapshotWordHistory() {
  const today = new Date().toISOString().slice(0, 10);
  let total = 0;
  for (const ch of writing.chapters)
    for (const sc of (ch.scenes || [])) total += countWords(sc.content || '');
  const existing = wordHistory.find(e => e.date === today);
  if (existing) { existing.words = total; }
  else { wordHistory.push({ date: today, words: total }); }
  wordHistory.sort((a, b) => a.date.localeCompare(b.date));
  if (wordHistory.length > 90) wordHistory = wordHistory.slice(-90);
}

// Saves the project exactly once (named store OR unnamed working copy) and
// never throws: a failed save (usually the localStorage quota, hit by too
// many/large images) shows a persistent warning banner with a backup button.
function saveProject() {
  if (!projectReady) return false; // boot-time call: nothing loaded yet
  if (tabReadOnly) return false;   // another tab is the writer (multi-tab guard)
  snapshotWordHistory();
  try {
    const json = JSON.stringify(collectProjectData());
    if (currentProjectName) {
      const store = readProjectsStore();
      store[currentProjectName] = { data: JSON.parse(json), modified: new Date().toISOString() };
      writeProjectsStore(store); // may throw on quota — previous layout intact
      appStorage.setItem(LS_CURRENT_NAME, currentProjectName);
      appStorage.removeItem(LS_CURRENT); // only after the store write succeeded
    } else {
      appStorage.setItem(LS_CURRENT, json);
      appStorage.removeItem(LS_CURRENT_NAME);
    }
    isDirty = false;
    hideSaveWarning();
    return true;
  } catch (e) {
    console.warn('Save failed:', e);
    showSaveWarning();
    return false;
  }
}

// Persistent banner shown while saving fails (quota full); hidden again by the
// next successful save. Toggling `hidden` is idempotent, so repeated failed
// saves while typing don't flicker or spam.
function showSaveWarning() {
  const el = document.getElementById('save-warning');
  if (el) el.hidden = false;
}
function hideSaveWarning() {
  const el = document.getElementById('save-warning');
  if (el) el.hidden = true;
}

// ── Toasts ──
// Transient notifications for one-off failures/successes (imports, exports,
// image ops). Not used for the localStorage quota — that condition repeats on
// every keystroke and is covered by the persistent #save-warning banner.
function showToast(msgKey, { kind = 'error', duration = 5000, vars = null } = {}) {
  const stack = document.getElementById('toast-stack');
  if (!stack) return;
  let msg = t(msgKey) || msgKey;
  if (vars) for (const [k, v] of Object.entries(vars)) msg = msg.replace('{' + k + '}', v);

  // Same message already visible: reset its timer instead of stacking dupes.
  const existing = [...stack.children].find(el => el.dataset.msg === msg);
  if (existing) {
    clearTimeout(existing._timer);
    existing._timer = setTimeout(() => dismissToast(existing), duration);
    return;
  }

  while (stack.children.length >= 3) stack.removeChild(stack.firstChild);

  const el = document.createElement('div');
  el.className = 'toast toast-' + kind;
  el.dataset.msg = msg;
  const text = document.createElement('span');
  text.className = 'toast-msg';
  text.textContent = msg;
  const close = document.createElement('button');
  close.className = 'toast-close';
  close.innerHTML = '&times;';
  close.setAttribute('aria-label', t('toast.dismiss') || 'Dismiss');
  close.addEventListener('click', () => dismissToast(el));
  el.append(text, close);
  stack.appendChild(el);
  el._timer = setTimeout(() => dismissToast(el), duration);
}

function dismissToast(el) {
  clearTimeout(el._timer);
  el.classList.add('toast-out');
  // Remove after the fade; fallback timeout in case animations are disabled.
  el.addEventListener('animationend', () => el.remove(), { once: true });
  setTimeout(() => el.remove(), 400);
}

// ── Multi-tab guard (browser only) ──
// Two tabs writing localStorage would silently clobber each other (last write
// wins), so a BroadcastChannel leader protocol lets exactly one tab (the
// "writer") save. Other tabs get a blocking overlay and can take over
// explicitly. The desktop app has a single-instance lock instead; browsers
// without BroadcastChannel skip the guard (no worse than before).
let tabReadOnly = false;
const tabGuard = (!IS_DESKTOP && typeof BroadcastChannel !== 'undefined') && (() => {
  const chan = new BroadcastChannel('inktink-tabs');
  const tabId = (crypto.randomUUID ? crypto.randomUUID() : String(Date.now() + Math.random()));
  let role = 'boot'; // 'boot' | 'writer' | 'readonly'
  let claimSeen = false;
  let beatTimer = null;  // writer: heartbeat sender
  let watchTimer = null; // readonly: heartbeat watchdog
  let lastBeat = 0;

  function post(type) { try { chan.postMessage({ type, tabId }); } catch {} }

  function setGuardVisible(visible, gone) {
    const overlay = document.getElementById('tab-guard');
    if (!overlay) return;
    overlay.hidden = !visible;
    const msg = document.getElementById('tab-guard-msg');
    if (msg) {
      const key = gone ? 'tabs.guard.gone' : 'tabs.guard.msg';
      msg.dataset.i18n = key; // keeps language switching working
      msg.textContent = t(key);
    }
    // `inert` blocks pointer AND keyboard interaction with the app behind
    // the overlay — airtight, unlike disabling individual controls.
    for (const sel of ['.topbar', '.icon-nav', '.sidebar', '.sb-expand', '.content']) {
      const el = document.querySelector(sel);
      if (el) el.inert = visible;
    }
  }

  function becomeWriter() {
    role = 'writer';
    tabReadOnly = false;
    clearInterval(watchTimer); watchTimer = null;
    setGuardVisible(false);
    if (!beatTimer) beatTimer = setInterval(() => post('beat'), 2000);
    post('claim'); // pushes any other candidate tabs into read-only
  }

  function becomeReadOnly() {
    role = 'readonly';
    tabReadOnly = true;
    clearInterval(beatTimer); beatTimer = null;
    lastBeat = Date.now();
    setGuardVisible(true, false);
    if (!watchTimer) watchTimer = setInterval(() => {
      // Writer closed/crashed without a takeover: offer to continue here.
      if (Date.now() - lastBeat > 5000) setGuardVisible(true, true);
    }, 1000);
  }

  async function takeover() {
    post('takeover');
    // Give the old writer a moment to flush its pending save (writes are sync;
    // encrypted ones finish a few ms later, hence the longer wait).
    await new Promise(r => setTimeout(r, vault.cfg ? 400 : 150));
    // The other tab switched encryption on/off: start over (unlock if needed).
    const vaultNow = rawStorage.getItem(LS_VAULT);
    if (vaultNow !== (vault.cfg ? JSON.stringify(vault.cfg) : null)) { location.reload(); return; }
    if (vault.cfg) {
      try { (await vaultLoadCache()).forEach(vaultMarkDirty); } // pick up the other tab's latest data
      catch { location.reload(); return; }
    }
    const data = await loadInitialProject();
    applyProjectData(data);
    updateProjectLabel();
    becomeWriter();
  }

  chan.addEventListener('message', ev => {
    const m = ev.data || {};
    if (!m.type || m.tabId === tabId) return;
    if (m.type === 'hello') {
      if (role === 'writer') post('claim');
    } else if (m.type === 'claim') {
      claimSeen = true;
      if (role === 'writer') {
        // Two writers (opened simultaneously): the lowest tabId keeps the pen.
        if (m.tabId < tabId) { flushPendingSave(); becomeReadOnly(); }
        else post('claim');
      } else if (role === 'readonly') {
        lastBeat = Date.now();
      }
    } else if (m.type === 'beat') {
      lastBeat = Date.now();
      if (role === 'writer' && m.tabId < tabId) { flushPendingSave(); becomeReadOnly(); }
    } else if (m.type === 'takeover') {
      if (role === 'writer') { flushPendingSave(); becomeReadOnly(); }
    }
  });

  async function negotiate() {
    post('hello');
    await new Promise(r => setTimeout(r, 250));
    if (claimSeen) becomeReadOnly(); else becomeWriter();
  }

  const btn = document.getElementById('tab-guard-takeover');
  if (btn) btn.addEventListener('click', takeover);

  return { negotiate };
})();

// ── Snapshot history ──
// Rolling safety copies of the whole project: every 10 minutes while working,
// plus right before destructive operations (import over existing work, New
// Project, restoring a snapshot). Snapshots live OUTSIDE the project data —
// they never appear in exports.
//
// Browser: a small ring in localStorage. Embedded images are stripped (they
// are what blows the quota) and re-attached from the live project on restore,
// matched by the id of the object carrying the image.
// Desktop: full-fidelity files (images included) under
// Documents/InkTink/snapshots/, via the IPC in desktop/snapshots.js.
const LS_SNAPSHOTS = 'inktink.snapshots';
const SNAP_INTERVAL_MS = 10 * 60 * 1000;
const SNAP_CAP_BROWSER = 10;
const SNAP_IMG_SENTINEL = '\u0000img'; // NUL prefix: cannot occur in real text
const snapDisk = (IS_DESKTOP && window.inktinkDesktop.snapshots) ? window.inktinkDesktop.snapshots : null;
let snapLastHash = null;
let snapSkipToastShown = false;

function snapProjectKey() { return currentProjectName || '__current__'; }

function snapHash(str) { // djb2 — cheap change detection, not cryptographic
  let h = 5381;
  for (let i = 0; i < str.length; i++) h = ((h << 5) + h + str.charCodeAt(i)) | 0;
  return h + ':' + str.length;
}

function snapStripImages(value) {
  if (typeof value === 'string') return value.startsWith('data:') ? SNAP_IMG_SENTINEL : value;
  if (Array.isArray(value)) return value.map(snapStripImages);
  if (value && typeof value === 'object') {
    const out = {};
    for (const [k, v] of Object.entries(value)) out[k] = snapStripImages(v);
    return out;
  }
  return value;
}

// Walks the live project and maps "<carrier id>:<field>" → image, so restore
// can put current images back where the snapshot has sentinels.
function snapCollectImages(value, map) {
  if (Array.isArray(value)) { value.forEach(v => snapCollectImages(v, map)); return map; }
  if (value && typeof value === 'object') {
    for (const [k, v] of Object.entries(value)) {
      if (value.id != null && typeof v === 'string' && v.startsWith('data:')) map.set(value.id + ':' + k, v);
      else snapCollectImages(v, map);
    }
  }
  return map;
}

function snapRehydrate(value, map) {
  if (Array.isArray(value)) return value.map(v => snapRehydrate(v, map));
  if (value && typeof value === 'object') {
    const out = {};
    for (const [k, v] of Object.entries(value)) {
      if (v === SNAP_IMG_SENTINEL) out[k] = (value.id != null && map.get(value.id + ':' + k)) || null;
      else out[k] = snapRehydrate(v, map);
    }
    return out;
  }
  return value === SNAP_IMG_SENTINEL ? null : value;
}

function snapTotalWords() {
  let total = 0;
  for (const ch of writing.chapters)
    for (const sc of (ch.scenes || [])) total += countWords(sc.content || '');
  return total;
}

function readSnapStore() {
  try { return JSON.parse(appStorage.getItem(LS_SNAPSHOTS) || '{}') || {}; }
  catch { return {}; }
}

// Same retention as desktop/snapshots.js, smaller cap: everything from the
// last hour, then one per day.
function snapPrune(list, cap) {
  const sorted = [...list].sort((a, b) => b.ts - a.ts);
  const hourAgo = Date.now() - 3600 * 1000;
  const days = new Set();
  const kept = [];
  for (const s of sorted) {
    if (s.ts >= hourAgo) { kept.push(s); continue; }
    const day = new Date(s.ts).toISOString().slice(0, 10);
    if (!days.has(day)) { days.add(day); kept.push(s); }
  }
  return kept.slice(0, cap);
}

// Never lets snapshotting interfere with real saving: everything is wrapped,
// and on quota pressure the oldest snapshot is dropped before giving up.
function takeSnapshot() {
  if (!projectReady || tabReadOnly) return;
  try {
    const ts = Date.now();
    const words = snapTotalWords();
    if (snapDisk) {
      const json = JSON.stringify({ version: 2, ...collectProjectData() });
      const hash = snapProjectKey() + '|' + snapHash(json);
      if (hash === snapLastHash) return;
      snapLastHash = hash;
      const project = snapProjectKey();
      if (vault.cfg) {
        vaultSealText(json).then(sealed => snapDisk.write(project, ts, words, sealed))
          .catch(e => console.warn('Snapshot failed:', e));
      } else {
        snapDisk.write(project, ts, words, json);
      }
      return;
    }
    const json = JSON.stringify({ version: 2, ...snapStripImages(collectProjectData()) });
    const hash = snapProjectKey() + '|' + snapHash(json);
    if (hash === snapLastHash) return;
    const store = readSnapStore();
    const list = store[snapProjectKey()] || [];
    list.push({ ts, words, json });
    store[snapProjectKey()] = snapPrune(list, SNAP_CAP_BROWSER);
    try {
      appStorage.setItem(LS_SNAPSHOTS, JSON.stringify(store));
    } catch (e) {
      // Quota: drop the oldest snapshot and retry once, then skip this cycle.
      store[snapProjectKey()] = store[snapProjectKey()].slice(0, -1); // newest-first: last = oldest
      try {
        appStorage.setItem(LS_SNAPSHOTS, JSON.stringify(store));
      } catch (e2) {
        if (!snapSkipToastShown) { snapSkipToastShown = true; showToast('toast.snapshot.skipped', { kind: 'info' }); }
        return;
      }
    }
    snapLastHash = hash;
  } catch (e) {
    console.warn('Snapshot failed:', e);
  }
}

function listSnapshots() {
  if (snapDisk) {
    try { return snapDisk.list(snapProjectKey()) || []; } catch { return []; }
  }
  return (readSnapStore()[snapProjectKey()] || []).map(({ ts, words }) => ({ ts, words }));
}

function readSnapshotJson(ts) {
  if (snapDisk) {
    try { return snapDisk.read(snapProjectKey(), ts); } catch { return null; }
  }
  const hit = (readSnapStore()[snapProjectKey()] || []).find(s => s.ts === ts);
  return hit ? hit.json : null;
}

async function restoreSnapshot(ts) {
  const json = readSnapshotJson(ts);
  if (!json) { showToast('import.error'); return; }
  let data;
  try { data = JSON.parse(json); } catch { showToast('import.error'); return; }
  if (isEnvelope(data)) { // desktop snapshot file written while encryption was on
    try { data = JSON.parse(await vaultOpenKnown(data)); } catch { data = null; }
    if (!data) { showToast('import.error'); return; }
  }
  if (typeof flushEditor === 'function') flushEditor();
  takeSnapshot(); // the current state becomes restorable too
  if (!snapDisk) data = snapRehydrate(data, snapCollectImages(collectProjectData(), new Map()));
  applyProjectData(data);
  updateProjectLabel();
  saveProject();
  closeModal();
  showToast('toast.snapshot.restored', { kind: 'success' });
}

function openHistoryModal() {
  const locale = currentLang === 'de' ? 'de-DE' : 'en-GB';
  const snaps = listSnapshots().sort((a, b) => b.ts - a.ts);
  const c = document.createElement('div');
  const rows = snaps.map(s => {
    const when = new Date(s.ts).toLocaleString(locale, { day: '2-digit', month: 'short', hour: '2-digit', minute: '2-digit' });
    const words = (s.words != null) ? t('history.words').replace('{n}', s.words.toLocaleString(locale)) : '';
    return `
      <div class="history-row" data-ts="${s.ts}">
        <div class="history-row-info">
          <span class="history-row-when">${ideaEsc(when)}</span>
          <span class="history-row-words">${ideaEsc(words)}</span>
        </div>
        <button class="btn-secondary history-restore">${t('history.restore')}</button>
      </div>`;
  }).join('');
  c.innerHTML = `
    <div class="modal-title">${t('history.title')}</div>
    ${snapDisk ? '' : `<div class="history-note">${t('history.images.note')}</div>`}
    <div class="history-actions">
      <button class="btn-primary" id="history-snap-now">${t('history.now')}</button>
    </div>
    <div class="history-list">${rows || `<div class="modal-empty">${t('history.empty')}</div>`}</div>
  `;
  openModal(c);

  c.querySelector('#history-snap-now').addEventListener('click', () => {
    if (typeof flushEditor === 'function') flushEditor();
    snapLastHash = null; // manual snapshot: always take one, even if unchanged
    takeSnapshot();
    openHistoryModal(); // re-render the list
  });
  c.querySelectorAll('.history-restore').forEach(btn => {
    btn.addEventListener('click', () => {
      const ts = Number(btn.closest('.history-row').dataset.ts);
      if (btn.dataset.armed) { restoreSnapshot(ts); return; }
      btn.dataset.armed = '1';
      btn.textContent = t('history.restore.confirm');
      btn.classList.add('history-restore-armed');
    });
  });
}

setInterval(takeSnapshot, SNAP_INTERVAL_MS);
document.getElementById('history-btn').addEventListener('click', openHistoryModal);

// Images are embedded directly in the project as base64 data URLs, so a
// single exported .json file is fully self-contained.

function readFileAsDataURL(file) {
  return new Promise((resolve, reject) => {
    const reader = new FileReader();
    reader.onload = () => resolve(reader.result);
    reader.onerror = reject;
    reader.readAsDataURL(file);
  });
}

// Downscales/recompresses an image so embedded photos don't blow the
// localStorage quota. Transparent PNGs stay PNG (JPEG has no alpha); every
// failure path falls back to the original, and the original is kept whenever
// it is already smaller than the compressed result.
const IMG_MAX_DIM = 1600;
const IMG_JPEG_QUALITY = 0.82;
async function compressImage(file) {
  const original = await readFileAsDataURL(file);
  try {
    const img = await new Promise((resolve, reject) => {
      const i = new Image();
      i.onload = () => resolve(i);
      i.onerror = reject;
      i.src = original;
    });
    const scale = Math.min(1, IMG_MAX_DIM / Math.max(img.width, img.height));
    const w = Math.max(1, Math.round(img.width * scale));
    const h = Math.max(1, Math.round(img.height * scale));

    // Cheap transparency probe on a small canvas, independent of input size.
    let hasAlpha = false;
    if (file.type === 'image/png') {
      const probe = document.createElement('canvas');
      probe.width = probe.height = 64;
      const pctx = probe.getContext('2d');
      pctx.drawImage(img, 0, 0, 64, 64);
      const px = pctx.getImageData(0, 0, 64, 64).data;
      for (let i = 3; i < px.length; i += 4) {
        if (px[i] < 255) { hasAlpha = true; break; }
      }
    }

    const canvas = document.createElement('canvas');
    canvas.width = w;
    canvas.height = h;
    canvas.getContext('2d').drawImage(img, 0, 0, w, h);
    const compressed = hasAlpha
      ? canvas.toDataURL('image/png')
      : canvas.toDataURL('image/jpeg', IMG_JPEG_QUALITY);
    return compressed.length < original.length ? compressed : original;
  } catch (e) {
    console.warn('Image compression failed, keeping original:', e);
    showToast('toast.image.fallback', { kind: 'info' });
    return original;
  }
}

async function uploadImage(file) {
  // GIFs skip compression: drawing to a canvas would freeze the animation.
  const path = (file.type && file.type.startsWith('image/') && file.type !== 'image/gif')
    ? await compressImage(file)
    : await readFileAsDataURL(file);
  return { path, filename: String(Date.now()) };
}

// Embedded images need no separate deletion; removing the reference is enough.
async function deleteImage(_filename) { /* no-op: images live inside the project */ }

// ── Project management (localStorage-backed) ──
async function listProjects() {
  const store = readProjectsStore();
  return Object.keys(store)
    .map(name => ({ name, modified: store[name].modified }))
    .sort((a, b) => new Date(b.modified) - new Date(a.modified));
}

function saveProjectAs(name) {
  if (tabReadOnly) return { ok: false, name }; // multi-tab guard
  snapshotWordHistory();
  try {
    const store = readProjectsStore();
    store[name] = { data: collectProjectData(), modified: new Date().toISOString() };
    writeProjectsStore(store); // may throw on quota — previous layout intact
    setCurrentProjectName(name);
    appStorage.removeItem(LS_CURRENT);
    isDirty = false;
    hideSaveWarning();
    return { ok: true, name };
  } catch (e) {
    console.warn('Save failed:', e);
    showSaveWarning();
    return { ok: false, name };
  }
}

async function loadProjectByName(name) {
  const store = readProjectsStore();
  return store[name] ? store[name].data : { beats: [], characters: [], moodboard: [] };
}

async function deleteProjectByName(name) {
  const store = readProjectsStore();
  delete store[name];
  writeProjectsStore(store);
  // Deleting the open project: keep the work as the unnamed working copy.
  if (name === currentProjectName) {
    setCurrentProjectName(null);
    saveProject();
  }
}

// ── File export / import (move work between devices) ──
// Exports are plain .json by default. With `encrypt` (from the encryption
// dialog) the same payload is wrapped in an envelope: { version: 2, ...envelope }.
// `encrypt` is a passphrase, or true to use this device's encryption key.
async function downloadJsonFile(baseName, payload, encrypt) {
  let text = JSON.stringify(payload, null, 2);
  let suffix = '.json';
  if (encrypt) {
    const env = encrypt === true
      ? await vaultSeal(vault.key, vault.cfg.salt, vault.cfg.iter, text)
      : await vaultSealWithPassphrase(encrypt, text);
    text = JSON.stringify({ version: 2, ...env });
    suffix = '.encrypted.json';
  }
  const blob = new Blob([text], { type: 'application/json' });
  const url = URL.createObjectURL(blob);
  const a = document.createElement('a');
  a.href = url;
  a.download = baseName + suffix;
  a.click();
  URL.revokeObjectURL(url);
}

async function vaultSealWithPassphrase(passphrase, text) {
  const salt = vaultB64(crypto.getRandomValues(new Uint8Array(16)));
  const key = await vaultDeriveKey(passphrase, salt, VAULT_ITER);
  vault.keys.set(salt, key);
  return vaultSeal(key, salt, VAULT_ITER, text);
}

function exportProjectToFile(encrypt) {
  snapshotWordHistory();
  // version marks the export format; imports without it are treated as v1.
  const data = { version: 2, ...collectProjectData() };
  const base = (currentProjectName || 'inktink-project').replace(/[<>:"/\\|?*]/g, '_');
  return downloadJsonFile(base, data, encrypt === true || typeof encrypt === 'string' ? encrypt : null);
}

// Full-browser backup: every saved project, the unnamed working copy, and the
// idea pool in one file. importProjectFromFile() recognizes and restores it.
function exportFullBackup(encrypt) {
  snapshotWordHistory();
  const store = readProjectsStore();
  if (currentProjectName) {
    store[currentProjectName] = { data: JSON.parse(JSON.stringify(collectProjectData())), modified: new Date().toISOString() };
  }
  const payload = {
    version: 2,
    backup: true,
    projects: store,
    currentName: currentProjectName,
    current: currentProjectName ? null : collectProjectData(),
    ideaPool,
  };
  return downloadJsonFile('inktink-backup', payload, encrypt === true || typeof encrypt === 'string' ? encrypt : null);
}

// Removes everything InkTink has stored in this browser (all projects, the
// idea pool, UI settings, the encryption setting) — for leaving no trace on a
// shared computer, or starting over after a forgotten passphrase. Goes to
// rawStorage directly: works while locked, and nothing is left queued.
// Exported .json files are untouched. Reloads into a fresh, empty app.
function deleteAllLocalData() {
  projectReady = false; // block the unload flush from re-saving anything
  isDirty = false;
  vault.dirty.clear();
  ['inktink.current', 'inktink.currentName', 'inktink.projects', 'inktink.ideapool',
   'inktink.snapshots', 'inktink-ui', 'inktink-theme', 'inktink-lang', LS_VAULT].forEach(k => {
    try { rawStorage.removeItem(k); } catch {}
  });
  if (IS_DESKTOP) { try { window.inktinkDesktop.flushSync(); } catch {} }
  location.reload();
}

function openDeleteAllModal() {
  const c = document.createElement('div');
  c.innerHTML = `
    <div class="modal-title">${t('privacy.delete.title')}</div>
    <div class="modal-empty">${t('privacy.delete.msg')}</div>
    <div style="display:flex;gap:10px;justify-content:flex-end;margin-top:20px;flex-wrap:wrap">
      <button class="btn-secondary" id="del-all-backup">${t('privacy.delete.backup')}</button>
      <button class="btn-secondary" id="del-all-cancel">${t('btn.cancel')}</button>
      <button class="btn-danger" id="del-all-confirm">${t('privacy.delete.confirm')}</button>
    </div>`;
  openModal(c);
  c.querySelector('#del-all-backup').addEventListener('click', exportFullBackup);
  c.querySelector('#del-all-cancel').addEventListener('click', closeModal);
  c.querySelector('#del-all-confirm').addEventListener('click', deleteAllLocalData);
}

// Restores a full-browser backup file (see exportFullBackup): all projects,
// the idea pool, and the previously open project.
function restoreFullBackup(data) {
  const store = {};
  for (const [name, entry] of Object.entries(data.projects)) {
    if (entry && entry.data && typeof entry.data === 'object') store[name] = entry;
  }
  writeProjectsStore(store);
  if (data.ideaPool && typeof data.ideaPool === 'object') {
    try { appStorage.setItem(LS_IDEAPOOL, JSON.stringify(data.ideaPool)); } catch {}
    loadIdeaPool();
  }
  const names = Object.keys(store)
    .sort((a, b) => new Date(store[b].modified || 0) - new Date(store[a].modified || 0));
  if (data.currentName && store[data.currentName]) {
    setCurrentProjectName(data.currentName);
    applyProjectData(store[data.currentName].data);
  } else if (data.current && typeof data.current === 'object') {
    setCurrentProjectName(null);
    applyProjectData(data.current);
  } else if (names.length) {
    setCurrentProjectName(names[0]);
    applyProjectData(store[names[0]].data);
  } else {
    setCurrentProjectName(null);
    applyProjectData({ beats: [], characters: [], moodboard: [] });
  }
  updateProjectLabel();
  saveProject();
  if (typeof switchPage === 'function') switchPage('writing');
  showToast('backup.imported', { kind: 'success', vars: { n: names.length } });
}

function importProjectFromFile() {
  const input = document.createElement('input');
  input.type = 'file';
  input.accept = 'application/json,.json';
  input.addEventListener('change', () => {
    const file = input.files && input.files[0];
    if (!file) return;
    const reader = new FileReader();
    reader.onload = async () => {
      try {
        let data = JSON.parse(reader.result);
        if (isEnvelope(data)) { // encrypted export, or a desktop file stored encrypted
          const plain = await vaultOpenWithPrompt(data);
          if (plain == null) return; // cancelled
          data = JSON.parse(plain);
        }
        if (!data || typeof data !== 'object' || Array.isArray(data)) throw new Error('not a project file');
        if (typeof flushEditor === 'function') flushEditor();
        takeSnapshot(); // the state being imported over stays restorable

        if (data.backup && data.projects && typeof data.projects === 'object') {
          restoreFullBackup(data);
          return;
        }

        setCurrentProjectName(file.name.replace(/(\.encrypted)?\.json$/i, ''));
        applyProjectData(data);
        updateProjectLabel();
        saveProject();
        if (typeof switchPage === 'function') switchPage('writing');
      } catch (e) {
        showToast('import.error');
      }
    };
    reader.readAsText(file);
  });
  input.click();
}

// ── Encryption: settings dialog, passphrase prompt, unlock screen ──
// (storage side: see "Encryption at rest" at the top of the file)
const VAULT_MIN_PASS = 8;

function vaultNewPassError(p1, p2) {
  if (p1.length < VAULT_MIN_PASS) return 'vault.err.short';
  if (p1 !== p2) return 'vault.err.mismatch';
  return null;
}

function vaultPassFields(confirm) {
  return `
    <label class="vault-label">${t('vault.pass.label')}
      <input type="password" class="vault-input" id="vault-pass-1" autocomplete="${confirm ? 'new-password' : 'current-password'}">
    </label>
    ${confirm ? `
    <label class="vault-label">${t('vault.pass2.label')}
      <input type="password" class="vault-input" id="vault-pass-2" autocomplete="new-password">
    </label>
    <div class="vault-hint">${t('vault.pass.hint')}</div>` : ''}`;
}

// Modal passphrase prompt. confirm = new passphrase (asked twice). check(p)
// may return an error key to keep the prompt open. Resolves with the
// passphrase, or null when cancelled.
function vaultAskPassphrase({ title, msg, confirm = false, check = null }) {
  return new Promise(resolve => {
    const c = document.createElement('form');
    c.innerHTML = `
      <div class="modal-title">${t(title)}</div>
      <p class="vault-text">${t(msg)}</p>
      ${vaultPassFields(confirm)}
      <div class="vault-error" role="alert"></div>
      <div class="vault-buttons">
        <button type="button" class="btn-secondary" data-act="cancel">${t('btn.cancel')}</button>
        <button type="submit" class="btn-primary" data-act="ok">${t('vault.ask.ok')}</button>
      </div>`;
    openModal(c);
    const err = c.querySelector('.vault-error');
    const ok = c.querySelector('[data-act="ok"]');
    c.querySelector('[data-act="cancel"]').addEventListener('click', () => { closeModal(); resolve(null); });
    c.addEventListener('submit', async e => {
      e.preventDefault();
      const p1 = c.querySelector('#vault-pass-1').value;
      let problem = confirm ? vaultNewPassError(p1, c.querySelector('#vault-pass-2').value) : (p1 ? null : 'vault.err.wrong');
      if (!problem && check) {
        ok.disabled = true;
        ok.textContent = t('vault.working');
        problem = await check(p1);
        ok.disabled = false;
        ok.textContent = t('vault.ask.ok');
      }
      if (problem) { err.textContent = t(problem); return; }
      closeModal();
      resolve(p1);
    });
  });
}

// Decrypts an envelope from a file: with a key already known for its salt,
// else by asking for the passphrase. null = cancelled.
async function vaultOpenWithPrompt(env) {
  try { const p = await vaultOpenKnown(env); if (p != null) return p; } catch {}
  let plain = null;
  const pass = await vaultAskPassphrase({
    title: 'vault.ask.title.import', msg: 'vault.ask.msg.import',
    check: async p => {
      try {
        const key = await vaultDeriveKey(p, env.salt, env.iter);
        plain = await vaultOpen(key, env);
        vault.keys.set(env.salt, key);
        return null;
      } catch { return 'vault.err.wrong'; }
    },
  });
  return pass == null ? null : plain;
}

// Encrypted export: with encryption on, this device's key is used (same
// passphrase); otherwise a passphrase is chosen for the file.
async function vaultExport(kind) {
  let encrypt = true;
  if (!vault.cfg) {
    encrypt = await vaultAskPassphrase({ title: 'vault.ask.title.export', msg: 'vault.ask.msg.export', confirm: true });
    if (encrypt == null) return;
  }
  try {
    await (kind === 'backup' ? exportFullBackup(encrypt) : exportProjectToFile(encrypt));
  } catch (e) {
    console.warn('Encrypted export failed:', e);
    showToast('vault.err.export');
  }
}

function openVaultModal() {
  const c = document.createElement('div');
  c.className = 'vault-modal';
  if (!VAULT_SUPPORTED) {
    c.innerHTML = `<div class="modal-title">${t('vault.title.off')}</div><p class="vault-text">${t('vault.unsupported')}</p>`;
    openModal(c);
    return;
  }
  const exportSection = `
    <div class="vault-sep"></div>
    <div class="vault-subtitle">${t('vault.export.title')}</div>
    <p class="vault-text">${t(vault.cfg ? 'vault.export.intro.on' : 'vault.export.intro')}</p>
    <div class="vault-buttons vault-buttons-start">
      <button class="btn-secondary" data-act="export-project">${t('vault.export.project')}</button>
      <button class="btn-secondary" data-act="export-backup">${t('vault.export.backup')}</button>
    </div>`;

  if (!vault.cfg) {
    c.innerHTML = `
      <div class="modal-title">${t('vault.title.off')}</div>
      <p class="vault-text">${t('vault.intro')}</p>
      <div class="vault-warning" role="note">${t('vault.warning')}</div>
      <p class="vault-text">${t('vault.backup.hint')}</p>
      <div class="vault-buttons vault-buttons-start">
        <button class="btn-secondary" data-act="backup">${t('vault.backup.btn')}</button>
      </div>
      <form class="vault-form">
        ${vaultPassFields(true)}
        <label class="vault-check"><input type="checkbox" id="vault-understand"> <span>${t('vault.understand')}</span></label>
        <p class="vault-hint">${t('vault.old.copies')}</p>
        <div class="vault-error" role="alert"></div>
        <div class="vault-buttons">
          <button type="button" class="btn-secondary" data-act="cancel">${t('btn.cancel')}</button>
          <button type="submit" class="btn-primary" data-act="enable">${t('vault.enable.btn')}</button>
        </div>
      </form>
      ${exportSection}`;
  } else {
    c.innerHTML = `
      <div class="modal-title">${t('vault.title.on')}</div>
      <p class="vault-text">${t('vault.on.intro')}</p>
      <div class="vault-buttons vault-buttons-start">
        <button class="btn-secondary" data-act="lock">${t('vault.lock.btn')}</button>
      </div>
      ${exportSection}
      <div class="vault-sep"></div>
      <div class="vault-subtitle">${t('vault.off.title')}</div>
      <form class="vault-form">
        <p class="vault-text">${t('vault.off.intro')}</p>
        ${vaultPassFields(false)}
        <div class="vault-error" role="alert"></div>
        <div class="vault-buttons">
          <button type="submit" class="btn-danger" data-act="disable">${t('vault.off.btn')}</button>
        </div>
      </form>`;
  }
  openModal(c);

  const on = (act, fn) => { const b = c.querySelector(`[data-act="${act}"]`); if (b) b.addEventListener('click', fn); };
  on('cancel', closeModal);
  on('backup', () => exportFullBackup());
  on('export-project', () => vaultExport('project'));
  on('export-backup', () => vaultExport('backup'));
  on('lock', async () => {
    flushPendingSave();
    await vaultIdle();
    if (IS_DESKTOP) window.inktinkDesktop.flushSync();
    location.reload(); // the key only lives in memory: a reload locks
  });

  const form = c.querySelector('.vault-form');
  const err = form.querySelector('.vault-error');
  const submit = form.querySelector('[type="submit"]');
  form.addEventListener('submit', async e => {
    e.preventDefault();
    if (tabReadOnly || submit.disabled) return;
    const p1 = form.querySelector('#vault-pass-1').value;
    const label = submit.textContent;
    err.textContent = '';
    if (!vault.cfg) {
      const problem = vaultNewPassError(p1, form.querySelector('#vault-pass-2').value) ||
        (form.querySelector('#vault-understand').checked ? null : 'vault.err.understand');
      if (problem) { err.textContent = t(problem); return; }
    }
    submit.disabled = true;
    submit.textContent = t('vault.working');
    try {
      if (vault.cfg) {
        if (!(await vaultCheckPassphrase(p1))) {
          err.textContent = t('vault.err.wrong');
          submit.disabled = false;
          submit.textContent = label;
          return;
        }
        flushPendingSave();
        await vaultDisable();
        showToast('vault.disabled.toast', { kind: 'success' });
      } else {
        flushPendingSave();
        await vaultEnable(p1);
        showToast('vault.enabled.toast', { kind: 'success' });
      }
      closeModal();
      if (document.getElementById('page-home').classList.contains('active')) renderHome();
    } catch (ex) {
      console.warn('Changing encryption failed:', ex);
      err.textContent = t('vault.err.failed');
      submit.disabled = false;
      submit.textContent = label;
    }
  });
}

// Boot-time lock screen: resolves once the passphrase is right and every
// vault key is decrypted. Until then the app behind it is inert and
// appStorage refuses to write the vault keys.
function vaultBootUnlock() {
  return new Promise(resolve => {
    const overlay = document.createElement('div');
    overlay.className = 'tab-guard vault-lock';
    overlay.setAttribute('role', 'alertdialog');
    overlay.setAttribute('aria-modal', 'true');
    overlay.setAttribute('aria-labelledby', 'vault-lock-title');
    overlay.innerHTML = `
      <form class="tab-guard-panel vault-lock-panel">
        <h2 id="vault-lock-title">${t('vault.lock.title')}</h2>
        <p>${t(VAULT_SUPPORTED ? 'vault.lock.msg' : 'vault.unsupported')}</p>
        ${VAULT_SUPPORTED ? `
        <input type="password" class="vault-input" id="vault-lock-pass" autocomplete="current-password" aria-label="${t('vault.pass.label')}" placeholder="${t('vault.pass.label')}">
        <div class="vault-error" role="alert"></div>
        <button type="submit" class="tb-cta" data-act="unlock">${t('vault.unlock.btn')}</button>` : ''}
        <details class="vault-forgot">
          <summary>${t('vault.forgot')}</summary>
          <p>${t('vault.forgot.msg')}</p>
          <button type="button" class="btn-danger" data-act="reset">${t('vault.forgot.reset')}</button>
        </details>
      </form>`;
    const appParts = ['.topbar', '.icon-nav', '.sidebar', '.sb-expand', '.content']
      .map(sel => document.querySelector(sel)).filter(Boolean);
    appParts.forEach(el => { el.inert = true; });
    document.body.appendChild(overlay);

    const form = overlay.querySelector('form');
    const input = overlay.querySelector('#vault-lock-pass');
    const err = overlay.querySelector('.vault-error');
    const btn = overlay.querySelector('[data-act="unlock"]');
    if (input) requestAnimationFrame(() => input.focus());

    form.addEventListener('submit', async e => {
      e.preventDefault();
      if (!input || btn.disabled) return;
      btn.disabled = true;
      btn.textContent = t('vault.unlock.working');
      err.textContent = '';
      let ok = false;
      try {
        ok = await vaultUnlock(input.value);
        if (!ok) err.textContent = t('vault.err.wrong');
      } catch (ex) {
        console.warn('Unlock failed:', ex);
        err.textContent = t('vault.unlock.corrupt');
      }
      if (ok) {
        overlay.remove();
        appParts.forEach(el => { el.inert = false; });
        resolve();
        return;
      }
      btn.disabled = false;
      btn.textContent = t('vault.unlock.btn');
      input.select();
    });

    const reset = overlay.querySelector('[data-act="reset"]');
    reset.addEventListener('click', () => {
      if (reset.dataset.armed) { deleteAllLocalData(); return; }
      reset.dataset.armed = '1';
      reset.textContent = t('vault.forgot.confirm');
    });
  });
}

// ── State ──
// Save plumbing lives up here because saveProject() already runs while the
// rest of the script is still evaluating (e.g. the initial switchPage call).
// Until init() has loaded the stored project, the in-memory state is empty
// defaults — saving then would wipe the real data, so saveProject() no-ops.
let projectReady = false;
let saveTimer = null;
let isDirty = false;
let beats = [];
let characters = [];
let moodImages = [];
let currentProjectName = null;
let projectBlurb = '';
let writing = { chapters: [] };
let activeChapterId = null;
let activeSceneId = null;
let brainstorm = { notes: [], links: [] };
// Categorised plotting notes (ideas, open questions, research, sources, …).
// Built-in categories carry a `key` (name comes from i18n unless renamed);
// custom ones only a `name`.
let plotNotes = plotNotesDefault();
function plotNotesDefault() {
  return {
    categories: ['ideas', 'questions', 'research', 'sources'].map(key => ({ id: 'pc-' + key, key, name: '' })),
    notes: [],
  };
}
// Book cover: { id, image } — the id lets browser snapshots re-attach the
// image on restore (see snapCollectImages), like every other embedded image.
let bookCover = null;
// Per-project preferences (scene statuses, paragraph style, export layout);
// see the SETTINGS section. Saved with the project.
let projectSettings = projectSettingsDefault();
let timeline = { columns: [], rows: [] };
// Promises to the reader (mysteries, romances, quests…), each marked per
// manuscript chapter: { id, title, type, marks: { [chapterId]: 'setup'|'progress'|'payoff' } }.
// Shown in Plot Notes (list) and the Timeline's chapter view (grid).
let promises = [];
let inspiration = [];
let todos = [];
let writingGoal = 0;
let wordHistory = []; // [{ date: "YYYY-MM-DD", words: number }]
let sprints = []; // [{ date: ISO, minutes, words, target }] — last 50 writing sprints
let selectedStructure = null;
let worldbuilding = { entries: [], customCategories: [], hiddenBuiltins: [] };
let ideaMap = { nodes: [] };
// "Find the Red Thread" exercise: a handful of scenes phrased as "X wants Y, but Z".
// The Ys (wants) and Zs (obstacles) surface a throughline; takeaway captures it.
let redThread = redThreadDefault();
function redThreadScene() { return { desc: '', x: '', y: '', z: '' }; }
function redThreadDefault() { return { scenes: [redThreadScene(), redThreadScene(), redThreadScene()], takeaway: '' }; }
function redThreadFromData(d) {
  if (!d || !Array.isArray(d.scenes)) return redThreadDefault();
  return {
    scenes: d.scenes.map(s => ({ desc: s.desc || '', x: s.x || '', y: s.y || '', z: s.z || '' })),
    takeaway: d.takeaway || '',
  };
}
let storyTheme = { statement: '', question: '', claim: '', lesson: '', belief: '', motif: '', message: '' };
// Each guided workshop ("develop", "char") is a fixed sequence of fields, worked
// through in any order, each pairing free notes with a conclusion. Some fields are
// "structured": instead of one conclusion textarea they show a few labelled
// sub-textareas (e.g. lie/fear/false want/hidden need) that get combined into the
// conclusion automatically. WORKSHOP_SHAPES describes that structure per language-
// independent field index so saved data can be migrated/defaulted without
// depending on the (language-specific) content in IDEA_WORKSHOP_FIELDS.
const WORKSHOP_SHAPES = {
  develop: [
    { structured: false, list: true },
    { structured: false },
    { structured: false },
    { structured: true, partKeys: ['beginning', 'middle', 'end'] },
  ],
  char: [
    { structured: false },
    { structured: true, partKeys: ['lie', 'fear', 'falseWant', 'hiddenNeed'] },
    { structured: false },
    { structured: false },
  ],
};

function ideaWorkshopDefault(name) {
  return { step: 0, fields: WORKSHOP_SHAPES[name].map(s => ({
    notes: '', conclusion: '',
    ...(s.structured ? { parts: Object.fromEntries(s.partKeys.map(k => [k, ''])) } : {}),
    ...(s.list ? { items: [] } : {}),
  })) };
}

function ideaWorkshopFromData(saved, name) {
  const def = ideaWorkshopDefault(name);
  if (!saved || !Array.isArray(saved.fields) || saved.fields.length !== def.fields.length) return def;
  const shape = WORKSHOP_SHAPES[name];
  const fields = saved.fields.map((f, i) => {
    const base = { notes: f.notes || '', conclusion: f.conclusion || '' };
    if (shape[i].structured) base.parts = { ...def.fields[i].parts, ...(f.parts || {}) };
    if (shape[i].list) {
      // Prefer saved checklist items; otherwise migrate any legacy free-text
      // notes into unchecked items (one per non-empty line).
      base.items = Array.isArray(f.items)
        ? f.items.map(it => ({ text: String(it.text || ''), done: !!it.done }))
        : (f.notes || '').split('\n').map(s => s.trim()).filter(Boolean).map(text => ({ text, done: false }));
    }
    return base;
  });
  // `seeded` must be preserved explicitly — this rebuild drops unknown props,
  // and losing it would re-enable "Seed project structure" after every reload.
  return { step: saved.step || 0, seeded: !!saved.seeded, fields };
}

// Builds the combined "conclusion" text for a structured field so the sidebar
// summary and send-to-brainstorm/notes actions keep working unchanged.
function ideaWorkshopCombineParts(field, parts) {
  return field.parts
    .filter(p => (parts[p.key] || '').trim())
    .map(p => p.label + ': ' + parts[p.key].trim())
    .join('\n');
}

let ideaWorkshops = { develop: ideaWorkshopDefault('develop'), char: ideaWorkshopDefault('char') };

const BS2_COLORS = [
  { main: '#e07a5f', dim: 'rgba(224,122,95,0.15)'  },  // terracotta
  { main: '#5b9cf6', dim: 'rgba(91,156,246,0.15)'  },  // blue
  { main: '#4ade80', dim: 'rgba(74,222,128,0.15)'  },  // green
  { main: '#c084fc', dim: 'rgba(192,132,252,0.15)' },  // violet
  { main: '#f9c74f', dim: 'rgba(249,199,79,0.15)'  },  // yellow
  { main: '#f472b6', dim: 'rgba(244,114,182,0.15)' },  // pink
  { main: '#38bdf8', dim: 'rgba(56,189,248,0.15)'  },  // sky
  { main: '#fb923c', dim: 'rgba(251,146,60,0.15)'  },  // orange
];

let wbFilter = 'Alle';

const WB_BUILTIN_CATS = ['Orte', 'Völker & Fraktionen', 'Geschichte & Lore', 'Magie & Technologie', 'Sonstiges'];

const STRUCTURES = {
  'drei-akt': {
    name: '3-Akt-Struktur',
    phases: [
      { id: 'akt1', label: 'Akt I – Einführung',    desc: 'Wir lernen die Welt kennen, bevor alles in Bewegung gerät.' },
      { id: 'akt2', label: 'Akt II – Konfrontation', desc: 'Der Protagonist kämpft mit wachsenden Hindernissen und erreicht seinen Tiefpunkt.' },
      { id: 'akt3', label: 'Akt III – Auflösung',   desc: 'Die finale Konfrontation und ihre Konsequenzen.' },
    ],
    beats: [],
  },
  'save-the-cat': {
    name: 'Save the Cat',
    phases: [
      { id: 'act1', label: 'Act I – The Setup',    desc: 'Introduce the hero and the world before everything changes.' },
      { id: 'act2', label: 'Act II – The Journey', desc: 'The hero navigates a new world, faces mounting threats, and hits rock bottom.' },
      { id: 'act3', label: 'Act III – The Change', desc: 'The hero proves their transformation by resolving the central conflict.' },
    ],
    beats: [
      { name: 'Opening Image',          desc: 'A visual snapshot showing who the hero is before everything changes.',               phase: 'act1' },
      { name: 'Theme Stated',           desc: 'Another character hints at the life lesson the hero will need to learn.',            phase: 'act1' },
      { name: 'Setup',                  desc: "We explore the hero's current world, goals, flaws, and supporting cast.",            phase: 'act1' },
      { name: 'Catalyst',               desc: "An event shatters the status quo; there's no going back now.",                      phase: 'act1' },
      { name: 'Debate',                 desc: 'The hero hesitates, questioning whether to accept what comes next.',                 phase: 'act1' },
      { name: 'Break Into Two',         desc: 'The hero crosses over into unfamiliar territory, committing to the path.',           phase: 'act2' },
      { name: 'B Story',                desc: "A new relationship or subplot begins that will guide the hero's growth.",            phase: 'act2' },
      { name: 'Fun and Games',          desc: 'The hero navigates challenges and discoveries in this new realm.',                   phase: 'act2' },
      { name: 'Midpoint',               desc: 'A pivotal moment of false success or failure that raises the stakes dramatically.',  phase: 'act2' },
      { name: 'Bad Guys Close In',      desc: 'External threats grow while internal flaws cause problems to multiply.',             phase: 'act2' },
      { name: 'All Is Lost',            desc: "Rock bottom hits; something breaks because of the hero's own mistakes.",             phase: 'act2' },
      { name: 'Dark Night of the Soul', desc: 'The hero sits with defeat and finally sees their part in it.',                      phase: 'act2' },
      { name: 'Break Into Three',       desc: 'An insight sparks hope; the hero finds a way forward.',                             phase: 'act3' },
      { name: 'Finale',                 desc: "The hero acts on what they've learned, resolving the main conflict.",                phase: 'act3' },
      { name: 'Final Image',            desc: 'A contrasting snapshot showing how much the hero has transformed.',                  phase: 'act3' },
    ],
  },
  'freytag': {
    name: "Freytag's Pyramide",
    phases: [
      { id: 'exposition', label: 'Exposition',           desc: 'Einführung von Ort, Zeit und Figuren. Die Welt vor dem Konflikt.' },
      { id: 'rising',     label: 'Steigende Handlung',   desc: 'Konflikte entstehen und häufen sich. Die Spannung baut sich auf.' },
      { id: 'climax',     label: 'Höhepunkt',            desc: 'Der dramatische Wendepunkt. Alles steht auf dem Spiel.' },
      { id: 'falling',    label: 'Fallende Handlung',    desc: 'Die Konsequenzen des Höhepunkts. Die Spannung löst sich langsam.' },
      { id: 'denouement', label: 'Katastrophe / Lösung', desc: 'Die endgültige Auflösung aller Konflikte.' },
    ],
    beats: [
      { name: 'Exposition',           desc: 'Einführung in Ort, Zeit und Figuren. Die Welt vor dem Konflikt.',              phase: 'exposition' },
      { name: 'Erregendes Moment',    desc: 'Der erste Konflikt entzündet sich. Die Spannung beginnt zu steigen.',          phase: 'rising' },
      { name: 'Steigende Spannung',   desc: 'Hindernisse häufen sich. Der Held kämpft gegen wachsenden Widerstand.',        phase: 'rising' },
      { name: 'Klimax',               desc: 'Der dramatische Höhepunkt. Das Schicksal des Helden hängt am seidenen Faden.', phase: 'climax' },
      { name: 'Peripetie',            desc: 'Der Umschwung: Aus Sieg wird Niederlage oder umgekehrt.',                     phase: 'climax' },
      { name: 'Fallende Handlung',    desc: 'Die Konsequenzen des Klimax entfalten sich. Die Spannung löst sich langsam.',  phase: 'falling' },
      { name: 'Verzögerungsmoment',   desc: 'Ein kurzes Aufflackern von Hoffnung, bevor das Ende klar wird.',              phase: 'falling' },
      { name: 'Katastrophe / Lösung', desc: 'Die endgültige Auflösung aller Konflikte. Das Schicksal ist besiegelt.',       phase: 'denouement' },
    ],
  },
};

// ══════════════════════════════════
// ── INTERNATIONALISATION ──
// ══════════════════════════════════
let currentLang = appStorage.getItem('inktink-lang') || 'en';

const TR = {
  en: {
    'btn.new': 'New', 'btn.save': 'Save', 'btn.load': 'Load',
    'btn.export': 'Export', 'btn.import': 'Import',
    'btn.export.title': 'Download this project as a .json file',
    'btn.import.title': 'Open a project from a .json file',
    'import.error': 'Could not read that file.',
    'toast.export.error': 'Export failed — please try again.',
    'toast.image.fallback': 'Image could not be compressed — the original was kept.',
    'toast.dismiss': 'Dismiss',
    'tabs.guard.title': 'Already open',
    'tabs.guard.msg': 'InkTink is already open in another tab. To avoid losing changes, only one tab can edit at a time.',
    'tabs.guard.gone': 'The other tab seems to be gone. You can continue writing here.',
    'tabs.guard.takeover': 'Use this tab instead',
    'history.btn.title': 'Version history',
    'history.title': 'Version history',
    'history.empty': 'No snapshots yet. One is taken automatically every 10 minutes while you work.',
    'history.now': 'Snapshot now',
    'history.restore': 'Restore',
    'history.restore.confirm': 'Restore this version?',
    'history.words': '{n} words',
    'history.images.note': 'Browser snapshots don\'t include images — your current images are kept on restore.',
    'toast.snapshot.skipped': 'Snapshot skipped — browser storage is almost full.',
    'toast.snapshot.restored': 'Earlier version restored.',
    'export.manuscript.title': 'Export manuscript',
    'export.scope.all': 'Whole manuscript',
    'export.scope.chapter': 'One chapter:',
    'export.btn.title': 'Export manuscript (.docx / .md / .txt)',
    'scene.meta.pov': 'POV',
    'scene.meta.pov.pick': 'Who tells this scene?',
    'scene.meta.place.pick': 'Where does this scene take place?',
    'scene.meta.when.placeholder': 'Story date, e.g. "Day 3" or "Winter 1042"',
    'scene.meta.clear': 'Remove',
    'picker.usetext': 'Use "{q}" as text',
    'char.pov.count': 'POV in {n} scene(s)',
    'gsearch.btn.title': 'Search (Ctrl+K)',
    'gsearch.placeholder': 'Search scenes, characters, notes…',
    'gsearch.hint': 'Type to search your whole project. ↑↓ to move, Enter to open, Esc to close.',
    'gsearch.noresults': 'No results.',
    'gsearch.more': '+{n} more',
    'gsearch.group.scenes': 'Scenes', 'gsearch.group.chapters': 'Chapters',
    'gsearch.group.characters': 'Characters', 'gsearch.group.world': 'Worldbuilding',
    'gsearch.group.beats': 'Story Beats', 'gsearch.group.timeline': 'Timeline',
    'gsearch.group.notes': 'Notes',
    'gsearch.group.plot': 'Plot Notes',
    'settings.title': 'Settings',
    'settings.tab.device': 'This device', 'settings.tab.project': 'This project',
    'settings.device.hint': 'Saved on this device only (this browser or the desktop app).',
    'settings.project.hint': 'Saved with the project — travels along with Export and Import.',
    'settings.appearance': 'Appearance',
    'settings.scheme': 'Colour scheme',
    'settings.scheme.light': 'Light', 'settings.scheme.sepia': 'Sepia', 'settings.scheme.contrast': 'High contrast',
    'settings.scheme.dark': 'Dark', 'settings.scheme.night': 'Night', 'settings.scheme.system': 'Match system',
    'settings.accent': 'Accent colour', 'settings.accent.default': 'Default (changes with light/dark)',
    'settings.accent.sage': 'Sage', 'settings.accent.terracotta': 'Terracotta', 'settings.accent.blue': 'Blue',
    'settings.accent.plum': 'Plum', 'settings.accent.amber': 'Amber', 'settings.accent.rose': 'Rose', 'settings.accent.teal': 'Teal',
    'settings.editor': 'Editor',
    'settings.font': 'Font', 'settings.font.system': 'System',
    'settings.size': 'Font size', 'settings.line': 'Line spacing', 'settings.width': 'Text width', 'settings.width.full': 'Full width',
    'settings.preview': 'The lighthouse keeper had not spoken to anyone in eleven days, and she was beginning to like it. Every story starts with a single sentence.',
    'settings.focus': 'Focus mode',
    'settings.focus.hint': 'Hides everything except your text. Turn it on with ⛶ Focus in the editor toolbar or Ctrl+Shift+F; Esc leaves it.',
    'settings.focus.typewriter': 'Typewriter scrolling — keep the current line in the middle of the screen',
    'settings.focus.dim': 'Dim every paragraph except the one you are writing',
    'settings.nav': 'Navigation',
    'settings.nav.hint': 'Choose which pages appear in the bar on the left, and in which order.',
    'settings.nav.up': 'Move up', 'settings.nav.down': 'Move down', 'settings.nav.reset': 'Show all in the original order',
    'settings.start': 'When InkTink opens',
    'settings.start.home': 'Show the home page', 'settings.start.last': 'Continue in the scene I worked on last',
    'settings.security': 'Privacy', 'settings.vault.btn': 'Encryption…',
    'settings.statuses': 'Scene statuses',
    'settings.statuses.hint': 'Your own stages for scenes, in order. Clicking the status chip in the editor moves a scene to the next one.',
    'settings.status.unnamed': 'Status', 'settings.status.add': '+ Status', 'settings.status.remove': 'Remove status',
    'settings.status.color': 'Colour', 'settings.status.reset': 'Back to Draft / Revised / Done',
    'settings.status.remove.confirm': 'Scenes marked "{name}" will be set to "{first}". Remove this status?',
    'settings.paragraphs': 'Paragraphs',
    'settings.indent': 'Indent the first line of each paragraph, like in a printed book (editor and .docx)',
    'settings.targets': 'Word targets',
    'settings.targets.hint': 'Set a target for any chapter or scene in the 📌 notes panel of the editor. Progress bars then show up in the chapter list.',
    'settings.export': 'Manuscript export',
    'settings.export.font': 'Font', 'settings.export.size': 'Size', 'settings.export.line': 'Line spacing',
    'settings.export.break': 'Between scenes',
    'settings.export.break.titles': 'Scene titles', 'settings.export.break.stars': 'Asterisks  * * *',
    'settings.export.break.hash': 'Hash  #', 'settings.export.break.blank': 'Blank line',
    'settings.export.chapter': 'Chapter headings',
    'settings.export.chapter.title': 'Title only', 'settings.export.chapter.numbered': 'Chapter 1: Title', 'settings.export.chapter.number': 'Chapter 1',
    'settings.export.chapter.word': 'Word for "Chapter"',
    'settings.export.hint': 'Headings and scene breaks apply to .docx, .md and .txt; font, size and line spacing to .docx.',
    'export.chapter.word': 'Chapter',
    'focus.btn': 'Focus', 'focus.btn.title': 'Focus mode (Ctrl+Shift+F)', 'focus.exit': 'Leave focus mode (Esc)',
    'plan.target': 'words target', 'plan.target.placeholder': '—',
    'target.progress': '{n} of {target} words',
    'color.none': 'No colour', 'color.default': 'Default colour', 'color.neutral': 'Neutral grey',
    'color.pick': 'Choose a colour', 'color.chapter': 'Chapter colour',
    'lang.original': 'Original', 'lang.version': 'Version',
    'lang.add': 'Add a language',
    'lang.add.title': 'Write this story in another language too',
    'lang.manage': 'Manage story languages',
    'lang.original.title': 'The original version',
    'lang.version.title': 'A language version of this story',
    'lang.modal.title': 'Story languages',
    'lang.modal.intro': 'Write the same story in several languages. Chapters, scenes, notes and metadata are shared; every language has its own titles and text. The first language is the original — while you write another version, the original can be shown alongside.',
    'lang.name.main.placeholder': 'Language of the original, e.g. German',
    'lang.name.placeholder': 'Language name',
    'lang.new.placeholder': 'New language, e.g. English',
    'lang.add.btn': '+ Add',
    'lang.remove': 'Remove this language',
    'lang.remove.confirm': 'Remove "{name}"? Everything written in this language will be deleted.',
    'lang.original.toggle': 'Original',
    'lang.original.toggle.title': 'Show the original text alongside',
    'lang.original.ref': 'Original',
    'lang.original.empty': 'This scene has no text in the original yet.',
    'lang.manuscript.placeholder': 'Write the {lang} version…',
    'export.lang': 'Language:',
    'export.cover': 'Include the book cover (.docx)',
    'plan.toggle': 'Chapter & scene notes',
    'plan.chapter': 'Chapter notes',
    'plan.chapter.placeholder': 'What should this chapter show? Arcs, themes, things to set up or pay off…',
    'plan.scene': 'Scene notes',
    'plan.scene.placeholder': 'Goal of this scene: what changes? What should the reader learn or feel?',
    'cover.add': '+ Book cover',
    'cover.add.title': 'Add a cover image for this book',
    'cover.replace': 'Replace', 'cover.remove': 'Remove', 'cover.alt': 'Book cover',
    'cover.remove.confirm': 'Remove the book cover?',
    'plot.note.delete.confirm': 'Delete this note?',
    'nav.plot': 'Plot Notes',
    'plot.intro': 'Everything around the story, sorted by kind. Drag notes between categories with ⋮⋮.',
    'plot.cat.ideas': 'Ideas for the story',
    'plot.cat.ideas.hint': 'Scenes, twists, images, lines of dialogue that should end up in the story.',
    'plot.cat.questions': 'Open questions & decisions',
    'plot.cat.questions.hint': 'Things you still need to decide. Tick them off once settled.',
    'plot.cat.research': 'Research notes',
    'plot.cat.research.hint': 'Facts, details and findings you looked up.',
    'plot.cat.sources': 'References & sources',
    'plot.cat.sources.hint': 'Books, articles, links — where you found things.',
    'plot.cat.new': 'New category',
    'plot.cat.add': '+ Category',
    'plot.cat.name': 'Category name',
    'plot.cat.delete': 'Delete category',
    'plot.cat.delete.confirm': 'Delete "{name}" and its {n} note(s)?',
    'plot.note.add': '+ Note',
    'plot.note.placeholder': 'Write a note…',
    'plot.note.done': 'Done / settled',
    'plot.note.delete': 'Delete note',
    'plot.note.link': 'Link a scene, character or place',
    'plot.note.drag': 'Drag to move',
    'plot.hide.done': 'Hide settled',
    'plot.empty': 'No categories yet — add one to start collecting.',
    'sprint.btn': 'Sprint',
    'sprint.btn.title': 'Writing sprint: a countdown with an optional word target',
    'sprint.start.title': 'Start a writing sprint',
    'sprint.start': 'Start',
    'sprint.custom': 'Custom min',
    'sprint.target': 'Word target:',
    'sprint.target.optional': 'optional',
    'sprint.target.short': 'target {n}',
    'sprint.chip.title': 'Sprint running — click to end it',
    'sprint.done.title': 'Sprint finished!',
    'sprint.done.words': '{n} words in {m} minutes.',
    'sprint.done.target.hit': 'Target of {n} words reached!',
    'sprint.done.target.miss': 'Target was {n} words — every word still counts.',
    'stats.streak.current': 'Day streak',
    'stats.streak.best': 'Best streak',
    'stats.streak.today': 'Words today',
    'stats.streak.hint': 'Consecutive days with new words. Deleting more than you add breaks the streak.',
    'stats.sprints.recent': 'Recent sprints',
    'a11y.projtitle': 'Project title — also used as the export filename',
    'notes.confirm.delete': 'Delete this note?',
    'nav.writing': 'Manuscript', 'nav.notes': 'Notes', 'nav.moodboard': 'Moodboard',
    'nav.theme': 'Theme', 'nav.brainstorming': 'Idea Tree', 'nav.ideas': 'Spark', 'nav.beats': 'Story Beats',
    'nav.timeline': 'Timeline', 'nav.characters': 'Characters', 'nav.worldbuilding': 'Worldbuilding', 'nav.stats': 'Stats',
    'nav.ideapool': 'Idea Pool',
    'ideapool.tagline': 'A home for every idea, so none of them has to live rent-free in your head. Capture them, see which ones fit together, and pick one to focus on next.',
    'ideapool.capture.placeholder': 'New project idea — press Enter',
    'ideapool.add': '+ Add',
    'ideapool.focus.label': 'Your focus right now',
    'ideapool.focus.none': 'No focus chosen yet. When a new idea pulls at you, drop it above — then pick one idea as your focus and let the rest rest.',
    'ideapool.focus.set': 'Make this my focus',
    'ideapool.focus.clear': 'Release focus',
    'ideapool.focus.parked': 'Parked while you focus — still here when you want it.',
    'ideapool.sort.label': 'Sort:',
    'ideapool.sort.custom': 'My order',
    'ideapool.sort.created': 'Newest',
    'ideapool.sort.spark': 'Most exciting',
    'ideapool.sort.ready': 'Most ready',
    'ideapool.sort.sweet': 'Ready & exciting',
    'ideapool.pick': '🎲 Decide for me',
    'ideapool.suggest': 'How about this one? Make it your focus, or roll again.',
    'ideapool.combine': '⊕ Combine',
    'ideapool.combine.hint': 'Pick two or more ideas, then merge them into a new one.',
    'ideapool.combine.do': 'Merge selected',
    'ideapool.combine.cancel': 'Cancel',
    'ideapool.combined.from': 'Combined from:',
    'ideapool.collide': '⚡ Collide two',
    'ideapool.collide.title': 'Pick two random ideas and imagine them in one book',
    'ideapool.collide.q': 'What if {a} collided with {b}?',
    'ideapool.collide.keep': 'Keep as new idea',
    'ideapool.collide.again': '🎲 Roll again',
    'ideapool.collide.close': 'Dismiss',
    'ideapool.spark': 'Excitement',
    'ideapool.ready': 'Ready to start',
    'ideapool.title.placeholder': 'Idea title',
    'ideapool.note.placeholder': 'Notes, fragments, why it pulls at you…',
    'ideapool.image.add': '+ Add image',
    'ideapool.image.remove': 'Remove image',
    'ideapool.image.recrop': 'Adjust crop',
    'ideapool.image.crop.title': 'Choose how the image is cropped',
    'ideapool.image.crop.use': 'Use this crop',
    'ideapool.link.placeholder': 'Link (e.g. inspiration, reference)',
    'ideapool.link.open': '↗ Open link',
    'ideapool.delete': 'Delete idea',
    'ideapool.empty': 'No ideas yet — capture your first one above.',
    'ideapool.toproject': '→ Start as project',
    'ideapool.toproject.title': 'Start as a new project',
    'ideapool.toproject.confirm': 'Start this idea as a new project? Its note becomes the project description. Unsaved changes to the current project will be lost.',
    'ideapool.toproject.go': 'Create project',
    'ideapool.toproject.keep': 'Keep idea in pool too',
    'sidebar.inspiration': 'Inspiration', 'sidebar.todo': 'To-do',
    'sidebar.todo.placeholder': 'New task + Enter', 'sidebar.insp.empty': 'Add images as inspiration (+)',
    'project.untitled': 'Untitled Project', 'project.blurb.placeholder': "What's it about? A short description of your project...",
    'save.warning': '⚠️ Saving failed — your browser storage is full. Your latest changes are NOT saved. Remove some images, or download a backup now.',
    'save.warning.backup': 'Download backup',
    'writing.untitled.chapter': 'Untitled Chapter',
    'writing.untitled.scene': 'Untitled Scene',
    'export.docx.unavailable': 'The Word export module has not loaded yet. Go online once and reload the page, then try again.',
    'writing.sections': 'Chapters & Scenes', 'writing.add.chapter': '+ Chapter',
    'writing.empty.chapters': 'No chapters yet.\nCreate one above.',
    'writing.empty.scene': 'Select a scene on the left\nor create a new one to start writing.',
    'writing.empty.scene.short': 'Select a scene on the left.',
    'writing.add.scene': '+ Scene',
    'writing.chapter.placeholder': 'Chapter name', 'writing.scene.placeholder': 'Scene name',
    'writing.scene.title.placeholder': 'Scene title', 'writing.search.placeholder': 'Search all scenes...',
    'writing.words': 'words', 'writing.search.noresult': 'No results',
    'writing.drag.chapter': 'Drag to reorder chapter', 'writing.drag.scene': 'Drag to reorder scene',
    'writing.collapse': 'Expand/Collapse',
    'writing.delete.chapter': 'Delete chapter', 'writing.delete.scene': 'Delete scene',
    'writing.confirm.delete.chapter': 'Delete chapter "{title}" and all its scenes?',
    'writing.untitled': 'Untitled',
    'home.storage': 'InkTink is currently using {size} of storage in this browser.',
    'home.desktop': 'Projects outgrowing the browser? There is also a {link}desktop version{/link} with no storage limit.',
    'privacy.delete.button': 'Delete all data from this browser…',
    'privacy.delete.title': 'Delete all data from this browser?',
    'privacy.delete.msg': 'This removes every project, the idea pool, and all settings InkTink has stored in this browser — on this device only. Exported .json files are not affected. Download a full backup first if you want to keep anything.',
    'privacy.delete.backup': '⬇ Download full backup',
    'privacy.delete.confirm': 'Delete everything',
    'vault.home.off': 'Encrypt projects on this device…',
    'vault.home.on': '🔒 Encryption is on',
    'vault.title.off': 'Encrypt your projects on this device',
    'vault.intro': 'Your projects, snapshots and idea pool are then stored encrypted (AES-256). Anything else that reads the stored data — another program, a sync service, an AI tool — only sees scrambled text. You enter the passphrase each time you open InkTink. Project names and dates stay readable. This setting applies to this device only.',
    'vault.warning': 'A forgotten passphrase cannot be recovered or reset. If you lose it, your projects on this device are gone for good — nobody can unlock them, not even InkTink itself.',
    'vault.backup.hint': 'Download an unencrypted full backup first and keep it somewhere safe.',
    'vault.backup.btn': '⬇ Download full backup (unencrypted)',
    'vault.pass.label': 'Passphrase',
    'vault.pass2.label': 'Repeat passphrase',
    'vault.pass.hint': 'At least 8 characters. A few random words are easy to remember and hard to guess.',
    'vault.understand': 'I understand: if I forget this passphrase, my data cannot be recovered.',
    'vault.old.copies': 'Copies made earlier stay unencrypted: exported files, backups, and in the desktop app the trash folder.',
    'vault.enable.btn': 'Turn on encryption',
    'vault.working': 'Working…',
    'vault.err.short': 'The passphrase needs at least 8 characters.',
    'vault.err.mismatch': 'The passphrases do not match.',
    'vault.err.understand': 'Please tick the box to confirm you understand the warning.',
    'vault.err.wrong': 'Wrong passphrase.',
    'vault.err.failed': 'Something went wrong. Reload InkTink and try again.',
    'vault.err.export': 'The encrypted export failed.',
    'vault.enabled.toast': 'Encryption is on.',
    'vault.disabled.toast': 'Encryption is off — your data is stored unencrypted again.',
    'vault.title.on': 'Encryption is on',
    'vault.on.intro': 'Your projects, snapshots and idea pool are stored encrypted on this device. They stay unlocked until you close or reload InkTink.',
    'vault.lock.btn': 'Lock now',
    'vault.export.title': 'Encrypted export',
    'vault.export.intro': 'The normal Export and backup files are unencrypted. These buttons save an encrypted file instead. You choose a passphrase for it and need it to import the file again; only InkTink versions with encryption can open it.',
    'vault.export.intro.on': 'The normal Export and backup files are unencrypted. These buttons save an encrypted file instead, locked with your current passphrase. Only InkTink versions with encryption can open it.',
    'vault.export.project': '⬇ This project, encrypted',
    'vault.export.backup': '⬇ Full backup, encrypted',
    'vault.off.title': 'Turn off encryption',
    'vault.off.intro': 'Decrypts everything on this device and stores it unencrypted again. Enter your passphrase to confirm.',
    'vault.off.btn': 'Turn off encryption',
    'vault.lock.title': 'InkTink is locked',
    'vault.lock.msg': 'Your projects on this device are encrypted. Enter your passphrase to open them.',
    'vault.unlock.btn': 'Unlock',
    'vault.unlock.working': 'Unlocking…',
    'vault.unlock.corrupt': 'The passphrase is right, but some stored data could not be decrypted. Nothing was changed.',
    'vault.unsupported': 'This browser cannot use encryption here (it needs a secure https:// page).',
    'vault.forgot': 'Forgot your passphrase?',
    'vault.forgot.msg': 'It cannot be recovered or reset. The only way forward is to delete the encrypted data on this device and start over — then restore an unencrypted backup if you have one.',
    'vault.forgot.reset': 'Delete encrypted data and start over',
    'vault.forgot.confirm': 'Really delete everything?',
    'vault.ask.title.export': 'Passphrase for the encrypted file',
    'vault.ask.msg.export': 'Choose a passphrase for this file. You will need it to import the file again — it cannot be recovered.',
    'vault.ask.title.import': 'This file is encrypted',
    'vault.ask.msg.import': 'Enter the passphrase it was encrypted with.',
    'vault.ask.ok': 'OK',
    'backup.imported': 'Backup restored — {n} project(s) are back.',
    'split.toggle.title': 'Split view: two pages side by side',
    'split.select.title': 'Page shown on the right',
    'sidebar.collapse': 'Collapse sidebar', 'sidebar.expand': 'Expand sidebar',
    'writing.chnav.collapse': 'Hide chapter list', 'writing.chnav.expand': 'Show chapter list',
    'writing.status.draft': 'Draft', 'writing.status.revised': 'Revised', 'writing.status.done': 'Done',
    'writing.status.cycle': 'Click to change status',
    'writing.summary.placeholder': 'One line on what happens here — shows as a tooltip in the chapter list…',
    'editor.theme.toggle': 'Toggle light/dark', 'editor.search': 'Search', 'editor.close': 'Close',
    'editor.fmt.bold': 'Bold (Ctrl+B)', 'editor.fmt.italic': 'Italic (Ctrl+I)', 'editor.fmt.underline': 'Underline (Ctrl+U)',
    'editor.fmt.block': 'Paragraph format',
    'editor.fmt.normal': 'Normal text', 'editor.fmt.h1': 'Heading 1', 'editor.fmt.h2': 'Heading 2', 'editor.fmt.h3': 'Heading 3',
    'editor.insert.note': 'Note', 'editor.manuscript.placeholder': 'Write here...',
    'beats.no.template': 'No Template', 'beats.add': '+ New Beat',
    'beats.empty': 'No story beats yet.\nClick "+ New Beat" above to start.',
    'beats.slot.empty': 'No beats yet — click "+ Beat".', 'beats.add.slot': '+ Beat',
    'beats.placeholder': 'Describe this beat...',
    'beats.theme.placeholder': 'How does this beat reflect the story\'s theme?',
    'beats.write.scene': 'Write this scene',
    'beats.drafted': 'Drafted · {n} words',
    'beats.drafted.jump': 'Jump to this scene in the manuscript',
    'beats.link.scene': 'Link scene', 'beats.unlink': 'Unlink scene',
    'beats.coverage': '{n} of {m} beats drafted',
    'beats.write.newchapter': 'Chapter 1',
    'beat.drag.title': 'Drag to reorder', 'beat.delete.title': 'Delete',
    'struct.drei-akt.name': '3-Act Structure',
    'struct.drei-akt.phase.akt1.label': 'Act I – Introduction',
    'struct.drei-akt.phase.akt1.desc': 'We get to know the world before everything is set in motion.',
    'struct.drei-akt.phase.akt2.label': 'Act II – Confrontation',
    'struct.drei-akt.phase.akt2.desc': 'The protagonist struggles with mounting obstacles and hits rock bottom.',
    'struct.drei-akt.phase.akt3.label': 'Act III – Resolution',
    'struct.drei-akt.phase.akt3.desc': 'The final confrontation and its consequences.',
    'struct.save-the-cat.name': 'Save the Cat',
    'struct.save-the-cat.phase.act1.label': 'Act I – The Setup', 'struct.save-the-cat.phase.act1.desc': 'Introduce the hero and the world before everything changes.',
    'struct.save-the-cat.phase.act2.label': 'Act II – The Journey', 'struct.save-the-cat.phase.act2.desc': 'The hero navigates a new world, faces mounting threats, and hits rock bottom.',
    'struct.save-the-cat.phase.act3.label': 'Act III – The Change', 'struct.save-the-cat.phase.act3.desc': 'The hero proves their transformation by resolving the central conflict.',
    'struct.save-the-cat.beat.Opening Image.name': 'Opening Image', 'struct.save-the-cat.beat.Opening Image.desc': 'A visual snapshot showing who the hero is before everything changes.',
    'struct.save-the-cat.beat.Theme Stated.name': 'Theme Stated', 'struct.save-the-cat.beat.Theme Stated.desc': 'Another character hints at the life lesson the hero will need to learn.',
    'struct.save-the-cat.beat.Setup.name': 'Setup', 'struct.save-the-cat.beat.Setup.desc': "We explore the hero's current world, goals, flaws, and supporting cast.",
    'struct.save-the-cat.beat.Catalyst.name': 'Catalyst', 'struct.save-the-cat.beat.Catalyst.desc': "An event shatters the status quo; there's no going back now.",
    'struct.save-the-cat.beat.Debate.name': 'Debate', 'struct.save-the-cat.beat.Debate.desc': 'The hero hesitates, questioning whether to accept what comes next.',
    'struct.save-the-cat.beat.Break Into Two.name': 'Break Into Two', 'struct.save-the-cat.beat.Break Into Two.desc': 'The hero crosses over into unfamiliar territory, committing to the path.',
    'struct.save-the-cat.beat.B Story.name': 'B Story', 'struct.save-the-cat.beat.B Story.desc': "A new relationship or subplot begins that will guide the hero's growth.",
    'struct.save-the-cat.beat.Fun and Games.name': 'Fun and Games', 'struct.save-the-cat.beat.Fun and Games.desc': 'The hero navigates challenges and discoveries in this new realm.',
    'struct.save-the-cat.beat.Midpoint.name': 'Midpoint', 'struct.save-the-cat.beat.Midpoint.desc': 'A pivotal moment of false success or failure that raises the stakes dramatically.',
    'struct.save-the-cat.beat.Bad Guys Close In.name': 'Bad Guys Close In', 'struct.save-the-cat.beat.Bad Guys Close In.desc': 'External threats grow while internal flaws cause problems to multiply.',
    'struct.save-the-cat.beat.All Is Lost.name': 'All Is Lost', 'struct.save-the-cat.beat.All Is Lost.desc': "Rock bottom hits; something breaks because of the hero's own mistakes.",
    'struct.save-the-cat.beat.Dark Night of the Soul.name': 'Dark Night of the Soul', 'struct.save-the-cat.beat.Dark Night of the Soul.desc': 'The hero sits with defeat and finally sees their part in it.',
    'struct.save-the-cat.beat.Break Into Three.name': 'Break Into Three', 'struct.save-the-cat.beat.Break Into Three.desc': 'An insight sparks hope; the hero finds a way forward.',
    'struct.save-the-cat.beat.Finale.name': 'Finale', 'struct.save-the-cat.beat.Finale.desc': "The hero acts on what they've learned, resolving the main conflict.",
    'struct.save-the-cat.beat.Final Image.name': 'Final Image', 'struct.save-the-cat.beat.Final Image.desc': 'A contrasting snapshot showing how much the hero has transformed.',
    'struct.freytag.name': "Freytag's Pyramid",
    'struct.freytag.phase.exposition.label': 'Exposition', 'struct.freytag.phase.exposition.desc': 'Introduction of place, time, and characters. The world before the conflict.',
    'struct.freytag.phase.rising.label': 'Rising Action', 'struct.freytag.phase.rising.desc': 'Conflicts emerge and multiply. Tension builds.',
    'struct.freytag.phase.climax.label': 'Climax', 'struct.freytag.phase.climax.desc': 'The dramatic turning point. Everything is at stake.',
    'struct.freytag.phase.falling.label': 'Falling Action', 'struct.freytag.phase.falling.desc': 'The consequences of the climax unfold. Tension slowly releases.',
    'struct.freytag.phase.denouement.label': 'Catastrophe / Resolution', 'struct.freytag.phase.denouement.desc': 'The final resolution of all conflicts.',
    'struct.freytag.beat.Exposition.name': 'Exposition', 'struct.freytag.beat.Exposition.desc': 'Introduction of place, time, and characters. The world before the conflict.',
    'struct.freytag.beat.Erregendes Moment.name': 'Inciting Incident', 'struct.freytag.beat.Erregendes Moment.desc': 'The first conflict ignites. Tension begins to rise.',
    'struct.freytag.beat.Steigende Spannung.name': 'Rising Tension', 'struct.freytag.beat.Steigende Spannung.desc': 'Obstacles accumulate. The hero fights against growing resistance.',
    'struct.freytag.beat.Klimax.name': 'Climax', 'struct.freytag.beat.Klimax.desc': "The dramatic peak. The hero's fate hangs by a thread.",
    'struct.freytag.beat.Peripetie.name': 'Peripeteia', 'struct.freytag.beat.Peripetie.desc': 'The reversal: victory turns to defeat or vice versa.',
    'struct.freytag.beat.Fallende Handlung.name': 'Falling Action', 'struct.freytag.beat.Fallende Handlung.desc': 'The consequences of the climax unfold. Tension slowly releases.',
    'struct.freytag.beat.Verzögerungsmoment.name': 'Moment of Last Suspense', 'struct.freytag.beat.Verzögerungsmoment.desc': 'A brief flicker of hope before the end becomes clear.',
    'struct.freytag.beat.Katastrophe / Lösung.name': 'Catastrophe / Resolution', 'struct.freytag.beat.Katastrophe / Lösung.desc': 'The final resolution of all conflicts. Fate is sealed.',
    'characters.add': '+ New Character', 'characters.empty': 'No characters yet.\nClick "+ New Character" to create one.',
    'char.name.placeholder': 'Name...', 'char.desc.placeholder': 'Description, background, traits...',
    'char.add.image': 'Add image', 'char.delete': 'Delete character',
    'char.img.drag': 'Drag to reposition',
    'char.section.title.placeholder': 'Heading...', 'char.section.text.placeholder': 'Text...',
    'char.list.item.placeholder': 'Bullet point...',
    'char.add.section': '+ Section', 'char.add.list': '+ Bullet list',
    'char.section.delete': 'Delete section', 'char.list.add.item': '+ Point',
    'char.section.reorder': 'Drag to reorder',
    'char.quote.placeholder': 'A quote that captures this character…',
    'char.add.links': '+ Links', 'char.add.chart': '+ Chart',
    'char.links.add.item': '+ Link',
    'char.chart.add.trait': '+ Trait', 'char.chart.trait.placeholder': 'Trait…',
    'char.chart.remove.trait': 'Remove trait',
    'char.chart.hint': 'Name at least 3 traits to see the chart.',
    'char.chart.defaults': ['Proactivity', 'Likability', 'Competence'],
    'char.chart.defaults.hints': ['Do they act, or react?', 'Do readers sympathize with them?', 'Are they good at something?'],
    'char.add.prompt': '+ Template',
    'char.add.prompt.title': 'Add ready-made sections with guiding questions',
    'char.prompt.added': 'Already added',
    'char.prompt.group.flaws': 'Flaws & limitations',
    'char.prompt.group.flaws.hint': 'A flaw they could fix (it drives the arc) vs. a limitation they live with.',
    'char.prompt.group.arc': 'Want, need & arc',
    'char.prompt.group.arc.hint': 'What they want, what they actually need, and how they change.',
    'char.prompt.group.secrets': 'Secrets & reveals',
    'char.prompt.group.secrets.hint': 'What they hide, and when the reader learns it.',
    'char.prompt.group.mantra': 'Mantra',
    'char.prompt.group.mantra.hint': 'Words the character lives by.',
    'char.prompt.flaw.title': 'Flaws', 'char.prompt.flaw.hint': 'Something they could fix, and that drives their arc (pride, cowardice…)',
    'char.prompt.limit.title': 'Limitations', 'char.prompt.limit.hint': 'Something they live with (an illness, a missing skill…)',
    'char.prompt.want.title': 'Want', 'char.prompt.want.hint': 'What do they think they want?',
    'char.prompt.need.title': 'Need', 'char.prompt.need.hint': 'What do they actually need, often without knowing it?',
    'char.prompt.arc.title': 'Arc', 'char.prompt.arc.hint': 'Where do they start, where do they end, and what changes them?',
    'char.prompt.secret.title': 'Secrets & reveals', 'char.prompt.secret.hint': 'What they hide → when the reader learns it',
    'char.prompt.mantra.title': 'Mantra', 'char.prompt.mantra.hint': 'A line they live by',
    'wb.all': 'All', 'wb.add.entry': '+ Entry', 'wb.add.category': '+ Category',
    'wb.empty': 'No entries yet.\nClick "+ Entry" to start.',
    'wb.cat.placeholder': 'New category…', 'wb.entry.title.placeholder': 'Title…', 'wb.entry.text.placeholder': 'Description, notes, details…',
    'wb.del.cat.title': 'Delete category', 'wb.del.cat.msg': '"{cat}" contains {n} entries. They will be moved to {fallback}.',
    'wb.fallback.cat': 'Miscellaneous', 'wb.img.replace': 'Replace image',
    'wb.builtin.Orte': 'Places', 'wb.builtin.Völker & Fraktionen': 'Peoples & Factions',
    'wb.builtin.Geschichte & Lore': 'History & Lore', 'wb.builtin.Magie & Technologie': 'Magic & Technology',
    'wb.builtin.Sonstiges': 'Miscellaneous',
    'moodboard.add': '+ Add Image', 'moodboard.empty': 'No images on the moodboard yet.\nClick "+ Add Image" to start.',
    'mood.comment.placeholder': 'Comment...',
    'brainstorming.add': '+ New Idea', 'brainstorming.empty': 'No ideas yet — click "+ New Idea" to start.',
    'bs2.root.placeholder': 'Enter idea…', 'bs2.child.placeholder': 'Enter thought…',
    'bs2.add.child': '+ Idea', 'bs2.add.why': '+ Why?', 'bs2.add.whatif': '+ What if…', 'bs2.whatif.placeholder': 'custom scenario',
    'bs2.whatif.prefix': 'What if…',
    'bs2.whatif.presets': [
      'this fails horribly',
      'the opposite were true',
      'someone else was in charge',
      'there were no consequences',
      'this worked perfectly',
      'everything changed overnight',
      'time ran out',
      'there were unlimited resources',
    ],
    'bs2.type.why': 'WHY?', 'bs2.type.whatif.prefix': 'WHAT IF …', 'bs2.type.whatif.because': 'BECAUSE',
    'bs2.add.andthen': '+ But/So…', 'bs2.andthen.but': 'But', 'bs2.andthen.so': 'So',
    'bs2.andthen.hint': 'Focus on causality — what does this scene cause, or what does it undo?',
    'bs2.delete.title': 'Delete this branch?',
    'bs2.delete.msg': 'This idea has branches — deleting it also removes every idea that grew from it.',
    'bs2.delete.confirm': 'Delete',
    'notes.add': '+ Note', 'notes.note.placeholder': 'Idea...',
    'notes.zoom.in': 'Zoom in (Ctrl + scroll)', 'notes.zoom.out': 'Zoom out (Ctrl + scroll)', 'notes.zoom.reset': 'Reset zoom to 100%',
    'notes.empty': 'Empty canvas.\nClick "+ Note" and drag cards freely.\nUse the connect symbol to link notes into a mind map.',
    'notes.btn.link': 'Link to another note', 'notes.btn.delete': 'Delete note',
    'notes.btn.image': 'Add image', 'notes.image.remove': 'Remove image',
    'notes.link.label.placeholder': 'Label…', 'notes.link.delete': 'Delete connection',
    'notes.btn.resize': 'Drag to resize', 'notes.btn.hyperlink': 'Add hyperlink',
    'notes.hyperlink.url': 'https://…', 'notes.hyperlink.label': 'Link text (optional)',
    'notes.hyperlink.done': 'Save link', 'notes.hyperlink.edit': 'Edit link', 'notes.hyperlink.remove': 'Remove link',
    'notes.btn.ref': 'Link to a scene, character, or world entry', 'notes.ref.remove': 'Remove link',
    'picker.scene.title': 'Link a scene', 'picker.scene.empty': 'No scenes yet — create one on the Writing page first.',
    'picker.ref.title': 'Link to…', 'picker.none': 'Nothing here yet.',
    'picker.group.scenes': 'Scenes', 'picker.group.characters': 'Characters', 'picker.group.world': 'Worldbuilding',
    'picker.search': 'Search…', 'picker.noresults': 'No matches.',
    'timeline.add.col': '+ Column', 'timeline.add.row': '+ Thread',
    'timeline.col.placeholder': 'Chapter', 'timeline.row.placeholder': 'Thread',
    'timeline.card.placeholder': 'What happens here?',
    'timeline.delete.col': 'Delete column', 'timeline.delete.row': 'Delete row', 'timeline.delete.card': 'Delete card',
    'timeline.change.color': 'Change color', 'timeline.new.row': 'New thread',
    'timeline.link.scene': 'Link scene',
    'timeline.hint': 'Add chapter columns with + top right\nand story threads (rows) with + bottom left.\nThen click a cell to place a card.',
    'timeline.view.strands': 'Threads', 'timeline.view.chapters': 'Chapters & promises',
    'timeline.ch.empty': 'This view shows the chapters of your Manuscript. Add a chapter there first.',
    'timeline.ch.legend': '◆ Setup · ● Progress · ★ Payoff. Click a cell to cycle through them. Shaded cells: the promise has been quiet for {n} or more chapters.',
    'timeline.ch.open': 'Open chapter',
    'timeline.ch.pov.set': 'Click to set the POV for this chapter',
    'timeline.ch.pov.fromScenes': 'Taken from the scenes\' POV. Click to set one for the whole chapter.',
    'timeline.ch.pov.pick': 'Who tells this chapter?',
    'timeline.ch.cell.empty': 'Click to mark this chapter',
    'promise.tab.board': 'Notes', 'promise.tab.list': 'Promises',
    'promise.intro': 'Every mystery, romance or quest you open is a promise to the reader. Note where each one is set up, where it moves forward and where it pays off, so no thread is left dangling.',
    'promise.add': '+ Promise',
    'promise.to.timeline': 'Show in timeline',
    'promise.no.chapters': 'Promises are placed in the chapters of your Manuscript. Add a chapter there to start.',
    'promise.empty': 'No promises yet. What does your opening make the reader want to find out?',
    'promise.title.placeholder': 'What will the reader want to see resolved?',
    'promise.untitled': 'Untitled promise',
    'promise.type.label': 'Type',
    'promise.type.mystery': 'Mystery', 'promise.type.romance': 'Romance', 'promise.type.quest': 'Quest',
    'promise.type.conflict': 'Conflict', 'promise.type.change': 'Character change', 'promise.type.other': 'Other',
    'promise.kind.setup': 'Setup', 'promise.kind.progress': 'Progress', 'promise.kind.payoff': 'Payoff',
    'promise.add.chapter': '+ Chapter',
    'promise.remove.chapter': 'Remove',
    'promise.chapter.label': 'Ch. {n}',
    'promise.delete': 'Delete promise',
    'promise.delete.confirm': 'Delete this promise?',
    'promise.status.unplaced': 'Not placed in a chapter yet',
    'promise.status.open': 'Open',
    'promise.status.paid': 'Paid off',
    'promise.quiet': 'Quiet for {n} chapters ({from}–{to})',
    'theme.h1': 'Theme', 'theme.statement.title': 'Theme Statement',
    'theme.statement.placeholder': 'This story is about…',
    'theme.statement.hint': 'Formulate the core theme of your story in one sentence. Everything else builds on this.',
    'theme.deeper.title': 'Deep Dive',
    'theme.model.toggle': 'How these connect',
    'theme.model.belief.title': 'False Belief', 'theme.model.belief.sub': 'The flawed way characters see the world — the root of the conflict', 'theme.model.belief.tag': 'Starting condition',
    'theme.model.question.title': 'Central Question', 'theme.model.question.sub': 'What the story tests',
    'theme.model.statement.title': 'Statement', 'theme.model.statement.sub': 'A belief is proven right or wrong by events', 'theme.model.statement.tag': 'Narrative engine',
    'theme.model.lesson.title': 'Lesson', 'theme.model.lesson.sub': 'What the story reveals is actually true', 'theme.model.lesson.tag': "Story's truth",
    'theme.model.message.title': 'Message', 'theme.model.message.sub': 'What we want readers to take away', 'theme.model.message.tag': "Author's intention",
    'theme.q.question.label': 'The Central Question', 'theme.q.question.hint': 'What moral or philosophical question does your story pose?', 'theme.q.question.placeholder': 'e.g. Can good ends justify evil means?',
    'theme.q.claim.label': 'The Statement', 'theme.q.claim.hint': 'Which belief do your events put to the test — proving it right or wrong?', 'theme.q.claim.placeholder': 'e.g. The hero believes power brings respect — and the story disproves it.',
    'theme.q.lesson.label': 'The Lesson — What the Protagonist Learns', 'theme.q.lesson.hint': 'What inner truth does your protagonist come to understand by the end?', 'theme.q.lesson.placeholder': 'e.g. True strength lies not in winning, but in letting go.',
    'theme.q.belief.label': 'The False Belief', 'theme.q.belief.hint': 'What false belief must your protagonist overcome?', 'theme.q.belief.placeholder': 'e.g. Controlling others gives me safety.',
    'theme.q.motif.label': 'Motifs & Symbols', 'theme.q.motif.hint': 'What images, objects, or situations recur throughout your story?', 'theme.q.motif.placeholder': 'e.g. Mirrors, doors, water — symbols of self-reflection.',
    'theme.q.message.label': 'The Message', 'theme.q.message.hint': 'What does the reader take away from this story?', 'theme.q.message.placeholder': "e.g. It's never too late to change.",
    'stats.goal.label': 'Word goal', 'stats.words': 'words',
    'stats.goal.reached': 'Goal reached!', 'stats.goal.none': 'No goal set',
    'stats.goal.remaining': '{n} words left',
    'stats.chapters': 'Chapters', 'stats.scenes': 'Scenes', 'stats.characters': 'Characters',
    'stats.words.per.chapter': 'Words per chapter', 'stats.history.title': 'Writing history',
    'stats.history.empty': 'Not enough data yet — write for a few days to see your progress here.',
    'stats.no.chapters': 'No chapters yet.',
    'popover.placeholder': 'Note...', 'popover.delete': 'Delete', 'popover.done': 'Done',
    'save.modal.title': 'Save project', 'save.modal.label': 'Project name',
    'save.placeholder': 'e.g. My Novel', 'save.btn': 'Save', 'save.saving': 'Saving…', 'save.error': 'Error: Server not reachable. Is the server running?',
    'home.tagline': 'A creative writing workspace', 'home.recent': 'Recent projects',
    'home.recent.hint': 'Stored in this browser only — not your exported files. Use Export to save a copy you can keep, move, or back up.',
    'home.note.label': 'Hi!', 'home.note.text': "This is a hobby project I build in my free time, purely for fun. So it's not professional software, and there may always be the occasional bug or quirk hiding somewhere. InkTink includes features that I feel support my own creative process. That said, I'd be genuinely happy if others find InkTink useful too and want to use it! Your data stays completely with you (i.e. in your browser) — I obviously never see anything from your projects!", 'home.note.sign': '— Sarah',
    'load.modal.title': 'Load project', 'load.modal.empty': 'No saved projects found.',
    'new.modal.title': 'New project', 'new.modal.confirm': 'Unsaved changes will be lost. Continue?',
    'ideas.tagline': 'Find the minimum structure you need to start writing — without sinking too much time into planning.',
    'ideas.have.title': 'What do you already have?',
    'ideas.step.have': 'You have', 'ideas.step.q': 'Question',
    'ideas.answer.placeholder': 'Write freely — even half a thought counts.',
    'ideas.back': '← Back', 'ideas.skip': "Don't know — skip", 'ideas.next': 'Next',
    'ideas.done': 'Done', 'ideas.done.empty': 'Nothing noted yet — go back and fill in a few answers.',
    'ideas.to.notes': 'Send to Notes', 'ideas.to.character': 'Save as Character Entry', 'ideas.restart': 'Another starting point',
    'ideas.seed': 'Seed project structure',
    'gen.reroll': 'Reroll everything', 'gen.reroll.one': 'Reroll',
    'gen.lock': 'Keep this', 'gen.unlock': 'Unlock',
    'gen.save': 'Save to Idea Pool', 'gen.saved': 'Saved ✓',
    'gen.slot.char': 'Character', 'gen.slot.goal': 'Goal', 'gen.slot.obstacle': 'Obstacle',
    'gen.slot.inner': 'Inner conflict', 'gen.slot.action': 'Trigger', 'gen.slot.twist': 'Twist',
    'gen.slot.turn': 'Dilemma',
    'ideas.seed.title': 'Your premise becomes the project description; beginning, middle & end become story beats.',
    'ideas.seed.done': 'Added to your project ✓',
    'ideas.seed.beginning': 'Beginning:', 'ideas.seed.middle': 'Middle:', 'ideas.seed.end': 'End:',
    'flow.keep': 'Keep this → send to Notes',
    'flow.keep.done': 'Saved to Notes ✓',
    'ideas.develop.field': 'Field', 'ideas.develop.finish': 'Finish',
    'ideas.develop.sidebar.title': 'Conclusions so far',
    'ideas.develop.empty': 'Not written yet.',
    'ideas.develop.list.add': 'Add a point + Enter', 'ideas.develop.list.remove': 'Remove point',
    'ideas.section.find': 'Find & Develop Ideas', 'ideas.section.flow': 'Get Words Flowing',
    'redthread.title': 'Find the Throughline',
    'redthread.exercise': 'A small exercise, if you want to try it: take three of the scenes you already have in your head and write one sentence for each in the pattern “X wants Y, but Z.” Often the Ys and Zs already show you where a red thread lies.',
    'redthread.desc': 'Describe the scene…',
    'redthread.x': 'who', 'redthread.y': 'wants what', 'redthread.z': 'what stands in the way',
    'redthread.connector.wants': 'wants', 'redthread.connector.but': 'but',
    'redthread.add': '+ Add scene', 'redthread.remove': 'Remove scene',
    'redthread.thread.empty': 'Fill in a scene above and the Ys and Zs will gather here.',
    'redthread.thread.hint': 'Look across the Ys and Zs — where do they point?',
    'redthread.thread.ys': 'The Ys — what they want', 'redthread.thread.zs': 'The Zs — what stands in the way',
    'redthread.takeaway.label': 'Where does your red thread lie?',
    'redthread.takeaway.placeholder': 'The throughline you see running across these scenes...',
    'flow.tagline': 'You don\'t need a finished idea or your "real" style to start. These are just for loosening up — nothing here has to be good.',
    'flow.home.title': 'Pick a way in',
    'flow.back': '← Home',
    'flow.min': 'min', 'flow.shuffle': 'New prompt', 'flow.words': 'words',
    'flow.start': 'Start', 'flow.pause': 'Pause', 'flow.done': 'Done', 'flow.again': 'Try another',
    'flow.freewrite.title': 'Freewrite Timer', 'flow.freewrite.sub': 'Set a timer, get a prompt, and just keep writing — no editing, no judging.',
    'flow.freewrite.placeholder': "Don't stop to fix anything. Keep going, even if it's bad — especially if it's bad.",
    'flow.freewrite.done.msg': "Time's up. However many words that was, you proved you can start without a plan — that's the whole point.",
    'flow.badly.title': 'Write It Badly First', 'flow.badly.sub': 'Deliberately write the worst version of a scene. It removes the pressure to be good.',
    'flow.badly.instr1': 'Write the worst, most clichéd version of this scene you can manage. Lean into every cliché — overwrought, melodramatic, cringe. That is the goal here.',
    'flow.badly.instr2': 'Now write it again — just a little less bad this time. Keep one thing from your first try that you secretly liked.',
    'flow.badly.placeholder': 'Go on, make it terrible...',
    'flow.badly.next': 'Now, slightly less bad →',
    'flow.badly.done.msg': "Two drafts in, and the second one already has more of you in it than a blank page ever could. That's how style actually shows up — through bad first drafts, not around them.",
    'flow.style.title': 'Style Sampler', 'flow.style.sub': 'See the same short scene written in a few different voices — then try one of your own.',
    'flow.style.scene': 'Scene',
    'flow.style.yourturn': 'Your turn — write your own version',
    'flow.style.placeholder': "Borrow a voice that pulled at you, or land somewhere between two of them...",
    'new.modal.create': 'Create new project', 'btn.cancel': 'Cancel',
  },
  de: {
    'btn.new': 'Neu', 'btn.save': 'Speichern', 'btn.load': 'Laden',
    'btn.export': 'Export', 'btn.import': 'Import',
    'btn.export.title': 'Dieses Projekt als .json-Datei herunterladen',
    'btn.import.title': 'Ein Projekt aus einer .json-Datei öffnen',
    'import.error': 'Diese Datei konnte nicht gelesen werden.',
    'toast.export.error': 'Export fehlgeschlagen — bitte noch einmal versuchen.',
    'toast.image.fallback': 'Bild konnte nicht komprimiert werden — Original wurde behalten.',
    'toast.dismiss': 'Schließen',
    'tabs.guard.title': 'Bereits geöffnet',
    'tabs.guard.msg': 'InkTink ist bereits in einem anderen Tab geöffnet. Damit nichts verloren geht, kann nur ein Tab gleichzeitig schreiben.',
    'tabs.guard.gone': 'Der andere Tab scheint geschlossen zu sein. Du kannst hier weiterschreiben.',
    'tabs.guard.takeover': 'Diesen Tab verwenden',
    'history.btn.title': 'Versionsverlauf',
    'history.title': 'Versionsverlauf',
    'history.empty': 'Noch keine Snapshots. Beim Arbeiten wird automatisch alle 10 Minuten einer angelegt.',
    'history.now': 'Jetzt sichern',
    'history.restore': 'Wiederherstellen',
    'history.restore.confirm': 'Diese Version wiederherstellen?',
    'history.words': '{n} Wörter',
    'history.images.note': 'Browser-Snapshots enthalten keine Bilder — beim Wiederherstellen bleiben deine aktuellen Bilder erhalten.',
    'toast.snapshot.skipped': 'Snapshot übersprungen — der Browser-Speicher ist fast voll.',
    'toast.snapshot.restored': 'Frühere Version wiederhergestellt.',
    'export.manuscript.title': 'Manuskript exportieren',
    'export.scope.all': 'Ganzes Manuskript',
    'export.scope.chapter': 'Ein Kapitel:',
    'export.btn.title': 'Manuskript exportieren (.docx / .md / .txt)',
    'scene.meta.pov': 'POV',
    'scene.meta.pov.pick': 'Wer erzählt diese Szene?',
    'scene.meta.place.pick': 'Wo spielt diese Szene?',
    'scene.meta.when.placeholder': 'Story-Datum, z. B. "Tag 3" oder "Winter 1042"',
    'scene.meta.clear': 'Entfernen',
    'picker.usetext': '"{q}" als Text verwenden',
    'char.pov.count': 'POV in {n} Szene(n)',
    'gsearch.btn.title': 'Suchen (Strg+K)',
    'gsearch.placeholder': 'Szenen, Charaktere, Notizen durchsuchen…',
    'gsearch.hint': 'Tippe, um dein ganzes Projekt zu durchsuchen. ↑↓ zum Bewegen, Enter zum Öffnen, Esc zum Schließen.',
    'gsearch.noresults': 'Keine Treffer.',
    'gsearch.more': '+{n} weitere',
    'gsearch.group.scenes': 'Szenen', 'gsearch.group.chapters': 'Kapitel',
    'gsearch.group.characters': 'Charaktere', 'gsearch.group.world': 'Weltenbau',
    'gsearch.group.beats': 'Story Beats', 'gsearch.group.timeline': 'Zeitstrahl',
    'gsearch.group.notes': 'Notizen',
    'gsearch.group.plot': 'Plot-Notizen',
    'settings.title': 'Einstellungen',
    'settings.tab.device': 'Dieses Gerät', 'settings.tab.project': 'Dieses Projekt',
    'settings.device.hint': 'Nur auf diesem Gerät gespeichert (dieser Browser bzw. die Desktop-App).',
    'settings.project.hint': 'Wird mit dem Projekt gespeichert — reist bei Export und Import mit.',
    'settings.appearance': 'Aussehen',
    'settings.scheme': 'Farbschema',
    'settings.scheme.light': 'Hell', 'settings.scheme.sepia': 'Sepia', 'settings.scheme.contrast': 'Hoher Kontrast',
    'settings.scheme.dark': 'Dunkel', 'settings.scheme.night': 'Nacht', 'settings.scheme.system': 'Wie das System',
    'settings.accent': 'Akzentfarbe', 'settings.accent.default': 'Standard (wechselt mit hell/dunkel)',
    'settings.accent.sage': 'Salbei', 'settings.accent.terracotta': 'Terrakotta', 'settings.accent.blue': 'Blau',
    'settings.accent.plum': 'Pflaume', 'settings.accent.amber': 'Bernstein', 'settings.accent.rose': 'Rosé', 'settings.accent.teal': 'Petrol',
    'settings.editor': 'Editor',
    'settings.font': 'Schrift', 'settings.font.system': 'System',
    'settings.size': 'Schriftgröße', 'settings.line': 'Zeilenabstand', 'settings.width': 'Textbreite', 'settings.width.full': 'Volle Breite',
    'settings.preview': 'Die Leuchtturmwärterin hatte seit elf Tagen mit niemandem gesprochen, und langsam gefiel es ihr. Jede Geschichte beginnt mit einem einzigen Satz.',
    'settings.focus': 'Fokusmodus',
    'settings.focus.hint': 'Blendet alles außer deinem Text aus. Einschalten mit ⛶ Fokus in der Editor-Leiste oder Strg+Umschalt+F; Esc beendet ihn.',
    'settings.focus.typewriter': 'Schreibmaschinen-Scrollen — die aktuelle Zeile bleibt in der Bildschirmmitte',
    'settings.focus.dim': 'Alle Absätze außer dem aktuellen abdunkeln',
    'settings.nav': 'Navigation',
    'settings.nav.hint': 'Wähle, welche Seiten in der Leiste links erscheinen und in welcher Reihenfolge.',
    'settings.nav.up': 'Nach oben', 'settings.nav.down': 'Nach unten', 'settings.nav.reset': 'Alle in ursprünglicher Reihenfolge zeigen',
    'settings.start': 'Beim Öffnen von InkTink',
    'settings.start.home': 'Die Startseite zeigen', 'settings.start.last': 'In der zuletzt bearbeiteten Szene weitermachen',
    'settings.security': 'Privatsphäre', 'settings.vault.btn': 'Verschlüsselung…',
    'settings.statuses': 'Szenen-Status',
    'settings.statuses.hint': 'Eigene Stufen für Szenen, in Reihenfolge. Ein Klick auf den Status im Editor schiebt eine Szene zur nächsten Stufe.',
    'settings.status.unnamed': 'Status', 'settings.status.add': '+ Status', 'settings.status.remove': 'Status entfernen',
    'settings.status.color': 'Farbe', 'settings.status.reset': 'Zurück zu Entwurf / Überarbeitet / Fertig',
    'settings.status.remove.confirm': 'Szenen mit „{name}" bekommen „{first}". Diesen Status entfernen?',
    'settings.paragraphs': 'Absätze',
    'settings.indent': 'Erste Zeile jedes Absatzes einrücken, wie in einem gedruckten Buch (Editor und .docx)',
    'settings.targets': 'Wortziele',
    'settings.targets.hint': 'Ziele für Kapitel und Szenen setzt du im 📌 Notizbereich des Editors. Fortschrittsbalken erscheinen dann in der Kapitelliste.',
    'settings.export': 'Manuskript-Export',
    'settings.export.font': 'Schrift', 'settings.export.size': 'Größe', 'settings.export.line': 'Zeilenabstand',
    'settings.export.break': 'Zwischen Szenen',
    'settings.export.break.titles': 'Szenentitel', 'settings.export.break.stars': 'Sternchen  * * *',
    'settings.export.break.hash': 'Raute  #', 'settings.export.break.blank': 'Leerzeile',
    'settings.export.chapter': 'Kapitelüberschriften',
    'settings.export.chapter.title': 'Nur Titel', 'settings.export.chapter.numbered': 'Kapitel 1: Titel', 'settings.export.chapter.number': 'Kapitel 1',
    'settings.export.chapter.word': 'Wort für „Kapitel"',
    'settings.export.hint': 'Überschriften und Szenentrenner gelten für .docx, .md und .txt; Schrift, Größe und Zeilenabstand für .docx.',
    'export.chapter.word': 'Kapitel',
    'focus.btn': 'Fokus', 'focus.btn.title': 'Fokusmodus (Strg+Umschalt+F)', 'focus.exit': 'Fokusmodus verlassen (Esc)',
    'plan.target': 'Wörter Ziel', 'plan.target.placeholder': '—',
    'target.progress': '{n} von {target} Wörtern',
    'color.none': 'Keine Farbe', 'color.default': 'Standardfarbe', 'color.neutral': 'Neutrales Grau',
    'color.pick': 'Farbe wählen', 'color.chapter': 'Kapitelfarbe',
    'lang.original': 'Original', 'lang.version': 'Fassung',
    'lang.add': 'Sprache hinzufügen',
    'lang.add.title': 'Diese Geschichte zusätzlich in einer anderen Sprache schreiben',
    'lang.manage': 'Sprachfassungen verwalten',
    'lang.original.title': 'Die Originalfassung',
    'lang.version.title': 'Eine Sprachfassung dieser Geschichte',
    'lang.modal.title': 'Sprachfassungen',
    'lang.modal.intro': 'Schreib dieselbe Geschichte in mehreren Sprachen. Kapitel, Szenen, Notizen und Metadaten sind gemeinsam; jede Sprache hat eigene Titel und eigenen Text. Die erste Sprache ist das Original — während du an einer anderen Fassung schreibst, kann das Original daneben angezeigt werden.',
    'lang.name.main.placeholder': 'Sprache des Originals, z. B. Deutsch',
    'lang.name.placeholder': 'Name der Sprache',
    'lang.new.placeholder': 'Neue Sprache, z. B. Englisch',
    'lang.add.btn': '+ Hinzufügen',
    'lang.remove': 'Diese Sprache entfernen',
    'lang.remove.confirm': '„{name}" entfernen? Alles, was in dieser Sprache geschrieben wurde, wird gelöscht.',
    'lang.original.toggle': 'Original',
    'lang.original.toggle.title': 'Originaltext daneben anzeigen',
    'lang.original.ref': 'Original',
    'lang.original.empty': 'Diese Szene hat im Original noch keinen Text.',
    'lang.manuscript.placeholder': 'Schreib die Fassung auf {lang}…',
    'export.lang': 'Sprache:',
    'export.cover': 'Buchcover einfügen (.docx)',
    'plan.toggle': 'Kapitel- & Szenennotizen',
    'plan.chapter': 'Kapitelnotizen',
    'plan.chapter.placeholder': 'Was soll dieses Kapitel zeigen? Bögen, Themen, was vorbereitet oder aufgelöst wird…',
    'plan.scene': 'Szenennotizen',
    'plan.scene.placeholder': 'Ziel dieser Szene: Was verändert sich? Was sollen Lesende erfahren oder fühlen?',
    'cover.add': '+ Buchcover',
    'cover.add.title': 'Ein Coverbild für dieses Buch hinzufügen',
    'cover.replace': 'Ersetzen', 'cover.remove': 'Entfernen', 'cover.alt': 'Buchcover',
    'cover.remove.confirm': 'Das Buchcover entfernen?',
    'plot.note.delete.confirm': 'Diese Notiz löschen?',
    'nav.plot': 'Plot-Notizen',
    'plot.intro': 'Alles rund um die Geschichte, nach Art sortiert. Notizen mit ⋮⋮ zwischen Kategorien ziehen.',
    'plot.cat.ideas': 'Ideen für die Geschichte',
    'plot.cat.ideas.hint': 'Szenen, Wendungen, Bilder, Dialogzeilen, die in die Geschichte sollen.',
    'plot.cat.questions': 'Offene Fragen & Entscheidungen',
    'plot.cat.questions.hint': 'Was noch entschieden werden muss. Abhaken, sobald es feststeht.',
    'plot.cat.research': 'Recherche-Notizen',
    'plot.cat.research.hint': 'Fakten, Details und Erkenntnisse aus der Recherche.',
    'plot.cat.sources': 'Quellen & Referenzen',
    'plot.cat.sources.hint': 'Bücher, Artikel, Links — woher etwas stammt.',
    'plot.cat.new': 'Neue Kategorie',
    'plot.cat.add': '+ Kategorie',
    'plot.cat.name': 'Name der Kategorie',
    'plot.cat.delete': 'Kategorie löschen',
    'plot.cat.delete.confirm': '„{name}" und {n} Notiz(en) löschen?',
    'plot.note.add': '+ Notiz',
    'plot.note.placeholder': 'Notiz schreiben…',
    'plot.note.done': 'Erledigt / entschieden',
    'plot.note.delete': 'Notiz löschen',
    'plot.note.link': 'Mit Szene, Figur oder Ort verknüpfen',
    'plot.note.drag': 'Ziehen zum Verschieben',
    'plot.hide.done': 'Erledigte ausblenden',
    'plot.empty': 'Noch keine Kategorien — leg eine an, um zu sammeln.',
    'sprint.btn': 'Sprint',
    'sprint.btn.title': 'Schreib-Sprint: ein Countdown mit optionalem Wortziel',
    'sprint.start.title': 'Schreib-Sprint starten',
    'sprint.start': 'Start',
    'sprint.custom': 'Eigene Min',
    'sprint.target': 'Wortziel:',
    'sprint.target.optional': 'optional',
    'sprint.target.short': 'Ziel {n}',
    'sprint.chip.title': 'Sprint läuft — zum Beenden klicken',
    'sprint.done.title': 'Sprint geschafft!',
    'sprint.done.words': '{n} Wörter in {m} Minuten.',
    'sprint.done.target.hit': 'Ziel von {n} Wörtern erreicht!',
    'sprint.done.target.miss': 'Das Ziel waren {n} Wörter — jedes Wort zählt trotzdem.',
    'stats.streak.current': 'Tage-Serie',
    'stats.streak.best': 'Beste Serie',
    'stats.streak.today': 'Wörter heute',
    'stats.streak.hint': 'Aufeinanderfolgende Tage mit neuen Wörtern. Wer mehr löscht als schreibt, unterbricht die Serie.',
    'stats.sprints.recent': 'Letzte Sprints',
    'a11y.projtitle': 'Projekttitel — wird auch als Export-Dateiname verwendet',
    'notes.confirm.delete': 'Diese Notiz löschen?',
    'nav.writing': 'Manuskript', 'nav.notes': 'Notizen', 'nav.moodboard': 'Moodboard',
    'nav.theme': 'Thema', 'nav.brainstorming': 'Ideen-Baum', 'nav.ideas': 'Impulse', 'nav.beats': 'Story Beats',
    'nav.timeline': 'Zeitstrahl', 'nav.characters': 'Charaktere', 'nav.worldbuilding': 'Weltenbau', 'nav.stats': 'Statistiken',
    'nav.ideapool': 'Ideen-Pool',
    'ideapool.tagline': 'Ein Zuhause für jede Idee, damit keine mehr in deinem Kopf herumspukt. Sammle sie, schau welche zusammenpassen, und wähle eine zum Weitermachen aus.',
    'ideapool.capture.placeholder': 'Neue Projektidee — Enter drücken',
    'ideapool.add': '+ Hinzufügen',
    'ideapool.focus.label': 'Dein Fokus gerade',
    'ideapool.focus.none': 'Noch kein Fokus gewählt. Wenn dich eine neue Idee zieht, wirf sie oben rein — wähle dann eine Idee als Fokus und lass die anderen ruhen.',
    'ideapool.focus.set': 'Das ist mein Fokus',
    'ideapool.focus.clear': 'Fokus aufheben',
    'ideapool.focus.parked': 'Geparkt, während du dich konzentrierst — wartet hier auf dich.',
    'ideapool.sort.label': 'Sortieren:',
    'ideapool.sort.custom': 'Eigene Reihenfolge',
    'ideapool.sort.created': 'Neueste',
    'ideapool.sort.spark': 'Spannendste',
    'ideapool.sort.ready': 'Startklarste',
    'ideapool.sort.sweet': 'Startklar & spannend',
    'ideapool.pick': '🎲 Entscheide für mich',
    'ideapool.suggest': 'Wie wäre es mit der hier? Mach sie zum Fokus, oder würfle nochmal.',
    'ideapool.combine': '⊕ Kombinieren',
    'ideapool.combine.hint': 'Wähle zwei oder mehr Ideen und füge sie zu einer neuen zusammen.',
    'ideapool.combine.do': 'Auswahl zusammenführen',
    'ideapool.combine.cancel': 'Abbrechen',
    'ideapool.combined.from': 'Kombiniert aus:',
    'ideapool.collide': '⚡ Zwei kreuzen',
    'ideapool.collide.title': 'Zwei zufällige Ideen ziehen und sie dir in einem Buch vorstellen',
    'ideapool.collide.q': 'Was wäre, wenn {a} auf {b} trifft?',
    'ideapool.collide.keep': 'Als neue Idee behalten',
    'ideapool.collide.again': '🎲 Nochmal würfeln',
    'ideapool.collide.close': 'Verwerfen',
    'ideapool.spark': 'Lust darauf',
    'ideapool.ready': 'Startklar',
    'ideapool.title.placeholder': 'Titel der Idee',
    'ideapool.note.placeholder': 'Notizen, Fragmente, warum sie dich reizt…',
    'ideapool.image.add': '+ Bild hinzufügen',
    'ideapool.image.remove': 'Bild entfernen',
    'ideapool.image.recrop': 'Ausschnitt anpassen',
    'ideapool.image.crop.title': 'Wähle den Bildausschnitt',
    'ideapool.image.crop.use': 'Ausschnitt übernehmen',
    'ideapool.link.placeholder': 'Link (z. B. Inspiration, Referenz)',
    'ideapool.link.open': '↗ Link öffnen',
    'ideapool.delete': 'Idee löschen',
    'ideapool.empty': 'Noch keine Ideen — fang oben mit der ersten an.',
    'ideapool.toproject': '→ Als Projekt starten',
    'ideapool.toproject.title': 'Als neues Projekt starten',
    'ideapool.toproject.confirm': 'Diese Idee als neues Projekt starten? Ihre Notiz wird zur Projektbeschreibung. Nicht gespeicherte Änderungen am aktuellen Projekt gehen verloren.',
    'ideapool.toproject.go': 'Projekt erstellen',
    'ideapool.toproject.keep': 'Idee im Pool behalten',
    'sidebar.inspiration': 'Inspiration', 'sidebar.todo': 'To-do',
    'sidebar.todo.placeholder': 'Neue Aufgabe + Enter', 'sidebar.insp.empty': 'Bilder als Inspiration hinzufügen (+)',
    'project.untitled': 'Unbenanntes Projekt', 'project.blurb.placeholder': "Worum geht's? Kurze Beschreibung deines Projekts...",
    'save.warning': '⚠️ Speichern fehlgeschlagen — der Browser-Speicher ist voll. Deine letzten Änderungen sind NICHT gespeichert. Entferne einige Bilder oder lade jetzt ein Backup herunter.',
    'save.warning.backup': 'Backup herunterladen',
    'writing.untitled.chapter': 'Unbenanntes Kapitel',
    'writing.untitled.scene': 'Unbenannte Szene',
    'export.docx.unavailable': 'Das Word-Export-Modul ist noch nicht geladen. Einmal online gehen und die Seite neu laden, dann erneut versuchen.',
    'writing.sections': 'Kapitel & Szenen', 'writing.add.chapter': '+ Kapitel',
    'writing.empty.chapters': 'Noch keine Kapitel.\nLege oben ein Kapitel an.',
    'writing.empty.scene': 'Wähle links eine Szene aus\noder lege eine neue an, um zu schreiben.',
    'writing.empty.scene.short': 'Wähle links eine Szene aus.',
    'writing.add.scene': '+ Szene',
    'writing.chapter.placeholder': 'Kapitelname', 'writing.scene.placeholder': 'Szenenname',
    'writing.scene.title.placeholder': 'Szenentitel', 'writing.search.placeholder': 'In allen Szenen suchen...',
    'writing.words': 'Wörter', 'writing.search.noresult': 'Keine Treffer',
    'writing.drag.chapter': 'Kapitel verschieben', 'writing.drag.scene': 'Szene verschieben',
    'writing.collapse': 'Ein-/Ausklappen',
    'writing.delete.chapter': 'Kapitel löschen', 'writing.delete.scene': 'Szene löschen',
    'writing.confirm.delete.chapter': 'Kapitel „{title}" und alle seine Szenen löschen?',
    'writing.untitled': 'ohne Titel',
    'home.storage': 'InkTink belegt in diesem Browser gerade {size} Speicher.',
    'home.desktop': 'Projekte wachsen über den Browser hinaus? InkTink gibt es auch als {link}Desktop-Version{/link} ohne Speicherlimit.',
    'privacy.delete.button': 'Alle Daten aus diesem Browser löschen…',
    'privacy.delete.title': 'Alle Daten aus diesem Browser löschen?',
    'privacy.delete.msg': 'Das entfernt alle Projekte, den Ideen-Pool und sämtliche Einstellungen, die InkTink in diesem Browser gespeichert hat — nur auf diesem Gerät. Exportierte .json-Dateien sind nicht betroffen. Lade vorher ein komplettes Backup herunter, wenn du etwas behalten möchtest.',
    'privacy.delete.backup': '⬇ Komplettes Backup herunterladen',
    'privacy.delete.confirm': 'Alles löschen',
    'vault.home.off': 'Projekte auf diesem Gerät verschlüsseln…',
    'vault.home.on': '🔒 Verschlüsselung ist an',
    'vault.title.off': 'Projekte auf diesem Gerät verschlüsseln',
    'vault.intro': 'Deine Projekte, Schnappschüsse und der Ideen-Pool werden dann verschlüsselt gespeichert (AES-256). Alles andere, was die gespeicherten Daten liest — ein anderes Programm, ein Sync-Dienst, ein KI-Tool — sieht nur Zeichensalat. Du gibst die Passphrase bei jedem Öffnen von InkTink ein. Projektnamen und Datumsangaben bleiben lesbar. Die Einstellung gilt nur für dieses Gerät.',
    'vault.warning': 'Eine vergessene Passphrase lässt sich weder wiederherstellen noch zurücksetzen. Wenn du sie verlierst, sind deine Projekte auf diesem Gerät endgültig weg — niemand kann sie entsperren, auch nicht InkTink selbst.',
    'vault.backup.hint': 'Lade vorher ein unverschlüsseltes komplettes Backup herunter und bewahre es sicher auf.',
    'vault.backup.btn': '⬇ Komplettes Backup herunterladen (unverschlüsselt)',
    'vault.pass.label': 'Passphrase',
    'vault.pass2.label': 'Passphrase wiederholen',
    'vault.pass.hint': 'Mindestens 8 Zeichen. Ein paar zufällige Wörter sind leicht zu merken und schwer zu erraten.',
    'vault.understand': 'Ich habe verstanden: Wenn ich diese Passphrase vergesse, sind meine Daten nicht wiederherstellbar.',
    'vault.old.copies': 'Früher erstellte Kopien bleiben unverschlüsselt: exportierte Dateien, Backups und in der Desktop-App der Papierkorb-Ordner.',
    'vault.enable.btn': 'Verschlüsselung einschalten',
    'vault.working': 'Einen Moment…',
    'vault.err.short': 'Die Passphrase braucht mindestens 8 Zeichen.',
    'vault.err.mismatch': 'Die Passphrasen stimmen nicht überein.',
    'vault.err.understand': 'Bitte bestätige mit dem Häkchen, dass du die Warnung verstanden hast.',
    'vault.err.wrong': 'Falsche Passphrase.',
    'vault.err.failed': 'Etwas ist schiefgegangen. Lade InkTink neu und versuch es noch einmal.',
    'vault.err.export': 'Der verschlüsselte Export ist fehlgeschlagen.',
    'vault.enabled.toast': 'Verschlüsselung ist an.',
    'vault.disabled.toast': 'Verschlüsselung ist aus — deine Daten werden wieder unverschlüsselt gespeichert.',
    'vault.title.on': 'Verschlüsselung ist an',
    'vault.on.intro': 'Deine Projekte, Schnappschüsse und der Ideen-Pool sind auf diesem Gerät verschlüsselt gespeichert. Sie bleiben entsperrt, bis du InkTink schließt oder neu lädst.',
    'vault.lock.btn': 'Jetzt sperren',
    'vault.export.title': 'Verschlüsselter Export',
    'vault.export.intro': 'Der normale Export und das Backup sind unverschlüsselt. Diese Buttons speichern stattdessen eine verschlüsselte Datei. Du wählst eine Passphrase dafür und brauchst sie, um die Datei wieder zu importieren; nur InkTink-Versionen mit Verschlüsselung können sie öffnen.',
    'vault.export.intro.on': 'Der normale Export und das Backup sind unverschlüsselt. Diese Buttons speichern stattdessen eine verschlüsselte Datei, gesperrt mit deiner aktuellen Passphrase. Nur InkTink-Versionen mit Verschlüsselung können sie öffnen.',
    'vault.export.project': '⬇ Dieses Projekt, verschlüsselt',
    'vault.export.backup': '⬇ Komplettes Backup, verschlüsselt',
    'vault.off.title': 'Verschlüsselung ausschalten',
    'vault.off.intro': 'Entschlüsselt alles auf diesem Gerät und speichert es wieder unverschlüsselt. Gib zur Bestätigung deine Passphrase ein.',
    'vault.off.btn': 'Verschlüsselung ausschalten',
    'vault.lock.title': 'InkTink ist gesperrt',
    'vault.lock.msg': 'Deine Projekte auf diesem Gerät sind verschlüsselt. Gib deine Passphrase ein, um sie zu öffnen.',
    'vault.unlock.btn': 'Entsperren',
    'vault.unlock.working': 'Wird entsperrt…',
    'vault.unlock.corrupt': 'Die Passphrase stimmt, aber einige gespeicherte Daten ließen sich nicht entschlüsseln. Es wurde nichts verändert.',
    'vault.unsupported': 'Dieser Browser kann hier keine Verschlüsselung nutzen (dafür braucht es eine sichere https://-Seite).',
    'vault.forgot': 'Passphrase vergessen?',
    'vault.forgot.msg': 'Sie lässt sich weder wiederherstellen noch zurücksetzen. Der einzige Weg ist, die verschlüsselten Daten auf diesem Gerät zu löschen und neu anzufangen — und dann ein unverschlüsseltes Backup einzuspielen, falls du eins hast.',
    'vault.forgot.reset': 'Verschlüsselte Daten löschen und neu anfangen',
    'vault.forgot.confirm': 'Wirklich alles löschen?',
    'vault.ask.title.export': 'Passphrase für die verschlüsselte Datei',
    'vault.ask.msg.export': 'Wähle eine Passphrase für diese Datei. Du brauchst sie, um die Datei wieder zu importieren — sie lässt sich nicht wiederherstellen.',
    'vault.ask.title.import': 'Diese Datei ist verschlüsselt',
    'vault.ask.msg.import': 'Gib die Passphrase ein, mit der sie verschlüsselt wurde.',
    'vault.ask.ok': 'OK',
    'backup.imported': 'Backup wiederhergestellt — {n} Projekt(e) sind zurück.',
    'split.toggle.title': 'Geteilte Ansicht: zwei Seiten nebeneinander',
    'split.select.title': 'Seite in der rechten Hälfte',
    'sidebar.collapse': 'Seitenleiste einklappen', 'sidebar.expand': 'Seitenleiste ausklappen',
    'writing.chnav.collapse': 'Kapitelliste einklappen', 'writing.chnav.expand': 'Kapitelliste ausklappen',
    'writing.status.draft': 'Entwurf', 'writing.status.revised': 'Überarbeitet', 'writing.status.done': 'Fertig',
    'writing.status.cycle': 'Klicken, um den Status zu wechseln',
    'writing.summary.placeholder': 'Ein Satz dazu, was hier passiert — erscheint als Tooltip in der Kapitelliste…',
    'editor.theme.toggle': 'Hell/Dunkel umschalten', 'editor.search': 'Suchen', 'editor.close': 'Schließen',
    'editor.fmt.bold': 'Fett (Strg+B)', 'editor.fmt.italic': 'Kursiv (Strg+I)', 'editor.fmt.underline': 'Unterstrichen (Strg+U)',
    'editor.fmt.block': 'Absatzformat',
    'editor.fmt.normal': 'Normaler Text', 'editor.fmt.h1': 'Überschrift 1', 'editor.fmt.h2': 'Überschrift 2', 'editor.fmt.h3': 'Überschrift 3',
    'editor.insert.note': 'Notiz', 'editor.manuscript.placeholder': 'Hier schreiben...',
    'beats.no.template': 'Kein Template', 'beats.add': '+ Neuer Beat',
    'beats.empty': 'Noch keine Story Beats.\nKlicke oben auf "+ Neuer Beat" um zu starten.',
    'beats.slot.empty': 'Noch kein Beat — klicke "+ Beat".', 'beats.add.slot': '+ Beat',
    'beats.placeholder': 'Beat beschreiben...',
    'beats.theme.placeholder': 'Wie spiegelt dieser Beat das Thema der Geschichte wider?',
    'beats.write.scene': 'Diese Szene schreiben',
    'beats.drafted': 'Geschrieben · {n} Wörter',
    'beats.drafted.jump': 'Zu dieser Szene im Manuskript springen',
    'beats.link.scene': 'Szene verknüpfen', 'beats.unlink': 'Verknüpfung lösen',
    'beats.coverage': '{n} von {m} Beats geschrieben',
    'beats.write.newchapter': 'Kapitel 1',
    'beat.drag.title': 'Ziehen zum Umsortieren', 'beat.delete.title': 'Löschen',
    'struct.drei-akt.name': '3-Akt-Struktur',
    'struct.drei-akt.phase.akt1.label': 'Akt I – Einführung', 'struct.drei-akt.phase.akt1.desc': 'Wir lernen die Welt kennen, bevor alles in Bewegung gerät.',
    'struct.drei-akt.phase.akt2.label': 'Akt II – Konfrontation', 'struct.drei-akt.phase.akt2.desc': 'Der Protagonist kämpft mit wachsenden Hindernissen und erreicht seinen Tiefpunkt.',
    'struct.drei-akt.phase.akt3.label': 'Akt III – Auflösung', 'struct.drei-akt.phase.akt3.desc': 'Die finale Konfrontation und ihre Konsequenzen.',
    'struct.save-the-cat.name': 'Save the Cat',
    'struct.save-the-cat.phase.act1.label': 'Akt I – Die Einrichtung', 'struct.save-the-cat.phase.act1.desc': 'Stelle den Helden und die Welt vor, bevor sich alles ändert.',
    'struct.save-the-cat.phase.act2.label': 'Akt II – Die Reise', 'struct.save-the-cat.phase.act2.desc': 'Der Held bewegt sich durch eine neue Welt, trifft auf wachsende Bedrohungen und erreicht den Tiefpunkt.',
    'struct.save-the-cat.phase.act3.label': 'Akt III – Die Wandlung', 'struct.save-the-cat.phase.act3.desc': 'Der Held beweist seine Wandlung, indem er den zentralen Konflikt löst.',
    'struct.save-the-cat.beat.Opening Image.name': 'Eröffnungsbild', 'struct.save-the-cat.beat.Opening Image.desc': 'Ein visueller Schnappschuss, der zeigt, wer der Held ist, bevor sich alles ändert.',
    'struct.save-the-cat.beat.Theme Stated.name': 'Thema benannt', 'struct.save-the-cat.beat.Theme Stated.desc': 'Eine andere Figur deutet die Lebenslektion an, die der Held lernen muss.',
    'struct.save-the-cat.beat.Setup.name': 'Einrichtung', 'struct.save-the-cat.beat.Setup.desc': 'Wir erkunden die aktuelle Welt des Helden, seine Ziele, Schwächen und Nebenfiguren.',
    'struct.save-the-cat.beat.Catalyst.name': 'Katalysator', 'struct.save-the-cat.beat.Catalyst.desc': 'Ein Ereignis zerstört den Status quo; es gibt kein Zurück mehr.',
    'struct.save-the-cat.beat.Debate.name': 'Zögern', 'struct.save-the-cat.beat.Debate.desc': 'Der Held zögert und fragt sich, ob er das Kommende annehmen soll.',
    'struct.save-the-cat.beat.Break Into Two.name': 'Aufbruch in die zweite Welt', 'struct.save-the-cat.beat.Break Into Two.desc': 'Der Held betritt unbekanntes Terrain und verpflichtet sich dem Weg.',
    'struct.save-the-cat.beat.B Story.name': 'B-Handlung', 'struct.save-the-cat.beat.B Story.desc': 'Eine neue Beziehung oder ein Nebenstrang beginnt, der das Wachstum des Helden leitet.',
    'struct.save-the-cat.beat.Fun and Games.name': 'Spiel und Spaß', 'struct.save-the-cat.beat.Fun and Games.desc': 'Der Held meistert Herausforderungen und Entdeckungen in dieser neuen Welt.',
    'struct.save-the-cat.beat.Midpoint.name': 'Mittelpunkt', 'struct.save-the-cat.beat.Midpoint.desc': 'Ein entscheidender Moment falschen Erfolgs oder Scheiterns, der den Einsatz dramatisch erhöht.',
    'struct.save-the-cat.beat.Bad Guys Close In.name': 'Die Gegner rücken näher', 'struct.save-the-cat.beat.Bad Guys Close In.desc': 'Äußere Bedrohungen wachsen, während innere Schwächen die Probleme vervielfachen.',
    'struct.save-the-cat.beat.All Is Lost.name': 'Alles ist verloren', 'struct.save-the-cat.beat.All Is Lost.desc': 'Der Tiefpunkt ist erreicht; etwas zerbricht durch die eigenen Fehler des Helden.',
    'struct.save-the-cat.beat.Dark Night of the Soul.name': 'Dunkle Nacht der Seele', 'struct.save-the-cat.beat.Dark Night of the Soul.desc': 'Der Held verharrt in der Niederlage und erkennt endlich seinen Anteil daran.',
    'struct.save-the-cat.beat.Break Into Three.name': 'Aufbruch in den dritten Akt', 'struct.save-the-cat.beat.Break Into Three.desc': 'Eine Erkenntnis weckt Hoffnung; der Held findet einen Weg nach vorn.',
    'struct.save-the-cat.beat.Finale.name': 'Finale', 'struct.save-the-cat.beat.Finale.desc': 'Der Held handelt nach dem, was er gelernt hat, und löst den Hauptkonflikt.',
    'struct.save-the-cat.beat.Final Image.name': 'Schlussbild', 'struct.save-the-cat.beat.Final Image.desc': 'Ein kontrastierender Schnappschuss, der zeigt, wie sehr sich der Held gewandelt hat.',
    'struct.freytag.name': "Freytags Pyramide",
    'struct.freytag.phase.exposition.label': 'Exposition', 'struct.freytag.phase.exposition.desc': 'Einführung von Ort, Zeit und Figuren. Die Welt vor dem Konflikt.',
    'struct.freytag.phase.rising.label': 'Steigende Handlung', 'struct.freytag.phase.rising.desc': 'Konflikte entstehen und häufen sich. Die Spannung baut sich auf.',
    'struct.freytag.phase.climax.label': 'Höhepunkt', 'struct.freytag.phase.climax.desc': 'Der dramatische Wendepunkt. Alles steht auf dem Spiel.',
    'struct.freytag.phase.falling.label': 'Fallende Handlung', 'struct.freytag.phase.falling.desc': 'Die Konsequenzen des Höhepunkts. Die Spannung löst sich langsam.',
    'struct.freytag.phase.denouement.label': 'Katastrophe / Lösung', 'struct.freytag.phase.denouement.desc': 'Die endgültige Auflösung aller Konflikte.',
    'struct.freytag.beat.Exposition.name': 'Exposition', 'struct.freytag.beat.Exposition.desc': 'Einführung in Ort, Zeit und Figuren. Die Welt vor dem Konflikt.',
    'struct.freytag.beat.Erregendes Moment.name': 'Erregendes Moment', 'struct.freytag.beat.Erregendes Moment.desc': 'Der erste Konflikt entzündet sich. Die Spannung beginnt zu steigen.',
    'struct.freytag.beat.Steigende Spannung.name': 'Steigende Spannung', 'struct.freytag.beat.Steigende Spannung.desc': 'Hindernisse häufen sich. Der Held kämpft gegen wachsenden Widerstand.',
    'struct.freytag.beat.Klimax.name': 'Klimax', 'struct.freytag.beat.Klimax.desc': 'Der dramatische Höhepunkt. Das Schicksal des Helden hängt am seidenen Faden.',
    'struct.freytag.beat.Peripetie.name': 'Peripetie', 'struct.freytag.beat.Peripetie.desc': 'Der Umschwung: Aus Sieg wird Niederlage oder umgekehrt.',
    'struct.freytag.beat.Fallende Handlung.name': 'Fallende Handlung', 'struct.freytag.beat.Fallende Handlung.desc': 'Die Konsequenzen des Klimax entfalten sich. Die Spannung löst sich langsam.',
    'struct.freytag.beat.Verzögerungsmoment.name': 'Verzögerungsmoment', 'struct.freytag.beat.Verzögerungsmoment.desc': 'Ein kurzes Aufflackern von Hoffnung, bevor das Ende klar wird.',
    'struct.freytag.beat.Katastrophe / Lösung.name': 'Katastrophe / Lösung', 'struct.freytag.beat.Katastrophe / Lösung.desc': 'Die endgültige Auflösung aller Konflikte. Das Schicksal ist besiegelt.',
    'characters.add': '+ Neuer Charakter', 'characters.empty': 'Noch keine Charaktere.\nKlicke auf "+ Neuer Charakter" um einen anzulegen.',
    'char.name.placeholder': 'Name...', 'char.desc.placeholder': 'Beschreibung, Hintergrund, Eigenschaften...',
    'char.add.image': 'Bild hinzufügen', 'char.delete': 'Charakter löschen',
    'char.img.drag': 'Ziehen zum Positionieren',
    'char.section.title.placeholder': 'Überschrift...', 'char.section.text.placeholder': 'Text...',
    'char.list.item.placeholder': 'Stichpunkt...',
    'char.add.section': '+ Abschnitt', 'char.add.list': '+ Stichpunktliste',
    'char.section.delete': 'Abschnitt löschen', 'char.list.add.item': '+ Punkt',
    'char.section.reorder': 'Ziehen zum Neuanordnen',
    'char.quote.placeholder': 'Ein Zitat, das diese Figur einfängt…',
    'char.add.links': '+ Links', 'char.add.chart': '+ Diagramm',
    'char.links.add.item': '+ Link',
    'char.chart.add.trait': '+ Eigenschaft', 'char.chart.trait.placeholder': 'Eigenschaft…',
    'char.chart.remove.trait': 'Eigenschaft entfernen',
    'char.chart.hint': 'Benenne mindestens 3 Eigenschaften, um das Diagramm zu sehen.',
    'char.chart.defaults': ['Proaktivität', 'Sympathie', 'Kompetenz'],
    'char.chart.defaults.hints': ['Handeln sie selbst, oder reagieren sie nur?', 'Fühlen die Leser mit ihnen mit?', 'Sind sie in etwas richtig gut?'],
    'char.add.prompt': '+ Vorlage',
    'char.add.prompt.title': 'Fertige Abschnitte mit Leitfragen hinzufügen',
    'char.prompt.added': 'Schon vorhanden',
    'char.prompt.group.flaws': 'Schwächen & Grenzen',
    'char.prompt.group.flaws.hint': 'Eine Schwäche, die sie überwinden könnten (sie treibt die Entwicklung), vs. eine Grenze, mit der sie leben.',
    'char.prompt.group.arc': 'Wunsch, Bedürfnis & Entwicklung',
    'char.prompt.group.arc.hint': 'Was sie wollen, was sie wirklich brauchen und wie sie sich verändern.',
    'char.prompt.group.secrets': 'Geheimnisse & Enthüllungen',
    'char.prompt.group.secrets.hint': 'Was sie verbergen und wann die Leser es erfahren.',
    'char.prompt.group.mantra': 'Mantra',
    'char.prompt.group.mantra.hint': 'Worte, nach denen die Figur lebt.',
    'char.prompt.flaw.title': 'Schwächen', 'char.prompt.flaw.hint': 'Etwas, das sie ändern könnten und das ihre Entwicklung antreibt (Stolz, Feigheit …)',
    'char.prompt.limit.title': 'Grenzen', 'char.prompt.limit.hint': 'Etwas, mit dem sie leben (eine Krankheit, eine fehlende Fähigkeit …)',
    'char.prompt.want.title': 'Wunsch', 'char.prompt.want.hint': 'Was glauben sie zu wollen?',
    'char.prompt.need.title': 'Bedürfnis', 'char.prompt.need.hint': 'Was brauchen sie wirklich, oft ohne es zu wissen?',
    'char.prompt.arc.title': 'Entwicklung', 'char.prompt.arc.hint': 'Wo starten sie, wo enden sie, und was verändert sie?',
    'char.prompt.secret.title': 'Geheimnisse & Enthüllungen', 'char.prompt.secret.hint': 'Was sie verbergen → wann die Leser es erfahren',
    'char.prompt.mantra.title': 'Mantra', 'char.prompt.mantra.hint': 'Ein Satz, nach dem sie leben',
    'wb.all': 'Alle', 'wb.add.entry': '+ Eintrag', 'wb.add.category': '+ Kategorie',
    'wb.empty': 'Noch keine Einträge.\nKlicke auf "+ Eintrag" um zu starten.',
    'wb.cat.placeholder': 'Neue Kategorie…', 'wb.entry.title.placeholder': 'Titel…', 'wb.entry.text.placeholder': 'Beschreibung, Notizen, Details…',
    'wb.del.cat.title': 'Kategorie löschen', 'wb.del.cat.msg': '„{cat}" enthält {n} Einträge. Diese werden nach {fallback} verschoben.',
    'wb.fallback.cat': 'Sonstiges', 'wb.img.replace': 'Bild ersetzen',
    'wb.builtin.Orte': 'Orte', 'wb.builtin.Völker & Fraktionen': 'Völker & Fraktionen',
    'wb.builtin.Geschichte & Lore': 'Geschichte & Lore', 'wb.builtin.Magie & Technologie': 'Magie & Technologie',
    'wb.builtin.Sonstiges': 'Sonstiges',
    'moodboard.add': '+ Bild hinzufügen', 'moodboard.empty': 'Noch keine Bilder auf dem Moodboard.\nKlicke auf "+ Bild hinzufügen" um zu starten.',
    'mood.comment.placeholder': 'Kommentar...',
    'brainstorming.add': '+ Neue Idee', 'brainstorming.empty': 'Noch keine Ideen — klicke "+ Neue Idee" um zu starten.',
    'bs2.root.placeholder': 'Idee eingeben…', 'bs2.child.placeholder': 'Gedanke eingeben…',
    'bs2.add.child': '+ Idee', 'bs2.add.why': '+ Warum?', 'bs2.add.whatif': '+ Was wäre wenn…', 'bs2.whatif.placeholder': 'eigenes Szenario',
    'bs2.whatif.prefix': 'Was wäre wenn…',
    'bs2.whatif.presets': [
      'das hier furchtbar schiefgeht',
      'das Gegenteil wahr wäre',
      'jemand anderes das Sagen hätte',
      'es keine Konsequenzen gäbe',
      'das hier perfekt funktioniert',
      'sich über Nacht alles ändert',
      'die Zeit abläuft',
      'unbegrenzte Ressourcen zur Verfügung stünden',
    ],
    'bs2.type.why': 'WARUM?', 'bs2.type.whatif.prefix': 'WAS WÄRE WENN …', 'bs2.type.whatif.because': 'WEIL',
    'bs2.add.andthen': '+ Aber/Also…', 'bs2.andthen.but': 'Aber', 'bs2.andthen.so': 'Also',
    'bs2.andthen.hint': 'Fokussiere dich auf die Kausalität — was löst diese Szene aus, oder was macht sie zunichte?',
    'bs2.delete.title': 'Diesen Zweig löschen?',
    'bs2.delete.msg': 'Diese Idee hat Verzweigungen — beim Löschen verschwinden auch alle Ideen, die daraus entstanden sind.',
    'bs2.delete.confirm': 'Löschen',
    'notes.add': '+ Notiz', 'notes.note.placeholder': 'Idee...',
    'notes.zoom.in': 'Hineinzoomen (Strg + Scrollen)', 'notes.zoom.out': 'Herauszoomen (Strg + Scrollen)', 'notes.zoom.reset': 'Zoom auf 100% zurücksetzen',
    'notes.empty': 'Leere Leinwand.\nKlicke auf "+ Notiz" und ziehe die Karten frei herum.\nÜber das Verbinden-Symbol lassen sich Notizen zu einer Mindmap verknüpfen.',
    'notes.btn.link': 'Mit anderer Notiz verbinden', 'notes.btn.delete': 'Notiz löschen',
    'notes.btn.image': 'Bild hinzufügen', 'notes.image.remove': 'Bild entfernen',
    'notes.link.label.placeholder': 'Beschriftung…', 'notes.link.delete': 'Verbindung löschen',
    'notes.btn.resize': 'Zum Skalieren ziehen', 'notes.btn.hyperlink': 'Hyperlink hinzufügen',
    'notes.hyperlink.url': 'https://…', 'notes.hyperlink.label': 'Linktext (optional)',
    'notes.hyperlink.done': 'Link speichern', 'notes.hyperlink.edit': 'Link bearbeiten', 'notes.hyperlink.remove': 'Link entfernen',
    'notes.btn.ref': 'Mit Szene, Charakter oder Weltenbau verknüpfen', 'notes.ref.remove': 'Verknüpfung entfernen',
    'picker.scene.title': 'Szene verknüpfen', 'picker.scene.empty': 'Noch keine Szenen — lege zuerst eine auf der Schreiben-Seite an.',
    'picker.ref.title': 'Verknüpfen mit…', 'picker.none': 'Noch nichts vorhanden.',
    'picker.group.scenes': 'Szenen', 'picker.group.characters': 'Charaktere', 'picker.group.world': 'Weltenbau',
    'picker.search': 'Suchen…', 'picker.noresults': 'Keine Treffer.',
    'timeline.add.col': '+ Spalte', 'timeline.add.row': '+ Strang',
    'timeline.col.placeholder': 'Kapitel', 'timeline.row.placeholder': 'Strang',
    'timeline.card.placeholder': 'Was passiert hier?',
    'timeline.delete.col': 'Kapitel-Spalte löschen', 'timeline.delete.row': 'Strang löschen', 'timeline.delete.card': 'Karte löschen',
    'timeline.change.color': 'Farbe wechseln', 'timeline.new.row': 'Neuer Strang',
    'timeline.link.scene': 'Szene verknüpfen',
    'timeline.hint': 'Lege mit + oben rechts Kapitel-Spalten an\nund mit + unten links Story-Stränge (Zeilen).\nDann klicke in eine Zelle, um eine Karte zu setzen.',
    'timeline.view.strands': 'Stränge', 'timeline.view.chapters': 'Kapitel & Versprechen',
    'timeline.ch.empty': 'Diese Ansicht zeigt die Kapitel deines Manuskripts. Lege dort zuerst ein Kapitel an.',
    'timeline.ch.legend': '◆ Aufbau · ● Fortschritt · ★ Auflösung. Klicke in eine Zelle, um durchzuschalten. Schattierte Zellen: Das Versprechen ist seit {n} oder mehr Kapiteln still.',
    'timeline.ch.open': 'Kapitel öffnen',
    'timeline.ch.pov.set': 'Klicken, um die Perspektive für dieses Kapitel festzulegen',
    'timeline.ch.pov.fromScenes': 'Aus der Perspektive der Szenen übernommen. Klicken, um eine für das ganze Kapitel festzulegen.',
    'timeline.ch.pov.pick': 'Wer erzählt dieses Kapitel?',
    'timeline.ch.cell.empty': 'Klicken, um dieses Kapitel zu markieren',
    'promise.tab.board': 'Notizen', 'promise.tab.list': 'Versprechen',
    'promise.intro': 'Jedes Rätsel, jede Romanze, jede Queste, die du eröffnest, ist ein Versprechen an die Leser. Halte fest, wo es aufgebaut wird, wo es vorankommt und wo es eingelöst wird, damit kein Faden lose bleibt.',
    'promise.add': '+ Versprechen',
    'promise.to.timeline': 'Im Zeitstrahl zeigen',
    'promise.no.chapters': 'Versprechen werden den Kapiteln deines Manuskripts zugeordnet. Lege dort ein Kapitel an, um zu beginnen.',
    'promise.empty': 'Noch keine Versprechen. Was will man nach deinem Anfang unbedingt herausfinden?',
    'promise.title.placeholder': 'Was wollen die Leser aufgelöst sehen?',
    'promise.untitled': 'Unbenanntes Versprechen',
    'promise.type.label': 'Art',
    'promise.type.mystery': 'Rätsel', 'promise.type.romance': 'Romanze', 'promise.type.quest': 'Queste',
    'promise.type.conflict': 'Konflikt', 'promise.type.change': 'Charakterwandel', 'promise.type.other': 'Sonstiges',
    'promise.kind.setup': 'Aufbau', 'promise.kind.progress': 'Fortschritt', 'promise.kind.payoff': 'Auflösung',
    'promise.add.chapter': '+ Kapitel',
    'promise.remove.chapter': 'Entfernen',
    'promise.chapter.label': 'Kap. {n}',
    'promise.delete': 'Versprechen löschen',
    'promise.delete.confirm': 'Dieses Versprechen löschen?',
    'promise.status.unplaced': 'Noch keinem Kapitel zugeordnet',
    'promise.status.open': 'Offen',
    'promise.status.paid': 'Eingelöst',
    'promise.quiet': '{n} Kapitel lang still ({from}–{to})',
    'theme.h1': 'Theme', 'theme.statement.title': 'Thema-Satz',
    'theme.statement.placeholder': 'Diese Geschichte handelt von…',
    'theme.statement.hint': 'Formuliere das Kernthema deiner Geschichte in einem Satz. Alles andere baut darauf auf.',
    'theme.deeper.title': 'Vertiefung',
    'theme.model.toggle': 'Wie das zusammenhängt',
    'theme.model.belief.title': 'Falsche Überzeugung', 'theme.model.belief.sub': 'Die fehlerhafte Sicht der Figuren auf die Welt — der Ursprung des Konflikts', 'theme.model.belief.tag': 'Ausgangslage',
    'theme.model.question.title': 'Zentrale Frage', 'theme.model.question.sub': 'Was die Geschichte auf die Probe stellt',
    'theme.model.statement.title': 'Behauptung', 'theme.model.statement.sub': 'Eine Überzeugung wird durch die Ereignisse bestätigt oder widerlegt', 'theme.model.statement.tag': 'Erzählmotor',
    'theme.model.lesson.title': 'Lektion', 'theme.model.lesson.sub': 'Was die Geschichte als wahr enthüllt', 'theme.model.lesson.tag': 'Wahrheit der Geschichte',
    'theme.model.message.title': 'Botschaft', 'theme.model.message.sub': 'Was die Leser mitnehmen sollen', 'theme.model.message.tag': 'Absicht der Autorin',
    'theme.q.question.label': 'Die zentrale Frage', 'theme.q.question.hint': 'Welche moralische oder philosophische Frage stellt deine Geschichte?', 'theme.q.question.placeholder': 'z.B. Kann man Böses tun, wenn man das Gute will?',
    'theme.q.claim.label': 'Die Behauptung', 'theme.q.claim.hint': 'Welche Überzeugung stellen deine Ereignisse auf die Probe — und bestätigen oder widerlegen sie?', 'theme.q.claim.placeholder': 'z.B. Der Held glaubt, Macht bringe Respekt — und die Geschichte widerlegt es.',
    'theme.q.lesson.label': 'Die Lektion — Was der Protagonist lernt', 'theme.q.lesson.hint': 'Welche innere Wahrheit erkennt dein Protagonist am Ende?', 'theme.q.lesson.placeholder': 'z.B. Wahre Stärke liegt nicht im Sieg, sondern im Loslassen.',
    'theme.q.belief.label': 'Die falsche Überzeugung', 'theme.q.belief.hint': 'Welche Überzeugung muss dein Protagonist überwinden?', 'theme.q.belief.placeholder': 'z.B. Kontrolle über andere gibt mir Sicherheit.',
    'theme.q.motif.label': 'Motive & Symbole', 'theme.q.motif.hint': 'Welche Bilder, Objekte oder Situationen kehren in deiner Geschichte immer wieder?', 'theme.q.motif.placeholder': 'z.B. Spiegel, Türen, Wasser — Symbole für Selbstreflexion.',
    'theme.q.message.label': 'Die Botschaft', 'theme.q.message.hint': 'Was nimmst du als Leser aus dieser Geschichte mit?', 'theme.q.message.placeholder': 'z.B. Es ist nie zu spät, sich zu verändern.',
    'stats.goal.label': 'Schreibziel', 'stats.words': 'Wörter',
    'stats.goal.reached': 'Ziel erreicht!', 'stats.goal.none': 'Kein Ziel gesetzt',
    'stats.goal.remaining': 'noch {n} Wörter',
    'stats.chapters': 'Kapitel', 'stats.scenes': 'Szenen', 'stats.characters': 'Charaktere',
    'stats.words.per.chapter': 'Wörter pro Kapitel', 'stats.history.title': 'Schreibverlauf',
    'stats.history.empty': 'Noch zu wenig Daten — schreib ein paar Tage, dann erscheint hier dein Verlauf.',
    'stats.no.chapters': 'Noch keine Kapitel.',
    'popover.placeholder': 'Notiz...', 'popover.delete': 'Löschen', 'popover.done': 'Fertig',
    'save.modal.title': 'Projekt speichern', 'save.modal.label': 'Projektname',
    'save.placeholder': 'z.B. Mein Roman', 'save.btn': 'Speichern', 'save.saving': 'Speichert…', 'save.error': 'Fehler: Server nicht erreichbar. Läuft der Server noch?',
    'home.tagline': 'Ein kreatives Schreibwerkzeug', 'home.recent': 'Zuletzt geöffnet',
    'home.recent.hint': 'Nur in diesem Browser gespeichert — nicht deine exportierten Dateien. Nutze Export, um eine Kopie zu sichern, die du behalten, verschieben oder sichern kannst.',
    'home.note.label': 'Hi!', 'home.note.text': 'Dies ist ein Hobbyprojekt, welches ich in meiner Freizeit rein zum Spaß entwickle. Dementsprechend ist dies kein professionelles Programm und es können sich immer mal Fehler oder Eigenarten verstecken. InkTink beinhaltet Funktionen, von denen ich denke, dass sie meinen persönlichen kreativen Prozess unterstützen. Ich freue mich allerdings total, wenn andere InkTink auch hilfreich finden und es nutzen! Eure Daten bleiben komplett bei euch (bzw. in eurem Browser), d.h. ich sehe von euren Projekten natürlich nichts!', 'home.note.sign': '— Sarah',
    'load.modal.title': 'Projekt laden', 'load.modal.empty': 'Keine gespeicherten Projekte vorhanden.',
    'new.modal.title': 'Neues Projekt', 'new.modal.confirm': 'Nicht gespeicherte Änderungen gehen verloren. Trotzdem fortfahren?',
    'ideas.tagline': 'Finde die minimale Struktur, die du zum Losschreiben brauchst — ohne zu viel Zeit in die Planung zu stecken.',
    'ideas.have.title': 'Was hast du schon?',
    'ideas.step.have': 'Du hast', 'ideas.step.q': 'Frage',
    'ideas.answer.placeholder': 'Schreib frei — auch ein halber Gedanke zählt.',
    'ideas.back': '← Zurück', 'ideas.skip': 'Weiß nicht — überspringen', 'ideas.next': 'Weiter',
    'ideas.done': 'Geschafft', 'ideas.done.empty': 'Noch nichts notiert — geh zurück und füll ein paar Antworten aus.',
    'ideas.to.notes': 'An Notizen schicken', 'ideas.to.character': 'Als Charaktereintrag speichern', 'ideas.restart': 'Anderer Startpunkt',
    'ideas.seed': 'Struktur ins Projekt übernehmen',
    'gen.reroll': 'Alles neu würfeln', 'gen.reroll.one': 'Neu würfeln',
    'gen.lock': 'Behalten', 'gen.unlock': 'Wieder freigeben',
    'gen.save': 'In den Ideen-Pool', 'gen.saved': 'Gespeichert ✓',
    'gen.slot.char': 'Figur', 'gen.slot.goal': 'Ziel', 'gen.slot.obstacle': 'Hindernis',
    'gen.slot.inner': 'Innerer Konflikt', 'gen.slot.action': 'Auslöser', 'gen.slot.twist': 'Wendung',
    'gen.slot.turn': 'Dilemma',
    'ideas.seed.title': 'Deine Prämisse wird zur Projektbeschreibung; Anfang, Mitte & Ende werden Story Beats.',
    'ideas.seed.done': 'Ins Projekt übernommen ✓',
    'ideas.seed.beginning': 'Anfang:', 'ideas.seed.middle': 'Mitte:', 'ideas.seed.end': 'Ende:',
    'flow.keep': 'Behalten → an Notizen schicken',
    'flow.keep.done': 'In den Notizen ✓',
    'ideas.develop.field': 'Feld', 'ideas.develop.finish': 'Abschließen',
    'ideas.develop.sidebar.title': 'Bisherige Conclusions',
    'ideas.develop.empty': 'Noch nicht ausgefüllt.',
    'ideas.develop.list.add': 'Punkt hinzufügen + Enter', 'ideas.develop.list.remove': 'Punkt entfernen',
    'ideas.section.find': 'Ideen finden und entwickeln', 'ideas.section.flow': 'Ins Schreiben kommen',
    'redthread.title': 'Den roten Faden finden',
    'redthread.exercise': 'Eine kleine Übung, falls du sie ausprobieren willst: Nimm drei der Szenen, die du schon im Kopf hast, und schreib zu jeder einen Satz nach dem Muster „X will Y, aber Z.“ Oft zeigen dir die Ys und Zs schon, wo ein roter Faden liegt.',
    'redthread.desc': 'Beschreibe die Szene…',
    'redthread.x': 'wer', 'redthread.y': 'will was', 'redthread.z': 'was im Weg steht',
    'redthread.connector.wants': 'will', 'redthread.connector.but': 'aber',
    'redthread.add': '+ Szene hinzufügen', 'redthread.remove': 'Szene entfernen',
    'redthread.thread.empty': 'Füll oben eine Szene aus, dann sammeln sich hier die Ys und Zs.',
    'redthread.thread.hint': 'Schau über die Ys und Zs — worauf deuten sie hin?',
    'redthread.thread.ys': 'Die Ys — was sie wollen', 'redthread.thread.zs': 'Die Zs — was im Weg steht',
    'redthread.takeaway.label': 'Wo liegt dein roter Faden?',
    'redthread.takeaway.placeholder': 'Der rote Faden, den du quer durch diese Szenen laufen siehst...',
    'flow.tagline': 'Du brauchst weder eine fertige Idee noch deinen „echten“ Stil, um anzufangen. Das hier ist nur zum Lockern — nichts davon muss gut sein.',
    'flow.home.title': 'Wähl dir einen Einstieg',
    'flow.back': '← Zurück',
    'flow.min': 'Min', 'flow.shuffle': 'Neuer Impuls', 'flow.words': 'Wörter',
    'flow.start': 'Start', 'flow.pause': 'Pause', 'flow.done': 'Geschafft', 'flow.again': 'Nochmal',
    'flow.freewrite.title': 'Freewrite-Timer', 'flow.freewrite.sub': 'Stell einen Timer, bekomm einen Impuls und schreib einfach weiter — ohne zu redigieren, ohne zu urteilen.',
    'flow.freewrite.placeholder': 'Hör nicht auf zu schreiben, um etwas zu verbessern. Schreib weiter, auch wenn es schlecht ist — vor allem dann.',
    'flow.freewrite.done.msg': 'Zeit abgelaufen. Egal wie viele Wörter es waren — du hast bewiesen, dass du ohne Plan anfangen kannst. Genau darum geht es.',
    'flow.badly.title': 'Erst bewusst schlecht schreiben', 'flow.badly.sub': 'Schreib absichtlich die schlechteste Version einer Szene. Das nimmt den Druck, gut sein zu müssen.',
    'flow.badly.instr1': 'Schreib die schlechteste, klischeehafteste Version dieser Szene, die du schaffst. Geh voll in jedes Klischee rein — überzogen, melodramatisch, peinlich. Genau das ist hier das Ziel.',
    'flow.badly.instr2': 'Schreib sie jetzt noch einmal — diesmal nur ein bisschen weniger schlecht. Behalte eine Sache aus deinem ersten Versuch, die dir heimlich gefallen hat.',
    'flow.badly.placeholder': 'Los, mach es furchtbar...',
    'flow.badly.next': 'Jetzt etwas weniger schlecht →',
    'flow.badly.done.msg': 'Zwei Entwürfe weiter, und im zweiten steckt schon mehr von dir als ein leeres Blatt je hätte zeigen können. So zeigt sich Stil tatsächlich — durch schlechte erste Entwürfe, nicht trotz ihnen.',
    'flow.style.title': 'Stil-Sampler', 'flow.style.sub': 'Sieh dieselbe kurze Szene in ein paar unterschiedlichen Stimmen geschrieben — und probier dann deine eigene.',
    'flow.style.scene': 'Szene',
    'flow.style.yourturn': 'Du bist dran — schreib deine eigene Version',
    'flow.style.placeholder': 'Leih dir eine Stimme, die dich angesprochen hat, oder finde etwas dazwischen...',
    'new.modal.create': 'Neues Projekt erstellen', 'btn.cancel': 'Abbrechen',
  },
};

function t(key) {
  return (TR[currentLang] && TR[currentLang][key]) ?? TR.en[key] ?? key;
}

function ts(structKey, subKey, fallback) {
  return TR[currentLang]?.['struct.' + structKey + '.' + subKey] ?? fallback;
}

function applyI18n() {
  document.querySelectorAll('[data-i18n]').forEach(el => { el.textContent = t(el.dataset.i18n); });
  document.querySelectorAll('[data-i18n-tooltip]').forEach(el => {
    el.dataset.tooltip = t(el.dataset.i18nTooltip);
    // Icon-only controls: the translated tooltip doubles as the accessible name.
    if (!el.textContent.trim()) el.setAttribute('aria-label', t(el.dataset.i18nTooltip));
  });
  const projTitleA11y = document.getElementById('proj-title');
  if (projTitleA11y) {
    projTitleA11y.setAttribute('role', 'textbox');
    projTitleA11y.setAttribute('aria-label', t('a11y.projtitle'));
  }
  const blurb = document.getElementById('project-blurb');
  if (blurb) blurb.placeholder = t('project.blurb.placeholder');
  const exportManuscriptBtn = document.getElementById('btn-export-manuscript');
  if (exportManuscriptBtn) exportManuscriptBtn.title = t('export.btn.title');
  const historyBtn = document.getElementById('history-btn');
  if (historyBtn) {
    historyBtn.title = t('history.btn.title');
    historyBtn.setAttribute('aria-label', t('history.btn.title'));
  }
  const gsearchBtn = document.getElementById('gsearch-btn');
  if (gsearchBtn) {
    gsearchBtn.title = t('gsearch.btn.title');
    gsearchBtn.setAttribute('aria-label', t('gsearch.btn.title'));
  }
  [['settings-btn', 'settings.title'], ['focus-exit', 'focus.exit']].forEach(([id, key]) => {
    const el = document.getElementById(id);
    if (el) { el.title = t(key); el.setAttribute('aria-label', t(key)); }
  });
  const gsearchInput = document.getElementById('gsearch-input');
  if (gsearchInput) gsearchInput.placeholder = t('gsearch.placeholder');
  // Split view & sidebar controls carry translated tooltips/options.
  buildSplitPicker();
  applySplit(true); // force: the split pane's text must pick up the new language
  applySidebarCollapsed();
  applyChnavCollapsed();
  const zoomIn = document.getElementById('bs-zoom-in');
  const zoomOut = document.getElementById('bs-zoom-out');
  const zoomLabel = document.getElementById('bs-zoom-label');
  if (zoomIn) zoomIn.title = t('notes.zoom.in');
  if (zoomOut) zoomOut.title = t('notes.zoom.out');
  if (zoomLabel) zoomLabel.title = t('notes.zoom.reset');
  const todoInput = document.getElementById('todo-input');
  if (todoInput) todoInput.placeholder = t('sidebar.todo.placeholder');
  const notePopoverTextEl = document.getElementById('note-popover-text');
  if (notePopoverTextEl) notePopoverTextEl.placeholder = t('popover.placeholder');
  const langBtn = document.getElementById('lang-toggle');
  if (langBtn) langBtn.textContent = currentLang === 'en' ? 'DE' : 'EN';
  updateProjectLabel();
}

function setLang(lang) {
  currentLang = lang;
  appStorage.setItem('inktink-lang', lang);
  applyI18n();
  if (typeof renderInspiration === 'function') renderInspiration();
  if (typeof renderTodos === 'function') renderTodos();
  if (typeof renderStoryLangBar === 'function') renderStoryLangBar();
  if (typeof renderCover === 'function') renderCover();
  if (typeof renderChapterTree === 'function') renderChapterTree();
  if (typeof renderEditor === 'function') renderEditor();
  const activePage = document.querySelector('.page.active');
  if (activePage) switchPage(activePage.id.replace('page-', ''));
}

// ══════════════════════════════════
// ── FIND IDEAS (guided, for when you're stuck) ──
// ══════════════════════════════════
// Each starter is a path: you pick what you already have, then answer one
// question at a time until you've built something concrete. Content is kept
// here (not in TR) so each language's flow reads as a whole.
const IDEA_ICONS = {
  user:    '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.75" stroke-linecap="round" stroke-linejoin="round"><path d="M20 21v-2a4 4 0 0 0-4-4H8a4 4 0 0 0-4 4v2"/><circle cx="12" cy="7" r="4"/></svg>',
  spark:   '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.75" stroke-linecap="round" stroke-linejoin="round"><path d="M12 3v4M12 17v4M3 12h4M17 12h4M5.6 5.6l2.8 2.8M15.6 15.6l2.8 2.8M5.6 18.4l2.8-2.8M15.6 8.4l2.8-2.8"/></svg>',
  layers:  '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.75" stroke-linecap="round" stroke-linejoin="round"><polygon points="12 2 2 7 12 12 22 7 12 2"/><polyline points="2 17 12 22 22 17"/><polyline points="2 12 12 17 22 12"/></svg>',
  tree:    '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.75" stroke-linecap="round" stroke-linejoin="round"><circle cx="18" cy="5" r="3"/><circle cx="6" cy="12" r="3"/><circle cx="18" cy="19" r="3"/><line x1="8.59" y1="13.51" x2="15.42" y2="17.49"/><line x1="15.41" y1="6.51" x2="8.59" y2="10.49"/></svg>',
  thread:  '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.75" stroke-linecap="round" stroke-linejoin="round"><path d="M6 4v3.5a4 4 0 0 0 4 4h4a4 4 0 0 1 4 4V20"/><circle cx="6" cy="4" r="1.6"/><circle cx="18" cy="20" r="1.6"/></svg>',
  dice:    '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.75" stroke-linecap="round" stroke-linejoin="round"><rect x="3" y="3" width="18" height="18" rx="3"/><circle cx="8" cy="8" r="1" fill="currentColor"/><circle cx="16" cy="8" r="1" fill="currentColor"/><circle cx="12" cy="12" r="1" fill="currentColor"/><circle cx="8" cy="16" r="1" fill="currentColor"/><circle cx="16" cy="16" r="1" fill="currentColor"/></svg>',
};

// 'ideapool' and 'brainstorming' are handled specially in ideaHome() — they
// open inline tools instead of a guided workshop — but ride along on the same
// starter card grid and icon/meta lookup as 'develop' and 'char'.
const IDEA_STARTERS = ['develop', 'char', 'generator', 'brainstorming', 'redthread', 'ideapool'];

// Metadata for the starter cards on the "Find & Develop Ideas" home screen.
// The actual field content for the two guided workshops lives in IDEA_WORKSHOP_FIELDS.
const IDEA_WORKSHOP_META = {
  en: {
    develop: { icon: 'spark', title: 'Develop the Initial Idea', sub: 'Turn scattered notes into a workable foundation',
      doneClose: 'You have worked your initial idea into a premise, a moodboard-driven set of ideas, your main characters, and a structure with rising stakes.' },
    char: { icon: 'user', title: 'Who Is My Character', sub: 'What drives the character',
      doneClose: 'You have worked out what set your character\'s story in motion, what holds them in place, what they\'re already up against, and why we\'d follow them.' },
    generator: { icon: 'dice', title: 'Idea Generator', sub: 'Roll a story premise with built-in conflict — lock what you like, reroll the rest' },
    ideapool: { icon: 'layers', title: 'Idea Pool', sub: 'Too many project ideas at once? Collect, combine, and choose what to focus on' },
    brainstorming: { icon: 'tree', title: 'Idea Tree', sub: 'Branch one idea into a tree with Why?, What if…, and But/So?' },
    redthread: { icon: 'thread', title: 'Find the Throughline', sub: 'Turn the scenes already in your head into a throughline for the plot' },
  },
  de: {
    develop: { icon: 'spark', title: 'Erste Idee ausarbeiten', sub: 'Mach aus verstreuten Notizen ein tragfähiges Fundament',
      doneClose: 'Aus deiner ersten Idee sind eine Prämisse, vom Moodboard inspirierte Ideen, deine Hauptcharaktere und eine Struktur mit steigendem Konflikt geworden.' },
    char: { icon: 'user', title: 'Wer ist mein Charakter', sub: 'Was den Charakter antreibt',
      doneClose: 'Du hast herausgearbeitet, was die Geschichte deines Charakters ins Rollen brachte, was ihn in der Patt-Situation hält, womit er bereits zu kämpfen hat und warum wir ihn begleiten wollen.' },
    generator: { icon: 'dice', title: 'Ideengenerator', sub: 'Würfle eine Story-Prämisse mit eingebautem Konflikt — behalte, was dir gefällt, würfle den Rest neu' },
    ideapool: { icon: 'layers', title: 'Ideen-Pool', sub: 'Zu viele Projektideen im Kopf? Sammeln, kombinieren und wählen, worauf du dich konzentrierst' },
    brainstorming: { icon: 'tree', title: 'Ideen-Baum', sub: 'Eine Idee mit Warum?, Was wäre wenn… und Aber/Also? zum Baum verzweigen' },
    redthread: { icon: 'thread', title: 'Den roten Faden finden', sub: 'Aus den Szenen, die du schon im Kopf hast, einen roten Faden für den Plot entwickeln' },
  },
};

// Each workshop is a fixed sequence of fields, worked through in any order.
// Field types: "structured" shows a few labelled sub-textareas that combine into
// the conclusion (see WORKSHOP_SHAPES); "simple" is a single textarea that IS the
// conclusion; otherwise the field pairs free bullet notes with a conclusion
// textarea. Conclusions stay visible in the sidebar the whole time.
const IDEA_WORKSHOP_FIELDS = {
  develop: {
    en: [
      { title: 'What I Love in Other Stories',
        instructions: [
          'Jot down bullet points: tropes, archetypes, settings — anything you love.',
          'Then combine your bullets into a Premise — a few sentences that capture the spirit of the story.',
        ],
        list: true,
        notesPlaceholder: 'Tropes, archetypes, settings, ...',
        conclusionLabel: 'Premise',
        conclusionPlaceholder: 'A few sentences that capture the spirit of your story...' },
      { title: 'Vibes, Aesthetics & (Recurring) Symbols & Imagery',
        instructions: [
          'Make a moodboard — images, music, quotes, whatever works for you. This might happen on another platform.',
          'Look at your moodboard and write down everything that catches your eye: character traits, scenes, objects...',
          'Group them (e.g. by symbols, setting, characters...) and add new points as you come up with them.',
          'Develop ideas from each group below. Setting, characters, and plot are groups that often make sense.',
        ],
        notesPlaceholder: 'Everything that catches your eye, grouped...',
        conclusionLabel: 'Ideas developed from the groups',
        conclusionPlaceholder: 'What ideas grew out of each group...' },
      { title: 'Set Up Main Characters',
        instructions: [
          'Note the most important characters you know about in your story so far.',
          'Add a few very short notes about each one — who they are, in a sentence or so.',
        ],
        notesPlaceholder: 'List your characters and anything you know about them...',
        conclusionLabel: 'Short character notes',
        conclusionPlaceholder: 'Name — who they are, in one short sentence...' },
      { title: 'Add Structure with Conflict & Stakes',
        instructions: [
          'Work through the beginning, the middle, and the end one at a time below.',
          'Most important: every time you write something down, go back over it and try to raise the stakes.',
        ],
        structured: true,
        parts: [
          { key: 'beginning', label: 'Beginning', hint: 'How and in what situation are the main characters at the start?', placeholder: 'The situation and the characters at the beginning...' },
          { key: 'middle', label: 'Middle', hint: 'What turns the situation up? Add any loose ideas or scene snippets you have here too.', placeholder: 'What happens in the middle, building the conflict — loose ideas and scene snippets welcome...' },
          { key: 'end', label: 'End', hint: 'How do the situation and the changed characters look at the end?', placeholder: 'The situation and the changed characters at the end...' },
        ],
        stakesPrompt: 'Raise the stakes: go back over what you just wrote — what makes it cost more, hurt more, or matter more?',
        conclusionLabel: 'Beginning – Middle – End' },
    ],
    de: [
      { title: 'Was ich an anderen Geschichten liebe',
        instructions: [
          'Sammle stichpunktartig: Tropes, Archetypen, Settings — alles, was du liebst.',
          'Verwandle deine Stichpunkte dann in eine Prämisse — ein paar Sätze, die den Spirit der Geschichte einfangen.',
        ],
        list: true,
        notesPlaceholder: 'Tropes, Archetypen, Settings, ...',
        conclusionLabel: 'Prämisse',
        conclusionPlaceholder: 'Ein paar Sätze, die den Spirit deiner Geschichte einfangen...' },
      { title: 'Vibes, Ästhetik & (wiederkehrende) Symbole & Bildsprache',
        instructions: [
          'Erstelle ein Moodboard — Bilder, Musik, Zitate, was auch immer für dich funktioniert. Das kann auch auf einer anderen Plattform passieren.',
          'Schau dir dein Moodboard an und notiere alles, was dir auffällt: bestimmte Charaktereigenschaften, Szenen, Objekte...',
          'Gruppiere sie (z. B. nach Symbolen, Setting, Charakteren...) und füge neue Punkte hinzu, wenn dir welche einfallen.',
          'Entwickle aus jeder Gruppe Ideen — Setting, Charaktere und Plot sind oft sinnvolle Gruppen.',
        ],
        notesPlaceholder: 'Alles, was dir auffällt, gruppiert...',
        conclusionLabel: 'Aus den Gruppen entwickelte Ideen',
        conclusionPlaceholder: 'Welche Ideen sich aus jeder Gruppe ergeben haben...' },
      { title: 'Hauptcharaktere festlegen',
        instructions: [
          'Notiere die wichtigsten Charaktere, die du bisher in deiner Geschichte kennst.',
          'Füge ein paar ganz kurze Infos zu jedem hinzu — wer sie sind, in etwa einem Satz.',
        ],
        notesPlaceholder: 'Liste deine Charaktere und was du bisher über sie weißt...',
        conclusionLabel: 'Kurze Charakterinfos',
        conclusionPlaceholder: 'Name — wer sie sind, in einem kurzen Satz...' },
      { title: 'Struktur mit Konflikt & Stakes hinzufügen',
        instructions: [
          'Arbeite unten Anfang, Mitte und Ende einzeln nacheinander durch.',
          'Das Wichtigste: Immer wenn du etwas aufschreibst, geh noch einmal darüber und versuche, den Konflikt zu erhöhen (raising the stakes).',
        ],
        structured: true,
        parts: [
          { key: 'beginning', label: 'Anfang', hint: 'Wie und in welcher Situation sind die Hauptcharaktere am Anfang?', placeholder: 'Die Situation und die Charaktere am Anfang...' },
          { key: 'middle', label: 'Mitte', hint: 'Was treibt die Situation an? Füge hier auch gerne lose Ideen oder Szenenfragmente hinzu.', placeholder: 'Was in der Mitte passiert und den Konflikt aufbaut — lose Ideen und Szenenfragmente willkommen...' },
          { key: 'end', label: 'Ende', hint: 'Wie sehen die Situation und die veränderten Charaktere am Ende aus?', placeholder: 'Die Situation und die veränderten Charaktere am Ende...' },
        ],
        stakesPrompt: 'Konflikt erhöhen: Geh noch einmal über das, was du gerade geschrieben hast — was macht es teurer, schmerzhafter oder bedeutsamer?',
        conclusionLabel: 'Anfang – Mitte – Ende' },
    ],
  },
  char: {
    en: [
      { title: 'Inciting Incident (Before the Story Starts)',
        instructions: [
          'Something happens — often before the story begins — which, if it didn\'t happen, would prevent the story as it exists from ever coming to be.',
        ],
        simple: true,
        conclusionLabel: 'Inciting Incident',
        conclusionPlaceholder: 'What happened before the story started that set everything in motion...' },
      { title: 'Stalemate Situation',
        instructions: [
          'Your character begins the story in a less-than-ideal situation they would like to change but seemingly cannot.',
          'What holds them there is usually a lie they believe, the fear that protects it, a false want it points them toward, and a hidden need they don\'t yet see.',
        ],
        structured: true,
        parts: [
          { key: 'lie', label: 'Lie', hint: 'What false belief does this character live by — the one that shapes every decision they make?', placeholder: 'The false belief they hold...' },
          { key: 'fear', label: 'Fear', hint: 'What fear keeps that lie in place? What do they think would happen if they let it go?', placeholder: 'The fear protecting the lie...' },
          { key: 'falseWant', label: 'False Want', hint: 'What do they think will make them happy — the thing they chase that their fear keeps just out of reach?', placeholder: 'The thing they chase instead...' },
          { key: 'hiddenNeed', label: 'Hidden Need', hint: 'What do they actually need? (They won\'t know it until they gain or lose it at the very end.)', placeholder: 'What they actually need...' },
        ],
        conclusionLabel: 'Lie, Fear, False Want & Hidden Need' },
      { title: 'Pre-Existing Conflict',
        instructions: [
          'When the story begins, the character is already dealing with personal conflicts as well as the conflicts of the world at large.',
        ],
        simple: true,
        conclusionLabel: 'Pre-Existing Conflict',
        conclusionPlaceholder: 'The personal conflicts and the conflicts of the wider world already in motion when the story begins...' },
      { title: 'Likability & Empathy Factors',
        instructions: [
          'The character is shown to be someone the audience would like to see succeed, or would be willing to follow on the journey of the story.',
        ],
        simple: true,
        conclusionLabel: 'Likability & Empathy Factors',
        conclusionPlaceholder: 'What makes the audience want to root for this character...' },
    ],
    de: [
      { title: 'Auslösendes Ereignis (vor Beginn der Geschichte)',
        instructions: [
          'Etwas geschieht — oft noch bevor die Geschichte beginnt —, das, wenn es nicht passiert wäre, die Geschichte in dieser Form verhindert hätte.',
        ],
        simple: true,
        conclusionLabel: 'Auslösendes Ereignis',
        conclusionPlaceholder: 'Was vor Beginn der Geschichte geschah und alles ins Rollen brachte...' },
      { title: 'Patt-Situation',
        instructions: [
          'Dein Charakter beginnt die Geschichte in einer wenig idealen Situation, die er ändern möchte, aber scheinbar nicht kann.',
          'Was ihn dort hält, ist meist eine Lüge, an die er glaubt, die Angst, die diese Lüge schützt, ein falscher Wunsch, den sie weckt, und ein verborgenes Bedürfnis, das er noch nicht erkennt.',
        ],
        structured: true,
        parts: [
          { key: 'lie', label: 'Lüge', hint: 'Welche falsche Überzeugung lebt diese Figur — die, die jede ihrer Entscheidungen prägt?', placeholder: 'Die falsche Überzeugung, die sie hat...' },
          { key: 'fear', label: 'Angst', hint: 'Welche Angst hält diese Lüge aufrecht? Was glaubt sie, würde passieren, wenn sie loslässt?', placeholder: 'Die Angst, die die Lüge schützt...' },
          { key: 'falseWant', label: 'Falscher Wunsch', hint: 'Was glaubt sie, würde sie glücklich machen — das Ziel, das ihre Angst immer unerreichbar hält?', placeholder: 'Das Ziel, dem sie stattdessen nachjagt...' },
          { key: 'hiddenNeed', label: 'Verborgenes Bedürfnis', hint: 'Was braucht sie wirklich? (Wird ihr erst am Ende klar, wenn sie es gewinnt oder verliert.)', placeholder: 'Was sie wirklich braucht...' },
        ],
        conclusionLabel: 'Lüge, Angst, falscher Wunsch & verborgenes Bedürfnis' },
      { title: 'Bereits bestehender Konflikt',
        instructions: [
          'Wenn die Geschichte beginnt, steckt der Charakter bereits in persönlichen Konflikten sowie in den Konflikten der Welt um ihn herum.',
        ],
        simple: true,
        conclusionLabel: 'Bereits bestehender Konflikt',
        conclusionPlaceholder: 'Die persönlichen Konflikte und die Konflikte der Welt, die beim Start der Geschichte schon bestehen...' },
      { title: 'Sympathie- & Empathiefaktoren',
        instructions: [
          'Der Charakter wird so gezeigt, dass das Publikum ihm Erfolg wünscht oder ihn gerne auf seiner Reise durch die Geschichte begleitet.',
        ],
        simple: true,
        conclusionLabel: 'Sympathie- & Empathiefaktoren',
        conclusionPlaceholder: 'Was das Publikum dazu bringt, diesem Charakter die Daumen zu drücken...' },
    ],
  },
};

// ── Idea generator content ──
// Templates are single strings with {slot} markers; each slot draws from the
// pool of the same name. Only char entries are objects — they carry the
// pronoun forms that get substituted into everything else: {pro} (sie/er),
// {obj} (sie/ihn), {dat} (ihr/ihm), {poss} (possessive STEM ihr/sein — write
// the German case ending as literal text right after it: "{poss}e Schwester"
// → ihre/seine Schwester, "{poss}em Vater" → ihrem/seinem Vater).
// Every template contains {obstacle} (external conflict) AND {inner} (internal
// conflict); {turn} entries are always a value dilemma, so every blurb has a
// conflict baked in. Each pool is written for ONE fixed syntactic frame (see
// the comment above each pool) — new entries must fit that frame.
// v1 supports only er/sie characters; a "they" character would need verb-form
// substitution on top of pronouns. Top-level keys are generator modes, so a
// future plot-twist or what-if generator is just another key with its own
// templates and pools.
const GEN_CONTENT = {
  story: {
    de: {
      templates: [
        '{char} will {goal}, aber {obstacle}. Doch insgeheim {inner}. Als {pro} {action}, {twist} — und {turn}',
        '{char} hat nur ein Ziel: {goal}. Aber {obstacle}. Und insgeheim {inner}. Als {pro} {action}, {twist}. {turn}',
        'Seit Jahren will {char} {goal} — aber {obstacle}. Insgeheim {inner}. Als {pro} {action}, {twist}. {turn}',
        '{char} will endlich {goal}. Aber {obstacle} — und insgeheim {inner}. Als {pro} {action}, {twist}. {turn}',
        '{char} will {goal}, aber {obstacle}. Doch insgeheim {inner}. Dann, als {pro} {action}, {twist} — und {turn}',
      ],
      pools: {
        // Nominativ-Nominalphrase, Artikel klein (Großschreibung am Satzanfang passiert automatisch).
        // Keine Relativsätze — die Templates setzen kein schließendes Komma.
        char: [
          { text: 'eine junge Kartografin', pro: 'sie', obj: 'sie', dat: 'ihr', poss: 'ihr' },
          { text: 'ein alternder Schmuggler', pro: 'er', obj: 'ihn', dat: 'ihm', poss: 'sein' },
          { text: 'eine verwitwete Leuchtturmwärterin', pro: 'sie', obj: 'sie', dat: 'ihr', poss: 'ihr' },
          { text: 'ein Dorfarzt mit Heimweh nach der Ferne', pro: 'er', obj: 'ihn', dat: 'ihm', poss: 'sein' },
          { text: 'eine Restauratorin alter Gemälde', pro: 'sie', obj: 'sie', dat: 'ihr', poss: 'ihr' },
          { text: 'ein stiller Archivar', pro: 'er', obj: 'ihn', dat: 'ihm', poss: 'sein' },
          { text: 'eine Köchin ohne Geruchssinn', pro: 'sie', obj: 'sie', dat: 'ihr', poss: 'ihr' },
          { text: 'ein junger Priester mit Spielschulden', pro: 'er', obj: 'ihn', dat: 'ihm', poss: 'sein' },
          { text: 'eine pensionierte Kommissarin', pro: 'sie', obj: 'sie', dat: 'ihr', poss: 'ihr' },
          { text: 'ein Uhrmacher im unfreiwilligen Ruhestand', pro: 'er', obj: 'ihn', dat: 'ihm', poss: 'sein' },
          { text: 'eine Fährfrau am letzten Fluss vor der Grenze', pro: 'sie', obj: 'sie', dat: 'ihr', poss: 'ihr' },
          { text: 'ein Hochstapler kurz vor dem Auffliegen', pro: 'er', obj: 'ihn', dat: 'ihm', poss: 'sein' },
          { text: 'eine Botanikerin auf einer letzten Expedition', pro: 'sie', obj: 'sie', dat: 'ihr', poss: 'ihr' },
          { text: 'ein Nachtwächter im Naturkundemuseum', pro: 'er', obj: 'ihn', dat: 'ihm', poss: 'sein' },
          { text: 'eine Erbin wider Willen', pro: 'sie', obj: 'sie', dat: 'ihr', poss: 'ihr' },
        ],
        // Infinitivphrase ohne "zu" — folgt immer auf "will"
        goal: [
          'eine verschollene Stadt finden',
          'die Schulden {poss}er Familie begleichen',
          'beweisen, dass der Unfall keiner war',
          'ein Versprechen einlösen, das {pro} vor zwanzig Jahren gegeben hat',
          'den Hof {poss}er Kindheit zurückkaufen',
          'ein letztes Mal mit {poss}em Bruder sprechen',
          'herausfinden, wer die Briefe geschrieben hat',
          'die Stadt verlassen, bevor der Winter kommt',
          'den Namen {poss}es Vaters reinwaschen',
          'das Haus verkaufen, in dem alles passiert ist',
          'eine Fälschung zurücktauschen, bevor jemand sie bemerkt',
          'noch einmal von vorn anfangen, wo {obj} niemand kennt',
        ],
        // Äußerer Konflikt: Hauptsatz (Verb an zweiter Stelle) — folgt immer auf "aber".
        // Muss zu JEDEM Ziel passen (kein Bezug auf Auftraggeber, Ermittlungen o. Ä.).
        obstacle: [
          'dafür bleibt {dat} nur noch ein einziger Sommer',
          'jemand hat es vor {dat} versucht und ist daran zerbrochen',
          'dafür müsste {pro} eine alte Schuld eingestehen',
          'der einzige Mensch, der helfen könnte, hasst {obj}',
          'die Hälfte des Dorfes will genau das verhindern',
          'dafür fehlt {dat} das Geld — und legal kommt {pro} nicht daran',
          '{poss}e eigene Familie stellt sich {dat} in den Weg',
          'niemand darf erfahren, dass {pro} es auch nur versucht',
          '{pro} hat allen erzählt, das Kapitel sei abgeschlossen',
          'der Einzige, der die Wahrheit kennt, liegt im Sterben',
          'jede Spur führt zu einem Mann, der offiziell nie existiert hat',
          'das Gesetz steht auf der anderen Seite',
        ],
        // Innerer Konflikt: Satz mit Verb an ERSTER Stelle — folgt immer auf "insgeheim"
        inner: [
          'fürchtet {pro}, dass genau das {obj} zerstören wird',
          'weiß {pro} nicht, ob {pro} das Ziel will — oder nur die Flucht davor',
          'glaubt {pro} selbst nicht daran, es verdient zu haben',
          'hofft {pro}, dass es unmöglich ist — dann müsste {pro} es nie zu Ende bringen',
          'hat {pro} nie verwunden, was damals geschah',
          'schämt {pro} sich dafür, wie sehr {pro} es will',
          'fragt {pro} sich, ob {pro} damit nur einen alten Fehler wiedergutmachen will',
          'wartet {pro} nur auf einen Grund, endlich aufgeben zu dürfen',
          'fürchtet {pro} den Tag, an dem niemand mehr da ist, dem {pro} etwas beweisen muss',
          'ahnt {pro}, dass die Wahrheit schlimmer wäre als jede Lüge',
        ],
        // Nebensatz-Fragment mit Verb am ENDE — folgt immer auf "Als {pro}".
        // Muss zu jeder Figur passen (kein Berufsbezug).
        action: [
          'einen Umschlag ohne Absender öffnet',
          'ein altes Foto aus dem Rahmen löst',
          'zum ersten Mal seit Jahren nach Hause zurückkehrt',
          'die letzte Kiste vom Dachboden holt',
          'einen Fremden um Hilfe bittet',
          'mitten in der Nacht einen Anruf erhält',
          'das Schloss zum Arbeitszimmer aufbricht',
          'der Sache endgültig abschwören will',
          'den ersten echten Hinweis in den Händen hält',
          'beinahe schon am Ziel ist',
        ],
        // Hauptsatz mit Verb an ERSTER Stelle — folgt immer auf den vorangestellten "Als …,"-Satz
        twist: [
          'taucht {poss}e totgeglaubte Schwester auf',
          'findet {pro} einen Brief, der nie abgeschickt wurde',
          'bietet ausgerechnet {poss} ärgster Rivale {dat} Hilfe an',
          'steht plötzlich die Person vor der Tür, die {pro} am meisten fürchtet',
          'entdeckt {pro}, dass jemand {obj} seit Wochen beobachtet',
          'stellt sich heraus, dass die halbe Geschichte erlogen war',
          'verschwindet der einzige Zeuge spurlos',
          'bekommt {pro} ein Angebot, das alles einfacher machen und {obj} alles kosten würde',
          'erkennt {pro} die Handschrift wieder',
          'bricht im Archiv ein Feuer aus',
          'gesteht {dat} der Mensch, dem {pro} am meisten vertraut, eine Lüge',
          'fällt {dat} auf, dass {pro} von Anfang an Teil der Geschichte war',
        ],
        // Ganzer Schlusssatz (Verb an zweiter Stelle), klein geschrieben, endet mit Punkt.
        // Regel: immer ein Dilemma — die Figur muss zwischen zwei Dingen wählen, die ihr beide wichtig sind.
        turn: [
          'auf einmal muss {pro} entscheiden, wem {pro} noch trauen kann.',
          'jetzt hängt alles davon ab, was {pro} als Nächstes verschweigt.',
          'plötzlich steht {pro} zwischen dem, was {pro} versprochen hat, und dem, was richtig wäre.',
          'nun muss {pro} wählen: die Wahrheit oder die Menschen, die {pro} liebt.',
          'auf einmal ist der Preis für das Ziel jemand, den {pro} nicht opfern will.',
          'jetzt kann {pro} nur eines retten: das alte Leben oder das neue.',
          'plötzlich muss {pro} entscheiden, ob manche Dinge besser begraben bleiben.',
          'nun steht {pro} vor der Frage, wie viel von sich selbst {pro} dafür aufgeben will.',
        ],
      },
    },
    en: {
      templates: [
        '{char} wants to {goal}, but {obstacle}. And secretly, {inner}. When {pro} {action}, {twist} — and {turn}',
        '{char} has one goal: to {goal}. But {obstacle}. Secretly, {inner}. When {pro} {action}, {twist}. {turn}',
        'For years, {char} has wanted to {goal} — but {obstacle}. Secretly, {inner}. When {pro} {action}, {twist}. {turn}',
        '{char} finally wants to {goal}. But {obstacle} — and secretly, {inner}. When {pro} {action}, {twist}. {turn}',
        '{char} wants to {goal}, but {obstacle}. And secretly, {inner}. Then, when {pro} {action}, {twist} — and {turn}',
      ],
      pools: {
        // noun phrase, lowercase article (sentence starts are auto-capitalized)
        char: [
          { text: 'a young cartographer', pro: 'she', obj: 'her', dat: 'her', poss: 'her' },
          { text: 'an aging smuggler', pro: 'he', obj: 'him', dat: 'him', poss: 'his' },
          { text: 'a widowed lighthouse keeper', pro: 'she', obj: 'her', dat: 'her', poss: 'her' },
          { text: 'a village doctor who never left', pro: 'he', obj: 'him', dat: 'him', poss: 'his' },
          { text: 'a restorer of old paintings', pro: 'she', obj: 'her', dat: 'her', poss: 'her' },
          { text: 'a quiet archivist', pro: 'he', obj: 'him', dat: 'him', poss: 'his' },
          { text: 'a chef with no sense of smell', pro: 'she', obj: 'her', dat: 'her', poss: 'her' },
          { text: 'a young priest with gambling debts', pro: 'he', obj: 'him', dat: 'him', poss: 'his' },
          { text: 'a retired detective', pro: 'she', obj: 'her', dat: 'her', poss: 'her' },
          { text: 'a watchmaker who stopped taking commissions', pro: 'he', obj: 'him', dat: 'him', poss: 'his' },
          { text: 'a ferrywoman on the last river before the border', pro: 'she', obj: 'her', dat: 'her', poss: 'her' },
          { text: 'a con man who almost got caught', pro: 'he', obj: 'him', dat: 'him', poss: 'his' },
          { text: 'a botanist on one last expedition', pro: 'she', obj: 'her', dat: 'her', poss: 'her' },
          { text: 'a night guard at the natural history museum', pro: 'he', obj: 'him', dat: 'him', poss: 'his' },
          { text: 'an heiress who never knew about the inheritance', pro: 'she', obj: 'her', dat: 'her', poss: 'her' },
        ],
        // bare verb phrase — always follows "wants to" / "has wanted to"
        goal: [
          'find a lost city',
          'pay off {poss} family\'s debts',
          'prove the accident was no accident',
          'keep a promise {pro} made twenty years ago',
          'buy back the farm {pro} grew up on',
          'speak to {poss} brother one last time',
          'find out who wrote the letters',
          'leave town before winter comes',
          'clear {poss} father\'s name',
          'sell the house where it all happened',
          'swap back a forgery before anyone notices',
          'start over somewhere no one knows {obj}',
        ],
        // external conflict: full clause — always follows "but".
        // Must fit ANY goal (no references to clients, investigations, etc.).
        obstacle: [
          'there is only one summer left to do it',
          'the last person who tried never came back',
          'it would mean admitting an old debt',
          'the only person who could help hates {obj}',
          'half the village wants to stop exactly that',
          '{pro} can\'t afford it — and can\'t get the money legally',
          '{poss} own family stands in the way',
          'no one can ever know {pro} is even trying',
          '{pro} has told everyone that chapter is closed',
          'the only one who knows the truth is dying',
          'every lead points to a man who officially never existed',
          'the law is on the other side',
        ],
        // internal conflict: full clause starting with {pro} — always follows "secretly,"
        inner: [
          '{pro} fears this very search will destroy {obj}',
          '{pro} doesn\'t know if {pro} wants the goal — or just the escape it offers',
          '{pro} doesn\'t believe {pro} deserves it',
          '{pro} hopes it\'s impossible — then {pro} would never have to finish it',
          '{pro} never got over what happened back then',
          '{pro} is ashamed of how badly {pro} wants it',
          '{pro} wonders if {pro} is only trying to undo an old mistake',
          '{pro} is waiting for a reason to give up',
          '{pro} dreads the day there\'s no one left to prove anything to',
          '{pro} suspects the truth would be worse than any lie',
        ],
        // verb phrase, third person singular — always follows "when {pro}".
        // Must fit any character (no profession-specific actions).
        action: [
          'opens an envelope with no return address',
          'pries an old photograph out of its frame',
          'returns home for the first time in years',
          'brings down the last box from the attic',
          'asks a stranger for help',
          'gets a phone call in the middle of the night',
          'breaks the lock on the study',
          'is about to walk away from it all',
          'holds the first real clue in {poss} hands',
          'is almost there at last',
        ],
        // full clause — always follows the fronted "when …," clause
        twist: [
          '{poss} long-dead sister turns up',
          '{pro} finds a letter that was never sent',
          'of all people, {poss} fiercest rival offers to help',
          'the person {pro} fears most is standing at the door',
          '{pro} discovers someone has been watching {obj} for weeks',
          'it turns out half the story was a lie',
          'the only witness vanishes without a trace',
          '{pro} gets an offer that would make everything easier — and cost everything',
          '{pro} recognizes the handwriting',
          'a fire breaks out in the archive',
          'the one person {pro} trusts most confesses to a lie',
          '{pro} realizes {pro} was part of the story all along',
        ],
        // complete final sentence, lowercase, ends with a period.
        // Rule: always a dilemma — the character must choose between two things they both care about.
        turn: [
          'suddenly {pro} has to decide who {pro} can still trust.',
          'now everything depends on what {pro} hides next.',
          'suddenly {pro} is caught between what {pro} promised and what would be right.',
          'now {pro} must choose: the truth, or the people {pro} loves.',
          'suddenly the price of the goal is someone {pro} refuses to sacrifice.',
          'now {pro} can save only one thing — the old life or the new one.',
          'suddenly {pro} has to decide whether some things are better left buried.',
          'now {pro} has to ask how much of {obj}self {pro} is willing to give up.',
        ],
      },
    },
  },
};

const IDEA_NOTE_COLORS = ['#c8a2ff', '#ffd479', '#7ee0a0', '#7ec8ff', '#ff9eb1'];

function ideaEsc(s) {
  return String(s || '')
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;')
    .replace(/'/g, '&#39;');
}
function ideaGenId() { return Date.now().toString(36) + Math.random().toString(36).slice(2, 7); }
function ideaStage() { return document.getElementById('idea-stage'); }

function renderIdeas() {
  const page = document.getElementById('page-ideas');
  if (!page) return;
  flowClearTimer();
  ideaSetFocus(null);
  page.innerHTML =
    '<div class="page-header"><h1>' + t('nav.ideas') + '</h1></div>' +
    '<section class="idea-block" data-block="find">' +
      '<h2 class="idea-block-title">' + t('ideas.section.find') + '</h2>' +
      '<div id="idea-find-body"></div>' +
    '</section>' +
    '<div class="idea-divider" role="separator"></div>' +
    '<section class="idea-block" data-block="flow">' +
      '<h2 class="idea-block-title">' + t('ideas.section.flow') + '</h2>' +
      '<div id="idea-flow-body"></div>' +
    '</section>';
  renderIdeasFind();
  renderFlow();
}

// Opening a card makes its content take over the whole Spark page: the other
// block, the divider and the block heading are hidden (CSS, via these classes).
// The cards' own back buttons return to the overview through ideaHome/flowHome.
function ideaSetFocus(block) {
  const page = document.getElementById('page-ideas');
  if (!page) return;
  page.classList.toggle('idea-focus-find', block === 'find');
  page.classList.toggle('idea-focus-flow', block === 'flow');
  if (block) page.scrollTop = 0;
}

function renderIdeasFind() {
  const body = document.getElementById('idea-find-body');
  if (!body) return;
  body.innerHTML =
    '<div class="idea-intro">' + t('ideas.tagline') + '</div>' +
    '<div class="idea-stage" id="idea-stage"></div>';
  ideaHome();
}

function ideaHome() {
  ideaSetFocus(null);
  const meta = IDEA_WORKSHOP_META[currentLang] || IDEA_WORKSHOP_META.en;
  const stage = ideaStage();
  if (!stage) return;
  stage.innerHTML =
    '<div class="idea-lead">' + t('ideas.have.title') + '</div>' +
    '<div class="idea-pick-grid" id="idea-pick-grid"></div>';
  const grid = stage.querySelector('#idea-pick-grid');
  IDEA_STARTERS.forEach(key => {
    const m = meta[key];
    const b = document.createElement('button');
    b.className = 'idea-pick';
    b.innerHTML =
      '<span class="idea-pick-ic">' + IDEA_ICONS[m.icon] + '</span>' +
      '<span class="idea-pick-txt"><span class="idea-pick-t">' + m.title + '</span>' +
      '<span class="idea-pick-s">' + m.sub + '</span></span>';
    b.addEventListener('click', () => {
      ideaSetFocus('find');
      if (key === 'ideapool') ideaPoolStageRender();
      else if (key === 'generator') ideaGeneratorStageRender();
      else if (key === 'brainstorming') ideaBrainstormingStageRender();
      else if (key === 'redthread') ideaRedThreadStageRender();
      else ideaWorkshopRender(key);
    });
    grid.appendChild(b);
  });
}

// Brainstorming idea tree, inline within the "Find & Develop Ideas" stage —
// same back-button pattern (bottom-left) as the other starter cards.
function ideaBrainstormingStageRender() {
  const stage = ideaStage();
  if (!stage) return;
  stage.innerHTML =
    '<div class="idea-lead-row">' +
      '<div class="idea-lead">' + t('nav.brainstorming') + '</div>' +
      '<button class="btn-primary" id="bs2-add-root">' + t('brainstorming.add') + '</button>' +
    '</div>' +
    '<div class="bs2-tree" id="bs2-tree"></div>' +
    '<div class="idea-actions"><button class="idea-ghost" id="idea-bs2-back">' + t('ideas.back') + '</button></div>';
  stage.querySelector('#idea-bs2-back').addEventListener('click', ideaHome);
  stage.querySelector('#bs2-add-root').addEventListener('click', () => {
    const id = Date.now().toString(36) + Math.random().toString(36).slice(2, 5);
    ideaMap.nodes.push({ id, parentId: null, type: 'root', text: '', prompt: null });
    saveProject();
    renderBrainstorming();
    const newText = document.querySelector(`#bs2-tree [data-node-id="${id}"] .bs2-text`);
    if (newText) newText.focus();
  });
  renderBrainstorming();
}

// "Find the Red Thread", inline within the "Find & Develop Ideas" stage.
// The writer phrases scenes they already have as "X wants Y, but Z"; the Ys
// (wants) and Zs (obstacles) are pulled into a live panel to surface a
// throughline, which they name in the takeaway box.
function ideaRedThreadStageRender() {
  const stage = ideaStage();
  if (!stage) return;
  stage.innerHTML =
    '<div class="idea-lead-row">' +
      '<div class="idea-lead">' + t('redthread.title') + '</div>' +
    '</div>' +
    '<div class="idea-dev-stakes rt-exercise"><span>' + t('redthread.exercise') + '</span></div>' +
    '<div class="rt-scenes" id="rt-scenes"></div>' +
    '<button class="idea-ghost rt-add" id="rt-add">' + t('redthread.add') + '</button>' +
    '<div class="rt-thread" id="rt-thread"></div>' +
    '<div class="rt-takeaway">' +
      '<div class="idea-dev-conclusion-label">' + t('redthread.takeaway.label') + '</div>' +
      '<textarea class="idea-answer idea-dev-conclusion" id="rt-takeaway" rows="4" placeholder="' + ideaEsc(t('redthread.takeaway.placeholder')) + '">' + ideaEsc(redThread.takeaway) + '</textarea>' +
    '</div>' +
    '<div class="idea-actions"><button class="idea-ghost" id="idea-rt-back">' + t('ideas.back') + '</button></div>';

  stage.querySelector('#idea-rt-back').addEventListener('click', ideaHome);
  stage.querySelector('#rt-add').addEventListener('click', () => {
    redThread.scenes.push(redThreadScene());
    saveProject();
    renderRedThreadScenes();
  });
  const takeaway = stage.querySelector('#rt-takeaway');
  takeaway.addEventListener('input', () => { redThread.takeaway = takeaway.value; autoResize(takeaway); saveProjectDebounced(); });
  requestAnimationFrame(() => autoResize(takeaway));
  renderRedThreadScenes();
}

// Rebuilds the scene cards (used on add/remove, which change the DOM structure).
// Typing inside a card updates data + the thread panel only, so focus is kept.
let rtDragFrom = null; // index of the scene being dragged
function renderRedThreadScenes() {
  const wrap = document.getElementById('rt-scenes');
  if (!wrap) return;
  wrap.innerHTML = '';
  const canDelete = redThread.scenes.length > 1;
  redThread.scenes.forEach((sc, i) => {
    const card = document.createElement('div');
    card.className = 'rt-scene';
    card.innerHTML =
      '<div class="rt-scene-num" title="' + ideaEsc(t('char.section.reorder')) + '">' + (i + 1) + '</div>' +
      '<div class="rt-scene-body">' +
        '<textarea class="rt-desc" rows="1" placeholder="' + ideaEsc(t('redthread.desc')) + '">' + ideaEsc(sc.desc) + '</textarea>' +
        '<div class="rt-sentence">' +
          '<textarea class="rt-in rt-x" data-k="x" rows="1" placeholder="' + ideaEsc(t('redthread.x')) + '">' + ideaEsc(sc.x) + '</textarea>' +
          '<span class="rt-word">' + t('redthread.connector.wants') + '</span>' +
          '<textarea class="rt-in rt-y" data-k="y" rows="1" placeholder="' + ideaEsc(t('redthread.y')) + '">' + ideaEsc(sc.y) + '</textarea>' +
          '<span class="rt-word">, ' + t('redthread.connector.but') + '</span>' +
          '<textarea class="rt-in rt-z" data-k="z" rows="1" placeholder="' + ideaEsc(t('redthread.z')) + '">' + ideaEsc(sc.z) + '</textarea>' +
          '<span class="rt-word">.</span>' +
        '</div>' +
      '</div>' +
      (canDelete ? '<button class="rt-del" title="' + ideaEsc(t('redthread.remove')) + '">&times;</button>' : '');
    const desc = card.querySelector('.rt-desc');
    desc.addEventListener('input', () => {
      redThread.scenes[i].desc = desc.value;
      autoResize(desc);
      saveProjectDebounced();
    });
    card.querySelectorAll('.rt-in').forEach(inp => {
      inp.addEventListener('input', () => {
        redThread.scenes[i][inp.dataset.k] = inp.value;
        autoResize(inp);
        renderRedThreadThread();
        saveProjectDebounced();
      });
    });
    const del = card.querySelector('.rt-del');
    if (del) del.addEventListener('click', () => {
      redThread.scenes.splice(i, 1);
      saveProject();
      renderRedThreadScenes();
    });

    // Drag & drop reordering — the number badge is the handle, so clicks
    // still land in the card's text fields.
    const num = card.querySelector('.rt-scene-num');
    card.draggable = false;
    num.addEventListener('mousedown', () => { card.draggable = true; });
    num.addEventListener('mouseup', () => { card.draggable = false; });
    card.addEventListener('dragstart', e => {
      if (!card.draggable) { e.preventDefault(); return; }
      rtDragFrom = i;
      e.dataTransfer.effectAllowed = 'move';
      setTimeout(() => card.classList.add('dragging'), 0);
    });
    card.addEventListener('dragend', () => {
      card.draggable = false;
      card.classList.remove('dragging');
      wrap.querySelectorAll('.rt-scene').forEach(c => c.classList.remove('drag-over'));
    });
    card.addEventListener('dragover', e => {
      if (rtDragFrom === null) return;
      e.preventDefault();
      if (rtDragFrom !== i) card.classList.add('drag-over');
    });
    card.addEventListener('dragleave', () => card.classList.remove('drag-over'));
    card.addEventListener('drop', e => {
      e.preventDefault();
      card.classList.remove('drag-over');
      if (rtDragFrom === null || rtDragFrom === i) return;
      const [moved] = redThread.scenes.splice(rtDragFrom, 1);
      redThread.scenes.splice(i, 0, moved);
      rtDragFrom = null;
      saveProject();
      renderRedThreadScenes();
    });

    wrap.appendChild(card);
  });
  requestAnimationFrame(() => wrap.querySelectorAll('.rt-desc, .rt-in').forEach(autoResize));
  renderRedThreadThread();
}

// Live panel collecting the Ys (wants) and Zs (obstacles) across all scenes —
// the exercise's payoff: seeing them side by side hints at the throughline.
function renderRedThreadThread() {
  const el = document.getElementById('rt-thread');
  if (!el) return;
  const ys = redThread.scenes.map(s => s.y.trim()).filter(Boolean);
  const zs = redThread.scenes.map(s => s.z.trim()).filter(Boolean);
  if (!ys.length && !zs.length) {
    el.innerHTML = '<div class="rt-thread-empty">' + t('redthread.thread.empty') + '</div>';
    return;
  }
  const col = (label, items) =>
    '<div class="rt-thread-col">' +
      '<div class="rt-thread-label">' + label + '</div>' +
      (items.length
        ? items.map(x => '<div class="rt-thread-chip">' + ideaEsc(x) + '</div>').join('')
        : '<div class="rt-thread-empty">—</div>') +
    '</div>';
  el.innerHTML =
    '<div class="rt-thread-hint">' + t('redthread.thread.hint') + '</div>' +
    '<div class="rt-thread-cols">' +
      col(t('redthread.thread.ys'), ys) +
      col(t('redthread.thread.zs'), zs) +
    '</div>';
}

// Idea Pool, inline within the "Find & Develop Ideas" stage: a back button
// (same pattern as the guided workshops) plus the pool itself rendered into
// a sub-container.
function ideaPoolStageRender() {
  const stage = ideaStage();
  if (!stage) return;
  stage.innerHTML =
    '<div id="idea-pool-inline"></div>' +
    '<div class="idea-actions idea-pool-stage-foot">' +
      '<button class="idea-ghost" id="idea-pool-back">' + t('ideas.back') + '</button>' +
    '</div>';
  stage.querySelector('#idea-pool-back').addEventListener('click', ideaHome);
  renderIdeaPool(stage.querySelector('#idea-pool-inline'));
}

// ── Idea generator, inline within the "Find & Develop Ideas" stage ──
// Rolls a multi-sentence story blurb from GEN_CONTENT. Slots can be locked
// (survive "reroll all") and rerolled individually. State is deliberately
// RAM-only, like the flow warm-ups — only blurbs saved to the idea pool last.
let genState = { mode: 'story', tplIdx: -1, picks: {}, locks: {} };
// picks: slot -> index into its pool; locks: slot -> true while locked

const GEN_LOCK_ICONS = {
  locked: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.75" stroke-linecap="round" stroke-linejoin="round"><rect x="5" y="11" width="14" height="9" rx="2"/><path d="M8 11V7a4 4 0 0 1 8 0v4"/></svg>',
  open:   '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.75" stroke-linecap="round" stroke-linejoin="round"><rect x="5" y="11" width="14" height="9" rx="2"/><path d="M8 11V7a4 4 0 0 1 8 0"/></svg>',
};

function genData() {
  const mode = GEN_CONTENT[genState.mode];
  return mode[currentLang] || mode.en;
}

// Pool slots used by a template, in blurb order. Grammar placeholders like
// {pro} fall through the pools check and stay out of the list.
function genTplSlots(tpl) {
  const pools = genData().pools;
  const slots = [];
  (tpl.match(/\{\w+\}/g) || []).forEach(m => {
    const name = m.slice(1, -1);
    if (pools[name] && !slots.includes(name)) slots.push(name);
  });
  return slots;
}

function genRandIdx(len, exclude) {
  if (len <= 1) return 0;
  let i;
  do { i = Math.floor(Math.random() * len); } while (i === exclude);
  return i;
}

function genRollAll() {
  const d = genData();
  genState.tplIdx = genRandIdx(d.templates.length, genState.tplIdx);
  genTplSlots(d.templates[genState.tplIdx]).forEach(slot => {
    if (genState.locks[slot] && genState.picks[slot] != null) return;
    genState.picks[slot] = genRandIdx(d.pools[slot].length, genState.picks[slot]);
  });
}

function genSubst(text, ch) {
  return text
    .replaceAll('{pro}', ch.pro)
    .replaceAll('{obj}', ch.obj)
    .replaceAll('{dat}', ch.dat)
    .replaceAll('{poss}', ch.poss);
}

// Assembles the blurb from the current template + picks. Returns { html, text }:
// html wraps each slot in a span for highlighting; text is the plain version
// for the idea pool. Sentence starts are auto-capitalized, so pool entries stay
// lowercase and the same entry works after both ". " and "— ".
function genBlurb() {
  const d = genData();
  const tpl = d.templates[genState.tplIdx];
  const ch = d.pools.char[genState.picks.char] || d.pools.char[0];
  let html = '', text = '', capNext = true;
  tpl.split(/(\{\w+\})/).forEach(part => {
    if (!part) return;
    let s = part, slot = null;
    const m = part.match(/^\{(\w+)\}$/);
    if (m && d.pools[m[1]]) {
      slot = m[1];
      const entry = d.pools[slot][genState.picks[slot]];
      s = slot === 'char' ? entry.text : entry;
    }
    s = genSubst(s, ch);
    if (capNext && /\p{L}/u.test(s)) {
      s = s.replace(/\p{L}/u, c => c.toUpperCase());
      capNext = false;
    }
    if (/[.!?]["»)]?\s*$/.test(s)) capNext = true;
    text += s;
    html += slot
      ? '<span class="gen-slot' + (genState.locks[slot] ? ' locked' : '') + '" data-slot="' + slot + '">' + ideaEsc(s) + '</span>'
      : ideaEsc(s);
  });
  return { html, text };
}

function ideaGeneratorStageRender() {
  const stage = ideaStage();
  if (!stage) return;
  const d = genData();
  // First visit — or picks left over from another language whose pools are
  // shorter: start from a fresh roll so the blurb is always complete.
  const stale = genState.tplIdx < 0 || genState.tplIdx >= d.templates.length ||
    genTplSlots(d.templates[genState.tplIdx]).some(s => genState.picks[s] == null || genState.picks[s] >= d.pools[s].length);
  if (stale) {
    genState = { mode: genState.mode, tplIdx: -1, picks: {}, locks: {} };
    genRollAll();
  }
  const meta = (IDEA_WORKSHOP_META[currentLang] || IDEA_WORKSHOP_META.en).generator;
  const slots = genTplSlots(d.templates[genState.tplIdx]);
  stage.innerHTML =
    '<div class="idea-lead">' + meta.title + '</div>' +
    '<div class="gen-blurb">' + genBlurb().html + '</div>' +
    '<div class="gen-chips">' +
      slots.map(slot => {
        const locked = !!genState.locks[slot];
        return '<div class="gen-chip' + (locked ? ' locked' : '') + '" data-slot="' + slot + '">' +
          '<span class="gen-chip-label">' + t('gen.slot.' + slot) + '</span>' +
          '<button class="gen-chip-btn gen-roll" title="' + ideaEsc(t('gen.reroll.one')) + '">&#10227;</button>' +
          '<button class="gen-chip-btn gen-lock" title="' + ideaEsc(t(locked ? 'gen.unlock' : 'gen.lock')) + '">' + GEN_LOCK_ICONS[locked ? 'locked' : 'open'] + '</button>' +
        '</div>';
      }).join('') +
    '</div>' +
    '<div class="idea-actions">' +
      '<button class="idea-ghost" id="gen-back">' + t('ideas.back') + '</button>' +
      '<div class="idea-spacer"></div>' +
      '<button class="idea-ghost" id="gen-save">' + t('gen.save') + '</button>' +
      '<button class="idea-next" id="gen-reroll">' + t('gen.reroll') + '</button>' +
    '</div>';

  stage.querySelector('#gen-back').addEventListener('click', ideaHome);
  stage.querySelector('#gen-reroll').addEventListener('click', () => { genRollAll(); ideaGeneratorStageRender(); });
  stage.querySelector('#gen-save').addEventListener('click', () => {
    // The blurb is body text, not a headline — it goes into the note field;
    // the title stays empty for the writer to name the idea.
    ideaPoolAdd('', genBlurb().text);
    const btn = stage.querySelector('#gen-save');
    btn.disabled = true;
    btn.textContent = t('gen.saved');
  });
  stage.querySelectorAll('.gen-chip').forEach(chip => {
    const slot = chip.dataset.slot;
    const span = () => stage.querySelector('.gen-slot[data-slot="' + slot + '"]');
    // A manual reroll works on locked slots too — the lock only guards "reroll all".
    chip.querySelector('.gen-roll').addEventListener('click', () => {
      genState.picks[slot] = genRandIdx(genData().pools[slot].length, genState.picks[slot]);
      ideaGeneratorStageRender();
    });
    chip.querySelector('.gen-lock').addEventListener('click', () => {
      genState.locks[slot] = !genState.locks[slot];
      ideaGeneratorStageRender();
    });
    // Hovering a chip highlights the text it controls.
    chip.addEventListener('mouseenter', () => { const sp = span(); if (sp) sp.classList.add('hl'); });
    chip.addEventListener('mouseleave', () => { const sp = span(); if (sp) sp.classList.remove('hl'); });
  });
}

// ── Guided workshops ("Develop the Initial Idea", "Who Is My Character") ──
function ideaWorkshopRender(name) {
  const fields = IDEA_WORKSHOP_FIELDS[name][currentLang] || IDEA_WORKSHOP_FIELDS[name].en;
  const stage = ideaStage();
  if (!stage) return;
  const ws = ideaWorkshops[name];
  const step = ws.step;
  const f = fields[step];
  const fd = ws.fields[step];

  const tabs = fields.map((field, i) => {
    const filled = ws.fields[i].conclusion.trim() || ws.fields[i].notes.trim();
    return '<button class="idea-dev-tab' + (i === step ? ' on' : '') + (filled ? ' filled' : '') + '" data-i="' + i + '">' + (i + 1) + '</button>';
  }).join('');

  const sidebarItems = fields.map((field, i) => {
    const c = ws.fields[i].conclusion.trim();
    return '<div class="idea-dev-sum-item' + (i === step ? ' active' : '') + '">' +
      '<div class="idea-dev-sum-num">' + (i + 1) + '</div>' +
      '<div class="idea-dev-sum-body">' +
        '<div class="idea-dev-sum-title">' + ideaEsc(field.conclusionLabel) + '</div>' +
        '<div class="idea-dev-sum-text" id="idea-dev-sum-text-' + i + '">' +
          (c ? ideaEsc(c) : '<span class="idea-dev-sum-empty">' + t('ideas.develop.empty') + '</span>') +
        '</div>' +
      '</div>' +
    '</div>';
  }).join('');

  const bodyHtml = f.structured
    ? '<div class="idea-dev-bme">' +
        f.parts.map(p => (
          '<div class="idea-dev-bme-col">' +
            '<div class="idea-dev-bme-label">' + ideaEsc(p.label) + '</div>' +
            '<div class="idea-dev-bme-hint">' + ideaEsc(p.hint) + '</div>' +
            '<textarea class="idea-answer idea-dev-bme-area" data-part="' + p.key + '" rows="5" placeholder="' + ideaEsc(p.placeholder) + '">' + ideaEsc(fd.parts[p.key] || '') + '</textarea>' +
          '</div>'
        )).join('') +
      '</div>' +
      (f.stakesPrompt ? '<div class="idea-dev-stakes">' + ideaEsc(f.stakesPrompt) + '</div>' : '')
    : f.simple
    ? '<textarea class="idea-answer idea-dev-conclusion" id="idea-dev-conclusion" rows="6" placeholder="' + ideaEsc(f.conclusionPlaceholder) + '">' + ideaEsc(fd.conclusion) + '</textarea>'
    : f.list
    ? '<div class="idea-dev-list" id="idea-dev-list">' +
        (fd.items || []).map((it, i) =>
          '<div class="idea-dev-list-item' + (it.done ? ' done' : '') + '" data-i="' + i + '">' +
            '<input type="checkbox" class="idea-dev-list-check"' + (it.done ? ' checked' : '') + '>' +
            '<input type="text" class="idea-dev-list-text" value="' + ideaEsc(it.text) + '">' +
            '<button class="idea-dev-list-del" title="' + ideaEsc(t('ideas.develop.list.remove')) + '">&times;</button>' +
          '</div>'
        ).join('') +
        '<div class="idea-dev-list-addrow">' +
          '<span class="idea-dev-list-plus">+</span>' +
          '<input type="text" class="idea-dev-list-add" id="idea-dev-list-add" placeholder="' + ideaEsc(t('ideas.develop.list.add')) + '">' +
        '</div>' +
      '</div>' +
      '<div class="idea-dev-conclusion-label">' + ideaEsc(f.conclusionLabel) + '</div>' +
      '<textarea class="idea-answer idea-dev-conclusion" id="idea-dev-conclusion" rows="3" placeholder="' + ideaEsc(f.conclusionPlaceholder) + '">' + ideaEsc(fd.conclusion) + '</textarea>'
    : '<textarea class="idea-answer idea-dev-notes" id="idea-dev-notes" rows="4" placeholder="' + ideaEsc(f.notesPlaceholder) + '">' + ideaEsc(fd.notes) + '</textarea>' +
      '<div class="idea-dev-conclusion-label">' + ideaEsc(f.conclusionLabel) + '</div>' +
      '<textarea class="idea-answer idea-dev-conclusion" id="idea-dev-conclusion" rows="3" placeholder="' + ideaEsc(f.conclusionPlaceholder) + '">' + ideaEsc(fd.conclusion) + '</textarea>';

  stage.innerHTML =
    '<div class="idea-dev-layout">' +
      '<div class="idea-dev-main">' +
        '<div class="idea-dev-tabs">' + tabs + '</div>' +
        '<div class="idea-dev-field-title">' + t('ideas.develop.field') + ' ' + (step + 1) + ': ' + ideaEsc(f.title) + '</div>' +
        '<div class="idea-dev-instructions">' + f.instructions.map(p => '<p>' + ideaEsc(p) + '</p>').join('') + '</div>' +
        bodyHtml +
        '<div class="idea-actions">' +
          (step > 0
            ? '<button class="idea-ghost" id="idea-dev-back">' + t('ideas.back') + '</button>'
            : '<button class="idea-ghost" id="idea-dev-home">' + t('ideas.back') + '</button>') +
          '<div class="idea-spacer"></div>' +
          (step < fields.length - 1
            ? '<button class="idea-next" id="idea-dev-next">' + t('ideas.next') + '</button>'
            : '<button class="idea-next" id="idea-dev-finish">' + t('ideas.develop.finish') + '</button>') +
        '</div>' +
      '</div>' +
      '<div class="idea-dev-sidebar">' +
        '<div class="idea-dev-sidebar-title">' + t('ideas.develop.sidebar.title') + '</div>' +
        sidebarItems +
      '</div>' +
    '</div>';

  const notesEl = stage.querySelector('#idea-dev-notes');
  if (notesEl) {
    autoResize(notesEl);
    notesEl.addEventListener('input', () => { fd.notes = notesEl.value; autoResize(notesEl); saveProjectDebounced(); });
  }

  const refreshSummary = () => {
    const sumText = stage.querySelector('#idea-dev-sum-text-' + step);
    if (sumText) sumText.innerHTML = fd.conclusion.trim() ? ideaEsc(fd.conclusion) : '<span class="idea-dev-sum-empty">' + t('ideas.develop.empty') + '</span>';
    const tab = stage.querySelector('.idea-dev-tab[data-i="' + step + '"]');
    if (tab) tab.classList.toggle('filled', !!(fd.conclusion.trim() || fd.notes.trim()));
  };

  if (f.list) {
    // Keep fd.notes in sync (joined item texts) so the "filled" tab dot and any
    // legacy readers of `notes` keep working without changes.
    const syncNotes = () => { fd.notes = (fd.items || []).map(it => it.text).filter(s => s.trim()).join('\n'); };
    stage.querySelectorAll('.idea-dev-list-item').forEach(row => {
      const i = parseInt(row.dataset.i, 10);
      const check = row.querySelector('.idea-dev-list-check');
      const text = row.querySelector('.idea-dev-list-text');
      const del = row.querySelector('.idea-dev-list-del');
      check.addEventListener('change', () => {
        fd.items[i].done = check.checked;
        row.classList.toggle('done', check.checked);
        saveProjectDebounced();
      });
      text.addEventListener('input', () => {
        fd.items[i].text = text.value;
        syncNotes();
        saveProjectDebounced();
        refreshSummary();
      });
      text.addEventListener('keydown', e => {
        if (e.key === 'Enter') {
          e.preventDefault();
          const add = stage.querySelector('#idea-dev-list-add');
          if (add) add.focus();
        }
      });
      del.addEventListener('click', () => {
        fd.items.splice(i, 1);
        syncNotes();
        saveProjectDebounced();
        ideaWorkshopRender(name);
      });
    });
    const addInput = stage.querySelector('#idea-dev-list-add');
    if (addInput) {
      addInput.addEventListener('keydown', e => {
        if (e.key === 'Enter' && addInput.value.trim()) {
          e.preventDefault();
          fd.items = fd.items || [];
          fd.items.push({ text: addInput.value.trim(), done: false });
          syncNotes();
          saveProjectDebounced();
          refreshSummary();
          ideaWorkshopRender(name);
          const add = stage.querySelector('#idea-dev-list-add');
          if (add) add.focus();
        }
      });
    }
  }

  if (f.structured) {
    stage.querySelectorAll('.idea-dev-bme-area').forEach(area => {
      autoResize(area);
      area.addEventListener('input', () => {
        fd.parts[area.dataset.part] = area.value;
        fd.conclusion = ideaWorkshopCombineParts(f, fd.parts);
        autoResize(area);
        saveProjectDebounced();
        refreshSummary();
      });
    });
  } else {
    const conclEl = stage.querySelector('#idea-dev-conclusion');
    autoResize(conclEl);
    conclEl.addEventListener('input', () => {
      fd.conclusion = conclEl.value;
      autoResize(conclEl);
      saveProjectDebounced();
      refreshSummary();
    });
  }

  stage.querySelectorAll('.idea-dev-tab').forEach(btn => {
    btn.addEventListener('click', () => { ws.step = parseInt(btn.dataset.i, 10); saveProjectDebounced(); ideaWorkshopRender(name); });
  });
  const backBtn = stage.querySelector('#idea-dev-back');
  if (backBtn) backBtn.addEventListener('click', () => { ws.step--; saveProjectDebounced(); ideaWorkshopRender(name); });
  const homeBtn = stage.querySelector('#idea-dev-home');
  if (homeBtn) homeBtn.addEventListener('click', ideaHome);
  const nextBtn = stage.querySelector('#idea-dev-next');
  if (nextBtn) nextBtn.addEventListener('click', () => { ws.step++; saveProjectDebounced(); ideaWorkshopRender(name); });
  const finishBtn = stage.querySelector('#idea-dev-finish');
  if (finishBtn) finishBtn.addEventListener('click', () => ideaWorkshopFinish(name));
}

function ideaWorkshopFinish(name) {
  const fields = IDEA_WORKSHOP_FIELDS[name][currentLang] || IDEA_WORKSHOP_FIELDS[name].en;
  const meta = (IDEA_WORKSHOP_META[currentLang] || IDEA_WORKSHOP_META.en)[name];
  const ws = ideaWorkshops[name];
  const stage = ideaStage();
  if (!stage) return;
  const bullets = fields.map((f, i) => {
    const c = ws.fields[i].conclusion.trim();
    return c ? '<div class="idea-bullet"><span class="idea-bullet-q">' + ideaEsc(f.conclusionLabel) + '</span>' + ideaEsc(c) + '</div>' : '';
  }).join('');
  // The develop workshop can seed the project: premise → blurb, B/M/E → beats.
  // Only shown when there is something to seed; one-shot (ws.seeded).
  const seedParts = name === 'develop' ? (ws.fields[3].parts || {}) : {};
  const canSeed = name === 'develop' && (
    ws.fields[0].conclusion.trim() ||
    ['beginning', 'middle', 'end'].some(k => (seedParts[k] || '').trim())
  );
  stage.innerHTML =
    '<div class="idea-done-tag">' + t('ideas.done') + '</div>' +
    '<div class="idea-close">' + ideaEsc(meta.doneClose) + '</div>' +
    (bullets || '<div class="idea-meta">' + t('ideas.done.empty') + '</div>') +
    '<div class="idea-actions idea-actions-end">' +
      (name === 'char' ? '<button class="idea-next" id="idea-dev-to-char">' + t('ideas.to.character') + '</button>' : '') +
      (canSeed ? '<button class="idea-next" id="idea-dev-seed" title="' + ideaEsc(t('ideas.seed.title')) + '"' + (ws.seeded ? ' disabled' : '') + '>' + (ws.seeded ? t('ideas.seed.done') : t('ideas.seed')) + '</button>' : '') +
      '<button class="idea-ghost" id="idea-dev-to-notes">' + t('ideas.to.notes') + '</button>' +
      '<button class="idea-ghost" id="idea-dev-restart">' + t('ideas.restart') + '</button>' +
    '</div>';
  stage.querySelector('#idea-dev-restart').addEventListener('click', ideaHome);
  stage.querySelector('#idea-dev-to-notes').addEventListener('click', () => ideaWorkshopSendToNotes(name, fields));
  const toCharBtn = stage.querySelector('#idea-dev-to-char');
  if (toCharBtn) toCharBtn.addEventListener('click', () => ideaWorkshopSaveAsCharacter(fields));
  const seedBtn = stage.querySelector('#idea-dev-seed');
  if (seedBtn) seedBtn.addEventListener('click', () => { ideaWorkshopSeedProject(); seedBtn.disabled = true; seedBtn.textContent = t('ideas.seed.done'); });
}

// Carries the develop workshop's results into the project so the thinking
// doesn't stay trapped in the workshop: the premise becomes the project
// description (only if it's still empty), and beginning/middle/end become
// three free-form beats. Note: while a structure template is selected the
// beats page only shows template beats, so the seeded (phase-less) beats stay
// hidden until "No Template" — they are kept, not lost.
function ideaWorkshopSeedProject() {
  const ws = ideaWorkshops.develop;
  if (ws.seeded) return;
  const premise = ws.fields[0].conclusion.trim();
  if (premise && !projectBlurb.trim()) {
    projectBlurb = premise;
    blurbInput.value = premise;
  }
  const parts = ws.fields[3].parts || {};
  [['beginning', 'ideas.seed.beginning'], ['middle', 'ideas.seed.middle'], ['end', 'ideas.seed.end']]
    .forEach(([k, key], i) => {
      const v = (parts[k] || '').trim();
      if (v) beats.push({ id: Date.now() + i, text: t(key) + ' ' + v, theme: '' });
    });
  ws.seeded = true;
  saveProject();
  renderBeats();
}

function ideaWorkshopSendToNotes(name, fields) {
  const ws = ideaWorkshops[name];
  let y = 40, ci = 0;
  fields.forEach((f, i) => {
    const c = ws.fields[i].conclusion.trim();
    if (!c) return;
    brainstorm.notes.push({ id: Date.now() + i, x: 40, y, text: c, color: IDEA_NOTE_COLORS[ci++ % IDEA_NOTE_COLORS.length] });
    y += 130;
  });
  saveProject();
  renderBrainstorm();
  switchPage('brainstorm');
}

// Turns the char workshop's conclusions into a new Characters page entry, so the
// writer doesn't have to retype what they just worked out.
function ideaWorkshopSaveAsCharacter(fields) {
  const ws = ideaWorkshops.char;
  const description = fields
    .map((f, i) => ws.fields[i].conclusion.trim())
    .filter(Boolean)
    .join('\n\n');
  characters.push({ id: Date.now(), name: '', description, image: null });
  saveProject();
  renderCharacters();
  switchPage('characters');
}

// ══════════════════════════════════
// ── GET WORDS FLOWING (low-stakes warm-up exercises) ──
// ══════════════════════════════════
// Pure practice — nothing here is saved to the project. The point is to lower
// the stakes of starting, so state resets each visit on purpose.
const FLOW_PROMPTS = {
  en: [
    "Someone is waiting for a bus that isn't coming.",
    'A character finds a key that doesn\'t open anything they own.',
    'Two people are stuck in an elevator, and one of them starts laughing.',
    'Someone is rehearsing what they\'re about to say, out loud, alone.',
    'A character is the last one to leave a party.',
    'Someone reads a text message three times before replying.',
    'A character is packing a bag and can\'t decide what matters.',
    'Two strangers recognize each other from somewhere, but can\'t place it.',
  ],
  de: [
    'Jemand wartet auf einen Bus, der nicht kommt.',
    'Eine Figur findet einen Schlüssel, der zu nichts passt, das sie besitzt.',
    'Zwei Menschen stecken im Aufzug fest, und einer fängt an zu lachen.',
    'Jemand probt allein und laut, was er gleich sagen will.',
    'Eine Figur ist die letzte Person, die eine Party verlässt.',
    'Jemand liest eine Nachricht dreimal, bevor er antwortet.',
    'Eine Figur packt eine Tasche und kann sich nicht entscheiden, was wichtig ist.',
    'Zwei Fremde erkennen sich von irgendwoher, können es aber nicht einordnen.',
  ],
};

// Each scene is described in four contrasting "voices", named by how the prose
// feels rather than after any author. All content here is original.
//   Tactile & Tender   — craft, texture, emotion carried by small made things
//   Breathless & Defiant — clipped, high-pressure, first-person nerve under fire
//   Deadpan & Theatrical — dry narrator wit, gothic-comic, stylish timing
//   Caustic & Candid   — opinionated first-person rant, world explained while annoyed
const WRITING_STYLE_SCENES = {
  en: [
    {
      base: 'Nora duels her rival Zane as the great hall burns around them.',
      voices: [
        { label: 'Tactile & Tender', text: "Nora's grandmother had woven her coat-lining with copper thread, one careful row a night, for exactly this — and when Zane's fire-spell broke against her, it slid off the weave like rain off oilcloth. She felt every stitch hold. A rafter came down where her head had been, and she was already inside his reach, driving her shoulder into his ribs. He had grinned like the duel was won. The work her family made for her did what love does: it kept her standing one more breath." },
        { label: 'Breathless & Defiant', text: "Zane threw fire. It broke on my coat and slid off — thank you, Grandmother. He swung. I dropped. The rafter came down where my head had been. He grinned like he'd already won, so I let him think it, then drove my shoulder into his ribs. We don't both walk out of this hall. Fine. I am Not the one who falls." },
        { label: 'Deadpan & Theatrical', text: "The hall was on fire, which Nora felt was a bit much, even for Zane. His fire-spell slid off her copper-threaded coat and accomplished nothing but ruining the curtains. \"You've redecorated,\" she observed, ducking a blow as a rafter obligingly fell where her head had been. Zane snarled something about destiny. She drove her shoulder into his ribs, mostly to make him stop talking." },
        { label: 'Caustic & Candid', text: "Everyone romanticizes a duel to the death, and everyone is an idiot, because nobody mentions the smoke. Zane was flinging a forbidden fire-rite that'll cost him his soul in a decade — not that the showoff thinks that far ahead — and it slid right off the coat my grandmother threaded with copper. A rafter nearly settled the matter for both of us. So I quit fencing like a gentlewoman and drove my shoulder into his ribs instead." },
        { label: 'Storybook & Atmospheric', text: "The fire bloomed against the high windows like a second, hungrier sunset, and for a heartbeat the burning hall was almost beautiful. Zane's spell rushed at Nora — and slid from the copper her grandmother had threaded into her coat, one patient row each winter evening, as if the old woman's hands were still keeping her warm. A rafter fell where her head had been, trailing sparks like startled fireflies. He smiled, certain. Nora stepped inside that certainty and drove her shoulder into his ribs." },
        { label: 'Cheeky & Warm', text: "So the great hall was on fire, which — dramatic, Zane, really. He flung a fire-spell at me with this insufferably smug little flourish, and it just... slid off my coat. Thanks, Grandma, and your nine hundred hours of copper thread. A rafter came down exactly where my head used to be, which I chose not to think about. He grinned like he'd already won. Cute. I put my shoulder into his ribs and wiped the grin right off." },
        { label: 'Wry & Ruthless', text: "Nora had priced the fight the moment Zane raised his hand: one coat, copper-threaded by a grandmother who never met a debt she didn't hedge, against one fire-spell thrown by a boy who never met a bill he meant to pay. The flames broke on the weave and went looking for someone else to ruin. A rafter came down where her head had been — sloppy, she thought, of the architecture. Zane grinned like the hall was already his. Nora let him keep the grin and took his ribs. In her experience, the ones who smiled first fell hardest." },
        { label: 'Kinetic & Precise', text: "Zane's spell hit the copper weave and slid, its heat spending itself along the threads exactly as the metal was made to force it. Nora felt the pull and turned with the slide instead of against it. Above her a beam gave — she had already stepped, so it fell through the empty air where she'd been. Two paces closed the distance. She dropped her weight, drove off her back foot, and put her shoulder square into his ribs. Bone shifted. His grin broke a half-second before his guard did." },
      ],
    },
    {
      base: 'The rope bridge gives way over the gorge — Nora catches the last plank.',
      voices: [
        { label: 'Tactile & Tender', text: "The plank was old cedar, worn smooth by a hundred years of crossing hands, and the smoothness nearly killed her — then saved her, because Nora knew this grain. She'd helped re-bind these ropes as a child; her fingers found her father's knot now, the clumsy strong one, and held it the way you hold a hand. The wood tore her palms open. She got one knee up, then the other, and climbed back to the ledge." },
        { label: 'Breathless & Defiant', text: "The bridge went. Just — gone, under me. I grabbed the last plank and the wood tore my palms open and I did not care. My father re-bound these ropes; I knew his knot by feel. Below me the gorge wanted me and the wind agreed. No. Not today. One knee up. Then the other. I climbed my own scream back to the ledge." },
        { label: 'Deadpan & Theatrical', text: "The bridge collapsed with the enthusiasm of something that had been waiting all week. Nora found herself dangling from a single plank over a drop generously described as fatal, palms torn, recognizing — of all things — her father's knotwork. \"Well,\" she told the gorge, which did not answer, being a gorge. She got one knee up, then the other, and undertook the tedious business of not dying." },
        { label: 'Caustic & Candid', text: "Here's what nobody tells you about ancient rope bridges: they're maintained by exactly nobody and held together by tradition and optimism. So when it dropped me, I wasn't surprised — furious, dangling, palms bleeding, but not surprised. The one mercy was the rope: my father re-bound these knots, and his held. I got one knee up, then the other, purely out of spite. Spite, it turns out, has an excellent grip." },
        { label: 'Storybook & Atmospheric', text: "The bridge gave way beneath Nora like a held breath finally let go, and the gorge opened its long blue throat below her. Her hands found the last plank — old cedar, smooth as a story told too many times — and the wood bit her palms even as it saved her. Her father had re-bound these ropes; she knew his clumsy, faithful knot the way one knows a voice in the dark. One knee, then the other, and she climbed back into the living world." },
        { label: 'Cheeky & Warm', text: "The bridge just... left. One second a bridge, next second a strongly worded suggestion that I learn to fly. I grabbed the last plank — wood, splinters, blood, the works — and honestly? Rude. But my dad re-bound these ropes when I was small, and I'd know his lumpy knot anywhere. Below me the gorge made its case. I declined. One knee up, then the other, and I hauled myself back to the ledge, swearing the entire way." },
        { label: 'Wry & Ruthless', text: "The bridge failed the way bad plans do — all at once, and taking someone down with it. Nora caught the last plank and left the cost to register later: two palms, one bridge, no way back by the pretty route. Old cedar, worn smooth by a hundred people who had trusted it more than she did. She found her father's knot by feel — clumsy, honest, the only honest thing for a hundred miles — and made it carry her. One knee. The other. She climbed out of the gorge the way she did everything: unpaid for, and furious about it." },
        { label: 'Kinetic & Precise', text: "The planks dropped in sequence, and Nora's hand closed on the last one before her mind had finished the fall. The cedar took skin off her palms — friction, the price of stopping — but it held. She swung once to kill the momentum, waited out the arc, then reached with her free hand for the rope. Her father's knot sat where it always had. She loaded it, tested it, trusted it. Knee to the plank. Weight up. Second knee. Each move small, each move certain, until the ledge was under her and the gorge was only a drop again." },
      ],
    },
    {
      base: 'Nora and Zane pick the same lock in the dark, shoulders touching.',
      voices: [
        { label: 'Tactile & Tender', text: "Their hands kept meeting on the lockpick — Zane's calloused at the thumb, Nora's ink-stained — and neither pulled away as fast as they should have. The tumblers were brass, warm now from being worked, their shoulders pressed together in a doorway built for one. \"You're doing it wrong,\" she murmured, guiding his fingers a half-turn. The lock gave the same moment her breath did. \"Teamwork,\" he whispered, and she did not move away." },
        { label: 'Breathless & Defiant', text: "\"Move over.\" \"I had it.\" \"You did not have it.\" Zane's shoulder was against mine, warm, distracting, deeply unfair. Our hands kept colliding on the pick. The lock clicked. We both froze — too close, both grinning, neither admitting it. \"See,\" he breathed. \"Teamwork.\" I told him to shut up. I did not move away." },
        { label: 'Deadpan & Theatrical', text: "\"You're breathing on my neck,\" Nora noted. \"I'm concentrating,\" said Zane, who was very obviously not concentrating. They were crammed into a doorway built for one repentant monk, hands knocking together on a single pick, working a lock that required considerably less tension between the two people attached to it. The lock surrendered first. \"Teamwork,\" Zane said. Nora counted it a tactical loss and did not move away." },
        { label: 'Caustic & Candid', text: "Picking a lock with someone is supposedly a great bonding exercise. What it actually is, is two people pretending the only reason their hands keep touching is the lock. I knew this mechanism — left, left, hard right — and could've done it alone in three seconds. With Zane's shoulder against mine I took thirty. The thing clicked; he grinned and said \"teamwork.\" I told him to shut up. He smells like rain and bad decisions, and I've always been weak for both — so no, I didn't move away." },
        { label: 'Storybook & Atmospheric', text: "The doorway was built for one repentant monk and held two thieves instead, shoulder warm against shoulder in the dark. Their hands kept meeting on the pick like moths at the same small flame; the brass tumblers had gone warm beneath their fingers. \"You're doing it wrong,\" Nora breathed, and turned Zane's hand a half-turn, and the lock sighed open at the very moment she forgot to breathe. \"Teamwork,\" he whispered, and she did not move away." },
        { label: 'Cheeky & Warm', text: "Okay, picture it: one doorway, built for a single very small monk, and somehow both of us in it, shoulder to shoulder, way too close. Our hands kept bumping on the pick and I was Not Going To Think About That. \"You're doing it wrong.\" \"I had it.\" \"You absolutely did not have it.\" The lock clicked. We froze — grinning like idiots, neither admitting anything. \"Teamwork,\" Zane breathed. I told him to shut up. And no, I did not move away." },
        { label: 'Wry & Ruthless', text: "Two thieves, one doorway built for a single repentant monk, one lock that neither of them actually needed help with. Nora had run this mechanism blind a dozen times; she could have had it open before Zane finished crowding her. She didn't. Their hands kept meeting on the pick, and she kept letting them, which was its own kind of confession she had no intention of signing. The tumblers went warm. The lock gave. \"Teamwork,\" Zane murmured — insufferable, and close. She told him to shut up. She had already decided the exit could wait, and she did not move away." },
        { label: 'Kinetic & Precise', text: "Nora seated the pick, felt the first pin set, and held the tension steady with her thumb. Zane's shoulder pressed hers — a variable she chose to ignore. Second pin. Third. The brass warmed under the repeated contact, tolerances tightening as the metal worked. Their hands collided; she adjusted her grip a half-turn and the last pin dropped into line. The bolt slid. She counted the mechanism solved and the doorway, at this width, unsolvable. \"Teamwork,\" Zane said. She didn't answer, and she did not move away." },
      ],
    },
    {
      base: 'After the battle, Zane sits down beside Nora and splits the last ration.',
      voices: [
        { label: 'Tactile & Tender', text: "Zane broke the last waybread along the seam they'd both learned from the same dead cook, and the crumbs fell between them like small forgivenesses. He pressed the bigger half into Nora's hand — \"they're the same,\" he lied — and closed her fingers around it. He said nothing about the battle, or the ones not sitting with them. He just let the warmth of his palm say the rest, and they breathed, which was more than some could." },
        { label: 'Breathless & Defiant', text: "We were both still shaking. Didn't matter. Zane dropped down beside me, tore the last waybread in two, shoved the bigger half at my chest. \"They're the same,\" he lied. \"Eat.\" \"You eat.\" \"Eat, or I'll sit on you.\" I ate. He watched me do it like it was the only order that had gone right all day. We were both still breathing. Maybe that was enough." },
        { label: 'Deadpan & Theatrical', text: "\"I saved you the bigger piece,\" said Zane, which was a lie; the halves were identical and he had measured them with the grim precision of a man who'd nearly died and intended to be petty about smaller things now. He pressed it on Nora until she ate. They sat in the wreckage, sharing stale waybread like it was a feast. It was, a bit. They were both still breathing, which was more than the architecture could say." },
        { label: 'Caustic & Candid', text: "People think wartime friendship is all noble speeches. It's not. It's Zane, your idiot best friend, splitting one sad heel of waybread and insisting his half is smaller when it obviously isn't. I let him win that lie. You learn which fights matter. This one — the bread, the sitting-down-next-to-me, the both-of-us-still-breathing — this one I lose on purpose, every time." },
        { label: 'Storybook & Atmospheric', text: "Zane broke the last waybread along the seam they'd both learned from the same dead cook, and the crumbs fell between them like a small and ordinary mercy. \"They're the same size,\" he said, which was a kind lie, and folded Nora's fingers around the larger half. He spoke of neither the battle nor the empty places where friends had sat. He only let the warmth of his hand finish the sentence — and they breathed, the two of them, which the evening had promised no one." },
        { label: 'Cheeky & Warm', text: "We were both still shaking, which I was pretending not to notice about myself. Zane dropped down next to me, ripped the last waybread in half, and shoved the bigger piece at my chest. \"They're the same,\" he said, lying directly to my face. \"Eat.\" \"You eat.\" \"Eat, or I sit on you.\" I ate. He watched me like it was the one thing that had gone right all day — and we were both still breathing, so. Maybe it was." },
        { label: 'Wry & Ruthless', text: "Zane broke the last waybread along the seam and pulled the oldest trick in his short, felonious repertoire: pressed the bigger half into Nora's hand and swore they were the same size. She had watched him lie to magistrates with less conviction. The battle had cost them names she was not going to say aloud, and the arithmetic of who was left did not bear a second check. So she took the bread, and the lie, and the shoulder against hers. Some debts you settle. This one — him, sitting down, both of them still counted among the breathing — this one she let ride." },
        { label: 'Kinetic & Precise', text: "Zane set the waybread on his knee, found the seam, and snapped it clean — one motion, learned from the same cook they had both buried. The halves came apart uneven; he traded them without comment and pushed the larger into Nora's hand. \"They're the same.\" They weren't. She ate, because arguing cost more energy than chewing did. Around them the hall had come down in a predictable order: the load-bearing first, the rest after. They had not. That was the whole of it — the break, the trade, two people still drawing breath in the wreckage." },
      ],
    },
    {
      base: 'Zane stands the night watch alone, at the top of the tower.',
      voices: [
        { label: 'Tactile & Tender', text: "Zane had his mother's woolen scarf wound twice around his throat, and he kept finding the place where the dye had run, a small map of an old rainstorm. The tower was cold, the stars far, the watch his alone. He set his back to the stone and looked up. For a while the wool remembered warmth even where his hands had stopped believing in it, and the far stars did not seem quite so far." },
        { label: 'Breathless & Defiant', text: "Just me up here. Me, the wind, the dark, and whatever the dark is hiding tonight. My mother's scarf is wound twice at my throat and it'll have to be enough. I set my back to the cold stone and look up. Fine. I can do alone — I've done alone. I stare the night down like it owes me money. It does not blink. Neither do I." },
        { label: 'Deadpan & Theatrical', text: "The night watch, Zane had decided, was a magnificent way to be reminded that one was deeply unimportant to the universe. The stars ignored him. The wind ignored him with real commitment. He tugged his mother's scarf higher, set his back to the cold stone, and looked up at them anyway. He saluted the darkness. Standards, after all, were standards." },
        { label: 'Caustic & Candid', text: "Night watch is punishment duty dressed up as honor, and everyone above me knows it. You stand six hours on a freezing tower so that if something terrible comes, you can scream about it slightly before it kills everyone. That's the whole job. So there I was — my mother's scarf doubled at my throat, back to the cold stone, gloriously expendable — and, fine, yes, looking up, because nobody warns you how unfair the stars are from up here." },
        { label: 'Storybook & Atmospheric', text: "High on the tower the night was vast and old, and Zane stood alone inside it with his mother's woolen scarf wound twice at his throat. He kept finding the place where the dye had run, a small faded map of some long-ago rainstorm. The wind went by like something with somewhere to be; the stars hung far and patient. He set his back to the cold stone and looked up, and for a while the wool remembered a warmth his hands had forgotten." },
        { label: 'Cheeky & Warm', text: "Just me up here. Me, the wind, the dark, and whatever the dark's hiding tonight — fabulous. My mother's scarf is wound twice around my neck and it's going to have to be enough, because the tower's idea of hospitality is 'freezing.' I put my back to the cold stone and looked up. And, fine, yes — the stars were ridiculous. Nobody warns you about that part. I'd never give the night the satisfaction of saying so out loud." },
        { label: 'Wry & Ruthless', text: "Night watch: the post they hand the expendable, so that when the worst arrives someone is already in position to scream about it first. Zane knew his market value to the coin. He wound his mother's scarf twice at his throat — the dye run at one end like a map of a storm nobody had survived to remember — and set his back to the stone. The stars performed their usual trick of being magnificent and no use whatsoever. He looked up anyway. A man could be bought cheap and still keep the one luxury no one had thought to bill him for." },
        { label: 'Kinetic & Precise', text: "Zane walked the top of the tower first — corners, stair, the long sightline north — the way he cleared any post: known quantities before unknown ones. Cold worked in through the seams of his coat, so he pulled his mother's scarf higher and doubled it, cutting the heat loss at the throat. Then he set his back to the stone, which broke the wind on one side and halved the problem. Watch was mostly waiting, and waiting was mostly staying warm enough to still act. He looked up. The stars gave him nothing to do, which meant nothing had gone wrong yet." },
      ],
    },
    {
      base: 'Nora holds Zane as he dies, while the snow falls.',
      voices: [
        { label: 'Tactile & Tender', text: "Nora had whittled the little wooden bird on a hundred easier nights, and she pressed it into Zane's failing hand now because she had nothing else to give that her own fingers had made. Her other hand stayed on the wound. The snow settled on his hair and did not melt. He apologized — for the blood on her sleeve, the fool — and smiled like it was all right. She kept her thumb moving against his knuckle, the old whittling motion, as if she could carve one more morning out of nothing." },
        { label: 'Breathless & Defiant', text: "Stay. Stay with me, Zane. I'm ordering you. The snow came down and his blood was so warm against it, and I pressed both hands to the wound like I could hold him in by force. The little bird I'd carved was still in his hand. \"Don't,\" I said. \"Don't you dare.\" He smiled — that was the worst part — and apologized for my sleeve. He smiled like it was all right. It was not all right." },
        { label: 'Deadpan & Theatrical', text: "\"This is embarrassing,\" Zane managed, blood on his teeth, snow in his lashes, the little carved bird loose in his palm. \"Dying. In winter. So dramatic.\" Nora told him to save his breath and pressed harder on the wound; he said breath was rather the issue, wasn't it, and apologized for her sleeve. The snow kept falling, indifferent and clean. He made one more joke. He did not make a second." },
        { label: 'Caustic & Candid', text: "Nobody warns you that the dying keep talking. In the songs they get one clean line and a tasteful fade. In real life Zane was bleeding into the snow and apologizing — apologizing, the maddening fool — for the blood on my sleeve, the carved bird I'd given him still in his fist. I told him the sleeve was already ruined. I told him to shut up and stay. He did one of those things. I'm still angry about which one." },
        { label: 'Storybook & Atmospheric', text: "The snow came down soft as forgetting, settling in Zane's hair without melting. Nora pressed one hand to the wound and with the other folded the little wooden bird — carved on a hundred kinder nights — into his failing fingers. He apologized, the fool, for the blood on her sleeve, and smiled as though the whole white world were not coming apart. \"Stay,\" she told him. He made one more small joke into the falling snow. He did not make another." },
        { label: 'Cheeky & Warm', text: "I always thought, when it came to it, I'd say something perfect. Instead I said \"don't you dare\" about four times, which is not in any of the songs. Zane was bleeding into the snow and using his last breaths to apologize for my sleeve — my sleeve! — the carved bird I'd given him still tucked in his fist. \"Stay,\" I told him. He smiled like it was all fine, the absolute menace. He got out one more joke. He didn't get out a second." },
        { label: 'Wry & Ruthless', text: "Nora had learned the exits to every room she had ever entered, and there was no exit from this one. So she stopped hunting for the angle and pressed both hands to the wound instead, the only trade left on the table. The little carved bird sat in Zane's fist — her work, the one soft thing she had ever admitted to making. He spent a dying breath apologizing for the blood on her sleeve. Of course he did. \"Stay,\" she said, as though it were a job she could hire him for. He got out one last joke. He did not get out a second, and there was nothing to be clever about after that." },
        { label: 'Kinetic & Precise', text: "Nora kept pressure on the wound — heel of the hand, full weight, the way you slow a bleed you cannot stop — and knew, from how fast the warmth was leaving him, that pressure would not be enough. Snow settled in Zane's hair and stayed; his skin had already given up the heat that would have melted it. She folded the carved bird into his fingers because her hands needed a task and there were none left. He apologized for her sleeve. She told him to stay. He made one more joke, spent the breath it took, and did not draw another." },
      ],
    },
  ],
  de: [
    {
      base: 'Nora duelliert sich mit ihrem Rivalen Zane, während die große Halle ringsum brennt.',
      voices: [
        { label: 'Sinnlich & zärtlich', text: "Noras Großmutter hatte ihr Mantelfutter mit Kupferfaden durchwirkt, Nacht für Nacht eine sorgsame Reihe, genau für diesen Moment — und als Zanes Feuerzauber an ihr zerbrach, glitt er an dem Gewebe ab wie Regen von Öltuch. Sie spürte jeden Stich halten. Ein Dachbalken krachte dorthin, wo eben ihr Kopf gewesen war, und da war sie schon unter seiner Deckung und rammte ihm die Schulter in die Rippen. Er hatte gegrinst, als wäre das Duell gewonnen. Was ihre Familie für sie gemacht hatte, tat, was Liebe tut: Es hielt sie einen Atemzug länger aufrecht." },
        { label: 'Atemlos & trotzig', text: "Zane schleuderte Feuer. Es zerbrach an meinem Mantel und glitt ab — danke, Großmutter. Er schlug zu. Ich ging runter. Der Dachbalken krachte dorthin, wo eben mein Kopf war. Er grinste, als hätte er schon gewonnen — also ließ ich ihn das glauben und rammte ihm dann die Schulter in die Rippen. Wir gehen nicht beide aus dieser Halle. Gut. Ich bin nicht die, die fällt." },
        { label: 'Trocken & theatralisch', text: "Die Halle stand in Flammen, was Nora selbst für Zane ein wenig übertrieben fand. Sein Feuerzauber glitt an ihrem kupferdurchwirkten Mantel ab und brachte nichts zustande außer ruinierten Vorhängen. „Du hast neu dekoriert“, bemerkte sie und duckte sich unter einem Hieb, während ein Dachbalken gefällig dorthin fiel, wo eben ihr Kopf gewesen war. Zane knurrte etwas von Bestimmung. Sie rammte ihm die Schulter in die Rippen, vor allem, um ihn zum Schweigen zu bringen." },
        { label: 'Bissig & ungeschönt', text: "Alle romantisieren ein Duell auf Leben und Tod, und alle sind Idioten, denn keiner erwähnt den Rauch. Zane schleuderte einen verbotenen Feuerritus, der ihn in einem Jahrzehnt die Seele kostet — nicht, dass der Angeber so weit dächte —, und der glitt einfach an dem Mantel ab, den meine Großmutter mit Kupfer durchwirkt hatte. Ein Dachbalken hätte die Sache fast für uns beide entschieden. Also hörte ich auf, wie eine Dame zu fechten, und rammte ihm stattdessen die Schulter in die Rippen." },
        { label: 'Märchenhaft & atmosphärisch', text: "Das Feuer blühte an den hohen Fenstern auf wie ein zweiter, hungrigerer Sonnenuntergang, und einen Herzschlag lang war die brennende Halle beinahe schön. Zanes Zauber schoss auf Nora zu — und glitt von dem Kupfer ab, das ihre Großmutter Winterabend für Winterabend in ihren Mantel gefädelt hatte, als hielten die Hände der alten Frau sie noch immer warm. Ein Dachbalken fiel dorthin, wo eben ihr Kopf gewesen war, und zog Funken hinter sich her wie aufgeschreckte Glühwürmchen. Zane lächelte, seiner Sache sicher. Nora trat in diese Sicherheit hinein und rammte ihm die Schulter in die Rippen." },
        { label: 'Frech & herzlich', text: "Die große Halle stand also in Flammen — sehr dramatisch, Zane, wirklich. Er schleuderte mir mit einer unerträglich selbstgefälligen kleinen Geste einen Feuerzauber entgegen, und der... glitt einfach an meinem Mantel ab. Danke, Oma, und danke für deine neunhundert Stunden Kupferfaden. Ein Dachbalken krachte genau dorthin, wo eben mein Kopf gewesen war, worüber ich beschloss, nicht nachzudenken. Er grinste, als hätte er schon gewonnen. Süß. Ich rammte ihm die Schulter in die Rippen und wischte ihm das Grinsen aus dem Gesicht." },
        { label: 'Spöttisch & skrupellos', text: "Nora hatte den Kampf in dem Moment durchgerechnet, in dem Zane die Hand hob: ein Mantel, von einer Großmutter mit Kupfer durchwirkt, die nie eine Schuld einging, ohne sich abzusichern, gegen einen Feuerzauber, geworfen von einem Jungen, der nie eine Rechnung zu zahlen gedachte. Die Flammen zerbrachen am Gewebe und suchten sich jemand anderen zum Ruinieren. Ein Dachbalken krachte dorthin, wo eben ihr Kopf gewesen war — schlampig, fand sie, von der Architektur. Zane grinste, als gehörte ihm die Halle schon. Nora ließ ihm das Grinsen und nahm sich seine Rippen. Nach ihrer Erfahrung fielen die, die zuerst lächelten, am härtesten." },
        { label: 'Kinetisch & präzise', text: "Zanes Zauber traf das Kupfergewebe und glitt ab, seine Hitze verlief sich entlang der Fäden — genau dafür war das Kupfer eingewebt. Nora spürte den Zug und drehte sich mit dem Abgleiten, nicht dagegen. Über ihr gab ein Balken nach — sie war schon zur Seite getreten, also fiel er durch die leere Luft, wo sie eben gewesen war. Zwei Schritte schlossen den Abstand. Sie ließ ihr Gewicht sinken, stieß sich vom hinteren Fuß ab und rammte ihm die Schulter mitten in die Rippen. Knochen gaben nach. Sein Grinsen zerbrach einen halben Herzschlag vor seiner Deckung." },
      ],
    },
    {
      base: 'Die Seilbrücke reißt über der Schlucht — Nora fängt die letzte Planke.',
      voices: [
        { label: 'Sinnlich & zärtlich', text: "Die Planke war altes Zedernholz, von den Händen eines Jahrhunderts glatt geschliffen, und beinahe hätte sie genau diese Glätte umgebracht — dann rettete sie sie, denn Nora kannte diese Maserung. Als Kind hatte sie geholfen, diese Seile neu zu binden; jetzt fanden ihre Finger den Knoten ihres Vaters, den ungeschickten, festen, und hielten ihn, wie man eine Hand hält. Das Holz riss ihr die Handflächen auf. Sie brachte ein Knie hoch, dann das andere, und kletterte zurück auf den Felsvorsprung." },
        { label: 'Atemlos & trotzig', text: "Die Brücke gab nach. Einfach — weg, unter mir. Ich packte die letzte Planke, und das Holz riss mir die Handflächen auf, und es war mir egal. Mein Vater hatte diese Seile neu gebunden; ich kannte seinen Knoten am Griff. Unter mir wollte die Schlucht mich haben, und der Wind gab ihr recht. Nein. Nicht heute. Ein Knie hoch. Dann das andere. Ich kletterte, den Schrei noch im Hals, zurück auf den Vorsprung." },
        { label: 'Trocken & theatralisch', text: "Die Brücke stürzte mit der Begeisterung von etwas ein, das die ganze Woche darauf gewartet hatte. Nora fand sich an einer einzigen Planke baumelnd wieder, über einem Abgrund, den man großzügig als tödlich bezeichnen durfte, die Handflächen aufgerissen — und erkannte ausgerechnet das Knotenwerk ihres Vaters. „Na schön“, sagte sie zur Schlucht, die nicht antwortete, weil sie eine Schlucht war. Sie brachte ein Knie hoch, dann das andere, und machte sich an das mühsame Geschäft, nicht zu sterben." },
        { label: 'Bissig & ungeschönt', text: "Was dir niemand über uralte Seilbrücken sagt: Sie werden von exakt niemandem gewartet und nur von Tradition und Optimismus zusammengehalten. Als sie mich also fallen ließ, war ich nicht überrascht — wütend, baumelnd, mit blutenden Handflächen, aber nicht überrascht. Die einzige Gnade war das Seil: Mein Vater hatte diese Knoten neu gebunden, und seiner hielt. Ich brachte ein Knie hoch, dann das andere, aus reinem Trotz. Trotz, wie sich herausstellt, hat einen ausgezeichneten Griff." },
        { label: 'Märchenhaft & atmosphärisch', text: "Die Brücke gab unter Nora nach wie ein zu lange angehaltener Atem, der endlich entweicht, und unter ihr öffnete die Schlucht ihren langen blauen Schlund. Ihre Hände fanden die letzte Planke — altes Zedernholz, glatt wie eine zu oft erzählte Geschichte —, und das Holz biss ihr in die Handflächen, noch während es sie rettete. Ihr Vater hatte diese Seile neu gebunden; sie kannte seinen ungeschickten, treuen Knoten, wie man eine Stimme im Dunkeln kennt. Ein Knie, dann das andere, und sie kletterte zurück in die Welt der Lebenden." },
        { label: 'Frech & herzlich', text: "Die Brücke war einfach... weg. Eben noch eine Brücke, im nächsten Moment ein nachdrücklicher Vorschlag, doch bitte fliegen zu lernen. Ich packte die letzte Planke — Holz, Splitter, Blut, das ganze Programm — und ehrlich? Unverschämt. Aber mein Vater hatte diese Seile neu gebunden, als ich klein war, und seinen knubbeligen Knoten würde ich überall erkennen. Unter mir hielt die Schlucht ihr Plädoyer. Ich lehnte ab. Ein Knie hoch, dann das andere, und ich zog mich zurück auf den Vorsprung, fluchend auf dem ganzen Weg." },
        { label: 'Spöttisch & skrupellos', text: "Die Brücke versagte, wie schlechte Pläne es tun — alles auf einmal und jemanden mit sich reißend. Nora fing die letzte Planke und verschob die Rechnung auf später: zwei Handflächen, eine Brücke, kein bequemer Weg zurück. Altes Zedernholz, glatt geschliffen von hundert Leuten, die ihm mehr vertraut hatten als sie. Sie fand den Knoten ihres Vaters am Griff — ungeschickt, ehrlich, das einzig Ehrliche auf hundert Meilen — und ließ ihn sie tragen. Ein Knie. Das andere. Sie kletterte aus der Schlucht, wie sie alles tat: unbezahlt und wütend darüber." },
        { label: 'Kinetisch & präzise', text: "Die Planken fielen der Reihe nach, und Noras Hand schloss sich um die letzte, bevor ihr Verstand den Sturz zu Ende gedacht hatte. Das Zedernholz nahm ihr Haut von den Handflächen — Reibung, der Preis des Anhaltens —, aber es hielt. Sie schwang einmal aus, um den Schwung abzufangen, wartete den Bogen ab und griff dann mit der freien Hand nach dem Seil. Der Knoten ihres Vaters saß, wo er immer gesessen hatte. Sie belastete ihn, prüfte ihn, vertraute ihm. Knie auf die Planke. Gewicht hoch. Zweites Knie. Jede Bewegung klein, jede Bewegung sicher, bis der Vorsprung unter ihr war und die Schlucht nur noch ein Abgrund." },
      ],
    },
    {
      base: 'Nora und Zane knacken dasselbe Schloss im Dunkeln, Schulter an Schulter.',
      voices: [
        { label: 'Sinnlich & zärtlich', text: "Ihre Hände trafen sich immer wieder am Dietrich — Zanes am Daumen schwielig, Noras tintenfleckig — und keiner zog so schnell zurück, wie er sollte. Die Zuhaltungen waren aus Messing, warm jetzt vom Arbeiten, ihre Schultern aneinandergedrängt in einem Türrahmen, der für einen gebaut war. „Du machst es falsch“, murmelte sie und führte seine Finger eine halbe Drehung. Das Schloss gab im selben Moment nach wie ihr Atem. „Teamwork“, flüsterte er, und sie rückte nicht weg." },
        { label: 'Atemlos & trotzig', text: "„Rück rüber.“ „Ich hatt's.“ „Du hattest es nicht.“ Zanes Schulter lag an meiner, warm, ablenkend, zutiefst unfair. Unsere Hände stießen ständig am Dietrich zusammen. Das Schloss klickte. Wir erstarrten beide — zu nah, beide grinsend, keiner gab's zu. „Siehst du“, hauchte er. „Teamwork.“ Ich sagte ihm, er solle den Mund halten. Ich rückte nicht weg." },
        { label: 'Trocken & theatralisch', text: "„Du atmest mir in den Nacken“, stellte Nora fest. „Ich konzentriere mich“, sagte Zane, der sich ganz offensichtlich nicht konzentrierte. Sie steckten zusammengequetscht in einem Türrahmen, gebaut für einen einzigen reuigen Mönch, die Hände aneinanderstoßend an einem einzigen Dietrich, und arbeiteten an einem Schloss, das deutlich weniger Spannung zwischen den beiden verlangte, die daran hingen. Das Schloss kapitulierte zuerst. „Teamwork“, sagte Zane. Nora verbuchte es als taktische Niederlage und rückte nicht weg." },
        { label: 'Bissig & ungeschönt', text: "Ein Schloss zu zweit zu knacken gilt als großartige Vertrauensübung. Was es tatsächlich ist: zwei Leute, die so tun, als wäre der einzige Grund, warum ihre Hände sich ständig berühren, das Schloss. Ich kannte diesen Mechanismus — links, links, hart rechts — und hätte es allein in drei Sekunden geschafft. Mit Zanes Schulter an meiner brauchte ich dreißig. Das Ding klickte; er grinste und sagte „Teamwork“. Ich sagte ihm, er solle den Mund halten. Er riecht nach Regen und schlechten Entscheidungen, und für beides war ich schon immer schwach — also nein, ich rückte nicht weg." },
        { label: 'Märchenhaft & atmosphärisch', text: "Der Türrahmen war für einen einzigen reuigen Mönch gebaut und beherbergte stattdessen zwei Diebe, Schulter warm an Schulter im Dunkeln. Ihre Hände trafen sich am Dietrich immer wieder wie Motten an derselben kleinen Flamme; die messingnen Zuhaltungen waren unter ihren Fingern warm geworden. „Du machst es falsch“, hauchte Nora und drehte Zanes Hand eine halbe Umdrehung, und das Schloss ging mit einem Seufzen auf — genau in dem Moment, in dem sie vergaß zu atmen. „Teamwork“, flüsterte er, und sie rückte nicht weg." },
        { label: 'Frech & herzlich', text: "Stell dir das vor: ein Türrahmen, gebaut für einen einzigen, sehr kleinen Mönch, und trotzdem irgendwie wir beide darin, Schulter an Schulter, viel zu nah. Unsere Hände stießen ständig am Dietrich zusammen, und darüber dachte ich jetzt einfach nicht nach. Gar nicht. „Du machst es falsch.“ „Ich hatt's.“ „Du hattest es ganz sicher nicht.“ Das Schloss klickte. Wir erstarrten — grinsend wie zwei Idioten, keiner gab irgendwas zu. „Teamwork“, hauchte Zane. Ich sagte ihm, er solle den Mund halten. Und nein, ich rückte nicht weg." },
        { label: 'Spöttisch & skrupellos', text: "Zwei Diebe, ein Türrahmen, gebaut für einen einzigen reuigen Mönch, ein Schloss, bei dem keiner von beiden wirklich Hilfe brauchte. Nora hatte diesen Mechanismus ein Dutzend Mal blind geknackt; sie hätte ihn offen gehabt, bevor Zane überhaupt richtig neben ihr stand. Tat sie nicht. Ihre Hände trafen sich immer wieder am Dietrich, und sie ließ es immer wieder zu — ein Geständnis für sich, das zu unterschreiben sie nicht gedachte. Die Zuhaltungen wurden warm. Das Schloss gab nach. „Teamwork“, murmelte Zane — unerträglich, und nah. Sie sagte ihm, er solle den Mund halten. Sie hatte längst beschlossen, dass der Fluchtweg warten konnte, und sie rückte nicht weg." },
        { label: 'Kinetisch & präzise', text: "Nora setzte den Dietrich an, spürte den ersten Stift einrasten und hielt die Spannung mit dem Daumen ruhig. Zanes Schulter drückte gegen ihre — eine Variable, die sie zu ignorieren wählte. Zweiter Stift. Dritter. Das Messing wurde warm unter der wiederholten Berührung, die Passung enger, während das Metall arbeitete. Ihre Hände stießen zusammen; sie korrigierte ihren Griff um eine halbe Drehung, und der letzte Stift fiel in die Reihe. Der Riegel glitt. Sie verbuchte den Mechanismus als gelöst und den Türrahmen, bei dieser Breite, als unlösbar. „Teamwork“, sagte Zane. Sie antwortete nicht, und sie rückte nicht weg." },
      ],
    },
    {
      base: 'Nach der Schlacht setzt sich Zane neben Nora und teilt die letzte Ration.',
      voices: [
        { label: 'Sinnlich & zärtlich', text: "Zane brach das letzte Wegbrot entlang der Naht, die sie beide von derselben toten Köchin gelernt hatten, und die Krümel fielen zwischen sie wie kleine Friedensangebote. Er drückte Nora die größere Hälfte in die Hand — „die sind gleich groß“, log er — und schloss ihre Finger darum. Er sagte nichts über die Schlacht oder über die, die nicht mit ihnen saßen. Er ließ nur die Wärme seiner Handfläche den Rest sagen, und sie atmeten beide, was mehr war, als manche konnten." },
        { label: 'Atemlos & trotzig', text: "Wir zitterten beide noch. Egal. Zane ließ sich neben mir fallen, riss das letzte Wegbrot entzwei, drückte mir die größere Hälfte gegen die Brust. „Die sind gleich groß“, log er. „Iss.“ „Iss du.“ „Iss, oder ich setz mich auf dich.“ Ich aß. Er sah mir dabei zu, als wäre es der einzige Befehl, der den ganzen Tag richtig gelaufen war. Wir atmeten beide noch. Vielleicht war das genug." },
        { label: 'Trocken & theatralisch', text: "„Ich hab dir das größere Stück aufgehoben“, sagte Zane, was eine Lüge war; die Hälften waren identisch, und er hatte sie mit der grimmigen Präzision eines Mannes abgemessen, der beinahe gestorben war und nun gedachte, bei kleineren Dingen kleinlich zu sein. Er drängte es Nora auf, bis sie aß. Sie saßen im Trümmerfeld und teilten altes Wegbrot, als wäre es ein Festmahl. Ein bisschen war es das. Sie atmeten beide noch, was die Architektur nicht von sich behaupten konnte." },
        { label: 'Bissig & ungeschönt', text: "Die Leute denken, Freundschaft im Krieg bestehe aus edlen Reden. Tut sie nicht. Sie besteht aus Zane, deinem trotteligen besten Freund, der einen traurigen Wegbrotkanten teilt und darauf beharrt, seine Hälfte sei kleiner, obwohl sie das offensichtlich nicht ist. Ich ließ ihm diese Lüge. Man lernt, welche Kämpfe zählen. Diesen hier — das Brot, das Sich-neben-mich-Setzen, das Wir-beide-atmen-noch — den verliere ich mit Absicht, jedes Mal." },
        { label: 'Märchenhaft & atmosphärisch', text: "Zane brach das letzte Wegbrot entlang der Naht, die sie beide von derselben toten Köchin gelernt hatten, und die Krümel fielen zwischen sie wie eine kleine, alltägliche Gnade. „Die sind gleich groß“, sagte er, was eine gütige Lüge war, und schloss Noras Finger um die größere Hälfte. Er sprach weder von der Schlacht noch von den leeren Plätzen, an denen Freunde gesessen hatten. Er ließ nur die Wärme seiner Hand den Satz zu Ende bringen — und sie atmeten, die beiden, was der Abend niemandem versprochen hatte." },
        { label: 'Frech & herzlich', text: "Wir zitterten beide noch, was ich an mir selbst gekonnt zu ignorieren versuchte. Zane ließ sich neben mir fallen, riss das letzte Wegbrot entzwei und drückte mir das größere Stück gegen die Brust. „Die sind gleich groß“, log er mir mitten ins Gesicht. „Iss.“ „Iss du.“ „Iss, oder ich setz mich auf dich.“ Ich aß. Er sah mir dabei zu, als wäre es das Einzige, was den ganzen Tag richtig gelaufen war — und wir atmeten beide noch, also. Vielleicht war es das ja." },
        { label: 'Spöttisch & skrupellos', text: "Zane brach das letzte Wegbrot entlang der Naht und zog den ältesten Trick aus seinem kurzen, kriminellen Repertoire: drückte Nora die größere Hälfte in die Hand und schwor, sie seien gleich groß. Sie hatte ihn Richter mit weniger Überzeugung anlügen sehen. Die Schlacht hatte sie Namen gekostet, die sie nicht laut aussprechen würde, und die Rechnung, wer noch übrig war, ertrug keine zweite Prüfung. Also nahm sie das Brot, und die Lüge, und die Schulter an ihrer. Manche Schulden begleicht man. Diese hier — er, wie er sich hinsetzte, beide noch unter den Atmenden gezählt — diese ließ sie laufen." },
        { label: 'Kinetisch & präzise', text: "Zane legte das Wegbrot aufs Knie, fand die Naht und brach es sauber — eine Bewegung, gelernt von derselben Köchin, die sie beide begraben hatten. Die Hälften kamen ungleich auseinander; er tauschte sie kommentarlos und schob Nora die größere in die Hand. „Die sind gleich groß.“ Waren sie nicht. Sie aß, weil Streiten mehr Kraft kostete als Kauen. Um sie herum war die Halle in vorhersehbarer Reihenfolge eingestürzt: das Tragende zuerst, der Rest danach. Sie beide nicht. Das war alles — der Bruch, der Tausch, zwei Menschen, die im Trümmerfeld noch Atem holten." },
      ],
    },
    {
      base: 'Zane steht allein die Nachtwache, hoch oben auf dem Turm.',
      voices: [
        { label: 'Sinnlich & zärtlich', text: "Zane hatte den Wollschal seiner Mutter zweimal um den Hals geschlungen und fand immer wieder die Stelle, an der die Farbe verlaufen war, eine kleine Landkarte eines alten Regensturms. Der Turm war kalt, die Sterne fern, die Wache ganz allein seine. Er lehnte den Rücken an den Stein und sah hinauf. Eine Weile erinnerte sich die Wolle an Wärme, selbst dort, wo seine Hände nicht mehr daran glaubten, und die fernen Sterne schienen gar nicht mehr so fern." },
        { label: 'Atemlos & trotzig', text: "Nur ich hier oben. Ich, der Wind, die Dunkelheit und was auch immer die Dunkelheit heute Nacht verbirgt. Der Schal meiner Mutter ist zweimal um meinen Hals geschlungen, und er muss reichen. Ich lehne den Rücken an den kalten Stein und sehe hinauf. Gut. Allein kann ich. Allein kenn ich. Ich starre die Nacht nieder, als schulde sie mir Geld. Sie blinzelt nicht. Ich auch nicht." },
        { label: 'Trocken & theatralisch', text: "Die Nachtwache, hatte Zane beschlossen, war eine großartige Art, daran erinnert zu werden, wie zutiefst unwichtig man dem Universum war. Die Sterne ignorierten ihn. Der Wind ignorierte ihn mit echter Hingabe. Er zog den Schal seiner Mutter höher, lehnte den Rücken an den kalten Stein und sah trotzdem zu ihnen hinauf. Er salutierte der Dunkelheit. Prinzipien waren schließlich Prinzipien." },
        { label: 'Bissig & ungeschönt', text: "Nachtwache ist Strafdienst, der sich als Ehre verkleidet, und alle über mir wissen das. Du stehst sechs Stunden auf einem eiskalten Turm, damit du, falls etwas Schreckliches kommt, ein kleines bisschen früher darüber schreien kannst, bevor es alle umbringt. Das ist der ganze Job. Also stand ich da — den Schal meiner Mutter doppelt um den Hals, den Rücken am kalten Stein, herrlich entbehrlich — und, ja, gut, sah hinauf, weil dir niemand sagt, wie unverschämt schön die Sterne von hier oben sind." },
        { label: 'Märchenhaft & atmosphärisch', text: "Hoch oben auf dem Turm war die Nacht weit und alt, und Zane stand ganz allein in ihr, den Wollschal seiner Mutter zweimal um den Hals geschlungen. Immer wieder fand er die Stelle, an der die Farbe verlaufen war, eine kleine verblasste Landkarte irgendeines längst vergangenen Regensturms. Der Wind zog vorüber wie etwas, das anderswo erwartet wurde; die Sterne hingen fern und geduldig. Er lehnte den Rücken an den kalten Stein und sah hinauf, und eine Weile erinnerte sich die Wolle an eine Wärme, die seine Hände vergessen hatten." },
        { label: 'Frech & herzlich', text: "Nur ich hier oben. Ich, der Wind, die Dunkelheit und was auch immer die Dunkelheit heute Nacht versteckt — wunderbar. Der Schal meiner Mutter ist zweimal um meinen Hals geschlungen, und er wird reichen müssen, denn die Gastfreundschaft dieses Turms heißt „eiskalt“. Ich lehnte den Rücken an den kalten Stein und sah hinauf. Und, na gut, ja — die Sterne waren lächerlich schön. Vor dem Teil warnt einen keiner. Der Nacht würde ich nie die Genugtuung geben, das laut zuzugeben." },
        { label: 'Spöttisch & skrupellos', text: "Nachtwache: der Posten, den man den Entbehrlichen gibt, damit, wenn das Schlimmste kommt, jemand schon in Position ist, um zuerst darüber zu schreien. Zane kannte seinen Marktwert auf den Heller genau. Er schlang den Schal seiner Mutter zweimal um den Hals — die Farbe an einem Ende verlaufen wie die Karte eines Sturms, an den sich niemand mehr erinnerte — und lehnte den Rücken an den Stein. Die Sterne vollführten ihren üblichen Trick, prächtig und zu nichts zu gebrauchen zu sein. Er sah trotzdem hinauf. Ein Mann konnte billig zu haben sein und sich den einen Luxus bewahren, den niemand ihm in Rechnung zu stellen gedacht hatte." },
        { label: 'Kinetisch & präzise', text: "Zane ging zuerst die Turmspitze ab — Ecken, Treppe, die lange Sichtlinie nach Norden —, so wie er jeden Posten sicherte: bekannte Größen vor unbekannten. Die Kälte drang durch die Nähte seines Mantels, also zog er den Schal seiner Mutter höher und legte ihn doppelt, um den Wärmeverlust am Hals zu senken. Dann lehnte er den Rücken an den Stein, der auf einer Seite den Wind brach und das Problem halbierte. Wache war meist Warten, und Warten war meist, warm genug zu bleiben, um noch handeln zu können. Er sah hinauf. Die Sterne gaben ihm nichts zu tun, was hieß, dass noch nichts schiefgegangen war." },
      ],
    },
    {
      base: 'Nora hält Zane, während er stirbt und der Schnee fällt.',
      voices: [
        { label: 'Sinnlich & zärtlich', text: "Nora hatte den kleinen Holzvogel an hundert leichteren Abenden geschnitzt, und nun drückte sie ihn in Zanes versagende Hand, weil sie ihm nichts anderes zu geben hatte, das ihre eigenen Finger gemacht hatten. Ihre andere Hand blieb auf der Wunde. Der Schnee legte sich auf sein Haar und schmolz nicht. Er entschuldigte sich — für das Blut auf ihrem Ärmel, der Narr — und lächelte, als wäre alles in Ordnung. Sie hielt den Daumen an seinem Knöchel in Bewegung, die alte Schnitzbewegung, als könnte sie aus dem Nichts noch einen Morgen schnitzen." },
        { label: 'Atemlos & trotzig', text: "Bleib. Bleib bei mir, Zane. Ich befehle es dir. Der Schnee fiel und sein Blut war so warm dagegen, und ich presste beide Hände auf die Wunde, als könnte ich ihn mit Gewalt zusammenhalten. Der kleine Vogel, den ich geschnitzt hatte, lag noch in seiner Hand. „Wag es nicht“, sagte ich. „Wag es ja nicht.“ Er lächelte — das war das Schlimmste — und entschuldigte sich für meinen Ärmel. Er lächelte, als wäre alles in Ordnung. Es war nicht in Ordnung." },
        { label: 'Trocken & theatralisch', text: "„Das ist peinlich“, brachte Zane hervor, Blut auf den Zähnen, Schnee in den Wimpern, der kleine geschnitzte Vogel lose in seiner Hand. „Sterben. Im Winter. So dramatisch.“ Nora sagte ihm, er solle seinen Atem sparen, und drückte fester auf die Wunde; er sagte, der Atem sei ja genau das Problem, nicht wahr, und entschuldigte sich für ihren Ärmel. Der Schnee fiel weiter, gleichgültig und rein. Er machte noch einen Witz. Einen zweiten machte er nicht." },
        { label: 'Bissig & ungeschönt', text: "Niemand warnt dich, dass die Sterbenden weiterreden. In den Liedern bekommen sie eine saubere Zeile und ein geschmackvolles Verklingen. Im echten Leben verblutete Zane im Schnee und entschuldigte sich — entschuldigte sich, der wahnsinnige Narr — für das Blut auf meinem Ärmel, den geschnitzten Vogel, den ich ihm gegeben hatte, noch in seiner Faust. Ich sagte ihm, der Ärmel sei ohnehin ruiniert. Ich sagte ihm, er solle den Mund halten und bleiben. Eines von beidem tat er. Welches, darüber bin ich bis heute wütend." },
        { label: 'Spöttisch & skrupellos', text: "Nora hatte die Ausgänge jedes Raumes gelernt, den sie je betreten hatte, und aus diesem gab es keinen. Also hörte sie auf, nach dem Winkel zu suchen, und presste stattdessen beide Hände auf die Wunde — der einzige Handel, der noch auf dem Tisch lag. Der kleine geschnitzte Vogel lag in Zanes Faust — ihre Arbeit, das einzig Weiche, das sie je gemacht zu haben zugab. Er verbrachte einen sterbenden Atemzug damit, sich für das Blut auf ihrem Ärmel zu entschuldigen. Natürlich tat er das. „Bleib“, sagte sie, als wäre es ein Auftrag, für den sie ihn anheuern könnte. Er brachte einen letzten Witz heraus. Ein zweiter kam nicht mehr, und danach gab es nichts mehr, worüber man hätte klug sein können." },
        { label: 'Kinetisch & präzise', text: "Nora hielt Druck auf die Wunde — Handballen, volles Gewicht, so wie man eine Blutung verlangsamt, die man nicht stoppen kann — und wusste, an der Geschwindigkeit, mit der die Wärme ihn verließ, dass Druck nicht reichen würde. Schnee legte sich in Zanes Haar und blieb liegen; die Wärme, die ihn hätte schmelzen lassen, gab seine Haut schon nicht mehr her. Sie faltete den geschnitzten Vogel in seine Finger, weil ihre Hände eine Aufgabe brauchten und keine andere übrig war. Er entschuldigte sich für ihren Ärmel. Sie sagte ihm, er solle bleiben. Er machte noch einen Witz, verbrauchte den Atem, den er kostete, und holte keinen weiteren." },
      ],
    },
  ],
};

let flowState = {
  freewrite: { duration: 300, remaining: 300, timerId: null, running: false, prompt: '', text: '' },
  badly: { prompt: '', bad: '', less: '', phase: 'bad' },
  style: { sceneIdx: 0, attempt: '' },
};

function flowWordCount(text) { const m = (text || '').trim().match(/\S+/g); return m ? m.length : 0; }

function flowRandomPrompt(exclude) {
  const list = FLOW_PROMPTS[currentLang] || FLOW_PROMPTS.en;
  if (list.length === 1) return list[0];
  let p;
  do { p = list[Math.floor(Math.random() * list.length)]; } while (p === exclude);
  return p;
}

function flowClearTimer() {
  if (flowState.freewrite.timerId) { clearInterval(flowState.freewrite.timerId); flowState.freewrite.timerId = null; }
}

function flowStageEl() { return document.getElementById('flow-stage'); }

function renderFlow() {
  flowClearTimer();
  const body = document.getElementById('idea-flow-body');
  if (!body) return;
  body.innerHTML =
    '<div class="idea-intro">' + t('flow.tagline') + '</div>' +
    '<div class="idea-stage" id="flow-stage"></div>';
  flowHome();
}

function flowHome() {
  ideaSetFocus(null);
  flowClearTimer();
  const stage = flowStageEl();
  if (!stage) return;
  stage.innerHTML =
    '<div class="idea-lead">' + t('flow.home.title') + '</div>' +
    '<div class="idea-pick-grid" id="flow-pick-grid"></div>';
  const grid = stage.querySelector('#flow-pick-grid');
  [
    { key: 'freewrite', title: t('flow.freewrite.title'), sub: t('flow.freewrite.sub'), go: flowFreewriteStart },
    { key: 'badly', title: t('flow.badly.title'), sub: t('flow.badly.sub'), go: flowBadlyStart },
    { key: 'style', title: t('flow.style.title'), sub: t('flow.style.sub'), go: flowStyleStart },
  ].forEach(o => {
    const b = document.createElement('button');
    b.className = 'idea-pick';
    b.innerHTML = '<span class="idea-pick-txt"><span class="idea-pick-t">' + ideaEsc(o.title) + '</span><span class="idea-pick-s">' + ideaEsc(o.sub) + '</span></span>';
    b.addEventListener('click', () => { ideaSetFocus('flow'); o.go(); });
    grid.appendChild(b);
  });
}

// Escape hatch for warm-up text worth keeping: copy it onto the Notes canvas.
// Deliberately does NOT switch pages — leaving would destroy the RAM-only
// warm-up state. The button flips to a confirmation instead; the text stays.
function flowKeepToNotes(text, btn) {
  const s = (text || '').trim();
  if (!s) return;
  brainstorm.notes.push({
    id: Date.now(),
    x: 40,
    y: 40 + (brainstorm.notes.length % 6) * 130,
    text: s,
    color: IDEA_NOTE_COLORS[brainstorm.notes.length % IDEA_NOTE_COLORS.length],
  });
  saveProject();
  renderBrainstorm();
  if (btn) { btn.disabled = true; btn.textContent = t('flow.keep.done'); }
}

// ── Freewrite Timer ──
function flowFreewriteStart() {
  const fw = flowState.freewrite;
  fw.prompt = flowRandomPrompt();
  fw.duration = fw.duration || 300;
  fw.remaining = fw.duration;
  fw.running = false;
  fw.text = '';
  flowRenderFreewrite();
}

function flowRenderFreewrite() {
  const stage = flowStageEl();
  if (!stage) return;
  const fw = flowState.freewrite;
  const mins = Math.floor(fw.remaining / 60), secs = fw.remaining % 60;
  const timeStr = mins + ':' + (secs < 10 ? '0' : '') + secs;
  stage.innerHTML =
    '<div class="idea-lead">' + t('flow.freewrite.title') + '</div>' +
    '<div class="flow-duration-row">' +
      [300, 600, 900].map(d => '<button class="flow-dur-btn' + (fw.duration === d ? ' on' : '') + '" data-d="' + d + '">' + (d / 60) + ' ' + t('flow.min') + '</button>').join('') +
    '</div>' +
    '<div class="flow-prompt-row">' +
      '<div class="flow-prompt">' + ideaEsc(fw.prompt) + '</div>' +
      '<button class="idea-ghost flow-shuffle" id="flow-shuffle-btn" title="' + ideaEsc(t('flow.shuffle')) + '">&#10227;</button>' +
    '</div>' +
    '<textarea class="idea-answer flow-freewrite-area" id="flow-freewrite-area" rows="10" placeholder="' + ideaEsc(t('flow.freewrite.placeholder')) + '">' + ideaEsc(fw.text) + '</textarea>' +
    '<div class="flow-timer-row">' +
      '<div class="flow-timer" id="flow-timer">' + timeStr + '</div>' +
      '<div class="flow-wordcount" id="flow-wordcount">' + flowWordCount(fw.text) + ' ' + t('flow.words') + '</div>' +
      '<div class="idea-spacer"></div>' +
      '<button class="idea-next" id="flow-start-btn">' + (fw.running ? t('flow.pause') : t('flow.start')) + '</button>' +
    '</div>' +
    '<div class="idea-actions">' +
      '<button class="idea-ghost" id="flow-home-btn">' + t('flow.back') + '</button>' +
      '<div class="idea-spacer"></div>' +
      '<button class="idea-ghost" id="flow-keep-btn"' + (fw.text.trim() ? '' : ' style="display:none"') + '>' + t('flow.keep') + '</button>' +
    '</div>';

  stage.querySelector('#flow-home-btn').addEventListener('click', () => { flowClearTimer(); flowHome(); });
  stage.querySelector('#flow-keep-btn').addEventListener('click', () => flowKeepToNotes(fw.text, stage.querySelector('#flow-keep-btn')));
  stage.querySelectorAll('.flow-dur-btn').forEach(btn => btn.addEventListener('click', () => {
    if (fw.running) return;
    fw.duration = parseInt(btn.dataset.d, 10);
    fw.remaining = fw.duration;
    flowRenderFreewrite();
  }));
  stage.querySelector('#flow-shuffle-btn').addEventListener('click', () => { fw.prompt = flowRandomPrompt(fw.prompt); flowRenderFreewrite(); });
  const area = stage.querySelector('#flow-freewrite-area');
  autoResize(area);
  area.addEventListener('input', () => {
    fw.text = area.value;
    autoResize(area);
    const wc = stage.querySelector('#flow-wordcount');
    if (wc) wc.textContent = flowWordCount(fw.text) + ' ' + t('flow.words');
    const keepBtn = stage.querySelector('#flow-keep-btn');
    if (keepBtn && !keepBtn.disabled) keepBtn.style.display = fw.text.trim() ? '' : 'none';
  });
  stage.querySelector('#flow-start-btn').addEventListener('click', flowToggleTimer);
}

function flowToggleTimer() {
  const fw = flowState.freewrite;
  if (fw.running) {
    flowClearTimer();
    fw.running = false;
    flowRenderFreewrite();
    return;
  }
  fw.running = true;
  fw.timerId = setInterval(() => {
    fw.remaining--;
    const timerEl = document.getElementById('flow-timer');
    if (timerEl) {
      const m = Math.floor(fw.remaining / 60), s = fw.remaining % 60;
      timerEl.textContent = m + ':' + (s < 10 ? '0' : '') + s;
    }
    if (fw.remaining <= 0) {
      flowClearTimer();
      fw.running = false;
      flowFreewriteDone();
    }
  }, 1000);
  flowRenderFreewrite();
}

function flowFreewriteDone() {
  const stage = flowStageEl();
  if (!stage) return;
  const fw = flowState.freewrite;
  stage.innerHTML =
    '<div class="idea-done-tag">' + t('flow.done') + '</div>' +
    '<div class="idea-close">' + ideaEsc(t('flow.freewrite.done.msg')) + ' (' + flowWordCount(fw.text) + ' ' + t('flow.words') + ')</div>' +
    '<div class="idea-actions idea-actions-end">' +
      '<button class="idea-ghost" id="flow-home-btn2">' + t('flow.back') + '</button>' +
      '<div class="idea-spacer"></div>' +
      (fw.text.trim() ? '<button class="idea-ghost" id="flow-keep-btn">' + t('flow.keep') + '</button>' : '') +
      '<button class="idea-next" id="flow-again-btn">' + t('flow.again') + '</button>' +
    '</div>';
  stage.querySelector('#flow-again-btn').addEventListener('click', flowFreewriteStart);
  stage.querySelector('#flow-home-btn2').addEventListener('click', flowHome);
  const keepBtn = stage.querySelector('#flow-keep-btn');
  if (keepBtn) keepBtn.addEventListener('click', () => flowKeepToNotes(fw.text, keepBtn));
}

// ── Write It Badly First ──
function flowBadlyStart() {
  const b = flowState.badly;
  b.prompt = flowRandomPrompt();
  b.bad = '';
  b.less = '';
  b.phase = 'bad';
  flowRenderBadly();
}

function flowRenderBadly() {
  const stage = flowStageEl();
  if (!stage) return;
  const b = flowState.badly;
  const isBad = b.phase === 'bad';
  stage.innerHTML =
    '<div class="idea-lead">' + t('flow.badly.title') + '</div>' +
    '<div class="flow-prompt-row">' +
      '<div class="flow-prompt">' + ideaEsc(b.prompt) + '</div>' +
      (isBad ? '<button class="idea-ghost flow-shuffle" id="flow-shuffle-btn" title="' + ideaEsc(t('flow.shuffle')) + '">&#10227;</button>' : '') +
    '</div>' +
    '<div class="idea-dev-instructions"><p>' + ideaEsc(isBad ? t('flow.badly.instr1') : t('flow.badly.instr2')) + '</p></div>' +
    '<textarea class="idea-answer" id="flow-badly-area" rows="8" placeholder="' + ideaEsc(t('flow.badly.placeholder')) + '">' + ideaEsc(isBad ? b.bad : b.less) + '</textarea>' +
    '<div class="idea-actions">' +
      '<button class="idea-ghost" id="flow-home-btn">' + t('flow.back') + '</button>' +
      '<div class="idea-spacer"></div>' +
      '<button class="idea-next" id="flow-badly-next">' + (isBad ? t('flow.badly.next') : t('flow.done')) + '</button>' +
    '</div>';

  stage.querySelector('#flow-home-btn').addEventListener('click', flowHome);
  const shuffleBtn = stage.querySelector('#flow-shuffle-btn');
  if (shuffleBtn) shuffleBtn.addEventListener('click', () => { b.prompt = flowRandomPrompt(b.prompt); flowRenderBadly(); });
  const area = stage.querySelector('#flow-badly-area');
  autoResize(area);
  area.addEventListener('input', () => {
    if (isBad) b.bad = area.value; else b.less = area.value;
    autoResize(area);
  });
  stage.querySelector('#flow-badly-next').addEventListener('click', () => {
    if (isBad) { b.phase = 'less'; flowRenderBadly(); } else { flowBadlyDone(); }
  });
}

function flowBadlyDone() {
  const stage = flowStageEl();
  if (!stage) return;
  // Only the second, "less bad" draft is worth keeping — the deliberately bad
  // one is disposable by design.
  const keepText = (flowState.badly.less.trim() || flowState.badly.bad.trim());
  stage.innerHTML =
    '<div class="idea-done-tag">' + t('flow.done') + '</div>' +
    '<div class="idea-close">' + ideaEsc(t('flow.badly.done.msg')) + '</div>' +
    '<div class="idea-actions idea-actions-end">' +
      '<button class="idea-ghost" id="flow-home-btn2">' + t('flow.back') + '</button>' +
      '<div class="idea-spacer"></div>' +
      (keepText ? '<button class="idea-ghost" id="flow-keep-btn">' + t('flow.keep') + '</button>' : '') +
      '<button class="idea-next" id="flow-again-btn">' + t('flow.again') + '</button>' +
    '</div>';
  stage.querySelector('#flow-again-btn').addEventListener('click', flowBadlyStart);
  stage.querySelector('#flow-home-btn2').addEventListener('click', flowHome);
  const keepBtn = stage.querySelector('#flow-keep-btn');
  if (keepBtn) keepBtn.addEventListener('click', () => flowKeepToNotes(keepText, keepBtn));
}

// ── Style Sampler (hardcoded scenes — static site, no generated text) ──
function flowStyleStart() {
  const s = flowState.style;
  s.sceneIdx = 0;
  s.attempt = '';
  flowRenderStyle();
}

function flowRenderStyle() {
  const stage = flowStageEl();
  if (!stage) return;
  const scenes = WRITING_STYLE_SCENES[currentLang] || WRITING_STYLE_SCENES.en;
  const s = flowState.style;
  const scene = scenes[s.sceneIdx];
  stage.innerHTML =
    '<div class="idea-lead">' + t('flow.style.title') + '</div>' +
    '<div class="flow-scene-picker">' +
      scenes.map((sc, i) => '<button class="flow-scene-btn' + (i === s.sceneIdx ? ' on' : '') + '" data-i="' + i + '">' + t('flow.style.scene') + ' ' + (i + 1) + '</button>').join('') +
    '</div>' +
    '<div class="flow-scene-base">' + ideaEsc(scene.base) + '</div>' +
    '<div class="flow-voices">' + scene.voices.map(v => '<div class="flow-voice"><div class="flow-voice-label">' + ideaEsc(v.label) + '</div><div class="flow-voice-text">' + ideaEsc(v.text) + '</div></div>').join('') + '</div>' +
    '<div class="idea-dev-conclusion-label">' + t('flow.style.yourturn') + '</div>' +
    '<textarea class="idea-answer" id="flow-style-area" rows="6" placeholder="' + ideaEsc(t('flow.style.placeholder')) + '">' + ideaEsc(s.attempt) + '</textarea>' +
    '<div class="idea-actions">' +
      '<button class="idea-ghost" id="flow-home-btn">' + t('flow.back') + '</button>' +
      '<div class="idea-spacer"></div>' +
      '<button class="idea-ghost" id="flow-keep-btn"' + (s.attempt.trim() ? '' : ' style="display:none"') + '>' + t('flow.keep') + '</button>' +
    '</div>';

  stage.querySelector('#flow-home-btn').addEventListener('click', flowHome);
  stage.querySelector('#flow-keep-btn').addEventListener('click', () => flowKeepToNotes(s.attempt, stage.querySelector('#flow-keep-btn')));
  stage.querySelectorAll('.flow-scene-btn').forEach(btn => btn.addEventListener('click', () => {
    s.sceneIdx = parseInt(btn.dataset.i, 10);
    s.attempt = '';
    flowRenderStyle();
  }));
  const area = stage.querySelector('#flow-style-area');
  if (area) {
    autoResize(area);
    area.addEventListener('input', () => {
      s.attempt = area.value;
      autoResize(area);
      const keepBtn = stage.querySelector('#flow-keep-btn');
      if (keepBtn && !keepBtn.disabled) keepBtn.style.display = s.attempt.trim() ? '' : 'none';
    });
  }
}

// ── Brainstorming (idea tree) ──
function bs2AddChild(parentId, type, prompt) {
  const id = Date.now().toString(36) + Math.random().toString(36).slice(2, 5);
  ideaMap.nodes.push({ id, parentId, type, text: '', prompt: prompt || null });
  saveProject();
  renderBrainstorming();
  const newText = document.querySelector(`#bs2-tree [data-node-id="${id}"] .bs2-text`);
  if (newText) { newText.scrollIntoView({ behavior: 'smooth', block: 'nearest' }); newText.focus(); }
}

function bs2DeleteNode(nodeId) {
  const collect = id => {
    const children = ideaMap.nodes.filter(n => n.parentId === id).map(n => n.id);
    return [id, ...children.flatMap(collect)];
  };
  const ids = new Set(collect(nodeId));
  ideaMap.nodes = ideaMap.nodes.filter(n => !ids.has(n.id));
  saveProject();
  renderBrainstorming();
}

function createBs2Card(node, colorMap = {}) {
  const children = ideaMap.nodes.filter(n => n.parentId === node.id);
  const wrap = document.createElement('div');
  wrap.className = 'bs2-node' + (node.parentId ? ' bs2-child' : '');
  wrap.dataset.nodeId = node.id;
  const c = colorMap[node.id];
  if (c) {
    wrap.style.setProperty('--bs2-color', c.main);
    wrap.style.setProperty('--bs2-color-dim', c.dim);
  }

  const TYPE_LABEL = { why: t('bs2.type.why'), 'what-if': `${t('bs2.type.whatif.prefix')} ${node.prompt} … ${t('bs2.type.whatif.because')} …?`, 'and-then': `${(node.prompt || '').toUpperCase()}` };

  wrap.innerHTML = `
    ${node.parentId ? '<div class="bs2-connector"></div>' : ''}
    <div class="bs2-card">
      ${TYPE_LABEL[node.type] ? `<div class="bs2-type-label">${TYPE_LABEL[node.type]}</div>` : ''}
      <textarea class="bs2-text" rows="1" placeholder="${node.type === 'root' ? t('bs2.root.placeholder') : t('bs2.child.placeholder')}">${ideaEsc(node.text)}</textarea>
      <div class="bs2-actions">
        <button class="bs2-btn bs2-btn-why">${t('bs2.add.why')}</button>
        <button class="bs2-btn bs2-btn-whatif">${t('bs2.add.whatif')}</button>
        <button class="bs2-btn bs2-btn-andthen">${t('bs2.add.andthen')}</button>
        <button class="bs2-btn bs2-btn-del" title="${t('beat.delete.title')}">&times;</button>
      </div>
      <div class="bs2-picker" style="display:none">
        <div class="bs2-picker-chips">
          ${t('bs2.whatif.presets').map(p => `<button class="bs2-chip" data-p="${p}">${p}</button>`).join('')}
        </div>
        <div class="bs2-picker-row">
          <span class="bs2-picker-prefix">${t('bs2.whatif.prefix')}</span>
          <input class="bs2-picker-input" placeholder="${t('bs2.whatif.placeholder')}" maxlength="80">
          <button class="bs2-picker-go">→</button>
        </div>
      </div>
      <div class="bs2-picker bs2-picker-andthen" style="display:none">
        <div class="bs2-picker-hint">${t('bs2.andthen.hint')}</div>
        <div class="bs2-picker-chips">
          <button class="bs2-chip" data-p="${t('bs2.andthen.but')}">${t('bs2.andthen.but')}</button>
          <button class="bs2-chip" data-p="${t('bs2.andthen.so')}">${t('bs2.andthen.so')}</button>
        </div>
      </div>
    </div>
    <div class="bs2-children"></div>
  `;

  const textarea = wrap.querySelector('.bs2-text');
  textarea.addEventListener('input', () => {
    const n = ideaMap.nodes.find(n => n.id === node.id);
    if (n) n.text = textarea.value;
    autoResize(textarea);
    saveProjectDebounced();
  });
  textarea.addEventListener('blur', () => autoResize(textarea));

  wrap.querySelector('.bs2-btn-why').addEventListener('click', () => bs2AddChild(node.id, 'why', null));

  const picker = wrap.querySelector('.bs2-picker:not(.bs2-picker-andthen)');
  wrap.querySelector('.bs2-btn-whatif').addEventListener('click', e => {
    e.stopPropagation();
    picker.style.display = picker.style.display === 'none' ? '' : 'none';
    if (picker.style.display !== 'none') wrap.querySelector('.bs2-picker-input').focus();
  });

  picker.querySelectorAll('.bs2-chip').forEach(chip => {
    chip.addEventListener('click', () => { picker.style.display = 'none'; bs2AddChild(node.id, 'what-if', chip.dataset.p); });
  });

  const andthenPicker = wrap.querySelector('.bs2-picker-andthen');
  wrap.querySelector('.bs2-btn-andthen').addEventListener('click', e => {
    e.stopPropagation();
    andthenPicker.style.display = andthenPicker.style.display === 'none' ? '' : 'none';
  });

  andthenPicker.querySelectorAll('.bs2-chip').forEach(chip => {
    chip.addEventListener('click', () => { andthenPicker.style.display = 'none'; bs2AddChild(node.id, 'and-then', chip.dataset.p); });
  });

  const pickerInput = wrap.querySelector('.bs2-picker-input');
  const addCustom = () => {
    const p = pickerInput.value.trim();
    if (!p) return;
    picker.style.display = 'none';
    bs2AddChild(node.id, 'what-if', p);
  };
  wrap.querySelector('.bs2-picker-go').addEventListener('click', addCustom);
  pickerInput.addEventListener('keydown', e => { if (e.key === 'Enter') addCustom(); });

  wrap.querySelector('.bs2-btn-del').addEventListener('click', () => {
    const hasChildren = ideaMap.nodes.some(n => n.parentId === node.id);
    if (!hasChildren) { bs2DeleteNode(node.id); return; }
    const c = document.createElement('div');
    c.innerHTML = `
      <div class="modal-title">${t('bs2.delete.title')}</div>
      <div class="modal-empty">${t('bs2.delete.msg')}</div>
      <div style="display:flex;gap:10px;justify-content:flex-end;margin-top:20px">
        <button class="btn-secondary" id="bs2-del-cancel">${t('btn.cancel')}</button>
        <button class="btn-primary" id="bs2-del-confirm">${t('bs2.delete.confirm')}</button>
      </div>`;
    openModal(c);
    c.querySelector('#bs2-del-cancel').addEventListener('click', closeModal);
    c.querySelector('#bs2-del-confirm').addEventListener('click', () => { closeModal(); bs2DeleteNode(node.id); });
  });

  const childrenEl = wrap.querySelector('.bs2-children');
  children.forEach(child => childrenEl.appendChild(createBs2Card(child, colorMap)));

  return wrap;
}

function renderBrainstorming() {
  const tree = document.getElementById('bs2-tree');
  if (!tree) return;
  tree.innerHTML = '';
  const roots = ideaMap.nodes.filter(n => !n.parentId);
  if (roots.length === 0) {
    tree.innerHTML = `<div class="bs2-empty">${t('brainstorming.empty')}</div>`;
    return;
  }
  // Assign colors at every branching point (node with 2+ children).
  // Only those nodes get a color entry; CSS cascade propagates it to their subtrees.
  // A deeper branch overrides an ancestor's color automatically via cascade.
  const colorMap = {};
  let colorIdx = 0;
  const walk = (nodeId) => {
    const children = ideaMap.nodes.filter(n => n.parentId === nodeId);
    if (children.length >= 2) {
      children.forEach(child => {
        colorMap[child.id] = BS2_COLORS[colorIdx % BS2_COLORS.length];
        colorIdx++;
        walk(child.id);
      });
    } else {
      children.forEach(child => walk(child.id));
    }
  };
  if (roots.length >= 2) {
    roots.forEach(root => {
      colorMap[root.id] = BS2_COLORS[colorIdx % BS2_COLORS.length];
      colorIdx++;
      walk(root.id);
    });
  } else {
    walk(roots[0].id);
  }
  roots.forEach(node => tree.appendChild(createBs2Card(node, colorMap)));
  // Run autoResize after cards are in the DOM
  requestAnimationFrame(() => tree.querySelectorAll('.bs2-text').forEach(autoResize));
}

// ── Worldbuilding ──
function renderWorldbuilding() {
  const sidebar = document.getElementById('wb-sidebar');
  const main = document.getElementById('wb-main');
  if (!sidebar || !main) return;

  const visibleBuiltins = WB_BUILTIN_CATS.filter(c => !(worldbuilding.hiddenBuiltins || []).includes(c));
  const allCats = [...visibleBuiltins, ...worldbuilding.customCategories];
  const countFor = cat => worldbuilding.entries.filter(e => e.category === cat).length;
  const totalCount = worldbuilding.entries.length;

  // Sidebar
  const allLabel = t('wb.all');
  sidebar.innerHTML = `
    <div class="wb-cat-list">
      <div class="wb-cat-item ${wbFilter === 'Alle' ? 'active' : ''}" data-cat="Alle">
        <span>${allLabel}</span><span class="wb-cat-count">${totalCount}</span>
      </div>
      ${allCats.map(cat => `
        <div class="wb-cat-item wb-cat-custom ${wbFilter === cat ? 'active' : ''}" data-cat="${cat}">
          <span>${t('wb.builtin.' + cat) || cat}</span>
          <div class="wb-cat-right">
            <span class="wb-cat-count">${countFor(cat)}</span>
            <button class="wb-cat-del" data-cat="${cat}" title="Delete category">&times;</button>
          </div>
        </div>
      `).join('')}
    </div>
    <div class="wb-cat-add">
      <input class="wb-cat-input" id="wb-cat-input" placeholder="${t('wb.cat.placeholder')}" maxlength="32">
      <button class="wb-cat-add-btn" id="wb-cat-add-btn">+</button>
    </div>
  `;

  sidebar.querySelectorAll('.wb-cat-item').forEach(el => {
    el.addEventListener('click', () => { wbFilter = el.dataset.cat; renderWorldbuilding(); });
  });

  sidebar.querySelectorAll('.wb-cat-del').forEach(btn => {
    btn.addEventListener('click', e => {
      e.stopPropagation();
      const cat = btn.dataset.cat;
      const count = countFor(cat);
      const doDelete = () => {
        worldbuilding.entries.forEach(entry => { if (entry.category === cat) entry.category = 'Sonstiges'; });
        if (WB_BUILTIN_CATS.includes(cat)) {
          if (!worldbuilding.hiddenBuiltins) worldbuilding.hiddenBuiltins = [];
          worldbuilding.hiddenBuiltins.push(cat);
        } else {
          worldbuilding.customCategories = worldbuilding.customCategories.filter(c => c !== cat);
        }
        if (wbFilter === cat) wbFilter = 'Alle';
        saveProject();
        renderWorldbuilding();
      };
      if (count === 0) { doDelete(); return; }
      const container = document.createElement('div');
      container.innerHTML = `
        <div class="modal-title">${t('wb.del.cat.title')}</div>
        <div class="modal-empty">${t('wb.del.cat.msg').replace('{cat}', cat).replace('{n}', count).replace('{fallback}', t('wb.fallback.cat'))}</div>
        <div style="display:flex;gap:10px;justify-content:flex-end;margin-top:20px">
          <button class="btn-secondary" id="del-cat-cancel">${t('btn.cancel')}</button>
          <button class="btn-primary" id="del-cat-confirm">${t('beat.delete.title')}</button>
        </div>`;
      openModal(container);
      container.querySelector('#del-cat-cancel').addEventListener('click', closeModal);
      container.querySelector('#del-cat-confirm').addEventListener('click', () => { closeModal(); doDelete(); });
    });
  });

  const catInput = sidebar.querySelector('#wb-cat-input');
  sidebar.querySelector('#wb-cat-add-btn').addEventListener('click', () => {
    const name = catInput.value.trim();
    if (!name || allCats.includes(name)) { catInput.focus(); return; }
    worldbuilding.customCategories.push(name);
    wbFilter = name;
    saveProject();
    renderWorldbuilding();
  });
  catInput.addEventListener('keydown', e => {
    if (e.key === 'Enter') sidebar.querySelector('#wb-cat-add-btn').click();
  });

  // Main area
  const visibleEntries = wbFilter === 'Alle'
    ? worldbuilding.entries
    : worldbuilding.entries.filter(e => e.category === wbFilter);

  const addCat = wbFilter === 'Alle' ? 'Sonstiges' : wbFilter;

  main.innerHTML = `
    <div class="page-header">
      <h1>${wbFilter === 'Alle' ? t('nav.worldbuilding') : (t('wb.builtin.' + wbFilter) || wbFilter)}</h1>
      <button class="btn-primary" id="wb-add-btn">${t('wb.add.entry')}</button>
    </div>
    <div class="wb-grid" id="wb-grid"></div>
  `;

  const grid = main.querySelector('#wb-grid');

  if (visibleEntries.length === 0) {
    grid.innerHTML = `<div class="empty-state">${t('wb.empty').replace('\n', '<br>')}</div>`;
  } else {
    let wbDragFrom = null; // index into worldbuilding.entries (not the filtered view)
    visibleEntries.forEach(entry => {
      const idx = worldbuilding.entries.indexOf(entry);
      normalizeCharSections(entry, 'text');
      const card = document.createElement('div');
      card.className = 'wb-card';
      card.dataset.id = entry.id;
      // Like character cards: draggable only while the handle is grabbed, so
      // clicks land in the card's text fields.
      card.draggable = false;
      card.innerHTML = `
        <div class="wb-drag-handle" title="${t('char.section.reorder')}">&#8942;&#8942;&#8942;</div>
        <div class="wb-card-header">
          <input class="wb-card-title" value="${ideaEsc(entry.title)}" placeholder="${t('wb.entry.title.placeholder')}">
          <span class="wb-card-cat">${t('wb.builtin.' + entry.category) || entry.category}</span>
          <button class="wb-card-delete" title="Delete">&times;</button>
        </div>
        ${entry.image ? `
          <div class="wb-card-img-wrap">
            <img src="${entry.image}" class="wb-card-img" alt="">
            <button class="wb-card-img-del" title="Remove image">&times;</button>
          </div>
        ` : ''}
        <div class="char-sections wb-sections"></div>
        <div class="char-section-add">
          <button class="char-add-section">${t('char.add.section')}</button>
          <button class="char-add-list">${t('char.add.list')}</button>
          <button class="char-add-links">${t('char.add.links')}</button>
        </div>
        <label class="wb-card-img-add" title="${t('char.add.image')}">
          <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.75" stroke-linecap="round" stroke-linejoin="round" width="13" height="13"><rect x="3" y="3" width="18" height="18" rx="2"/><circle cx="8.5" cy="8.5" r="1.5"/><polyline points="21 15 16 10 5 21"/></svg>
          ${entry.image ? t('wb.img.replace') : t('char.add.image')}
          <input type="file" accept="image/*" class="wb-img-input" style="display:none">
        </label>
      `;
      card.querySelector('.wb-card-title').addEventListener('input', e => {
        worldbuilding.entries[idx].title = e.target.value;
        saveProjectDebounced();
      });

      const wbSectionsEl = card.querySelector('.wb-sections');
      renderCharSections(entry, wbSectionsEl);

      const focusLastTitle = () => {
        const titles = wbSectionsEl.querySelectorAll('.char-section-title');
        const last = titles[titles.length - 1];
        if (last) last.focus();
      };
      card.querySelector('.char-add-section').addEventListener('click', () => {
        entry.sections.push({ id: Date.now() + Math.random(), type: 'text', title: '', content: '' });
        saveProject();
        renderCharSections(entry, wbSectionsEl);
        focusLastTitle();
      });
      card.querySelector('.char-add-list').addEventListener('click', () => {
        entry.sections.push({ id: Date.now() + Math.random(), type: 'list', title: '', items: [''] });
        saveProject();
        renderCharSections(entry, wbSectionsEl);
        focusLastTitle();
      });
      card.querySelector('.char-add-links').addEventListener('click', () => {
        const lk = { label: '', url: '' };
        entry.sections.push({ id: Date.now() + Math.random(), type: 'links', title: '', items: [lk] });
        charLinkEditing.add(lk);
        saveProject();
        renderCharSections(entry, wbSectionsEl);
        const rows = wbSectionsEl.querySelectorAll('.char-link');
        const input = rows.length && rows[rows.length - 1].querySelector('input');
        if (input) input.focus();
      });

      const wbHandle = card.querySelector('.wb-drag-handle');
      wbHandle.addEventListener('mousedown', () => { card.draggable = true; });
      wbHandle.addEventListener('mouseup', () => { card.draggable = false; });
      card.addEventListener('dragstart', e => {
        wbDragFrom = idx;
        e.dataTransfer.effectAllowed = 'move';
        setTimeout(() => card.classList.add('dragging'), 0);
      });
      card.addEventListener('dragend', () => {
        card.draggable = false;
        card.classList.remove('dragging');
        grid.querySelectorAll('.wb-card').forEach(c => c.classList.remove('drag-over'));
      });
      card.addEventListener('dragover', e => {
        if (wbDragFrom === null) return;
        e.preventDefault();
        if (wbDragFrom !== idx) card.classList.add('drag-over');
      });
      card.addEventListener('dragleave', () => card.classList.remove('drag-over'));
      card.addEventListener('drop', e => {
        e.preventDefault();
        card.classList.remove('drag-over');
        if (wbDragFrom === null || wbDragFrom === idx) return;
        const [moved] = worldbuilding.entries.splice(wbDragFrom, 1);
        worldbuilding.entries.splice(idx, 0, moved);
        wbDragFrom = null;
        saveProject();
        renderWorldbuilding();
      });

      card.querySelector('.wb-card-delete').addEventListener('click', () => {
        if (entry.image) deleteImage(entry.image.split('/').pop());
        worldbuilding.entries.splice(idx, 1);
        saveProject();
        renderWorldbuilding();
      });
      if (entry.image) {
        card.querySelector('.wb-card-img-del').addEventListener('click', () => {
          deleteImage(entry.image.split('/').pop());
          worldbuilding.entries[idx].image = null;
          saveProject();
          renderWorldbuilding();
        });
      }
      card.querySelector('.wb-img-input').addEventListener('change', async e => {
        const file = e.target.files[0];
        if (!file) return;
        const result = await uploadImage(file);
        worldbuilding.entries[idx].image = result.path;
        await saveProject();
        renderWorldbuilding();
      });
      grid.appendChild(card);
    });
  }

  main.querySelector('#wb-add-btn').addEventListener('click', () => {
    worldbuilding.entries.push({ id: Date.now(), category: addCat, title: '', sections: [] });
    if (wbFilter !== 'Alle' && wbFilter !== addCat) wbFilter = addCat;
    saveProject();
    renderWorldbuilding();
    const cards = grid.querySelectorAll('.wb-card');
    if (cards.length) cards[cards.length - 1].querySelector('.wb-card-title').focus();
  });
}

// ── Navigation (icon sidebar) ──

// UI preferences (split view, collapsed sidebars) are per-device, not part of
// the project data, so they live in their own localStorage key.
const LS_UI = 'inktink-ui';
let uiPrefs = { split: false, splitPage: 'brainstorm', splitLeft: 55, sbCollapsed: false, chnavCollapsed: false, bsZoom: 1 };
try { uiPrefs = { ...uiPrefs, ...(JSON.parse(appStorage.getItem(LS_UI)) || {}) }; } catch {}
function saveUiPrefs() {
  try { appStorage.setItem(LS_UI, JSON.stringify(uiPrefs)); } catch {}
}

function activePageName() {
  const el = document.querySelector('.page.active');
  return el ? el.id.replace('page-', '') : 'home';
}

// Pages that refresh their DOM when they become visible — shared between the
// main pane and the split pane.
function renderPageHooks(page) {
  if (page === 'home') renderHome();
  // Refresh scene-meta chips (cheap, focus-safe) so a character or world entry
  // deleted on another page can't leave a stale POV/place chip behind.
  if (page === 'writing' && activeChapterId && activeSceneId) {
    const { scene } = findScene(activeChapterId, activeSceneId);
    if (scene) { renderSceneMetaRow(scene); patchTreeSceneMeta(scene); }
  }
  if (page === 'stats') renderStats();
  if (page === 'beats') renderBeats(); // keeps drafted chips & coverage current
  if (page === 'worldbuilding') renderWorldbuilding();
  if (page === 'ideas') renderIdeas();
  if (page === 'theme') renderTheme();
  if (page === 'plot') renderPlotNotes();
  // Guarded: the split pane may show these pages before init() has loaded data
  // (and before their render code has been evaluated).
  if (page === 'timeline' && projectReady) renderTimeline(); // chapter view follows the manuscript
  if (page === 'characters' && projectReady) renderCharacters(); // picks up UI-language changes
  if (page === 'brainstorm') requestAnimationFrame(() => { bsCanvas.querySelectorAll('.bs-note-text').forEach(autoResize); expandCanvas(); });
  // Section textareas render at height 0 while the page is hidden (scrollHeight
  // is 0 off-screen); recompute once it's visible.
  if (page === 'characters') requestAnimationFrame(() => charsGrid.querySelectorAll('textarea').forEach(autoResize));
}

// Which page the split pane currently has rendered (null while hidden). The
// render hooks rebuild a page's DOM, wiping any open sub-view (e.g. an Impulse
// workshop), so they must only run when a pane's page actually changes — not
// every time the other pane navigates.
let splitPaneRendered = null;

function switchPage(page) {
  if (typeof flushEditor === 'function') { flushEditor(); saveProject(); }
  if (page !== 'ideas' && typeof flowClearTimer === 'function') flowClearTimer();
  const prev = activePageName();
  // Coming over from the split pane, the page's DOM is already live — skip the
  // render hooks so its sub-view survives the move.
  const wasSplitPane = uiPrefs.split && prev !== 'home' && page === splitPaneRendered;
  // Navigating to the page already shown on the right swaps the panes instead
  // of showing the same page twice (one DOM node can't live in two places).
  if (uiPrefs.split && page === uiPrefs.splitPage) {
    const swap = prev !== 'home' && prev !== page;
    uiPrefs.splitPage = swap ? prev : (page === 'brainstorm' ? 'moodboard' : 'brainstorm');
    if (swap) splitPaneRendered = prev; // was just visible on the left
    saveUiPrefs();
  }
  document.querySelectorAll('.icon-nav-btn').forEach(b => b.classList.remove('active'));
  document.querySelectorAll('.page').forEach(p => p.classList.remove('active'));
  const btn = document.querySelector(`.icon-nav-btn[data-page="${page}"]`);
  if (btn) btn.classList.add('active');
  const pageEl = document.getElementById('page-' + page);
  if (pageEl) pageEl.classList.add('active');
  if (!wasSplitPane) renderPageHooks(page);
  applySplit();
}

// ── Split view (two pages side by side, draggable divider) ──
const SPLIT_PAGES = ['writing', 'brainstorm', 'plot', 'moodboard', 'ideas', 'theme', 'beats', 'timeline', 'characters', 'worldbuilding', 'stats'];

function splitPageLabel(p) {
  return t(p === 'brainstorm' ? 'nav.notes' : 'nav.' + p);
}

// The picker reuses the nav rail's inline SVGs, so the icons always match.
function navIconSvg(p) {
  const src = document.querySelector(`.icon-nav-btn[data-page="${p}"] svg`);
  return src ? src.outerHTML : '';
}

function buildSplitPicker() {
  const menu = document.getElementById('split-menu');
  const btn = document.getElementById('split-picker-btn');
  if (!menu || !btn) return;
  btn.innerHTML = navIconSvg(uiPrefs.splitPage) + '<span class="split-picker-caret">&#9662;</span>';
  btn.title = t('split.select.title') + ': ' + splitPageLabel(uiPrefs.splitPage);
  menu.innerHTML = SPLIT_PAGES.filter(p => !navHidden(p) || p === uiPrefs.splitPage).map(p =>
    `<button class="split-menu-item${p === uiPrefs.splitPage ? ' on' : ''}" data-page="${p}" title="${splitPageLabel(p)}">${navIconSvg(p)}</button>`
  ).join('');
  menu.querySelectorAll('.split-menu-item').forEach(item => item.addEventListener('click', () => {
    const val = item.dataset.page;
    menu.hidden = true;
    if (val === uiPrefs.splitPage) return;
    if (val === activePageName()) {
      // Picking the page that's open on the left: swap the panes.
      const old = uiPrefs.splitPage;
      uiPrefs.splitPage = val;
      saveUiPrefs();
      switchPage(old);
    } else {
      uiPrefs.splitPage = val;
      saveUiPrefs();
      applySplit();
    }
    buildSplitPicker();
  }));
}

function applySplit(forceRender = false) {
  const content = document.querySelector('.content');
  const divider = document.getElementById('split-divider');
  const picker = document.getElementById('split-picker');
  const toggle = document.getElementById('split-toggle');
  if (!content || !divider || !picker || !toggle) return;
  // The home page always gets the full width; the split comes back as soon as
  // another page is opened.
  const on = uiPrefs.split && activePageName() !== 'home';
  content.classList.toggle('split', on);
  content.style.setProperty('--split-left', uiPrefs.splitLeft + '%');
  divider.hidden = !on;
  picker.hidden = !uiPrefs.split;
  toggle.classList.toggle('on', uiPrefs.split);
  toggle.title = t('split.toggle.title');
  document.querySelectorAll('.page.split-pane').forEach(p => p.classList.remove('split-pane'));
  if (on) {
    const sec = document.getElementById('page-' + uiPrefs.splitPage);
    if (sec) sec.classList.add('split-pane');
    buildSplitPicker(); // keeps the button icon in sync after pane swaps
    if (forceRender || splitPaneRendered !== uiPrefs.splitPage) renderPageHooks(uiPrefs.splitPage);
    splitPaneRendered = uiPrefs.splitPage;
  } else {
    splitPaneRendered = null;
  }
}

document.getElementById('split-picker-btn').addEventListener('click', e => {
  e.stopPropagation();
  const menu = document.getElementById('split-menu');
  menu.hidden = !menu.hidden;
});
document.addEventListener('click', e => {
  const menu = document.getElementById('split-menu');
  if (menu && !menu.hidden && !e.target.closest('.split-picker')) menu.hidden = true;
});

document.getElementById('split-toggle').addEventListener('click', () => {
  uiPrefs.split = !uiPrefs.split;
  if (uiPrefs.split && uiPrefs.splitPage === activePageName()) {
    uiPrefs.splitPage = activePageName() === 'brainstorm' ? 'moodboard' : 'brainstorm';
  }
  saveUiPrefs();
  buildSplitPicker();
  applySplit();
});

document.getElementById('split-divider').addEventListener('pointerdown', e => {
  e.preventDefault();
  const divider = document.getElementById('split-divider');
  const content = document.querySelector('.content');
  divider.setPointerCapture(e.pointerId);
  const rect = content.getBoundingClientRect();
  const move = ev => {
    const pct = Math.min(75, Math.max(25, ((ev.clientX - rect.left) / rect.width) * 100));
    uiPrefs.splitLeft = Math.round(pct * 10) / 10;
    content.style.setProperty('--split-left', uiPrefs.splitLeft + '%');
  };
  const up = () => {
    divider.removeEventListener('pointermove', move);
    divider.removeEventListener('pointerup', up);
    saveUiPrefs();
  };
  divider.addEventListener('pointermove', move);
  divider.addEventListener('pointerup', up);
});

// Keyboard access to the split divider: focus it, resize with arrow keys.
{
  const divider = document.getElementById('split-divider');
  divider.setAttribute('role', 'separator');
  divider.setAttribute('aria-orientation', 'vertical');
  divider.setAttribute('aria-valuemin', '25');
  divider.setAttribute('aria-valuemax', '75');
  divider.tabIndex = 0;
  divider.addEventListener('keydown', e => {
    if (e.key !== 'ArrowLeft' && e.key !== 'ArrowRight') return;
    e.preventDefault();
    uiPrefs.splitLeft = Math.min(75, Math.max(25, uiPrefs.splitLeft + (e.key === 'ArrowLeft' ? -2 : 2)));
    document.querySelector('.content').style.setProperty('--split-left', uiPrefs.splitLeft + '%');
    divider.setAttribute('aria-valuenow', String(Math.round(uiPrefs.splitLeft)));
    saveUiPrefs();
  });
}

// ── Collapsible sidebars (project sidebar + chapter tree) ──
function applySidebarCollapsed() {
  document.body.classList.toggle('sb-collapsed', !!uiPrefs.sbCollapsed);
  const collapseBtn = document.getElementById('sidebar-collapse');
  if (collapseBtn) collapseBtn.title = t('sidebar.collapse');
  const expandBtn = document.getElementById('sidebar-expand');
  if (expandBtn) { expandBtn.hidden = !uiPrefs.sbCollapsed; expandBtn.title = t('sidebar.expand'); }
}

function applyChnavCollapsed() {
  const layout = document.querySelector('.writing-layout');
  if (layout) layout.classList.toggle('chnav-collapsed', !!uiPrefs.chnavCollapsed);
  const expandBtn = document.getElementById('chnav-expand');
  if (expandBtn) { expandBtn.hidden = !uiPrefs.chnavCollapsed; expandBtn.title = t('writing.chnav.expand'); }
  const collapseBtn = document.getElementById('chnav-collapse');
  if (collapseBtn) collapseBtn.title = t('writing.chnav.collapse');
}

document.getElementById('sidebar-collapse').addEventListener('click', () => {
  uiPrefs.sbCollapsed = true;
  saveUiPrefs();
  applySidebarCollapsed();
});
document.getElementById('sidebar-expand').addEventListener('click', () => {
  uiPrefs.sbCollapsed = false;
  saveUiPrefs();
  applySidebarCollapsed();
});
document.getElementById('chnav-collapse').addEventListener('click', () => {
  uiPrefs.chnavCollapsed = true;
  saveUiPrefs();
  applyChnavCollapsed();
});
document.getElementById('chnav-expand').addEventListener('click', () => {
  uiPrefs.chnavCollapsed = false;
  saveUiPrefs();
  applyChnavCollapsed();
});

// How much localStorage InkTink occupies right now — makes it visible that
// deleting images/projects actually frees space (strings are UTF-16, 2 B/char).
function inktinkStorageSize() {
  let chars = 0;
  for (let i = 0; i < rawStorage.length; i++) { // raw: what is really stored (ciphertext if encrypted)
    const k = rawStorage.key(i);
    if (k && k.startsWith('inktink')) chars += k.length + (rawStorage.getItem(k) || '').length;
  }
  return chars * 2;
}

function formatBytes(b) {
  if (b >= 1024 * 1024) return (b / (1024 * 1024)).toFixed(1) + ' MB';
  return Math.max(1, Math.round(b / 1024)) + ' KB';
}

async function renderHome() {
  const storageEl = document.getElementById('home-storage');
  if (storageEl) storageEl.textContent = t('home.storage').replace('{size}', formatBytes(inktinkStorageSize()));
  const vaultBtn = document.getElementById('btn-vault');
  if (vaultBtn) vaultBtn.textContent = t(vault.cfg ? 'vault.home.on' : 'vault.home.off');

  // Pointless inside the desktop app itself — it has no storage limit.
  const desktopEl = document.getElementById('home-desktop');
  if (desktopEl) {
    desktopEl.hidden = IS_DESKTOP;
    desktopEl.innerHTML = t('home.desktop')
      .replace('{link}', '<a href="https://github.com/SarahMit/InkTink#desktop-app" target="_blank" rel="noopener">')
      .replace('{/link}', '</a>');
  }

  const container = document.getElementById('home-recent');
  container.innerHTML = '';

  const projects = await listProjects();
  if (!projects.length) return;

  const label = document.createElement('div');
  label.className = 'home-recent-label';
  label.textContent = t('home.recent');
  container.appendChild(label);

  const hint = document.createElement('div');
  hint.className = 'home-recent-hint';
  hint.textContent = t('home.recent.hint');
  container.appendChild(hint);

  const grid = document.createElement('div');
  grid.className = 'home-projects-grid';

  const locale = currentLang === 'de' ? 'de-DE' : 'en-GB';
  const store = readProjectsStore();
  projects.forEach(p => {
    const cover = store[p.name] && store[p.name].data && store[p.name].data.cover;
    const coverSrc = cover && typeof cover.image === 'string' && cover.image.startsWith('data:image/') ? cover.image : '';
    const date = new Date(p.modified).toLocaleDateString(locale, {
      day: '2-digit', month: '2-digit', year: 'numeric'
    });
    const card = document.createElement('div');
    card.className = 'home-project-card';
    card.innerHTML = `
      ${coverSrc ? `<img class="home-project-cover" src="${coverSrc}" alt="${t('cover.alt')}">` : ''}
      <div class="home-project-info">
        <div class="home-project-name">${ideaEsc(p.name)}</div>
        <div class="home-project-date">${date}</div>
      </div>
      <button class="home-project-del" title="${t('beat.delete.title')}">&times;</button>
    `;
    card.addEventListener('click', async e => {
      if (e.target.closest('.home-project-del')) return;
      const data = await loadProjectByName(p.name);
      setCurrentProjectName(p.name);
      applyProjectData(data);
      updateProjectLabel();
      switchPage('writing');
    });
    card.querySelector('.home-project-del').addEventListener('click', async e => {
      e.stopPropagation();
      await deleteProjectByName(p.name);
      renderHome();
    });
    grid.appendChild(card);
  });

  container.appendChild(grid);
}

// ══════════════════════════════════
// ── IDEA POOL ──
// A cross-project collection that lives ABOVE individual projects: a place to
// dump every "what if I wrote…" idea so it stops competing for attention,
// combine ideas that fit together, and decide which one to develop next.
// Stored in its own localStorage key (not inside any project).
// ══════════════════════════════════
const LS_IDEAPOOL = 'inktink.ideapool';
// idea: { id, title, note, spark: 0-3, ready: 0-3, combinedFrom: [titles], created }
let ideaPool = { focusId: null, sort: 'created', ideas: [] };
let ideaPoolCombine = false;       // combine-mode toggle
let ideaPoolSelected = new Set();  // ids selected while combining
let ideaPoolSuggestId = null;      // transient "decide for me" highlight
let ideaPoolDragId = null;         // id of the card being dragged

function loadIdeaPool() {
  try {
    const raw = appStorage.getItem(LS_IDEAPOOL);
    if (raw) {
      const d = JSON.parse(raw);
      ideaPool = {
        focusId: d.focusId || null,
        sort: d.sort || 'created',
        // Older pools stored a single `link` string per idea; ideas now carry
        // a list of {label, url} links like the link boxes elsewhere.
        ideas: (Array.isArray(d.ideas) ? d.ideas : []).map(i => {
          if (!Array.isArray(i.links)) i.links = i.link ? [{ label: '', url: i.link }] : [];
          delete i.link;
          return i;
        }),
      };
    }
  } catch {}
}

function saveIdeaPool() {
  try { appStorage.setItem(LS_IDEAPOOL, JSON.stringify(ideaPool)); } catch {}
}

function ideaPoolId() {
  return 'idea-' + Date.now().toString(36) + Math.random().toString(36).slice(2, 6);
}

function ideaPoolSorted() {
  const list = ideaPool.ideas.slice();
  const sweet = i => (i.spark || 0) + (i.ready || 0);
  switch (ideaPool.sort) {
    case 'custom': break; // drag & drop order — the array order itself
    case 'spark': list.sort((a, b) => (b.spark || 0) - (a.spark || 0)); break;
    case 'ready': list.sort((a, b) => (b.ready || 0) - (a.ready || 0)); break;
    case 'sweet': list.sort((a, b) => sweet(b) - sweet(a)); break;
    default:      list.sort((a, b) => (b.created || 0) - (a.created || 0));
  }
  // The current focus always floats to the very top, whatever the sort.
  if (ideaPool.focusId) {
    list.sort((a, b) => (b.id === ideaPool.focusId) - (a.id === ideaPool.focusId));
  }
  return list;
}

function ideaPoolAdd(title, note) {
  const text = (title || '').trim();
  const body = (note || '').trim();
  if (!text && !body) return;
  ideaPool.ideas.push({
    id: ideaPoolId(), title: text, note: body, links: [], image: '',
    spark: 0, ready: 0, combinedFrom: [], created: Date.now(),
  });
  saveIdeaPool();
  renderIdeaPool();
}

// Weighted-random pick so excitement nudges the dice without making it
// deterministic — the point is to break decision paralysis, not to be "right".
function ideaPoolPick() {
  const pool = ideaPool.ideas.filter(i => i.id !== ideaPool.focusId);
  if (!pool.length) return;
  let total = 0;
  for (const i of pool) total += (i.spark || 0) + 1;
  let r = Math.random() * total;
  let chosen = pool[0];
  for (const i of pool) { r -= (i.spark || 0) + 1; if (r <= 0) { chosen = i; break; } }
  ideaPoolSuggestId = chosen.id;
  ideaPoolCollidePair = null;
  renderIdeaPool();
}

function ideaPoolCombineSelected() {
  const picked = ideaPool.ideas.filter(i => ideaPoolSelected.has(i.id));
  if (picked.length < 2) return;
  ideaPoolMerge(picked);
}

// "Collide two": a random pair of ideas, shown as a what-if before it is kept.
// Avoids repeating the previous pair when there is any other choice.
let ideaPoolCollidePair = null; // [idA, idB] while the collision banner is shown
function ideaPoolCollide() {
  const pool = ideaPool.ideas;
  if (pool.length < 2) return;
  const prev = ideaPoolCollidePair ? ideaPoolCollidePair.slice().sort().join('|') : '';
  let pair;
  for (let tries = 0; tries < 12; tries++) {
    const a = Math.floor(Math.random() * pool.length);
    let b = Math.floor(Math.random() * (pool.length - 1));
    if (b >= a) b++;
    pair = [pool[a].id, pool[b].id];
    if (pool.length === 2 || pair.slice().sort().join('|') !== prev) break;
  }
  ideaPoolCollidePair = pair;
  ideaPoolSuggestId = null;
  renderIdeaPool();
}

function ideaPoolMerge(picked) {
  const sources = picked.map(i => i.title);
  const note = picked.map(i => i.note).filter(Boolean).join('\n\n');
  ideaPool.ideas.push({
    id: ideaPoolId(),
    title: sources.join(' + '),
    note,
    links: picked.flatMap(i => i.links || []),
    spark: Math.max(...picked.map(i => i.spark || 0)),
    ready: 0,
    combinedFrom: sources,
    created: Date.now(),
  });
  ideaPoolCombine = false;
  ideaPoolSelected.clear();
  saveIdeaPool();
  renderIdeaPool();
}

// Picks a project name that won't silently overwrite an existing saved
// project ("My idea", "My idea 2", …). Used both for ideas graduating into
// projects and for renaming the current project via the sidebar title.
function uniqueProjectName(base, exceptCurrent) {
  const store = readProjectsStore();
  let name = base || t('project.untitled');
  let n = 2;
  while (store[name] && name !== exceptCurrent) name = base + ' ' + (n++);
  return name;
}

// Turns an idea into a real, saved InkTink project: a fresh workspace whose
// description is seeded from the idea's note. Optionally leaves the idea in the
// pool (default removes it, since it has "graduated").
function ideaPoolToProject(idea, keepInPool) {
  if (typeof flushEditor === 'function') flushEditor();
  // Carry the idea's collected material into the new project, not just the
  // note: its image seeds the moodboard, its link becomes a Notes sticky.
  const fresh = {
    beats: [],
    characters: [],
    moodboard: idea.image ? [{ id: Date.now(), src: idea.image, comment: idea.title || '' }] : [],
    blurb: idea.note || '',
    writing: { chapters: [] },
    brainstorm: (idea.links && idea.links.length)
      ? { notes: [{ id: Date.now(), x: 40, y: 40, text: idea.title || '', color: IDEA_NOTE_COLORS[0], hyperlinks: idea.links.map(lk => ({ url: lk.url, label: lk.label || '' })) }], links: [] }
      : { notes: [], links: [] },
    timeline: { columns: [], rows: [] }, inspiration: [], todos: [],
    writingGoal: 0, wordHistory: [], selectedStructure: null,
    worldbuilding: { entries: [], customCategories: [], hiddenBuiltins: [] },
    ideaMap: { nodes: [] }, redThread: redThreadDefault(), storyTheme: {}, ideaWorkshops: {},
  };
  setCurrentProjectName(null);
  applyProjectData(fresh);
  const name = uniqueProjectName((idea.title || '').trim());
  saveProjectAs(name); // also adopts the name + persists the pointer
  updateProjectLabel();

  if (!keepInPool) {
    ideaPool.ideas = ideaPool.ideas.filter(i => i.id !== idea.id);
    if (ideaPool.focusId === idea.id) ideaPool.focusId = null;
    if (ideaPoolSuggestId === idea.id) ideaPoolSuggestId = null;
    saveIdeaPool();
  }
  switchPage('writing');
}

// Lets the user pan & zoom a picked image inside a fixed-aspect frame so
// they choose the crop themselves, instead of us guessing via object-fit.
function openImageCropModal(dataUrl, onConfirm) {
  const FRAME_W = 320, FRAME_H = 240;
  const wrap = document.createElement('div');
  wrap.innerHTML = `
    <div class="modal-title">${t('ideapool.image.crop.title')}</div>
    <div class="ip-crop-frame" style="width:${FRAME_W}px;height:${FRAME_H}px">
      <img class="ip-crop-img" draggable="false">
    </div>
    <input type="range" class="ip-crop-zoom" min="0" max="100" value="0">
    <div style="display:flex;gap:12px;justify-content:flex-end;margin-top:16px">
      <button class="btn-secondary" id="ip-crop-cancel">${t('btn.cancel')}</button>
      <button class="btn-primary" id="ip-crop-use">${t('ideapool.image.crop.use')}</button>
    </div>
  `;
  openModal(wrap);

  const frame = wrap.querySelector('.ip-crop-frame');
  const img = wrap.querySelector('.ip-crop-img');
  const zoomSlider = wrap.querySelector('.ip-crop-zoom');

  let natW = 0, natH = 0, minScale = 1, scale = 1, offX = 0, offY = 0;
  let dragging = false, startX = 0, startY = 0, startOffX = 0, startOffY = 0;

  function applyTransform() {
    img.style.width = (natW * scale) + 'px';
    img.style.height = (natH * scale) + 'px';
    img.style.transform = `translate(${offX}px, ${offY}px)`;
  }
  function clampOffsets() {
    const w = natW * scale, h = natH * scale;
    offX = Math.min(0, Math.max(FRAME_W - w, offX));
    offY = Math.min(0, Math.max(FRAME_H - h, offY));
  }

  img.onload = () => {
    natW = img.naturalWidth; natH = img.naturalHeight;
    minScale = Math.max(FRAME_W / natW, FRAME_H / natH);
    scale = minScale;
    offX = (FRAME_W - natW * scale) / 2;
    offY = (FRAME_H - natH * scale) / 2;
    zoomSlider.value = 0;
    applyTransform();
  };
  img.src = dataUrl;

  zoomSlider.addEventListener('input', () => {
    const frac = zoomSlider.value / 100;
    const maxScale = minScale * 3;
    const cx = FRAME_W / 2, cy = FRAME_H / 2;
    const imgX = (cx - offX) / scale, imgY = (cy - offY) / scale;
    scale = minScale + (maxScale - minScale) * frac;
    offX = cx - imgX * scale;
    offY = cy - imgY * scale;
    clampOffsets();
    applyTransform();
  });

  function pointerDown(e) {
    dragging = true;
    const p = e.touches ? e.touches[0] : e;
    startX = p.clientX; startY = p.clientY;
    startOffX = offX; startOffY = offY;
  }
  function pointerMove(e) {
    if (!dragging) return;
    const p = e.touches ? e.touches[0] : e;
    offX = startOffX + (p.clientX - startX);
    offY = startOffY + (p.clientY - startY);
    clampOffsets();
    applyTransform();
  }
  function pointerUp() { dragging = false; }

  frame.addEventListener('mousedown', pointerDown);
  window.addEventListener('mousemove', pointerMove);
  window.addEventListener('mouseup', pointerUp);
  frame.addEventListener('touchstart', pointerDown, { passive: true });
  frame.addEventListener('touchmove', pointerMove, { passive: true });
  frame.addEventListener('touchend', pointerUp);

  function cleanup() {
    window.removeEventListener('mousemove', pointerMove);
    window.removeEventListener('mouseup', pointerUp);
  }

  wrap.querySelector('#ip-crop-cancel').addEventListener('click', () => { cleanup(); closeModal(); });
  wrap.querySelector('#ip-crop-use').addEventListener('click', () => {
    const OUT_W = 640, OUT_H = 480;
    const canvas = document.createElement('canvas');
    canvas.width = OUT_W; canvas.height = OUT_H;
    const ctx = canvas.getContext('2d');
    const sx = -offX / scale, sy = -offY / scale;
    const sw = FRAME_W / scale, sh = FRAME_H / scale;
    ctx.drawImage(img, sx, sy, sw, sh, 0, 0, OUT_W, OUT_H);
    const result = canvas.toDataURL('image/jpeg', 0.88);
    cleanup();
    closeModal();
    onConfirm(result);
  });
}

function ideaPoolToProjectModal(idea) {
  const container = document.createElement('div');
  container.innerHTML = `
    <div class="modal-title">${t('ideapool.toproject.title')}</div>
    <div class="modal-empty">${t('ideapool.toproject.confirm')}</div>
    <label class="ip-keep"><input type="checkbox" id="ip-keep"> ${t('ideapool.toproject.keep')}</label>
    <div style="display:flex;gap:12px;justify-content:flex-end;margin-top:20px">
      <button class="btn-secondary" id="ip-tp-cancel">${t('btn.cancel')}</button>
      <button class="btn-primary" id="ip-tp-go">${t('ideapool.toproject.go')}</button>
    </div>
  `;
  openModal(container);
  container.querySelector('#ip-tp-cancel').addEventListener('click', closeModal);
  container.querySelector('#ip-tp-go').addEventListener('click', () => {
    const keep = container.querySelector('#ip-keep').checked;
    closeModal();
    ideaPoolToProject(idea, keep);
  });
}

function ideaPoolRatingEl(idea, key, label) {
  const wrap = document.createElement('div');
  wrap.className = 'ip-rating';
  const lab = document.createElement('span');
  lab.className = 'ip-rating-label';
  lab.textContent = label;
  wrap.appendChild(lab);
  const dots = document.createElement('div');
  dots.className = 'ip-dots';
  for (let i = 1; i <= 3; i++) {
    const dot = document.createElement('button');
    dot.className = 'ip-dot' + ((idea[key] || 0) >= i ? ' on' : '');
    dot.type = 'button';
    dot.addEventListener('click', () => {
      idea[key] = (idea[key] === i) ? i - 1 : i; // click current top dot to clear it
      saveIdeaPool();
      renderIdeaPool();
    });
    dots.appendChild(dot);
  }
  wrap.appendChild(dots);
  return wrap;
}

// container: the element to render into (the idea pool now lives inline inside
// the "Find & Develop Ideas" stage, reached via a starter card, rather than
// having its own top-level nav page). Remembered across re-renders so internal
// calls like renderIdeaPool() after an edit don't need to pass it again.
let ideaPoolContainer = null;
function renderIdeaPool(container) {
  if (container) ideaPoolContainer = container;
  const page = ideaPoolContainer;
  if (!page) return;
  page.innerHTML = '';

  const intro = document.createElement('div');
  intro.className = 'ip-intro';
  intro.textContent = t('ideapool.tagline');
  page.appendChild(intro);

  // ── Capture row ──
  const capture = document.createElement('div');
  capture.className = 'ip-capture';
  const input = document.createElement('input');
  input.className = 'ip-capture-input';
  input.placeholder = t('ideapool.capture.placeholder');
  const addBtn = document.createElement('button');
  addBtn.className = 'btn-primary';
  addBtn.textContent = t('ideapool.add');
  const submit = () => { ideaPoolAdd(input.value); };
  input.addEventListener('keydown', e => { if (e.key === 'Enter') submit(); });
  addBtn.addEventListener('click', submit);
  capture.appendChild(input);
  capture.appendChild(addBtn);
  page.appendChild(capture);

  // ── Focus banner ──
  const focus = ideaPool.ideas.find(i => i.id === ideaPool.focusId);
  const banner = document.createElement('div');
  banner.className = 'ip-focus' + (focus ? ' has' : '');
  if (focus) {
    const info = document.createElement('div');
    info.className = 'ip-focus-info';
    info.innerHTML = '<span class="ip-focus-label">' + t('ideapool.focus.label') + '</span>' +
      '<span class="ip-focus-title"></span>';
    info.querySelector('.ip-focus-title').textContent = focus.title;
    const clear = document.createElement('button');
    clear.className = 'ip-focus-clear';
    clear.textContent = t('ideapool.focus.clear');
    clear.addEventListener('click', () => { ideaPool.focusId = null; saveIdeaPool(); renderIdeaPool(); });
    banner.appendChild(info);
    banner.appendChild(clear);
  } else {
    banner.textContent = t('ideapool.focus.none');
  }
  page.appendChild(banner);

  // ── Suggestion (from "decide for me") ──
  if (ideaPoolSuggestId) {
    const sug = ideaPool.ideas.find(i => i.id === ideaPoolSuggestId);
    if (sug) {
      const s = document.createElement('div');
      s.className = 'ip-suggest';
      const txt = document.createElement('span');
      txt.innerHTML = '<strong></strong> — ' + t('ideapool.suggest');
      txt.querySelector('strong').textContent = sug.title;
      const yes = document.createElement('button');
      yes.className = 'btn-primary';
      yes.textContent = t('ideapool.focus.set');
      yes.addEventListener('click', () => {
        ideaPool.focusId = sug.id; ideaPoolSuggestId = null; saveIdeaPool(); renderIdeaPool();
      });
      const again = document.createElement('button');
      again.className = 'btn-secondary';
      again.textContent = t('ideapool.pick');
      again.addEventListener('click', ideaPoolPick);
      s.appendChild(txt); s.appendChild(yes); s.appendChild(again);
      page.appendChild(s);
    } else {
      ideaPoolSuggestId = null;
    }
  }

  // ── Collision (from "collide two") ──
  if (ideaPoolCollidePair) {
    const pair = ideaPoolCollidePair.map(id => ideaPool.ideas.find(i => i.id === id));
    if (pair.every(Boolean)) {
      const box = document.createElement('div');
      box.className = 'ip-suggest ip-collide';
      const txt = document.createElement('span');
      const name = i => '<strong>' + ideaEsc(i.title || t('writing.untitled')) + '</strong>';
      txt.innerHTML = ideaEsc(t('ideapool.collide.q')).replace(/\{([ab])\}/g, (_, k) => name(pair[k === 'a' ? 0 : 1]));
      const keep = document.createElement('button');
      keep.className = 'btn-primary';
      keep.textContent = t('ideapool.collide.keep');
      keep.addEventListener('click', () => { ideaPoolCollidePair = null; ideaPoolMerge(pair); });
      const again = document.createElement('button');
      again.className = 'btn-secondary';
      again.textContent = t('ideapool.collide.again');
      again.addEventListener('click', ideaPoolCollide);
      const close = document.createElement('button');
      close.className = 'ip-collide-close';
      close.innerHTML = '&times;';
      close.title = t('ideapool.collide.close');
      close.setAttribute('aria-label', t('ideapool.collide.close'));
      close.addEventListener('click', () => { ideaPoolCollidePair = null; renderIdeaPool(); });
      box.append(txt, keep, again, close);
      page.appendChild(box);
    } else {
      ideaPoolCollidePair = null;
    }
  }

  // ── Toolbar (sort / decide / combine) ──
  const toolbar = document.createElement('div');
  toolbar.className = 'ip-toolbar';

  const sortWrap = document.createElement('label');
  sortWrap.className = 'ip-sort';
  sortWrap.innerHTML = '<span>' + t('ideapool.sort.label') + '</span>';
  const sortSel = document.createElement('select');
  [['custom', 'ideapool.sort.custom'], ['created', 'ideapool.sort.created'],
   ['sweet', 'ideapool.sort.sweet'], ['spark', 'ideapool.sort.spark'],
   ['ready', 'ideapool.sort.ready']].forEach(([v, k]) => {
    const o = document.createElement('option');
    o.value = v; o.textContent = t(k);
    if (ideaPool.sort === v) o.selected = true;
    sortSel.appendChild(o);
  });
  sortSel.addEventListener('change', () => { ideaPool.sort = sortSel.value; saveIdeaPool(); renderIdeaPool(); });
  sortWrap.appendChild(sortSel);
  toolbar.appendChild(sortWrap);

  const spacer = document.createElement('div');
  spacer.className = 'ip-toolbar-spacer';
  toolbar.appendChild(spacer);

  if (ideaPool.ideas.length >= 2) {
    const pickBtn = document.createElement('button');
    pickBtn.className = 'ip-tool-btn';
    pickBtn.textContent = t('ideapool.pick');
    pickBtn.addEventListener('click', ideaPoolPick);
    toolbar.appendChild(pickBtn);

    const collideBtn = document.createElement('button');
    collideBtn.className = 'ip-tool-btn';
    collideBtn.textContent = t('ideapool.collide');
    collideBtn.title = t('ideapool.collide.title');
    collideBtn.addEventListener('click', ideaPoolCollide);
    toolbar.appendChild(collideBtn);

    const combineBtn = document.createElement('button');
    combineBtn.className = 'ip-tool-btn' + (ideaPoolCombine ? ' on' : '');
    combineBtn.textContent = ideaPoolCombine ? t('ideapool.combine.cancel') : t('ideapool.combine');
    combineBtn.addEventListener('click', () => {
      ideaPoolCombine = !ideaPoolCombine;
      ideaPoolSelected.clear();
      renderIdeaPool();
    });
    toolbar.appendChild(combineBtn);
  }
  page.appendChild(toolbar);

  if (ideaPoolCombine) {
    const hint = document.createElement('div');
    hint.className = 'ip-combine-bar';
    const h = document.createElement('span');
    h.textContent = t('ideapool.combine.hint');
    const merge = document.createElement('button');
    merge.className = 'btn-primary';
    merge.textContent = t('ideapool.combine.do');
    merge.disabled = ideaPoolSelected.size < 2;
    merge.addEventListener('click', ideaPoolCombineSelected);
    hint.appendChild(h);
    hint.appendChild(merge);
    page.appendChild(hint);
  }

  // ── Cards ──
  if (!ideaPool.ideas.length) {
    const empty = document.createElement('div');
    empty.className = 'ip-empty';
    empty.textContent = t('ideapool.empty');
    page.appendChild(empty);
    return;
  }

  const grid = document.createElement('div');
  grid.className = 'ip-grid';
  ideaPoolSorted().forEach(idea => {
    const isFocus = idea.id === ideaPool.focusId;
    const parked = ideaPool.focusId && !isFocus;
    const card = document.createElement('div');
    card.dataset.id = idea.id;
    card.className = 'ip-card'
      + (isFocus ? ' is-focus' : '')
      + (parked ? ' is-parked' : '')
      + (idea.id === ideaPoolSuggestId ? ' is-suggest' : '')
      + (ideaPoolSelected.has(idea.id) ? ' is-selected' : '');

    if (ideaPoolCombine) {
      card.classList.add('selectable');
      card.addEventListener('click', e => {
        if (e.target.closest('input, textarea, button')) return;
        if (ideaPoolSelected.has(idea.id)) ideaPoolSelected.delete(idea.id);
        else ideaPoolSelected.add(idea.id);
        renderIdeaPool();
      });
    }

    // Drag & drop reordering — like world/character cards: draggable only
    // while the handle is grabbed, so clicks land in the card's text fields.
    // Dropping adopts the currently displayed order and switches to "my order".
    const handle = document.createElement('div');
    handle.className = 'ip-drag-handle';
    handle.title = t('char.section.reorder');
    handle.innerHTML = '&#8942;&#8942;&#8942;';
    card.appendChild(handle);
    card.draggable = false;
    handle.addEventListener('mousedown', () => { card.draggable = true; });
    handle.addEventListener('mouseup', () => { card.draggable = false; });
    card.addEventListener('dragstart', e => {
      if (!card.draggable) { e.preventDefault(); return; }
      ideaPoolDragId = idea.id;
      e.dataTransfer.effectAllowed = 'move';
      setTimeout(() => card.classList.add('dragging'), 0);
    });
    card.addEventListener('dragend', () => {
      card.draggable = false;
      card.classList.remove('dragging');
      grid.querySelectorAll('.ip-card').forEach(c => c.classList.remove('drag-over'));
    });
    card.addEventListener('dragover', e => {
      if (!ideaPoolDragId) return;
      e.preventDefault();
      if (ideaPoolDragId !== idea.id) card.classList.add('drag-over');
    });
    card.addEventListener('dragleave', () => card.classList.remove('drag-over'));
    card.addEventListener('drop', e => {
      e.preventDefault();
      card.classList.remove('drag-over');
      if (!ideaPoolDragId || ideaPoolDragId === idea.id) return;
      const order = ideaPoolSorted();
      const from = order.findIndex(i => i.id === ideaPoolDragId);
      const to = order.findIndex(i => i.id === idea.id);
      ideaPoolDragId = null;
      if (from < 0 || to < 0) return;
      const [moved] = order.splice(from, 1);
      order.splice(to, 0, moved);
      ideaPool.ideas = order;
      ideaPool.sort = 'custom';
      saveIdeaPool();
      renderIdeaPool();
    });

    // Title
    const title = document.createElement('input');
    title.className = 'ip-card-title';
    title.value = idea.title;
    title.placeholder = t('ideapool.title.placeholder');
    title.addEventListener('input', () => { idea.title = title.value; saveIdeaPool(); });
    card.appendChild(title);

    // Combined-from badge
    if (idea.combinedFrom && idea.combinedFrom.length) {
      const badge = document.createElement('div');
      badge.className = 'ip-combined';
      badge.textContent = t('ideapool.combined.from') + ' ' + idea.combinedFrom.join(', ');
      card.appendChild(badge);
    }

    // Note
    const note = document.createElement('textarea');
    note.className = 'ip-card-note';
    note.value = idea.note || '';
    note.placeholder = t('ideapool.note.placeholder');
    note.rows = 3;
    note.addEventListener('input', () => { idea.note = note.value; saveIdeaPool(); autoResize(note); });
    card.appendChild(note);

    // Image
    if (idea.image) {
      const imgWrap = document.createElement('div');
      imgWrap.className = 'ip-card-image-wrap';
      const img = document.createElement('img');
      img.className = 'ip-card-image';
      img.src = idea.image;
      img.alt = '';
      const editImg = document.createElement('button');
      editImg.className = 'ip-card-image-edit';
      editImg.title = t('ideapool.image.recrop');
      editImg.textContent = '⤢';
      editImg.addEventListener('click', () => {
        openImageCropModal(idea.image, cropped => {
          idea.image = cropped;
          saveIdeaPool();
          renderIdeaPool();
        });
      });
      const rmImg = document.createElement('button');
      rmImg.className = 'ip-card-image-rm';
      rmImg.title = t('ideapool.image.remove');
      rmImg.textContent = '×';
      rmImg.addEventListener('click', () => { idea.image = ''; saveIdeaPool(); renderIdeaPool(); });
      imgWrap.appendChild(img);
      imgWrap.appendChild(editImg);
      imgWrap.appendChild(rmImg);
      card.appendChild(imgWrap);
    } else {
      const imgBtn = document.createElement('label');
      imgBtn.className = 'ip-card-image-add';
      imgBtn.textContent = t('ideapool.image.add');
      const fileInput = document.createElement('input');
      fileInput.type = 'file';
      fileInput.accept = 'image/*';
      fileInput.style.display = 'none';
      fileInput.addEventListener('change', () => {
        const file = fileInput.files && fileInput.files[0];
        if (!file) return;
        const reader = new FileReader();
        reader.onload = () => {
          openImageCropModal(reader.result, cropped => {
            idea.image = cropped;
            saveIdeaPool();
            renderIdeaPool();
          });
        };
        reader.readAsDataURL(file);
      });
      imgBtn.appendChild(fileInput);
      card.appendChild(imgBtn);
    }

    // Links — same clickable link rows as the link boxes on characters/world
    if (!Array.isArray(idea.links)) idea.links = [];
    const linksWrap = document.createElement('div');
    linksWrap.className = 'char-links ip-card-links';
    idea.links.forEach(lk => {
      const row = document.createElement('div');
      row.className = 'char-link';
      if (charLinkEditing.has(lk)) {
        const label = document.createElement('input');
        label.type = 'text';
        label.className = 'char-link-input';
        label.placeholder = t('notes.hyperlink.label');
        label.value = lk.label || '';
        const url = document.createElement('input');
        url.type = 'url';
        url.className = 'char-link-input';
        url.placeholder = t('notes.hyperlink.url');
        url.value = lk.url || '';
        const done = document.createElement('button');
        done.className = 'char-link-btn';
        done.textContent = '✓';
        done.title = t('notes.hyperlink.done');
        const commit = () => {
          lk.url = normalizeUrl(url.value.trim());
          lk.label = label.value.trim();
          if (!lk.url) idea.links = idea.links.filter(x => x !== lk);
          charLinkEditing.delete(lk);
          saveIdeaPool();
          renderIdeaPool();
        };
        const cancel = () => {
          if (!lk.url) idea.links = idea.links.filter(x => x !== lk);
          charLinkEditing.delete(lk);
          renderIdeaPool();
        };
        [label, url].forEach(inp => inp.addEventListener('keydown', e => {
          if (e.key === 'Enter') { e.preventDefault(); commit(); }
          else if (e.key === 'Escape') { e.preventDefault(); cancel(); }
        }));
        done.addEventListener('click', commit);
        row.appendChild(label);
        row.appendChild(url);
        row.appendChild(done);
      } else {
        const a = document.createElement('a');
        a.className = 'char-link-a';
        a.href = lk.url;
        a.target = '_blank';
        a.rel = 'noopener noreferrer';
        a.textContent = lk.label || lk.url;
        a.title = lk.url;
        const edit = document.createElement('button');
        edit.className = 'char-link-btn';
        edit.textContent = '✎';
        edit.title = t('notes.hyperlink.edit');
        edit.addEventListener('click', () => {
          charLinkEditing.add(lk);
          renderIdeaPool();
        });
        const rm = document.createElement('button');
        rm.className = 'char-link-btn rm';
        rm.textContent = '×';
        rm.title = t('notes.hyperlink.remove');
        rm.addEventListener('click', () => {
          idea.links = idea.links.filter(x => x !== lk);
          saveIdeaPool();
          renderIdeaPool();
        });
        row.appendChild(a);
        row.appendChild(edit);
        row.appendChild(rm);
      }
      linksWrap.appendChild(row);
    });
    card.appendChild(linksWrap);
    const addLk = document.createElement('button');
    addLk.className = 'char-list-add ip-card-link-add';
    addLk.textContent = t('char.links.add.item');
    addLk.addEventListener('click', () => {
      const lk = { label: '', url: '' };
      idea.links.push(lk);
      charLinkEditing.add(lk);
      renderIdeaPool();
      const rows = ideaPoolContainer.querySelectorAll(`.ip-card[data-id="${idea.id}"] .char-link`);
      const input = rows.length && rows[rows.length - 1].querySelector('input');
      if (input) input.focus();
    });
    card.appendChild(addLk);

    // Ratings
    const ratings = document.createElement('div');
    ratings.className = 'ip-ratings';
    ratings.appendChild(ideaPoolRatingEl(idea, 'spark', t('ideapool.spark')));
    ratings.appendChild(ideaPoolRatingEl(idea, 'ready', t('ideapool.ready')));
    card.appendChild(ratings);

    // Start-as-project action
    const toProj = document.createElement('button');
    toProj.className = 'ip-card-toproject';
    toProj.textContent = t('ideapool.toproject');
    toProj.addEventListener('click', () => ideaPoolToProjectModal(idea));
    card.appendChild(toProj);

    // Footer actions
    const foot = document.createElement('div');
    foot.className = 'ip-card-foot';
    const focusBtn = document.createElement('button');
    focusBtn.className = 'ip-card-focus' + (isFocus ? ' on' : '');
    focusBtn.textContent = isFocus ? '★ ' + t('ideapool.focus.label') : '☆ ' + t('ideapool.focus.set');
    focusBtn.addEventListener('click', () => {
      ideaPool.focusId = isFocus ? null : idea.id;
      ideaPoolSuggestId = null;
      saveIdeaPool();
      renderIdeaPool();
    });
    const del = document.createElement('button');
    del.className = 'ip-card-del';
    del.title = t('ideapool.delete');
    del.textContent = '×';
    del.addEventListener('click', () => {
      ideaPool.ideas = ideaPool.ideas.filter(i => i.id !== idea.id);
      if (ideaPool.focusId === idea.id) ideaPool.focusId = null;
      if (ideaPoolSuggestId === idea.id) ideaPoolSuggestId = null;
      ideaPoolSelected.delete(idea.id);
      saveIdeaPool();
      renderIdeaPool();
    });
    foot.appendChild(focusBtn);
    foot.appendChild(del);
    card.appendChild(foot);

    if (parked) {
      const parkedNote = document.createElement('div');
      parkedNote.className = 'ip-parked-note';
      parkedNote.textContent = t('ideapool.focus.parked');
      card.appendChild(parkedNote);
    }

    grid.appendChild(card);
  });
  page.appendChild(grid);
  requestAnimationFrame(() => grid.querySelectorAll('textarea').forEach(autoResize));
}

// ══════════════════════════════════
// ── THEME ──
// ══════════════════════════════════
const THEME_QUESTIONS = [
  { key: 'belief',   color: 'amber'  },
  { key: 'question', color: 'violet' },
  { key: 'claim',    color: 'sage'   },
  { key: 'lesson',   color: 'terracotta' },
  { key: 'message',  color: 'blue'   },
  { key: 'motif' },
];

function renderTheme() {
  const page = document.getElementById('page-theme');
  if (!page) return;
  page.innerHTML = `
    <div class="theme-layout">
      <div class="page-header">
        <h1>${t('theme.h1')}</h1>
      </div>
      <div class="theme-section">
        <div class="theme-section-title">${t('theme.statement.title')}</div>
        <textarea class="theme-statement" id="theme-statement" placeholder="${t('theme.statement.placeholder')}" rows="2">${storyTheme.statement || ''}</textarea>
        <div class="theme-statement-hint">${t('theme.statement.hint')}</div>
      </div>
      <div class="theme-section">
        <details class="theme-model" id="theme-model" open>
          <summary class="theme-model-toggle">${t('theme.model.toggle')}</summary>
          ${renderThemeModel()}
        </details>
      </div>
      <div class="theme-section">
        <div class="theme-section-title">${t('theme.deeper.title')}</div>
        <div class="theme-questions" id="theme-questions"></div>
      </div>
    </div>
  `;

  page.querySelector('#theme-statement').addEventListener('input', e => {
    storyTheme.statement = e.target.value;
    saveProjectDebounced();
  });

  const questionsEl = page.querySelector('#theme-questions');
  THEME_QUESTIONS.forEach(q => {
    const item = document.createElement('div');
    item.className = 'theme-question' + (q.color ? ' theme-question--' + q.color : '');
    item.innerHTML = `
      <div class="theme-question-label">${t('theme.q.' + q.key + '.label')}</div>
      <div class="theme-question-hint">${t('theme.q.' + q.key + '.hint')}</div>
      <textarea class="theme-question-area" placeholder="${t('theme.q.' + q.key + '.placeholder')}" rows="2">${storyTheme[q.key] || ''}</textarea>
    `;
    item.querySelector('textarea').addEventListener('input', e => {
      storyTheme[q.key] = e.target.value;
      saveProjectDebounced();
    });
    questionsEl.appendChild(item);
  });

  // Auto-resize all textareas
  requestAnimationFrame(() => page.querySelectorAll('textarea').forEach(autoResize));
}

// Visual model of how the theme pieces relate: Belief → Question → Statement → Lesson → Message.
// Each node echoes the writer's own field content when present, otherwise the generic description.
function renderThemeModel() {
  const esc = s => String(s).replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;');
  const node = (key, field, color) => {
    const own = (storyTheme[field] || '').trim();
    const body = own ? esc(own) : t('theme.model.' + key + '.sub');
    return `
      <div class="theme-model-node theme-model-node--${color} ${own ? 'is-filled' : ''}">
        <div class="theme-model-node-title">${t('theme.model.' + key + '.title')}</div>
        <div class="theme-model-node-sub">${body}</div>
      </div>`;
  };
  const tagFor = key => {
    const tag = t('theme.model.' + key + '.tag');
    return tag !== 'theme.model.' + key + '.tag' ? tag : '';
  };
  // Belief and Question share the top layer (Belief → Question), then both feed into Statement.
  const row = (inner, tagKey) =>
    `<div class="theme-model-row"><div class="theme-model-cell">${inner}</div>` +
    `<div class="theme-model-tag">${tagFor(tagKey)}</div></div>`;
  const arrow = `<div class="theme-model-arrow">↓</div>`;
  return `<div class="theme-model-flow">
    ${row(`<div class="theme-model-pair">
      ${node('belief', 'belief', 'amber')}
      <div class="theme-model-arrow theme-model-arrow--h">→</div>
      ${node('question', 'question', 'violet')}
    </div>`, 'belief')}
    ${arrow}
    ${row(node('statement', 'claim', 'sage'), 'statement')}
    ${arrow}
    ${row(node('lesson', 'lesson', 'terracotta'), 'lesson')}
    ${arrow}
    ${row(node('message', 'message', 'blue'), 'message')}
  </div>`;
}

function renderWordHistoryChart() {
  const hist = wordHistory.filter(e => e.words > 0);
  if (hist.length < 2) {
    return `<p class="stats-empty">${t('stats.history.empty')}</p>`;
  }

  const W = 760, H = 180;
  const PAD = { top: 12, right: 16, bottom: 36, left: 56 };
  const iW = W - PAD.left - PAD.right;
  const iH = H - PAD.top - PAD.bottom;
  const n = hist.length;
  const maxW = Math.max(1, ...hist.map(e => e.words));
  const minW = Math.min(...hist.map(e => e.words));
  const range = maxW - minW || 1;

  const xOf = i => PAD.left + (i / (n - 1)) * iW;
  const yOf = v => PAD.top + iH - ((v - minW) / range) * iH;

  // polyline path
  const pts = hist.map((e, i) => `${xOf(i).toFixed(1)},${yOf(e.words).toFixed(1)}`).join(' ');
  // filled area
  const areaPts = `${xOf(0).toFixed(1)},${(PAD.top + iH).toFixed(1)} ${pts} ${xOf(n - 1).toFixed(1)},${(PAD.top + iH).toFixed(1)}`;

  // Y axis ticks (3 levels)
  const yTicks = [minW, Math.round((minW + maxW) / 2), maxW].map(v => ({
    y: yOf(v),
    label: v.toLocaleString('de-DE')
  }));

  // X axis labels: first, evenly spaced middles, last — max 5
  const labelCount = Math.min(5, n);
  const labelIndices = n === 1 ? [0] : Array.from({ length: labelCount }, (_, k) => Math.round(k * (n - 1) / (labelCount - 1)));
  const uniqueIndices = [...new Set(labelIndices)];
  const xLabels = uniqueIndices.map(i => {
    const d = new Date(hist[i].date + 'T00:00:00');
    const locale = currentLang === 'de' ? 'de-DE' : 'en-GB';
    return { x: xOf(i), label: d.toLocaleDateString(locale, { day: '2-digit', month: 'short' }) };
  });

  // horizontal grid lines
  const gridLines = yTicks.map(t =>
    `<line x1="${PAD.left}" y1="${t.y.toFixed(1)}" x2="${(PAD.left + iW).toFixed(1)}" y2="${t.y.toFixed(1)}" stroke="var(--border)" stroke-width="1" stroke-dasharray="4 4"/>`
  ).join('');

  // dots with tooltips
  const dots = hist.map((e, i) => {
    const locale = currentLang === 'de' ? 'de-DE' : 'en-GB';
    const d = new Date(e.date + 'T00:00:00');
    const label = d.toLocaleDateString(locale, { day: '2-digit', month: 'short', year: 'numeric' });
    return `<circle cx="${xOf(i).toFixed(1)}" cy="${yOf(e.words).toFixed(1)}" r="3.5" fill="var(--accent)" stroke="var(--bg-card)" stroke-width="1.5"><title>${label}: ${e.words.toLocaleString('de-DE')} ${t('stats.words')}</title></circle>`;
  }).join('');

  return `<svg viewBox="0 0 ${W} ${H}" xmlns="http://www.w3.org/2000/svg" style="width:100%;height:auto;display:block">
    <defs>
      <linearGradient id="lc-grad" x1="0" y1="0" x2="0" y2="1">
        <stop offset="0%" stop-color="var(--accent)" stop-opacity="0.22"/>
        <stop offset="100%" stop-color="var(--accent)" stop-opacity="0.01"/>
      </linearGradient>
    </defs>
    ${gridLines}
    <line x1="${PAD.left}" y1="${PAD.top}" x2="${PAD.left}" y2="${(PAD.top + iH).toFixed(1)}" stroke="var(--border)" stroke-width="1"/>
    <line x1="${PAD.left}" y1="${(PAD.top + iH).toFixed(1)}" x2="${(PAD.left + iW).toFixed(1)}" y2="${(PAD.top + iH).toFixed(1)}" stroke="var(--border)" stroke-width="1"/>
    <polygon points="${areaPts}" fill="url(#lc-grad)"/>
    <polyline points="${pts}" fill="none" stroke="var(--accent)" stroke-width="2" stroke-linejoin="round" stroke-linecap="round"/>
    ${dots}
    ${yTicks.map(t => `<text x="${(PAD.left - 8).toFixed(1)}" y="${(t.y + 4).toFixed(1)}" text-anchor="end" fill="var(--text-muted)" font-size="11" font-family="Inter,sans-serif">${t.label}</text>`).join('')}
    ${xLabels.map(l => `<text x="${l.x.toFixed(1)}" y="${(PAD.top + iH + 22).toFixed(1)}" text-anchor="middle" fill="var(--text-muted)" font-size="11" font-family="Inter,sans-serif">${l.label}</text>`).join('')}
  </svg>`;
}

function renderStats() {
  const page = document.getElementById('page-stats');
  if (!page) return;

  let totalWords = 0;
  const chapterData = [];
  for (const ch of writing.chapters) {
    const scenes = (ch.scenes || []).map((sc, i) => ({
      title: sc.title || `Szene ${i + 1}`,
      words: countWords(sc.content || ''),
      status: sceneStatus(sc)
    }));
    const chWords = scenes.reduce((s, sc) => s + sc.words, 0);
    totalWords += chWords;
    chapterData.push({ title: ch.title || 'Unbenannt', scenes, words: chWords });
  }
  const streaks = computeStreaks();
  const totalScenes = chapterData.reduce((s, ch) => s + ch.scenes.length, 0);
  const progress = writingGoal > 0 ? Math.min(100, Math.round((totalWords / writingGoal) * 100)) : 0;
  const maxChWords = Math.max(1, ...chapterData.map(c => c.words));
  const wordsLeft = writingGoal > 0 ? Math.max(0, writingGoal - totalWords) : null;

  page.innerHTML = `
    <div class="page-header"><h1>Stats</h1></div>
    <div class="stats-layout">

      <div class="stats-top">
        <div class="stats-goal-card">
          <div class="stats-goal-header">
            <span class="stats-section-label">${t('stats.goal.label')}</span>
            <div class="stats-goal-input-wrap">
              <button class="stats-goal-btn" id="goal-dec">−</button>
              <input type="number" id="goal-input" class="stats-goal-input"
                value="${writingGoal || ''}" placeholder="—" min="0">
              <button class="stats-goal-btn" id="goal-inc">+</button>
              <span class="stats-goal-unit">${t('stats.words')}</span>
            </div>
          </div>
          <div class="stats-progress-track">
            <div class="stats-progress-fill" style="width:${progress}%"></div>
          </div>
          <div class="stats-progress-labels">
            <span><strong>${totalWords.toLocaleString('de-DE')}</strong> ${t('stats.words')}</span>
            <span>${writingGoal > 0
              ? (progress === 100 ? '🎉 ' + t('stats.goal.reached') : `${progress}% · ${t('stats.goal.remaining').replace('{n}', wordsLeft.toLocaleString('de-DE'))}`)
              : t('stats.goal.none')}</span>
          </div>
        </div>

        <div class="stats-cards">
          <div class="stats-card"><div class="stats-number">${totalWords.toLocaleString('de-DE')}</div><div class="stats-label">${t('stats.words')}</div></div>
          <div class="stats-card"><div class="stats-number">${writing.chapters.length}</div><div class="stats-label">${t('stats.chapters')}</div></div>
          <div class="stats-card"><div class="stats-number">${totalScenes}</div><div class="stats-label">${t('stats.scenes')}</div></div>
          <div class="stats-card"><div class="stats-number">${beats.length}</div><div class="stats-label">Story Beats</div></div>
          <div class="stats-card"><div class="stats-number">${characters.length}</div><div class="stats-label">${t('stats.characters')}</div></div>
          <div class="stats-card"><div class="stats-number">${brainstorm.notes.length}</div><div class="stats-label">${t('nav.notes')}</div></div>
          <div class="stats-card" title="${t('stats.streak.hint')}"><div class="stats-number">&#128293; ${streaks.current}</div><div class="stats-label">${t('stats.streak.current')}</div></div>
          <div class="stats-card"><div class="stats-number">${streaks.best}</div><div class="stats-label">${t('stats.streak.best')}</div></div>
          <div class="stats-card"><div class="stats-number">${streaks.wordsToday.toLocaleString('de-DE')}</div><div class="stats-label">${t('stats.streak.today')}</div></div>
        </div>
      </div>

      <div class="stats-chart-card">
          <div class="stats-section-label" style="margin-bottom:20px">${t('stats.words.per.chapter')}</div>
          ${chapterData.length === 0
            ? `<p class="stats-empty">${t('stats.no.chapters')}</p>`
            : `<div class="stats-chart">
            ${chapterData.map(ch => {
              const barPct = ch.words === 0 ? 0 : Math.max(1, Math.round((ch.words / maxChWords) * 100));
              const segments = ch.scenes.map((sc, i) => {
                const shade = 100 - (i % 5) * 15; // shades of the theme accent: 100,85,70,55,40
                return `<div class="stats-stack-seg" style="flex:${sc.words || 0.01};background:color-mix(in srgb, var(--accent) ${shade}%, var(--bg-card))" title="${ideaEsc(sc.title)}: ${sc.words.toLocaleString('de-DE')} ${t('stats.words')}"></div>`;
              }).join('');
              const statusCounts = {};
              ch.scenes.forEach(sc => { statusCounts[sc.status] = (statusCounts[sc.status] || 0) + 1; });
              const statusSegs = sceneStatuses().slice().reverse()
                .filter(s => statusCounts[s.id])
                .map(s => {
                  const info = statusInfo(s.id);
                  return `<div class="stats-status-seg" style="flex:${statusCounts[s.id]};background:${info.css}" title="${ideaEsc(info.label)}: ${statusCounts[s.id]}"></div>`;
                })
                .join('');
              return `
                <div class="stats-bar-row">
                  <div class="stats-bar-label">${ideaEsc(ch.title)}</div>
                  <div class="stats-bar-track">
                    <div class="stats-stacked-bar" style="width:${barPct}%">${segments}</div>
                    ${statusSegs ? `<div class="stats-status-bar" style="width:${barPct}%">${statusSegs}</div>` : ''}
                  </div>
                  <div class="stats-bar-count">${ch.words.toLocaleString('de-DE')}</div>
                </div>`;
            }).join('')}
          </div>`}
        </div>

      <div class="stats-chart-card">
        <div class="stats-section-label" style="margin-bottom:20px">${t('stats.history.title')}</div>
        ${renderWordHistoryChart()}
      </div>

      ${sprints.length ? `
      <div class="stats-chart-card">
        <div class="stats-section-label" style="margin-bottom:14px">${t('stats.sprints.recent')}</div>
        <div class="stats-sprints">
          ${[...sprints].slice(-5).reverse().map(s => {
            const locale = currentLang === 'de' ? 'de-DE' : 'en-GB';
            const when = new Date(s.date).toLocaleString(locale, { day: '2-digit', month: 'short', hour: '2-digit', minute: '2-digit' });
            const hit = s.target > 0 && s.words >= s.target;
            return `<div class="stats-sprint-row">
              <span class="stats-sprint-when">${ideaEsc(when)}</span>
              <span class="stats-sprint-detail">${s.minutes} min · ${s.words} ${t('stats.words')}${s.target ? ` · ${hit ? '\u{1F389}' : ''} ${t('sprint.target.short').replace('{n}', s.target)}` : ''}</span>
            </div>`;
          }).join('')}
        </div>
      </div>` : ''}

    </div>
  `;

  document.getElementById('goal-input').addEventListener('change', e => {
    writingGoal = parseInt(e.target.value) || 0;
    saveProjectDebounced();
    renderStats();
  });

  document.getElementById('goal-dec').addEventListener('click', () => {
    writingGoal = Math.max(0, (writingGoal || 0) - 100);
    document.getElementById('goal-input').value = writingGoal || '';
    saveProject();
    renderStats();
  });

  document.getElementById('goal-inc').addEventListener('click', () => {
    writingGoal = (writingGoal || 0) + 100;
    document.getElementById('goal-input').value = writingGoal || '';
    saveProject();
    renderStats();
  });
}

document.querySelectorAll('.icon-nav-btn').forEach(btn => {
  btn.addEventListener('click', () => switchPage(btn.dataset.page));
});

switchPage('home');
applyI18n();

document.getElementById('lang-toggle').addEventListener('click', () => setLang(currentLang === 'en' ? 'de' : 'en'));

// Logo click → home
document.querySelector('.topbar-brand').addEventListener('click', () => switchPage('home'));

// Home page CTA buttons delegate to the existing topbar handlers
document.getElementById('home-btn-new').addEventListener('click', () => document.getElementById('btn-new-project').click());
document.getElementById('home-btn-import').addEventListener('click', () => document.getElementById('btn-import-project').click());

// ── Global colour scheme (light / sepia / contrast / dark / night / system) ──
// data-theme stays "light" or "dark" (every existing dark tweak keys off it);
// data-scheme picks a variant on top. The <head> script in index.html applies
// the same mapping before first paint.
const THEMES = {
  light: ['light', ''], sepia: ['light', 'sepia'], contrast: ['light', 'contrast'],
  dark: ['dark', ''], night: ['dark', 'night'],
};
const THEME_CHOICES = ['light', 'sepia', 'contrast', 'dark', 'night', 'system'];
const systemDarkQuery = window.matchMedia ? window.matchMedia('(prefers-color-scheme: dark)') : null;
let themeChoice = 'light';

function resolveTheme(choice) {
  if (choice === 'system') return systemDarkQuery && systemDarkQuery.matches ? 'dark' : 'light';
  return THEMES[choice] ? choice : 'light';
}

function applyTheme(choice) {
  themeChoice = THEME_CHOICES.includes(choice) ? choice : 'light';
  const [base, scheme] = THEMES[resolveTheme(themeChoice)];
  const html = document.documentElement;
  html.setAttribute('data-theme', base);
  if (scheme) html.setAttribute('data-scheme', scheme); else html.removeAttribute('data-scheme');
  try { appStorage.setItem('inktink-theme', themeChoice); } catch {}
  const btn = document.getElementById('theme-switch');
  if (btn) {
    btn.textContent = base === 'dark' ? '☀' : '☾';
    btn.title = base === 'dark' ? 'Switch to light' : 'Switch to dark';
  }
}
applyTheme(appStorage.getItem('inktink-theme') || 'light');
if (systemDarkQuery) systemDarkQuery.addEventListener('change', () => { if (themeChoice === 'system') applyTheme('system'); });
document.getElementById('theme-switch').addEventListener('click', () => {
  const isDark = document.documentElement.getAttribute('data-theme') === 'dark';
  applyTheme(isDark ? 'light' : 'dark');
});

// ══════════════════════════════════
// ── SETTINGS (per device + per project) ──
// ══════════════════════════════════
// Device preferences live in uiPrefs (inktink-ui); project preferences in
// projectSettings, saved with the project. Everything applies live.

// Theme-aware palette shared by statuses, chapter colours and plot categories.
const PALETTE_KEYS = ['terracotta', 'amber', 'sage', 'teal', 'blue', 'purple', 'violet', 'rose'];
function paletteColor(key) {
  return PALETTE_KEYS.includes(key) ? `var(--c-${key})` : 'var(--border-strong)';
}

const ACCENTS = ['sage', 'terracotta', 'blue', 'plum', 'amber', 'rose', 'teal'];

const EDITOR_FONTS = {
  georgia:  { label: 'Georgia', stack: "Georgia, 'Times New Roman', serif" },
  lora:     { label: 'Lora', stack: "'Lora', Georgia, serif" },
  palatino: { label: 'Palatino', stack: "'Palatino Linotype', Palatino, 'Book Antiqua', Georgia, serif" },
  sans:     { label: 'Hanken Grotesk', stack: "'Hanken Grotesk', system-ui, sans-serif" },
  system:   { labelKey: 'settings.font.system', stack: "system-ui, 'Segoe UI', Roboto, sans-serif" },
  mono:     { label: 'Courier', stack: "'Courier Prime', 'Courier New', ui-monospace, monospace" },
};
const ED_WIDTH_FULL = 1200; // slider maximum = no width limit

uiPrefs = {
  accent: '', editorFont: 'georgia', editorSize: 17, editorLine: 1.8, editorWidth: 760,
  typewriter: true, dimParas: false, navOrder: null, navHidden: ['theme'], startPage: 'home', lastScene: null,
  ...uiPrefs,
};
// Theme is hidden by default; devices with saved prefs get it hidden once (re-enable in ⚙).
if (!uiPrefs.navThemeDefault) {
  uiPrefs.navThemeDefault = true;
  if (Array.isArray(uiPrefs.navHidden) && !uiPrefs.navHidden.includes('theme')) uiPrefs.navHidden = [...uiPrefs.navHidden, 'theme'];
  saveUiPrefs();
}

const clampNum = (v, lo, hi, def) => (typeof v === 'number' && isFinite(v) ? Math.min(hi, Math.max(lo, v)) : def);

function applyDevicePrefs() {
  const html = document.documentElement;
  if (ACCENTS.includes(uiPrefs.accent)) html.setAttribute('data-accent', uiPrefs.accent);
  else html.removeAttribute('data-accent');
  const font = EDITOR_FONTS[uiPrefs.editorFont] || EDITOR_FONTS.georgia;
  html.style.setProperty('--ed-font', font.stack);
  html.style.setProperty('--ed-size', clampNum(uiPrefs.editorSize, 13, 26, 17) + 'px');
  html.style.setProperty('--ed-line', String(clampNum(uiPrefs.editorLine, 1.3, 2.4, 1.8)));
  const w = clampNum(uiPrefs.editorWidth, 520, ED_WIDTH_FULL, 760);
  html.style.setProperty('--ed-width', w >= ED_WIDTH_FULL ? 'none' : w + 'px');
  document.body.classList.toggle('fm-typewriter', !!uiPrefs.typewriter);
  document.body.classList.toggle('fm-dim', !!uiPrefs.dimParas);
  applyNavPrefs();
}

// ── Navigation rail: order + hidden pages ──
const NAV_PAGES = [...document.querySelectorAll('.icon-nav-btn')].map(b => b.dataset.page);
function navOrder() {
  const saved = Array.isArray(uiPrefs.navOrder) ? uiPrefs.navOrder.filter(p => NAV_PAGES.includes(p)) : [];
  return [...saved, ...NAV_PAGES.filter(p => !saved.includes(p))];
}
function navHidden(page) {
  return page !== 'writing' && Array.isArray(uiPrefs.navHidden) && uiPrefs.navHidden.includes(page);
}
function applyNavPrefs() {
  const nav = document.querySelector('.icon-nav');
  if (!nav) return;
  navOrder().forEach(p => {
    const b = nav.querySelector(`.icon-nav-btn[data-page="${p}"]`);
    if (!b) return;
    nav.appendChild(b);
    b.hidden = navHidden(p);
  });
}
applyDevicePrefs();

// ── Focus mode ──
// Hides everything but the manuscript. Optional typewriter scrolling keeps the
// caret line near the middle; optional dimming fades every paragraph except
// the current one (via a generated nth-child rule, so no class ever ends up in
// the saved scene HTML).
function isFocusMode() { return document.body.classList.contains('focus-mode'); }

function setFocusMode(on) {
  if (on && activePageName() !== 'writing') switchPage('writing');
  document.body.classList.toggle('focus-mode', on);
  const exitBtn = document.getElementById('focus-exit');
  if (exitBtn) exitBtn.hidden = !on;
  const toggle = document.getElementById('focus-btn');
  if (toggle) toggle.classList.toggle('on', on);
  focusDimStyle().textContent = '';
  if (on) {
    const ms = document.getElementById('manuscript');
    if (ms) { ms.focus(); focusFollowCaret(ms); }
  }
}

function focusDimStyle() {
  let el = document.getElementById('fm-dim-style');
  if (!el) {
    el = document.createElement('style');
    el.id = 'fm-dim-style';
    document.head.appendChild(el);
  }
  return el;
}

function focusFollowCaret(ms) {
  if (!isFocusMode()) return;
  const sel = window.getSelection();
  if (!sel || !sel.rangeCount || !ms.contains(sel.anchorNode)) return;
  if (uiPrefs.dimParas) {
    let node = sel.anchorNode;
    while (node && node.parentNode !== ms) node = node.parentNode;
    const idx = node && node.nodeType === Node.ELEMENT_NODE ? [...ms.children].indexOf(node) + 1 : 0;
    focusDimStyle().textContent = idx
      ? `body.focus-mode.fm-dim .manuscript > :nth-child(${idx}) { opacity: 1; }`
      : 'body.focus-mode.fm-dim .manuscript > * { opacity: 1; }';
  }
  if (uiPrefs.typewriter) {
    const range = sel.getRangeAt(0).cloneRange();
    range.collapse(true);
    let rect = range.getClientRects()[0];
    if (!rect) {
      const el = sel.anchorNode.nodeType === Node.ELEMENT_NODE ? sel.anchorNode : sel.anchorNode.parentElement;
      rect = el && el.getBoundingClientRect();
    }
    if (!rect) return;
    const box = ms.getBoundingClientRect();
    ms.scrollTop += rect.top - (box.top + box.height * 0.45);
  }
}

document.addEventListener('keydown', e => {
  if ((e.ctrlKey || e.metaKey) && e.shiftKey && (e.key === 'F' || e.key === 'f')) {
    e.preventDefault();
    setFocusMode(!isFocusMode());
  } else if (e.key === 'Escape' && isFocusMode()) {
    const gs = document.getElementById('global-search');
    if (modalOverlay.classList.contains('open') || (gs && !gs.hidden)) return;
    setFocusMode(false);
  }
});
// Null-safe: an offline cache may pair this script with an older index.html.
document.getElementById('focus-exit')?.addEventListener('click', () => setFocusMode(false));

// ── Start behaviour: reopen the last scene ──
function rememberLastScene(chId, scId) {
  uiPrefs.lastScene = { p: currentProjectName || '', ch: chId, sc: scId };
  saveUiPrefs();
}
function openLastScene() {
  const ls = uiPrefs.lastScene;
  if (ls && ls.p === (currentProjectName || '')) {
    const { scene } = findScene(ls.ch, ls.sc);
    if (scene) {
      activeChapterId = ls.ch;
      activeSceneId = ls.sc;
      renderChapterTree();
      renderEditor();
    }
  }
  switchPage('writing');
}

// ── Project settings ──
const EXPORT_FONTS = ['Georgia', 'Times New Roman', 'Garamond', 'Palatino Linotype', 'Book Antiqua', 'Calibri', 'Arial', 'Courier New'];
const BUILTIN_STATUS_IDS = ['draft', 'revised', 'done'];

function projectSettingsDefault() {
  return {
    statuses: [
      { id: 'draft', name: '', color: 'muted' },
      { id: 'revised', name: '', color: 'amber' },
      { id: 'done', name: '', color: 'sage' },
    ],
    indent: false,
    export: { font: 'Georgia', size: 12, lineSpacing: 1.15, sceneBreak: 'titles', chapterStyle: 'title', chapterWord: '' },
  };
}

function projectSettingsFromData(d) {
  const def = projectSettingsDefault();
  if (!d || typeof d !== 'object') return def;
  const seen = new Set();
  let statuses = (Array.isArray(d.statuses) ? d.statuses : [])
    .filter(s => s && typeof s.id === 'string' && s.id && !seen.has(s.id) && seen.add(s.id))
    .slice(0, 8)
    .map(s => ({
      id: s.id,
      name: typeof s.name === 'string' ? s.name : '',
      color: PALETTE_KEYS.includes(s.color) ? s.color : 'muted',
    }));
  if (!statuses.length) statuses = def.statuses;
  const ex = d.export && typeof d.export === 'object' ? d.export : {};
  const pick = (v, allowed, fallback) => (allowed.includes(v) ? v : fallback);
  return {
    statuses,
    indent: !!d.indent,
    export: {
      font: pick(ex.font, EXPORT_FONTS, def.export.font),
      size: pick(ex.size, [10, 11, 12, 13, 14], 12),
      lineSpacing: pick(ex.lineSpacing, [1, 1.15, 1.5, 2], 1.15),
      sceneBreak: pick(ex.sceneBreak, ['titles', 'stars', 'hash', 'blank'], 'titles'),
      chapterStyle: pick(ex.chapterStyle, ['title', 'numbered', 'number'], 'title'),
      chapterWord: typeof ex.chapterWord === 'string' ? ex.chapterWord : '',
    },
  };
}

// Scene statuses — the order is the workflow; clicking the chip advances it.
function sceneStatuses() { return projectSettings.statuses; }
function sceneStatus(sc) {
  const list = sceneStatuses();
  return list.some(s => s.id === (sc && sc.status)) ? sc.status : list[0].id;
}
function statusInfo(id) {
  const list = sceneStatuses();
  const s = list.find(x => x.id === id) || list[0];
  const label = s.name || (BUILTIN_STATUS_IDS.includes(s.id) ? t('writing.status.' + s.id) : t('settings.status.unnamed'));
  return { ...s, label, css: paletteColor(s.color) };
}

// Export headings / scene breaks, shared by .docx, .md and .txt.
// Numbers follow the chapter's place in the book, also for single-chapter exports.
function exportChapterHeading(chapter, index) {
  const ex = projectSettings.export;
  const title = chapter.title || '';
  const word = ex.chapterWord.trim() || t('export.chapter.word');
  const pos = writing.chapters.findIndex(c => c.id === chapter.id);
  const num = (pos >= 0 ? pos : index) + 1;
  if (ex.chapterStyle === 'number') return `${word} ${num}`;
  if (ex.chapterStyle === 'numbered') return title ? `${word} ${num}: ${title}` : `${word} ${num}`;
  return title || t('writing.untitled.chapter');
}

// "340 / 1,000 words" when the scene has a target.
function wordCountLabel(n, target) {
  return target ? `${n.toLocaleString()} / ${target.toLocaleString()} ${t('stats.words')}` : `${n} ${t('stats.words')}`;
}
let planTargetTimer = null;
// null = show scene titles (the classic layout); otherwise the separator text.
function exportSceneBreak() {
  return { titles: null, stars: '* * *', hash: '#', blank: '' }[projectSettings.export.sceneBreak];
}

// ── Word targets: progress bars in the chapter tree ──
function targetPct(words, target) { return Math.min(100, Math.round((words / target) * 100)); }
function targetBarHtml(words, target, cls) {
  return `<div class="target-bar ${cls}" title="${t('target.progress').replace('{n}', words.toLocaleString()).replace('{target}', target.toLocaleString())}"><span style="width:${targetPct(words, target)}%"></span></div>`;
}
let targetBarTimer = null;
function scheduleTargetBars(chapter, scene) {
  clearTimeout(targetBarTimer);
  targetBarTimer = setTimeout(() => {
    const words = sc => countWords(sc.content || '');
    if (scene && scene.target) {
      const bar = chapterTree.querySelector(`.scene-item[data-scene="${scene.id}"] .target-bar span`);
      if (bar) bar.style.width = targetPct(words(scene), scene.target) + '%';
    }
    if (chapter && chapter.target) {
      const total = (chapter.scenes || []).reduce((n, sc) => n + words(sc), 0);
      const bar = chapterTree.querySelector(`.chapter-block[data-chapter="${chapter.id}"] > .target-bar span`);
      if (bar) bar.style.width = targetPct(total, chapter.target) + '%';
    }
  }, 600);
}

// ── Colour swatch popover (chapters, plot categories, statuses) ──
function closeSwatchPicker() {
  const old = document.getElementById('swatch-pop');
  if (old) old.remove();
  document.removeEventListener('mousedown', swatchOutside, true);
}
function swatchOutside(e) {
  const pop = document.getElementById('swatch-pop');
  if (pop && !pop.contains(e.target)) closeSwatchPicker();
}
function openSwatchPicker(anchor, current, onPick, { allowNone = true, noneKey = 'color.none' } = {}) {
  closeSwatchPicker();
  const pop = document.createElement('div');
  pop.id = 'swatch-pop';
  pop.className = 'swatch-pop';
  pop.setAttribute('role', 'dialog');
  pop.setAttribute('aria-label', t('color.pick'));
  pop.innerHTML =
    (allowNone ? `<button class="swatch swatch-none${!current || current === 'muted' ? ' on' : ''}" data-key="" title="${t(noneKey)}" aria-label="${t(noneKey)}"></button>` : '') +
    PALETTE_KEYS.map(k => `<button class="swatch${k === current ? ' on' : ''}" data-key="${k}" style="background:var(--c-${k})" aria-label="${k}"></button>`).join('');
  document.body.appendChild(pop);
  const r = anchor.getBoundingClientRect();
  pop.style.left = Math.min(window.innerWidth - pop.offsetWidth - 8, Math.max(8, r.left)) + 'px';
  pop.style.top = (r.bottom + 6 + pop.offsetHeight > window.innerHeight ? r.top - pop.offsetHeight - 6 : r.bottom + 6) + 'px';
  pop.querySelectorAll('.swatch').forEach(b => b.addEventListener('click', e => {
    e.stopPropagation();
    closeSwatchPicker();
    onPick(b.dataset.key || null);
  }));
  pop.addEventListener('keydown', e => { if (e.key === 'Escape') { e.stopPropagation(); closeSwatchPicker(); anchor.focus(); } });
  setTimeout(() => document.addEventListener('mousedown', swatchOutside, true), 0);
  const first = pop.querySelector('.swatch.on') || pop.querySelector('.swatch');
  if (first) first.focus();
}

// ── Settings dialog ──
let settingsTab = 'device';

function openSettings(tab) {
  if (tab) settingsTab = tab;
  if (typeof flushEditor === 'function') flushEditor();
  const c = document.createElement('div');
  c.className = 'settings-wrap';
  openModal(c);
  renderSettings(c);
}

function renderSettings(c) {
  c.innerHTML = `
    <div class="modal-title">${t('settings.title')}</div>
    <div class="settings-tabs" role="tablist">
      <button class="settings-tab${settingsTab === 'device' ? ' on' : ''}" data-tab="device" role="tab" aria-selected="${settingsTab === 'device'}">${t('settings.tab.device')}</button>
      <button class="settings-tab${settingsTab === 'project' ? ' on' : ''}" data-tab="project" role="tab" aria-selected="${settingsTab === 'project'}">${t('settings.tab.project')}</button>
    </div>
    <p class="settings-scope">${t(settingsTab === 'device' ? 'settings.device.hint' : 'settings.project.hint')}</p>
    <div class="settings-body"></div>
    <div class="settings-foot"><button class="btn-primary" id="settings-done">${t('popover.done')}</button></div>`;
  c.querySelectorAll('.settings-tab').forEach(b => b.addEventListener('click', () => {
    settingsTab = b.dataset.tab;
    renderSettings(c);
  }));
  c.querySelector('#settings-done').addEventListener('click', closeModal);
  const body = c.querySelector('.settings-body');
  if (settingsTab === 'device') renderDeviceSettings(body, c); else renderProjectSettings(body, c);
}

function renderDeviceSettings(body, c) {
  const range = (id, min, max, step, value, fmt) => `
    <input type="range" id="${id}" min="${min}" max="${max}" step="${step}" value="${value}">
    <output for="${id}">${fmt(value)}</output>`;
  const fmtWidth = v => (Number(v) >= ED_WIDTH_FULL ? t('settings.width.full') : v + ' px');
  body.innerHTML = `
    <section class="settings-sec">
      <h3>${t('settings.appearance')}</h3>
      <div class="settings-label">${t('settings.scheme')}</div>
      <div class="scheme-grid">
        ${THEME_CHOICES.map(s => `
          <button class="scheme-card${themeChoice === s ? ' on' : ''}" data-scheme="${s}" aria-pressed="${themeChoice === s}">
            <span class="scheme-swatch scheme-${s}" aria-hidden="true"></span>${t('settings.scheme.' + s)}
          </button>`).join('')}
      </div>
      <div class="settings-label">${t('settings.accent')}</div>
      <div class="accent-row">
        <button class="accent-dot accent-default${!uiPrefs.accent ? ' on' : ''}" data-accent="" title="${t('settings.accent.default')}" aria-label="${t('settings.accent.default')}"></button>
        ${ACCENTS.map(a => `<button class="accent-dot${uiPrefs.accent === a ? ' on' : ''}" data-accent="${a}" style="--dot:var(--accent-${a})" title="${t('settings.accent.' + a)}" aria-label="${t('settings.accent.' + a)}"></button>`).join('')}
      </div>
    </section>

    <section class="settings-sec">
      <h3>${t('settings.editor')}</h3>
      <div class="settings-label">${t('settings.font')}</div>
      <div class="font-grid">
        ${Object.entries(EDITOR_FONTS).map(([k, f]) => `
          <button class="font-card${uiPrefs.editorFont === k ? ' on' : ''}" data-font="${k}" aria-pressed="${uiPrefs.editorFont === k}">
            <span class="font-sample" style="font-family:${f.stack.replace(/"/g, '&quot;')}">Aa</span>${f.labelKey ? t(f.labelKey) : f.label}
          </button>`).join('')}
      </div>
      <label class="settings-range">${t('settings.size')}${range('set-size', 13, 26, 1, uiPrefs.editorSize, v => v + ' px')}</label>
      <label class="settings-range">${t('settings.line')}${range('set-line', 1.3, 2.4, 0.1, uiPrefs.editorLine, v => Number(v).toFixed(1))}</label>
      <label class="settings-range">${t('settings.width')}${range('set-width', 520, ED_WIDTH_FULL, 20, uiPrefs.editorWidth, fmtWidth)}</label>
      <div class="settings-preview">${t('settings.preview')}</div>
    </section>

    <section class="settings-sec">
      <h3>${t('settings.focus')}</h3>
      <p class="settings-hint">${t('settings.focus.hint')}</p>
      <label class="settings-check"><input type="checkbox" id="set-typewriter" ${uiPrefs.typewriter ? 'checked' : ''}> ${t('settings.focus.typewriter')}</label>
      <label class="settings-check"><input type="checkbox" id="set-dim" ${uiPrefs.dimParas ? 'checked' : ''}> ${t('settings.focus.dim')}</label>
    </section>

    <section class="settings-sec">
      <h3>${t('settings.nav')}</h3>
      <p class="settings-hint">${t('settings.nav.hint')}</p>
      <div class="nav-list"></div>
      <button class="settings-link" id="set-nav-reset">${t('settings.nav.reset')}</button>
    </section>

    <section class="settings-sec">
      <h3>${t('settings.start')}</h3>
      <label class="settings-check"><input type="radio" name="set-start" value="home" ${uiPrefs.startPage !== 'last' ? 'checked' : ''}> ${t('settings.start.home')}</label>
      <label class="settings-check"><input type="radio" name="set-start" value="last" ${uiPrefs.startPage === 'last' ? 'checked' : ''}> ${t('settings.start.last')}</label>
    </section>

    <section class="settings-sec">
      <h3>${t('settings.security')}</h3>
      <button class="btn-secondary" id="set-vault">${t('settings.vault.btn')}</button>
    </section>`;

  const save = () => { saveUiPrefs(); applyDevicePrefs(); };

  body.querySelectorAll('.scheme-card').forEach(b => b.addEventListener('click', () => {
    applyTheme(b.dataset.scheme);
    body.querySelectorAll('.scheme-card').forEach(x => {
      x.classList.toggle('on', x === b);
      x.setAttribute('aria-pressed', x === b);
    });
  }));
  body.querySelectorAll('.accent-dot').forEach(b => b.addEventListener('click', () => {
    uiPrefs.accent = b.dataset.accent;
    save();
    body.querySelectorAll('.accent-dot').forEach(x => x.classList.toggle('on', x === b));
  }));
  body.querySelectorAll('.font-card').forEach(b => b.addEventListener('click', () => {
    uiPrefs.editorFont = b.dataset.font;
    save();
    body.querySelectorAll('.font-card').forEach(x => {
      x.classList.toggle('on', x === b);
      x.setAttribute('aria-pressed', x === b);
    });
  }));
  const bindRange = (id, key, fmt) => {
    const input = body.querySelector('#' + id);
    const out = input.nextElementSibling;
    input.addEventListener('input', () => {
      uiPrefs[key] = Number(input.value);
      out.textContent = fmt(input.value);
      save();
    });
  };
  bindRange('set-size', 'editorSize', v => v + ' px');
  bindRange('set-line', 'editorLine', v => Number(v).toFixed(1));
  bindRange('set-width', 'editorWidth', fmtWidth);
  body.querySelector('#set-typewriter').addEventListener('change', e => { uiPrefs.typewriter = e.target.checked; save(); });
  body.querySelector('#set-dim').addEventListener('change', e => {
    uiPrefs.dimParas = e.target.checked;
    focusDimStyle().textContent = '';
    save();
  });
  body.querySelectorAll('input[name="set-start"]').forEach(r => r.addEventListener('change', () => {
    uiPrefs.startPage = r.value;
    saveUiPrefs();
  }));
  body.querySelector('#set-vault').addEventListener('click', openVaultModal);

  const navList = body.querySelector('.nav-list');
  function renderNavList() {
    const order = navOrder();
    navList.innerHTML = order.map((p, i) => `
      <div class="nav-row${navHidden(p) ? ' off' : ''}">
        <label class="nav-row-main">
          <input type="checkbox" data-page="${p}" ${navHidden(p) ? '' : 'checked'} ${p === 'writing' ? 'disabled' : ''}>
          <span class="nav-row-icon" aria-hidden="true">${navIconSvg(p)}</span>
          ${splitPageLabel(p)}
        </label>
        <button class="nav-move" data-move="-1" data-i="${i}" ${i === 0 ? 'disabled' : ''} title="${t('settings.nav.up')}" aria-label="${t('settings.nav.up')}">&#8593;</button>
        <button class="nav-move" data-move="1" data-i="${i}" ${i === order.length - 1 ? 'disabled' : ''} title="${t('settings.nav.down')}" aria-label="${t('settings.nav.down')}">&#8595;</button>
      </div>`).join('');
    navList.querySelectorAll('input[type="checkbox"]').forEach(cb => cb.addEventListener('change', () => {
      const hidden = new Set(uiPrefs.navHidden || []);
      if (cb.checked) hidden.delete(cb.dataset.page); else hidden.add(cb.dataset.page);
      uiPrefs.navHidden = [...hidden];
      save();
      buildSplitPicker();
      renderNavList();
    }));
    navList.querySelectorAll('.nav-move').forEach(b => b.addEventListener('click', () => {
      const list = navOrder();
      const i = Number(b.dataset.i);
      const j = i + Number(b.dataset.move);
      [list[i], list[j]] = [list[j], list[i]];
      uiPrefs.navOrder = list;
      save();
      renderNavList();
      const again = navList.querySelector(`.nav-move[data-i="${j}"][data-move="${b.dataset.move}"]`);
      if (again && !again.disabled) again.focus();
    }));
  }
  renderNavList();
  body.querySelector('#set-nav-reset').addEventListener('click', () => {
    uiPrefs.navOrder = null;
    uiPrefs.navHidden = ['theme'];
    save();
    buildSplitPicker();
    renderNavList();
  });
}

function renderProjectSettings(body, c) {
  const ps = projectSettings;
  const ex = ps.export;
  const opt = (value, current, label) => `<option value="${value}" ${String(value) === String(current) ? 'selected' : ''}>${label}</option>`;
  body.innerHTML = `
    <section class="settings-sec">
      <h3>${t('settings.statuses')}</h3>
      <p class="settings-hint">${t('settings.statuses.hint')}</p>
      <div class="status-list"></div>
      <div class="settings-row-btns">
        <button class="btn-secondary" id="set-status-add" ${ps.statuses.length >= 8 ? 'disabled' : ''}>${t('settings.status.add')}</button>
        <button class="settings-link" id="set-status-reset">${t('settings.status.reset')}</button>
      </div>
    </section>

    <section class="settings-sec">
      <h3>${t('settings.paragraphs')}</h3>
      <label class="settings-check"><input type="checkbox" id="set-indent" ${ps.indent ? 'checked' : ''}> ${t('settings.indent')}</label>
    </section>

    <section class="settings-sec">
      <h3>${t('settings.targets')}</h3>
      <p class="settings-hint">${t('settings.targets.hint')}</p>
    </section>

    <section class="settings-sec">
      <h3>${t('settings.export')}</h3>
      <div class="settings-grid">
        <label>${t('settings.export.font')}<select id="set-ex-font" class="fmt-select">${EXPORT_FONTS.map(f => opt(f, ex.font, f)).join('')}</select></label>
        <label>${t('settings.export.size')}<select id="set-ex-size" class="fmt-select">${[10, 11, 12, 13, 14].map(s => opt(s, ex.size, s + ' pt')).join('')}</select></label>
        <label>${t('settings.export.line')}<select id="set-ex-line" class="fmt-select">${[1, 1.15, 1.5, 2].map(s => opt(s, ex.lineSpacing, s)).join('')}</select></label>
        <label>${t('settings.export.break')}<select id="set-ex-break" class="fmt-select">${['titles', 'stars', 'hash', 'blank'].map(s => opt(s, ex.sceneBreak, t('settings.export.break.' + s))).join('')}</select></label>
        <label>${t('settings.export.chapter')}<select id="set-ex-chapter" class="fmt-select">${['title', 'numbered', 'number'].map(s => opt(s, ex.chapterStyle, t('settings.export.chapter.' + s))).join('')}</select></label>
        <label>${t('settings.export.chapter.word')}<input id="set-ex-word" class="settings-input" value="${ideaEsc(ex.chapterWord)}" placeholder="${t('export.chapter.word')}"></label>
      </div>
      <p class="settings-hint">${t('settings.export.hint')}</p>
    </section>`;

  const changedStatuses = () => {
    saveProject();
    flushEditor();
    renderChapterTree();
    renderEditor();
  };

  const statusList = body.querySelector('.status-list');
  function renderStatusList() {
    statusList.innerHTML = ps.statuses.map((s, i) => `
      <div class="status-row">
        <button class="status-color" data-i="${i}" style="background:${paletteColor(s.color)}" title="${t('settings.status.color')}" aria-label="${t('settings.status.color')}"></button>
        <input class="settings-input status-name" data-i="${i}" value="${ideaEsc(statusInfo(s.id).label)}" aria-label="${t('settings.status.unnamed')} ${i + 1}">
        <button class="nav-move" data-move="-1" data-i="${i}" ${i === 0 ? 'disabled' : ''} title="${t('settings.nav.up')}" aria-label="${t('settings.nav.up')}">&#8593;</button>
        <button class="nav-move" data-move="1" data-i="${i}" ${i === ps.statuses.length - 1 ? 'disabled' : ''} title="${t('settings.nav.down')}" aria-label="${t('settings.nav.down')}">&#8595;</button>
        <button class="tree-icon-btn del" data-del="${i}" ${ps.statuses.length < 2 ? 'disabled' : ''} title="${t('settings.status.remove')}" aria-label="${t('settings.status.remove')}">&times;</button>
      </div>`).join('');
    statusList.querySelectorAll('.status-name').forEach(inp => inp.addEventListener('input', () => {
      const s = ps.statuses[Number(inp.dataset.i)];
      const builtin = BUILTIN_STATUS_IDS.includes(s.id) ? t('writing.status.' + s.id) : null;
      s.name = builtin && inp.value.trim() === builtin ? '' : inp.value;
      saveProjectDebounced();
    }));
    statusList.querySelectorAll('.status-name').forEach(inp => inp.addEventListener('change', changedStatuses));
    statusList.querySelectorAll('.status-color').forEach(b => b.addEventListener('click', () => {
      const s = ps.statuses[Number(b.dataset.i)];
      openSwatchPicker(b, s.color, key => {
        s.color = key || 'muted';
        changedStatuses();
        renderStatusList();
      }, { noneKey: 'color.neutral' });
    }));
    statusList.querySelectorAll('.nav-move').forEach(b => b.addEventListener('click', () => {
      const i = Number(b.dataset.i);
      const j = i + Number(b.dataset.move);
      [ps.statuses[i], ps.statuses[j]] = [ps.statuses[j], ps.statuses[i]];
      changedStatuses();
      renderStatusList();
    }));
    statusList.querySelectorAll('[data-del]').forEach(b => b.addEventListener('click', () => {
      const i = Number(b.dataset.del);
      const gone = statusInfo(ps.statuses[i].id);
      const rest = ps.statuses.filter((_, k) => k !== i);
      const first = statusInfo(rest[0].id);
      if (!confirm(t('settings.status.remove.confirm').replace('{name}', gone.label).replace('{first}', first.label))) return;
      ps.statuses = rest;
      // Scenes on the removed status fall back to the first one.
      for (const ch of writing.chapters) for (const sc of (ch.scenes || [])) if (sc.status === gone.id) sc.status = rest[0].id;
      changedStatuses();
      renderSettings(c);
    }));
  }
  renderStatusList();

  body.querySelector('#set-status-add').addEventListener('click', () => {
    if (ps.statuses.length >= 8) return;
    const used = new Set(ps.statuses.map(s => s.color));
    ps.statuses.push({ id: 's' + ideaGenId(), name: '', color: PALETTE_KEYS.find(k => !used.has(k)) || 'blue' });
    changedStatuses();
    renderSettings(c);
    const inputs = c.querySelectorAll('.status-name');
    const last = inputs[inputs.length - 1];
    if (last) { last.value = ''; last.focus(); }
  });
  body.querySelector('#set-status-reset').addEventListener('click', () => {
    const def = projectSettingsDefault().statuses;
    const ids = new Set(def.map(s => s.id));
    ps.statuses = def;
    for (const ch of writing.chapters) for (const sc of (ch.scenes || [])) if (sc.status && !ids.has(sc.status)) sc.status = 'draft';
    changedStatuses();
    renderSettings(c);
  });

  body.querySelector('#set-indent').addEventListener('change', e => {
    ps.indent = e.target.checked;
    const ms = document.getElementById('manuscript');
    if (ms) ms.classList.toggle('indent-paras', ps.indent);
    saveProject();
  });

  const bindSelect = (id, key, cast) => body.querySelector('#' + id).addEventListener('change', e => {
    ex[key] = cast(e.target.value);
    saveProject();
  });
  bindSelect('set-ex-font', 'font', String);
  bindSelect('set-ex-size', 'size', Number);
  bindSelect('set-ex-line', 'lineSpacing', Number);
  bindSelect('set-ex-break', 'sceneBreak', String);
  bindSelect('set-ex-chapter', 'chapterStyle', String);
  body.querySelector('#set-ex-word').addEventListener('input', e => {
    ex.chapterWord = e.target.value;
    saveProjectDebounced();
  });
}

document.getElementById('settings-btn')?.addEventListener('click', () => openSettings());

// ── Modal ──
const modalOverlay = document.getElementById('modal-overlay');
const modalBody = document.getElementById('modal-body');

let modalPrevFocus = null;

function openModal(content) {
  modalBody.innerHTML = '';
  if (typeof content === 'string') modalBody.innerHTML = content;
  else modalBody.appendChild(content);
  if (!modalOverlay.classList.contains('open')) modalPrevFocus = document.activeElement;
  modalOverlay.classList.add('open');
  // Focus the first control; callers that focus something specific (rAF) win.
  const first = modalBody.querySelector('input, textarea, select, button');
  if (first) requestAnimationFrame(() => {
    if (modalOverlay.classList.contains('open') && !modalBody.contains(document.activeElement)) first.focus();
  });
}

function closeModal() {
  modalOverlay.classList.remove('open');
  if (modalPrevFocus && typeof modalPrevFocus.focus === 'function') {
    try { modalPrevFocus.focus(); } catch {}
  }
  modalPrevFocus = null;
}

document.getElementById('modal-close').addEventListener('click', closeModal);
modalOverlay.addEventListener('click', e => { if (e.target === modalOverlay) closeModal(); });
document.addEventListener('keydown', e => {
  // Esc closes the modal — unless the global search overlay is on top of it.
  const gs = document.getElementById('global-search');
  if (e.key === 'Escape' && modalOverlay.classList.contains('open') && (!gs || gs.hidden)) closeModal();
});

// ══════════════════════════════════
// ── STORY BEATS ──
// ══════════════════════════════════
const beatsList = document.getElementById('beats-list');

// A beat can point at the scene that drafts it (beat.sceneId). The scene keeps
// no back-reference: deleting either side leaves the other untouched, and a
// dangling sceneId is cleared lazily when the beat card renders.
// ── Internal linking (scene pickers, cross-page navigation) ──

// Modal listing every scene grouped by chapter; calls onPick(sceneId).
function openScenePicker(onPick) {
  const container = document.createElement('div');
  const hasScenes = (writing.chapters || []).some(ch => (ch.scenes || []).length);
  const listHtml = hasScenes
    ? `<div class="picker-list">${writing.chapters.map(ch => {
        const scenes = ch.scenes || [];
        if (!scenes.length) return '';
        return `<div class="picker-ch">${ideaEsc(ch.title) || t('writing.untitled.chapter')}</div>` +
          scenes.map(sc => `<button class="picker-item" data-id="${sc.id}">${ideaEsc(sc.title) || t('writing.untitled.scene')}</button>`).join('');
      }).join('')}</div>`
    : `<div class="modal-empty">${t('picker.scene.empty')}</div>`;
  container.innerHTML = `<div class="modal-title">${t('picker.scene.title')}</div>${listHtml}`;
  container.querySelectorAll('.picker-item').forEach(btn => btn.addEventListener('click', () => {
    closeModal();
    onPick(Number(btn.dataset.id));
  }));
  openModal(container);
}

// Modal listing scenes, characters, and worldbuilding entries;
// calls onPick({ type: 'scene' | 'char' | 'world', id }). A search box filters
// all three groups live so large projects stay navigable.
// opts.types limits the groups (e.g. ['char']); opts.allowFreeText adds a
// "use what I typed" row that yields { type: 'text', value }; opts.titleKey
// overrides the modal title.
function openRefPicker(onPick, opts = {}) {
  const types = opts.types || ['scene', 'char', 'world'];
  const container = document.createElement('div');
  const none = `<div class="picker-none">${t('picker.none')}</div>`;

  // Scenes keep their chapter subheadings; a scene matches on its own title or
  // its chapter's title so searching a chapter name surfaces its scenes.
  const scenesHtml = q => (writing.chapters || []).map(ch => {
    let scenes = ch.scenes || [];
    if (q) scenes = scenes.filter(sc =>
      ((sc.title || '') + ' ' + (ch.title || '')).toLowerCase().includes(q));
    if (!scenes.length) return '';
    return `<div class="picker-ch">${ideaEsc(ch.title) || t('writing.untitled.chapter')}</div>` +
      scenes.map(sc => `<button class="picker-item" data-type="scene" data-id="${sc.id}">${ideaEsc(sc.title) || t('writing.untitled.scene')}</button>`).join('');
  }).join('');
  const charsHtml = q => characters
    .filter(c => !q || (c.name || '').toLowerCase().includes(q))
    .map(c => `<button class="picker-item" data-type="char" data-id="${c.id}">${ideaEsc(c.name) || t('writing.untitled')}</button>`).join('');
  const worldHtml = q => worldbuilding.entries
    .filter(w => !q || (w.title || '').toLowerCase().includes(q))
    .map(w => `<button class="picker-item" data-type="world" data-id="${w.id}">${ideaEsc(w.title) || t('writing.untitled')}</button>`).join('');

  container.innerHTML = `
    <div class="modal-title">${t(opts.titleKey || 'picker.ref.title')}</div>
    <input type="text" class="picker-search" placeholder="${t('picker.search')}">
    <div class="picker-list"></div>`;
  const searchEl = container.querySelector('.picker-search');
  const listEl = container.querySelector('.picker-list');

  const pickFrom = btn => btn.dataset.type === 'text'
    ? { type: 'text', value: searchEl.value.trim() }
    : { type: btn.dataset.type, id: Number(btn.dataset.id) };

  function render() {
    const q = searchEl.value.trim().toLowerCase();
    const sc = types.includes('scene') ? scenesHtml(q) : null;
    const ch = types.includes('char') ? charsHtml(q) : null;
    const wo = types.includes('world') ? worldHtml(q) : null;
    const free = (opts.allowFreeText && searchEl.value.trim())
      ? `<button class="picker-item picker-free" data-type="text">${t('picker.usetext').replace('{q}', ideaEsc(searchEl.value.trim()))}</button>`
      : '';
    // While searching, drop empty groups entirely; when idle, show each group
    // with a placeholder so the user sees what kinds of links exist.
    const group = (labelKey, html) =>
      html == null ? ''
        : html ? `<div class="picker-group">${t(labelKey)}</div>${html}`
        : (q ? '' : `<div class="picker-group">${t(labelKey)}</div>${none}`);
    if (q && !sc && !ch && !wo && !free) {
      listEl.innerHTML = `<div class="picker-none">${t('picker.noresults')}</div>`;
    } else {
      listEl.innerHTML = group('picker.group.scenes', sc)
        + group('picker.group.characters', ch)
        + group('picker.group.world', wo)
        + free;
    }
    listEl.querySelectorAll('.picker-item').forEach(btn => btn.addEventListener('click', () => {
      closeModal();
      onPick(pickFrom(btn));
    }));
  }

  // Enter picks the first match, so typing then hitting return is enough.
  searchEl.addEventListener('input', render);
  searchEl.addEventListener('keydown', e => {
    if (e.key !== 'Enter') return;
    const first = listEl.querySelector('.picker-item');
    if (!first) return;
    e.preventDefault();
    closeModal();
    onPick(pickFrom(first));
  });

  render();
  openModal(container);
  requestAnimationFrame(() => searchEl.focus());
}

// Resolve a ref to a display label, or null if its target was deleted.
function resolveRef(ref) {
  if (ref.type === 'scene') {
    const { scene } = findSceneAnywhere(ref.id);
    return scene ? { label: scene.title || t('writing.untitled.scene') } : null;
  }
  if (ref.type === 'char') {
    const c = characters.find(c => c.id === ref.id);
    return c ? { label: c.name || t('writing.untitled') } : null;
  }
  if (ref.type === 'world') {
    const w = worldbuilding.entries.find(e => e.id === ref.id);
    return w ? { label: w.title || t('writing.untitled') } : null;
  }
  return null;
}

// Scroll a just-rendered card into view and pulse its outline.
function flashCard(selector) {
  requestAnimationFrame(() => {
    const el = document.querySelector(selector);
    if (!el) return;
    el.scrollIntoView({ behavior: 'smooth', block: 'center' });
    el.classList.add('card-flash');
    setTimeout(() => el.classList.remove('card-flash'), 1600);
  });
}

// Navigate to whatever a ref points at.
function goToRef(ref) {
  if (ref.type === 'scene') {
    const { chapter, scene } = findSceneAnywhere(ref.id);
    if (!scene) return;
    switchPage('writing');
    selectScene(chapter.id, scene.id);
  } else if (ref.type === 'char') {
    switchPage('characters');
    flashCard(`.char-card[data-id="${ref.id}"]`);
  } else if (ref.type === 'world') {
    const entry = worldbuilding.entries.find(e => e.id === ref.id);
    if (!entry) return;
    // Reset any category filter that would hide the target card.
    if (wbFilter !== 'Alle' && wbFilter !== entry.category) wbFilter = 'Alle';
    switchPage('worldbuilding'); // re-renders the page via renderPageHooks
    flashCard(`.wb-card[data-id="${ref.id}"]`);
  }
}

function beatSceneTitle(beat) {
  if (beat.structBeat && selectedStructure)
    return ts(selectedStructure, 'beat.' + beat.structBeat + '.name', beat.structBeat);
  const txt = (beat.text || '').trim().replace(/\s+/g, ' ');
  if (!txt) return t('writing.untitled.scene');
  return txt.length <= 40 ? txt : txt.slice(0, 40).replace(/\s+\S*$/, '') + '…';
}

function beatWriteScene(beat) {
  let ch = writing.chapters[writing.chapters.length - 1];
  if (!ch) {
    ch = { id: Date.now(), title: t('beats.write.newchapter'), collapsed: false, scenes: [] };
    writing.chapters.push(ch);
  }
  ch.scenes = ch.scenes || [];
  const scene = { id: Date.now(), title: beatSceneTitle(beat), content: '', status: 'draft', summary: (beat.text || '').trim() };
  ch.scenes.push(scene);
  ch.collapsed = false;
  beat.sceneId = scene.id;
  saveProject();
  switchPage('writing');
  renderChapterTree();
  selectScene(ch.id, scene.id);
}

function createBeatCard(beat, i) {
  const card = document.createElement('div');
  card.className = 'beat-card';
  card.dataset.index = i;

  let linked = beat.sceneId != null ? findSceneAnywhere(beat.sceneId) : {};
  if (beat.sceneId != null && !linked.scene) { beat.sceneId = undefined; linked = {}; } // scene was deleted

  card.innerHTML = `
    <div class="beat-handle" title="${t('beat.drag.title')}">&#8942;&#8942;</div>
    <div class="beat-content">
      <textarea class="beat-text" rows="1" placeholder="${t('beats.placeholder')}">${ideaEsc(beat.text)}</textarea>
      <textarea class="beat-theme" rows="1" placeholder="${t('beats.theme.placeholder')}">${ideaEsc(beat.theme)}</textarea>
      <div class="beat-scene-row">${linked.scene
        ? `<button class="beat-drafted-chip" title="${t('beats.drafted.jump')}">&#10003; ${t('beats.drafted').replace('{n}', countWords(linked.scene.content || ''))}</button>
           <button class="beat-unlink" title="${t('beats.unlink')}">&times;</button>`
        : `<button class="btn-mini beat-write-btn">&#9998; ${t('beats.write.scene')}</button>
           <button class="btn-mini beat-link-btn" title="${t('picker.scene.title')}">&#128279; ${t('beats.link.scene')}</button>`}</div>
    </div>
    <button class="beat-delete" title="${t('beat.delete.title')}">&times;</button>
  `;

  const writeBtn = card.querySelector('.beat-write-btn');
  if (writeBtn) writeBtn.addEventListener('click', () => beatWriteScene(beat));
  const linkBtn = card.querySelector('.beat-link-btn');
  if (linkBtn) linkBtn.addEventListener('click', () => openScenePicker(scId => {
    beat.sceneId = scId;
    saveProject();
    renderBeats();
  }));
  const unlinkBtn = card.querySelector('.beat-unlink');
  if (unlinkBtn) unlinkBtn.addEventListener('click', () => {
    beat.sceneId = undefined;
    saveProject();
    renderBeats();
  });
  const draftedChip = card.querySelector('.beat-drafted-chip');
  if (draftedChip) draftedChip.addEventListener('click', () => {
    switchPage('writing');
    selectScene(linked.chapter.id, linked.scene.id);
  });

  card.querySelector('.beat-delete').addEventListener('click', () => {
    beats.splice(i, 1);
    saveProject();
    renderBeats();
  });

  const handle = card.querySelector('.beat-handle');
  handle.addEventListener('mousedown', () => { card.draggable = true; });
  handle.addEventListener('mouseup', () => { card.draggable = false; });

  card.addEventListener('dragstart', e => {
    if (!card.draggable) { e.preventDefault(); return; }
    card.classList.add('dragging');
    e.dataTransfer.effectAllowed = 'move';
    e.dataTransfer.setData('text/plain', i.toString());
  });
  card.addEventListener('dragend', () => card.classList.remove('dragging'));
  card.addEventListener('dragover', e => { e.preventDefault(); e.stopPropagation(); card.classList.add('drag-over'); });
  card.addEventListener('dragleave', () => card.classList.remove('drag-over'));
  card.addEventListener('drop', e => {
    e.preventDefault();
    e.stopPropagation();
    card.classList.remove('drag-over');
    const from = parseInt(e.dataTransfer.getData('text/plain'));
    if (from === i) return;
    const [moved] = beats.splice(from, 1);
    const targetIdx = from < i ? i - 1 : i;
    if (selectedStructure && beats[targetIdx]) {
      moved.structBeat = beats[targetIdx].structBeat;
      moved.phase = beats[targetIdx].phase;
    }
    beats.splice(targetIdx, 0, moved);
    saveProject();
    renderBeats();
  });

  const textarea = card.querySelector('.beat-text');
  requestAnimationFrame(() => autoResize(textarea));
  textarea.addEventListener('input', () => {
    beats[i].text = textarea.value;
    saveProjectDebounced();
    autoResize(textarea);
  });

  const themeArea = card.querySelector('.beat-theme');
  requestAnimationFrame(() => autoResize(themeArea));
  themeArea.addEventListener('input', () => {
    beats[i].theme = themeArea.value;
    saveProjectDebounced();
    autoResize(themeArea);
  });

  return card;
}

function syncBeatsToStructure(structKey) {
  const struct = STRUCTURES[structKey];
  const validPhaseIds = new Set(struct.phases.map(p => p.id));
  // Migrate old-format beats (name field = structured slot) to new format (structBeat field)
  beats = beats
    .map(b => {
      if (b.structBeat) return b;
      if (b.name) return { id: b.id, text: b.text || '', structBeat: b.name, phase: b.phase };
      return b;
    })
    .filter(b => !b.phase || validPhaseIds.has(b.phase));
}

function renderBeats() {
  beatsList.innerHTML = '';
  const struct = selectedStructure ? STRUCTURES[selectedStructure] : null;
  const addBeatBtn = document.getElementById('add-beat');

  // Coverage counter: how much of the outline has a drafted scene behind it.
  const cov = document.getElementById('beats-coverage');
  if (cov) {
    const drafted = beats.filter(b => b.sceneId != null && findSceneAnywhere(b.sceneId).scene).length;
    cov.textContent = (selectedStructure && beats.length)
      ? t('beats.coverage').replace('{n}', drafted).replace('{m}', beats.length) : '';
  }

  if (!struct) {
    if (addBeatBtn) addBeatBtn.style.display = '';
    if (beats.length === 0) {
      beatsList.innerHTML = `<div class="empty-state">${t('beats.empty').replace('\n', '<br>')}</div>`;
      return;
    }
    beats.forEach((beat, i) => beatsList.appendChild(createBeatCard(beat, i)));
    return;
  }

  if (addBeatBtn) addBeatBtn.style.display = 'none';

  struct.phases.forEach((phase, phaseIdx) => {
    const phaseColor = BS2_COLORS[phaseIdx % BS2_COLORS.length].main;
    const phaseStructBeats = struct.beats.filter(b => b.phase === phase.id);
    const directMode = phaseStructBeats.length === 0;

    // Act header — in directMode, include beat count + add button right on the header
    const actHeader = document.createElement('div');
    actHeader.className = 'phase-header';
    actHeader.style.setProperty('--phase-color', phaseColor);
    if (directMode) {
      const directBeats = beats.filter(b => b.phase === phase.id);
      actHeader.innerHTML = `
        <div class="phase-header-top">
          <div class="phase-header-left">
            <div class="phase-label">${ts(selectedStructure, 'phase.' + phase.id + '.label', phase.label)}</div>
            <span class="phase-count">${directBeats.length} Beat${directBeats.length !== 1 ? 's' : ''}</span>
          </div>
          <button class="phase-add-btn">${t('beats.add.slot')}</button>
        </div>
        <div class="phase-desc">${ts(selectedStructure, 'phase.' + phase.id + '.desc', phase.desc)}</div>
      `;
      actHeader.querySelector('.phase-add-btn').addEventListener('click', () => {
        beats.push({ id: Date.now() + Math.random(), text: '', phase: phase.id });
        saveProject();
        renderBeats();
        requestAnimationFrame(() => {
          const sec = beatsList.querySelector(`.beat-section[data-phase="${phase.id}"]`);
          const cards = sec?.querySelectorAll('.beat-card');
          if (cards?.length) cards[cards.length - 1].querySelector('.beat-text').focus();
        });
      });
    } else {
      actHeader.innerHTML = `
        <div class="phase-label">${ts(selectedStructure, 'phase.' + phase.id + '.label', phase.label)}</div>
        <div class="phase-desc">${ts(selectedStructure, 'phase.' + phase.id + '.desc', phase.desc)}</div>
      `;
    }
    beatsList.appendChild(actHeader);

    if (directMode) {
      // Phase beats go directly here, no sub-headers
      const directBeats = beats.filter(b => b.phase === phase.id);
      const section = document.createElement('div');
      section.className = 'beat-section';
      section.dataset.phase = phase.id;

      if (directBeats.length === 0) {
        const empty = document.createElement('div');
        empty.className = 'phase-empty';
        empty.textContent = t('beats.slot.empty');
        section.appendChild(empty);
      } else {
        directBeats.forEach(beat => section.appendChild(createBeatCard(beat, beats.indexOf(beat))));
      }

      section.addEventListener('dragover', e => { e.preventDefault(); section.classList.add('drag-over-phase'); });
      section.addEventListener('dragleave', e => { if (!section.contains(e.relatedTarget)) section.classList.remove('drag-over-phase'); });
      section.addEventListener('drop', e => {
        e.preventDefault();
        section.classList.remove('drag-over-phase');
        const from = parseInt(e.dataTransfer.getData('text/plain'));
        if (isNaN(from) || from < 0 || from >= beats.length) return;
        beats[from].structBeat = undefined;
        beats[from].phase = phase.id;
        saveProject();
        renderBeats();
      });

      beatsList.appendChild(section);
    } else {
      // Key story point sub-headers + user beats beneath each
      phaseStructBeats.forEach(structBeat => {
        const userBeats = beats.filter(b => b.structBeat === structBeat.name && b.phase === phase.id);

        const subHeader = document.createElement('div');
        subHeader.className = 'beat-header';
        subHeader.style.setProperty('--phase-color', phaseColor);
        subHeader.innerHTML = `
          <div class="beat-header-top">
            <div class="beat-header-left">
              <span class="beat-header-name">${ts(selectedStructure, 'beat.' + structBeat.name + '.name', structBeat.name)}</span>
              <span class="beat-header-count">${userBeats.length} Beat${userBeats.length !== 1 ? 's' : ''}</span>
            </div>
            <button class="phase-add-btn">${t('beats.add.slot')}</button>
          </div>
          <div class="beat-header-desc">${ts(selectedStructure, 'beat.' + structBeat.name + '.desc', structBeat.desc)}</div>
        `;
        subHeader.querySelector('.phase-add-btn').addEventListener('click', () => {
          beats.push({ id: Date.now() + Math.random(), text: '', structBeat: structBeat.name, phase: phase.id });
          saveProject();
          renderBeats();
          requestAnimationFrame(() => {
            const sec = beatsList.querySelector(`.beat-section[data-struct-beat="${structBeat.name}"]`);
            const last = sec?.querySelectorAll('.beat-card');
            if (last?.length) last[last.length - 1].querySelector('.beat-text').focus();
          });
        });
        beatsList.appendChild(subHeader);

        const section = document.createElement('div');
        section.className = 'beat-section';
        section.dataset.structBeat = structBeat.name;
        section.dataset.phase = phase.id;

        if (userBeats.length === 0) {
          const empty = document.createElement('div');
          empty.className = 'phase-empty';
          empty.textContent = t('beats.slot.empty');
          section.appendChild(empty);
        } else {
          userBeats.forEach(beat => section.appendChild(createBeatCard(beat, beats.indexOf(beat))));
        }

        section.addEventListener('dragover', e => { e.preventDefault(); section.classList.add('drag-over-phase'); });
        section.addEventListener('dragleave', e => { if (!section.contains(e.relatedTarget)) section.classList.remove('drag-over-phase'); });
        section.addEventListener('drop', e => {
          e.preventDefault();
          section.classList.remove('drag-over-phase');
          const from = parseInt(e.dataTransfer.getData('text/plain'));
          if (isNaN(from) || from < 0 || from >= beats.length) return;
          beats[from].structBeat = structBeat.name;
          beats[from].phase = phase.id;
          saveProject();
          renderBeats();
        });

        beatsList.appendChild(section);
      });
    }
  });
}

function autoResize(textarea) {
  textarea.style.height = 'auto';
  textarea.style.height = textarea.scrollHeight + 'px';
}

// Ensure a card object carries a `sections` array. Migrates the legacy single
// string field (`description` on characters, `text` on worldbuilding entries)
// into one text section the first time it is seen.
function normalizeCharSections(char, legacyField = 'description') {
  if (!Array.isArray(char.sections)) {
    char.sections = [];
    if (char[legacyField] && char[legacyField].trim()) {
      char.sections.push({ id: Date.now() + Math.random(), type: 'text', title: '', content: char[legacyField] });
    }
    delete char[legacyField];
  }
  char.sections.forEach(s => {
    if (s.id == null) s.id = Date.now() + Math.random();
    if (typeof s.title !== 'string') s.title = '';
    if (s.type === 'list') {
      if (!Array.isArray(s.items)) s.items = (typeof s.content === 'string' && s.content) ? [s.content] : [''];
      if (s.items.length === 0) s.items = [''];
    } else if (s.type === 'links') {
      if (!Array.isArray(s.items)) s.items = [];
      s.items = s.items.filter(it => it && typeof it === 'object');
    } else if (s.type === 'chart') {
      if (!Array.isArray(s.items)) s.items = [];
      s.items = s.items.filter(it => it && typeof it === 'object');
      s.items.forEach(it => {
        if (typeof it.label !== 'string') it.label = '';
        it.value = clamp(Number(it.value) || 0, 0, 10);
      });
    } else {
      s.type = 'text';
      if (typeof s.content !== 'string') s.content = '';
    }
    // Optional: which template question the section came from (see CHAR_PROMPT_GROUPS).
    if (s.prompt !== undefined && !CHAR_PROMPT_KEYS.includes(s.prompt)) delete s.prompt;
  });
}

// Guiding-question templates for character cards. Each group adds one or more
// sections; `prompt` stays on the section so its placeholder and tooltip keep
// showing the question in the current UI language.
const CHAR_PROMPT_GROUPS = [
  { key: 'flaws',   sections: [{ prompt: 'flaw', type: 'list' }, { prompt: 'limit', type: 'list' }] },
  { key: 'arc',     sections: [{ prompt: 'want', type: 'text' }, { prompt: 'need', type: 'text' }, { prompt: 'arc', type: 'text' }] },
  { key: 'secrets', sections: [{ prompt: 'secret', type: 'list' }] },
  { key: 'mantra',  sections: [{ prompt: 'mantra', type: 'list' }] },
];
const CHAR_PROMPT_KEYS = CHAR_PROMPT_GROUPS.flatMap(g => g.sections.map(s => s.prompt));

function charPromptHint(section) {
  return section && section.prompt ? t('char.prompt.' + section.prompt + '.hint') : '';
}

// Tooltip for a chart trait whose name is one of the default traits (in any UI
// language), so "Kompetenz" explains itself even after switching to English.
function charTraitHint(label) {
  const l = (label || '').trim().toLowerCase();
  if (!l) return '';
  for (const lang of Object.keys(TR)) {
    const defaults = TR[lang]['char.chart.defaults'];
    const idx = Array.isArray(defaults) ? defaults.findIndex(d => d.toLowerCase() === l) : -1;
    if (idx >= 0) {
      const hints = t('char.chart.defaults.hints');
      return Array.isArray(hints) ? hints[idx] || '' : '';
    }
  }
  return '';
}

// Small dropdown menu anchored under a button. items: [{ label, hint, disabled, onPick }].
function openMiniMenu(anchor, items) {
  closeMiniMenu();
  const menu = document.createElement('div');
  menu.className = 'mini-menu';
  menu.setAttribute('role', 'menu');
  items.forEach(it => {
    const b = document.createElement('button');
    b.className = 'mini-menu-item';
    b.setAttribute('role', 'menuitem');
    b.disabled = !!it.disabled;
    b.innerHTML = `<span class="mini-menu-label">${ideaEsc(it.label)}</span>${it.hint ? `<span class="mini-menu-hint">${ideaEsc(it.hint)}</span>` : ''}`;
    b.addEventListener('click', () => { closeMiniMenu(); it.onPick(); });
    menu.appendChild(b);
  });
  document.body.appendChild(menu);
  const r = anchor.getBoundingClientRect();
  const w = menu.offsetWidth, h = menu.offsetHeight;
  let top = r.bottom + 6;
  if (top + h > window.innerHeight - 8) top = Math.max(8, r.top - h - 6);
  menu.style.top = top + 'px';
  menu.style.left = Math.max(8, Math.min(r.left, window.innerWidth - w - 8)) + 'px';
  setTimeout(() => document.addEventListener('mousedown', miniMenuOutside), 0);
  document.addEventListener('keydown', miniMenuKey);
  const first = menu.querySelector('.mini-menu-item:not(:disabled)');
  if (first) first.focus();
}
function closeMiniMenu() {
  document.querySelectorAll('.mini-menu').forEach(m => m.remove());
  document.removeEventListener('mousedown', miniMenuOutside);
  document.removeEventListener('keydown', miniMenuKey);
}
function miniMenuOutside(e) { if (!e.target.closest('.mini-menu')) closeMiniMenu(); }
function miniMenuKey(e) { if (e.key === 'Escape') closeMiniMenu(); }

// Link rows currently in edit mode (label/url inputs open). Lives outside the
// render function so the state survives re-renders; keyed on the item object,
// so nothing edit-related ever leaks into the saved project JSON.
const charLinkEditing = new WeakSet();

// Radar ("spider") chart of a card's traits. Needs at least three named
// traits — a radar with fewer has no polygon to show, so a hint renders instead.
function charTraitChartSvg(items) {
  const traits = items.filter(it => (it.label || '').trim());
  if (traits.length < 3) return `<div class="char-chart-hint">${t('char.chart.hint')}</div>`;
  const cx = 130, cy = 103, R = 66, n = traits.length;
  const pt = (i, r) => {
    const a = (Math.PI * 2 * i) / n - Math.PI / 2; // first axis points straight up
    return [cx + Math.cos(a) * r, cy + Math.sin(a) * r];
  };
  const poly = f => traits.map((_, i) => pt(i, R * f).map(v => v.toFixed(1)).join(',')).join(' ');
  const value = traits.map((tr, i) => pt(i, R * clamp(tr.value, 0, 10) / 10).map(v => v.toFixed(1)).join(',')).join(' ');
  const spokes = traits.map((_, i) => {
    const [x, y] = pt(i, R);
    return `<line x1="${cx}" y1="${cy}" x2="${x.toFixed(1)}" y2="${y.toFixed(1)}"/>`;
  }).join('');
  const dots = traits.map((tr, i) => {
    const [x, y] = pt(i, R * clamp(tr.value, 0, 10) / 10);
    return `<circle cx="${x.toFixed(1)}" cy="${y.toFixed(1)}" r="2.5"/>`;
  }).join('');
  const labels = traits.map((tr, i) => {
    const [x, y] = pt(i, R + 12);
    const anchor = Math.abs(x - cx) < 6 ? 'middle' : (x > cx ? 'start' : 'end');
    const hint = charTraitHint(tr.label);
    return `<text x="${x.toFixed(1)}" y="${(y + 3).toFixed(1)}" text-anchor="${anchor}">${hint ? `<title>${ideaEsc(hint)}</title>` : ''}${ideaEsc(tr.label.trim())}</text>`;
  }).join('');
  return `<svg viewBox="0 0 260 206" class="char-chart-radar" aria-hidden="true">
    <g class="chart-grid">${[0.25, 0.5, 0.75, 1].map(f => `<polygon points="${poly(f)}"/>`).join('')}${spokes}</g>
    <polygon class="chart-value" points="${value}"/>
    <g class="chart-dots">${dots}</g>
    <g class="chart-labels">${labels}</g>
  </svg>`;
}

// Render the editable heading/text/bullet-list sections of one character into
// `container`. Optional `focus` = { si, ii } places the caret in a list item
// after a re-render (e.g. after Enter/Backspace/adding a point).
function renderCharSections(char, container, focus) {
  container.innerHTML = '';
  let secDragFrom = null;

  char.sections.forEach((section, si) => {
    const secEl = document.createElement('div');
    secEl.className = 'char-section';
    secEl.dataset.si = si;
    // Draggable only while its handle is grabbed, so text fields stay clickable.
    secEl.draggable = false;

    const head = document.createElement('div');
    head.className = 'char-section-head';

    const secHandle = document.createElement('span');
    secHandle.className = 'char-section-drag';
    secHandle.innerHTML = '&#8942;&#8942;';
    secHandle.title = t('char.section.reorder');
    secHandle.addEventListener('mousedown', () => { secEl.draggable = true; });
    secHandle.addEventListener('mouseup', () => { secEl.draggable = false; });
    head.appendChild(secHandle);

    const titleInput = document.createElement('input');
    titleInput.className = 'char-section-title';
    titleInput.type = 'text';
    titleInput.placeholder = section.prompt ? t('char.prompt.' + section.prompt + '.title') : t('char.section.title.placeholder');
    titleInput.value = section.title;
    const promptHint = charPromptHint(section);
    if (promptHint) titleInput.title = promptHint;
    titleInput.addEventListener('input', () => { section.title = titleInput.value; saveProjectDebounced(); });
    head.appendChild(titleInput);

    const delBtn = document.createElement('button');
    delBtn.className = 'char-section-del';
    delBtn.title = t('char.section.delete');
    delBtn.innerHTML = '&times;';
    delBtn.addEventListener('click', () => {
      char.sections.splice(si, 1);
      saveProject();
      renderCharSections(char, container);
    });
    head.appendChild(delBtn);
    secEl.appendChild(head);

    if (section.type === 'list') {
      const ul = document.createElement('ul');
      ul.className = 'char-list';

      section.items.forEach((item, ii) => {
        const li = document.createElement('li');
        li.className = 'char-list-item';

        const bullet = document.createElement('span');
        bullet.className = 'char-list-bullet';
        bullet.textContent = '•';
        li.appendChild(bullet);

        const input = document.createElement('textarea');
        input.className = 'char-list-input';
        input.rows = 1;
        input.dataset.ii = ii;
        input.placeholder = (ii === 0 && promptHint) || t('char.list.item.placeholder');
        input.value = item;
        input.addEventListener('input', () => { section.items[ii] = input.value; autoResize(input); saveProjectDebounced(); });
        input.addEventListener('keydown', e => {
          if (e.key === 'Enter') {
            e.preventDefault();
            section.items.splice(ii + 1, 0, '');
            saveProject();
            renderCharSections(char, container, { si, ii: ii + 1 });
          } else if (e.key === 'Backspace' && input.value === '' && section.items.length > 1) {
            e.preventDefault();
            section.items.splice(ii, 1);
            saveProject();
            renderCharSections(char, container, { si, ii: Math.max(0, ii - 1) });
          }
        });
        li.appendChild(input);
        ul.appendChild(li);
      });
      secEl.appendChild(ul);

      const addItem = document.createElement('button');
      addItem.className = 'char-list-add';
      addItem.textContent = t('char.list.add.item');
      addItem.addEventListener('click', () => {
        section.items.push('');
        saveProject();
        renderCharSections(char, container, { si, ii: section.items.length - 1 });
      });
      secEl.appendChild(addItem);
    } else if (section.type === 'links') {
      const list = document.createElement('div');
      list.className = 'char-links';

      section.items.forEach(lk => {
        const row = document.createElement('div');
        row.className = 'char-link';
        if (charLinkEditing.has(lk)) {
          const label = document.createElement('input');
          label.type = 'text';
          label.className = 'char-link-input';
          label.placeholder = t('notes.hyperlink.label');
          label.value = lk.label || '';
          const url = document.createElement('input');
          url.type = 'url';
          url.className = 'char-link-input';
          url.placeholder = t('notes.hyperlink.url');
          url.value = lk.url || '';
          const done = document.createElement('button');
          done.className = 'char-link-btn';
          done.textContent = '✓';
          done.title = t('notes.hyperlink.done');
          const commit = () => {
            lk.url = normalizeUrl(url.value.trim());
            lk.label = label.value.trim();
            if (!lk.url) section.items = section.items.filter(x => x !== lk);
            charLinkEditing.delete(lk);
            saveProject();
            renderCharSections(char, container);
          };
          const cancel = () => {
            if (!lk.url) section.items = section.items.filter(x => x !== lk);
            charLinkEditing.delete(lk);
            renderCharSections(char, container);
          };
          [label, url].forEach(inp => inp.addEventListener('keydown', e => {
            if (e.key === 'Enter') { e.preventDefault(); commit(); }
            else if (e.key === 'Escape') { e.preventDefault(); cancel(); }
          }));
          done.addEventListener('click', commit);
          row.appendChild(label);
          row.appendChild(url);
          row.appendChild(done);
        } else {
          const a = document.createElement('a');
          a.className = 'char-link-a';
          a.href = lk.url;
          a.target = '_blank';
          a.rel = 'noopener noreferrer';
          a.textContent = lk.label || lk.url;
          a.title = lk.url;
          const edit = document.createElement('button');
          edit.className = 'char-link-btn';
          edit.textContent = '✎';
          edit.title = t('notes.hyperlink.edit');
          edit.addEventListener('click', () => {
            charLinkEditing.add(lk);
            renderCharSections(char, container);
          });
          const rm = document.createElement('button');
          rm.className = 'char-link-btn rm';
          rm.textContent = '×';
          rm.title = t('notes.hyperlink.remove');
          rm.addEventListener('click', () => {
            section.items = section.items.filter(x => x !== lk);
            saveProject();
            renderCharSections(char, container);
          });
          row.appendChild(a);
          row.appendChild(edit);
          row.appendChild(rm);
        }
        list.appendChild(row);
      });
      secEl.appendChild(list);

      const addLk = document.createElement('button');
      addLk.className = 'char-list-add';
      addLk.textContent = t('char.links.add.item');
      addLk.addEventListener('click', () => {
        const lk = { label: '', url: '' };
        section.items.push(lk);
        charLinkEditing.add(lk);
        renderCharSections(char, container);
        const rows = container.querySelectorAll(`.char-section[data-si="${si}"] .char-link`);
        const input = rows.length && rows[rows.length - 1].querySelector('input');
        if (input) input.focus();
      });
      secEl.appendChild(addLk);
    } else if (section.type === 'chart') {
      const chartWrap = document.createElement('div');
      chartWrap.className = 'char-chart';
      const svgWrap = document.createElement('div');
      svgWrap.className = 'char-chart-svg';
      const updateSvg = () => { svgWrap.innerHTML = charTraitChartSvg(section.items); };
      updateSvg();
      chartWrap.appendChild(svgWrap);

      const rows = document.createElement('div');
      rows.className = 'char-traits';
      section.items.forEach((tr, ti) => {
        const row = document.createElement('div');
        row.className = 'char-trait-row';
        const setHint = () => {
          const hint = charTraitHint(tr.label);
          if (hint) row.title = hint; else row.removeAttribute('title');
        };
        setHint();
        const name = document.createElement('input');
        name.type = 'text';
        name.className = 'char-trait-name';
        name.placeholder = t('char.chart.trait.placeholder');
        name.value = tr.label;
        name.addEventListener('input', () => { tr.label = name.value; setHint(); updateSvg(); saveProjectDebounced(); });
        const range = document.createElement('input');
        range.type = 'range';
        range.min = '0';
        range.max = '10';
        range.step = '1';
        range.className = 'char-trait-range';
        range.value = tr.value;
        const val = document.createElement('span');
        val.className = 'char-trait-val';
        val.textContent = tr.value;
        range.addEventListener('input', () => {
          tr.value = Number(range.value);
          val.textContent = range.value;
          updateSvg();
          saveProjectDebounced();
        });
        const rm = document.createElement('button');
        rm.className = 'char-trait-del';
        rm.title = t('char.chart.remove.trait');
        rm.innerHTML = '&times;';
        rm.addEventListener('click', () => {
          section.items.splice(ti, 1);
          saveProject();
          renderCharSections(char, container);
        });
        row.appendChild(name);
        row.appendChild(range);
        row.appendChild(val);
        row.appendChild(rm);
        rows.appendChild(row);
      });
      chartWrap.appendChild(rows);

      const addTrait = document.createElement('button');
      addTrait.className = 'char-list-add';
      addTrait.textContent = t('char.chart.add.trait');
      addTrait.addEventListener('click', () => {
        section.items.push({ label: '', value: 5 });
        saveProject();
        renderCharSections(char, container);
        const names = container.querySelectorAll(`.char-section[data-si="${si}"] .char-trait-name`);
        if (names.length) names[names.length - 1].focus();
      });
      chartWrap.appendChild(addTrait);
      secEl.appendChild(chartWrap);
    } else {
      const ta = document.createElement('textarea');
      ta.className = 'char-section-text';
      ta.placeholder = promptHint || t('char.section.text.placeholder');
      ta.value = section.content;
      ta.addEventListener('input', () => { section.content = ta.value; autoResize(ta); saveProjectDebounced(); });
      secEl.appendChild(ta);
    }

    secEl.addEventListener('dragstart', e => {
      e.stopPropagation();
      secDragFrom = si;
      e.dataTransfer.effectAllowed = 'move';
      setTimeout(() => secEl.classList.add('dragging'), 0);
    });
    secEl.addEventListener('dragend', () => {
      secEl.draggable = false;
      secEl.classList.remove('dragging');
      container.querySelectorAll('.char-section').forEach(s => s.classList.remove('sec-drag-over'));
    });
    secEl.addEventListener('dragover', e => {
      if (secDragFrom === null) return;
      e.preventDefault();
      e.stopPropagation();
      if (secDragFrom !== si) secEl.classList.add('sec-drag-over');
    });
    secEl.addEventListener('dragleave', () => secEl.classList.remove('sec-drag-over'));
    secEl.addEventListener('drop', e => {
      e.preventDefault();
      e.stopPropagation();
      secEl.classList.remove('sec-drag-over');
      if (secDragFrom === null || secDragFrom === si) return;
      const [moved] = char.sections.splice(secDragFrom, 1);
      char.sections.splice(si, 0, moved);
      secDragFrom = null;
      saveProject();
      renderCharSections(char, container);
    });

    container.appendChild(secEl);
  });

  requestAnimationFrame(() => {
    container.querySelectorAll('textarea').forEach(autoResize);
    if (focus) {
      const target = container.querySelector(`.char-section[data-si="${focus.si}"] .char-list-input[data-ii="${focus.ii}"]`);
      if (target) {
        target.focus();
        const end = target.value.length;
        target.setSelectionRange(end, end);
      }
    }
  });
}

document.getElementById('add-beat').addEventListener('click', () => {
  beats.push({ id: Date.now(), text: '' });
  saveProject();
  renderBeats();
  const cards = beatsList.querySelectorAll('.beat-card');
  const last = cards[cards.length - 1];
  if (last) last.querySelector('.beat-text').focus();
});

const structureSelect = document.getElementById('structure-select');

structureSelect.addEventListener('change', () => {
  selectedStructure = structureSelect.value || null;
  if (selectedStructure) syncBeatsToStructure(selectedStructure);
  saveProject();
  renderBeats();
});

// ══════════════════════════════════
// ── CHARACTERS ──
// ══════════════════════════════════
const charsGrid = document.getElementById('characters-grid');

function renderCharacters() {
  charsGrid.innerHTML = '';
  if (characters.length === 0) {
    charsGrid.innerHTML = `<div class="empty-state">${t('characters.empty').replace('\n', '<br>')}</div>`;
    return;
  }
  let charDragFrom = null;

  characters.forEach((char, i) => {
    normalizeCharSections(char);
    if (char.id == null) char.id = Date.now() + i; // pre-id characters need one for internal links
    const povScenes = [];
    for (const ch of writing.chapters)
      for (const sc of (ch.scenes || [])) if (sc.pov === char.id) povScenes.push(sc.id);
    const card = document.createElement('div');
    card.className = 'char-card';
    card.dataset.id = char.id;
    // Kept false so clicks land in the card's text fields (a draggable ancestor
    // blocks cursor placement); the drag handle flips it on only while grabbed.
    card.draggable = false;

    const fileId = 'char-file-' + i;
    card.innerHTML = `
      <div class="char-drag-handle">&#8942;&#8942;&#8942;</div>
      <div class="char-image-wrap" data-index="${i}">
        ${char.image
          ? `<img src="${char.image}" alt="${ideaEsc(char.name || t('char.name.placeholder'))}" draggable="false" style="object-position:${char.imagePosition ? char.imagePosition.x + '% ' + char.imagePosition.y + '%' : '50% 50%'}">
             <div class="char-img-hint">${t('char.img.drag')}</div>`
          : `<div class="char-image-placeholder"><span>&#128247;</span>${t('char.add.image')}</div>`
        }
      </div>
      <input type="file" accept="image/*" class="hidden-input" id="${fileId}">
      <div class="char-body">
        <input class="char-name" type="text" placeholder="${t('char.name.placeholder')}" value="${ideaEsc(char.name)}">
        <div class="char-quote">
          <span class="char-quote-mark">&#8220;</span>
          <textarea class="char-quote-text" rows="1" placeholder="${t('char.quote.placeholder')}">${ideaEsc(char.quote || '')}</textarea>
        </div>
        ${povScenes.length ? `<button class="char-pov-line">${t('char.pov.count').replace('{n}', povScenes.length)}</button>` : ''}
        <div class="char-sections"></div>
        <div class="char-section-add">
          <button class="char-add-section">${t('char.add.section')}</button>
          <button class="char-add-list">${t('char.add.list')}</button>
          <button class="char-add-links">${t('char.add.links')}</button>
          <button class="char-add-chart">${t('char.add.chart')}</button>
          <button class="char-add-prompt" title="${t('char.add.prompt.title')}">${t('char.add.prompt')} &#9662;</button>
        </div>
        <button class="char-delete">${t('char.delete')}</button>
      </div>
    `;

    const povLine = card.querySelector('.char-pov-line');
    if (povLine) povLine.addEventListener('click', () => goToRef({ type: 'scene', id: povScenes[0] }));

    const cardHandle = card.querySelector('.char-drag-handle');
    cardHandle.addEventListener('mousedown', () => { card.draggable = true; });
    cardHandle.addEventListener('mouseup', () => { card.draggable = false; });

    card.addEventListener('dragstart', e => {
      charDragFrom = i;
      e.dataTransfer.effectAllowed = 'move';
      setTimeout(() => card.classList.add('dragging'), 0);
    });
    card.addEventListener('dragend', () => {
      card.draggable = false;
      card.classList.remove('dragging');
      charsGrid.querySelectorAll('.char-card').forEach(c => c.classList.remove('drag-over'));
    });
    card.addEventListener('dragover', e => { e.preventDefault(); card.classList.add('drag-over'); });
    card.addEventListener('dragleave', () => card.classList.remove('drag-over'));
    card.addEventListener('drop', e => {
      e.preventDefault();
      card.classList.remove('drag-over');
      if (charDragFrom === null || charDragFrom === i) return;
      const [moved] = characters.splice(charDragFrom, 1);
      characters.splice(i, 0, moved);
      charDragFrom = null;
      saveProject();
      renderCharacters();
    });

    const fileInput = card.querySelector(`#${fileId}`);
    const imgWrap = card.querySelector('.char-image-wrap');
    const img = imgWrap.querySelector('img');

    if (img) {
      let dragActive = false;
      let startX, startY, startPosX, startPosY;

      img.addEventListener('mousedown', e => {
        e.preventDefault();
        dragActive = false;
        startX = e.clientX;
        startY = e.clientY;
        const pos = characters[i].imagePosition || { x: 50, y: 50 };
        startPosX = pos.x;
        startPosY = pos.y;
        img.classList.add('dragging');

        function onMove(e) {
          const dx = e.clientX - startX;
          const dy = e.clientY - startY;
          if (Math.abs(dx) > 3 || Math.abs(dy) > 3) dragActive = true;
          if (!dragActive) return;
          // 1px mouse movement ≈ 0.1% position shift (tuned for 200px tall frame)
          const x = Math.max(0, Math.min(100, startPosX - dx * 0.1));
          const y = Math.max(0, Math.min(100, startPosY - dy * 0.1));
          img.style.objectPosition = `${x}% ${y}%`;
          characters[i].imagePosition = { x, y };
        }

        function onUp() {
          img.classList.remove('dragging');
          document.removeEventListener('mousemove', onMove);
          document.removeEventListener('mouseup', onUp);
          if (dragActive) saveProject();
        }

        document.addEventListener('mousemove', onMove);
        document.addEventListener('mouseup', onUp);
      });

      imgWrap.addEventListener('click', e => {
        if (dragActive) { dragActive = false; return; }
        fileInput.click();
      });
    } else {
      imgWrap.addEventListener('click', () => fileInput.click());
    }

    fileInput.addEventListener('change', async e => {
      const file = e.target.files[0];
      if (!file) return;
      const result = await uploadImage(file);
      if (characters[i].image) {
        const oldFile = characters[i].image.split('/').pop();
        deleteImage(oldFile);
      }
      characters[i].image = result.path;
      await saveProject();
      renderCharacters();
    });

    card.querySelector('.char-name').addEventListener('input', e => {
      characters[i].name = e.target.value;
      saveProject();
    });

    const quoteTa = card.querySelector('.char-quote-text');
    requestAnimationFrame(() => autoResize(quoteTa));
    quoteTa.addEventListener('input', () => {
      char.quote = quoteTa.value;
      autoResize(quoteTa);
      saveProjectDebounced();
    });

    const sectionsEl = card.querySelector('.char-sections');
    renderCharSections(char, sectionsEl);

    card.querySelector('.char-add-section').addEventListener('click', () => {
      char.sections.push({ id: Date.now() + Math.random(), type: 'text', title: '', content: '' });
      saveProject();
      renderCharSections(char, sectionsEl);
      const titles = sectionsEl.querySelectorAll('.char-section-title');
      const last = titles[titles.length - 1];
      if (last) last.focus();
    });

    card.querySelector('.char-add-list').addEventListener('click', () => {
      char.sections.push({ id: Date.now() + Math.random(), type: 'list', title: '', items: [''] });
      saveProject();
      renderCharSections(char, sectionsEl);
      const titles = sectionsEl.querySelectorAll('.char-section-title');
      const last = titles[titles.length - 1];
      if (last) last.focus();
    });

    card.querySelector('.char-add-links').addEventListener('click', () => {
      const lk = { label: '', url: '' };
      char.sections.push({ id: Date.now() + Math.random(), type: 'links', title: '', items: [lk] });
      charLinkEditing.add(lk);
      saveProject();
      renderCharSections(char, sectionsEl);
      const rows = sectionsEl.querySelectorAll('.char-link');
      const input = rows.length && rows[rows.length - 1].querySelector('input');
      if (input) input.focus();
    });

    card.querySelector('.char-add-chart').addEventListener('click', () => {
      const defaults = t('char.chart.defaults');
      const items = (Array.isArray(defaults) ? defaults : []).map(l => ({ label: l, value: 5 }));
      char.sections.push({ id: Date.now() + Math.random(), type: 'chart', title: '', items });
      saveProject();
      renderCharSections(char, sectionsEl);
    });

    card.querySelector('.char-add-prompt').addEventListener('click', e => {
      const has = new Set(char.sections.map(s => s.prompt).filter(Boolean));
      openMiniMenu(e.currentTarget, CHAR_PROMPT_GROUPS.map(g => {
        const added = g.sections.every(s => has.has(s.prompt));
        return {
          label: t('char.prompt.group.' + g.key) + (added ? ' ✓' : ''),
          hint: added ? t('char.prompt.added') : t('char.prompt.group.' + g.key + '.hint'),
          disabled: added,
          onPick: () => {
            const firstNew = char.sections.length;
            g.sections.filter(s => !has.has(s.prompt)).forEach(s => {
              const sec = { id: Date.now() + Math.random(), type: s.type, title: t('char.prompt.' + s.prompt + '.title'), prompt: s.prompt };
              if (s.type === 'list') sec.items = ['']; else sec.content = '';
              char.sections.push(sec);
            });
            saveProject();
            renderCharSections(char, sectionsEl);
            const target = sectionsEl.querySelector(`.char-section[data-si="${firstNew}"] .char-section-text, .char-section[data-si="${firstNew}"] .char-list-input`);
            if (target) target.focus();
          },
        };
      }));
    });

    card.querySelector('.char-delete').addEventListener('click', async () => {
      if (characters[i].image) {
        const oldFile = characters[i].image.split('/').pop();
        await deleteImage(oldFile);
      }
      characters.splice(i, 1);
      await saveProject();
      renderCharacters();
    });

    charsGrid.appendChild(card);
  });
}

document.getElementById('add-character').addEventListener('click', () => {
  characters.push({ id: Date.now(), name: '', description: '', image: null });
  saveProject();
  renderCharacters();
  const cards = charsGrid.querySelectorAll('.char-card');
  const last = cards[cards.length - 1];
  if (last) last.querySelector('.char-name').focus();
});

// ══════════════════════════════════
// ── MOODBOARD ──
// ══════════════════════════════════
const moodGrid = document.getElementById('moodboard-grid');
const moodFileInput = document.createElement('input');
moodFileInput.type = 'file';
moodFileInput.accept = 'image/*';
moodFileInput.multiple = true;
moodFileInput.className = 'hidden-input';
document.body.appendChild(moodFileInput);

function renderMoodboard() {
  moodGrid.innerHTML = '';
  if (moodImages.length === 0) {
    moodGrid.innerHTML = `<div class="empty-state">${t('moodboard.empty').replace('\n', '<br>')}</div>`;
    return;
  }

  let moodDragFrom = null;

  moodImages.forEach((img, i) => {
    const card = document.createElement('div');
    card.className = 'mood-card';
    card.draggable = true;
    card.innerHTML = `
      <img src="${img.src}" alt="Mood image" draggable="false">
      <div class="mood-body">
        <textarea class="mood-comment" placeholder="${t('mood.comment.placeholder')}" rows="1">${img.comment || ''}</textarea>
        <button class="mood-delete" title="${t('beat.delete.title')}">&times;</button>
      </div>
    `;

    card.addEventListener('dragstart', e => {
      moodDragFrom = i;
      e.dataTransfer.effectAllowed = 'move';
      setTimeout(() => card.classList.add('dragging'), 0);
    });
    card.addEventListener('dragend', () => {
      card.classList.remove('dragging');
      moodGrid.querySelectorAll('.mood-card').forEach(c => c.classList.remove('drag-over'));
    });
    card.addEventListener('dragover', e => { e.preventDefault(); card.classList.add('drag-over'); });
    card.addEventListener('dragleave', () => card.classList.remove('drag-over'));
    card.addEventListener('drop', e => {
      e.preventDefault();
      card.classList.remove('drag-over');
      if (moodDragFrom === null || moodDragFrom === i) return;
      const [moved] = moodImages.splice(moodDragFrom, 1);
      moodImages.splice(i, 0, moved);
      moodDragFrom = null;
      saveProject();
      renderMoodboard();
    });

    const commentEl = card.querySelector('.mood-comment');
    autoResize(commentEl);
    commentEl.addEventListener('input', () => {
      moodImages[i].comment = commentEl.value;
      saveProject();
      autoResize(commentEl);
    });

    card.querySelector('.mood-delete').addEventListener('click', async () => {
      const oldFile = moodImages[i].src.split('/').pop();
      await deleteImage(oldFile);
      moodImages.splice(i, 1);
      await saveProject();
      renderMoodboard();
    });

    moodGrid.appendChild(card);
  });
}

document.getElementById('add-mood-image').addEventListener('click', () => moodFileInput.click());

moodFileInput.addEventListener('change', async e => {
  const files = Array.from(e.target.files);
  for (const file of files) {
    const result = await uploadImage(file);
    moodImages.push({ id: Date.now(), src: result.path, comment: '' });
  }
  await saveProject();
  renderMoodboard();
  moodFileInput.value = '';
});

// ══════════════════════════════════
// ── WRITING (Chapters & Scenes) ──
// ══════════════════════════════════
const chapterTree = document.getElementById('chapter-tree');
const editorPane = document.getElementById('editor-pane');

function saveProjectDebounced() {
  isDirty = true;
  clearTimeout(saveTimer);
  saveTimer = setTimeout(saveProject, 350);
}

// Closing the tab mid-debounce would lose the last keystrokes, so flush the
// pending save first (localStorage is synchronous). The "unsaved changes"
// dialog only appears if that save actually failed.
function flushPendingSave() {
  if (saveTimer) { clearTimeout(saveTimer); saveTimer = null; }
  if (typeof flushEditor === 'function') flushEditor(); // pull live editor DOM into state
  if (isDirty) saveProject();
  // Desktop writes to disk asynchronously; block until everything is on disk
  // so closing the window can never lose the last keystrokes.
  if (IS_DESKTOP) window.inktinkDesktop.flushSync();
}
window.addEventListener('pagehide', flushPendingSave);
window.addEventListener('beforeunload', e => {
  flushPendingSave();
  // With encryption on, the flushed save is still being sealed (async, a few
  // ms). Hold the close until it is stored: the browser shows its "leave
  // page?" prompt; Electron silently cancels the close, and the window closes
  // itself once the data is on disk.
  const sealing = vaultBusy();
  if (isDirty || sealing) {
    e.preventDefault();
    e.returnValue = '';
  }
  if (sealing && IS_DESKTOP && !isDirty) {
    vaultIdle().then(() => { window.inktinkDesktop.flushSync(); window.close(); });
  }
});

function findScene(chId, scId) {
  const ch = writing.chapters.find(c => c.id === chId);
  if (!ch) return {};
  const sc = (ch.scenes || []).find(s => s.id === scId);
  return { chapter: ch, scene: sc };
}

// Locate a scene by id alone (beats store only the scene id, not the chapter).
function findSceneAnywhere(scId) {
  for (const ch of writing.chapters) {
    const sc = (ch.scenes || []).find(s => s.id === scId);
    if (sc) return { chapter: ch, scene: sc };
  }
  return {};
}

// ── Story languages (the same story in several language versions) ──
// writing.languages = [{ id, name }]; the FIRST entry is the original, whose
// text stays in the classic fields (chapter.title, scene.title/content) — so
// single-language projects and older exports are untouched. Every other
// language lives in obj.versions[langId] = { title, content }.
// writing.activeLang picks the version shown in the editor.
const MAIN_LANG_ID = 'main';
function storyLanguages() {
  return Array.isArray(writing.languages) && writing.languages.length
    ? writing.languages : [{ id: MAIN_LANG_ID, name: '' }];
}
function storyLangName(lang) {
  const l = storyLanguages().find(x => x.id === lang);
  return (l && l.name) || t('lang.original');
}
function activeStoryLang() {
  const langs = storyLanguages();
  return langs.some(l => l.id === writing.activeLang) ? writing.activeLang : langs[0].id;
}
function isMainLang(lang) { return lang === storyLanguages()[0].id; }

function textIn(obj, field, lang = activeStoryLang()) {
  if (isMainLang(lang)) return obj[field] || '';
  const v = obj.versions && obj.versions[lang];
  return (v && v[field]) || '';
}
function setTextIn(obj, field, value, lang = activeStoryLang()) {
  if (isMainLang(lang)) { obj[field] = value; return; }
  if (!obj.versions || typeof obj.versions !== 'object') obj.versions = {};
  if (!obj.versions[lang]) obj.versions[lang] = {};
  obj.versions[lang][field] = value;
}

// Copies of the chapters with one language's text in the classic fields, so
// the exporters (which only know title/content) can print any version.
// Untranslated titles fall back to the original's rather than "Untitled".
function chaptersInLang(chapters, lang) {
  if (isMainLang(lang)) return chapters;
  return chapters.map(ch => ({
    ...ch,
    title: textIn(ch, 'title', lang) || ch.title,
    scenes: (ch.scenes || []).map(sc => ({ ...sc, title: textIn(sc, 'title', lang) || sc.title, content: textIn(sc, 'content', lang) })),
  }));
}

function switchStoryLang(lang) {
  if (lang === activeStoryLang()) return;
  flushEditor();
  writing.activeLang = lang;
  saveProject();
  renderStoryLangBar();
  renderChapterTree();
  renderEditor();
}

// Language pills above the chapter tree; a single quiet "add" button while
// the story has only one language.
function renderStoryLangBar() {
  const bar = document.getElementById('story-lang-bar');
  if (!bar) return;
  const langs = storyLanguages();
  const active = activeStoryLang();
  if (langs.length < 2) {
    bar.className = 'story-lang-bar single';
    bar.innerHTML = `<button class="story-lang-add" id="story-lang-manage" title="${t('lang.add.title')}">&#127760; ${t('lang.add')}</button>`;
  } else {
    bar.className = 'story-lang-bar';
    bar.innerHTML = `<span class="story-lang-icon" aria-hidden="true">&#127760;</span>` +
      langs.map((l, i) => `<button class="story-lang-pill${l.id === active ? ' on' : ''}" data-lang="${ideaEsc(l.id)}" aria-pressed="${l.id === active}" title="${i === 0 ? t('lang.original.title') : t('lang.version.title')}">${ideaEsc(l.name || t('lang.original'))}</button>`).join('') +
      `<button class="story-lang-gear" id="story-lang-manage" title="${t('lang.manage')}" aria-label="${t('lang.manage')}">&#9881;</button>`;
    bar.querySelectorAll('.story-lang-pill').forEach(b => b.addEventListener('click', () => switchStoryLang(b.dataset.lang)));
  }
  bar.querySelector('#story-lang-manage').addEventListener('click', openStoryLangModal);
}

function openStoryLangModal() {
  flushEditor();
  // Work on a draft list; nothing changes until "Done".
  const draft = storyLanguages().map(l => ({ ...l }));
  const removed = [];
  let addedId = null;
  const c = document.createElement('div');

  function render() {
    c.innerHTML = `
      <div class="modal-title">${t('lang.modal.title')}</div>
      <div class="modal-empty" style="text-align:left;margin-bottom:14px">${t('lang.modal.intro')}</div>
      <div class="story-lang-list">
        ${draft.map((l, i) => `
          <div class="story-lang-row">
            <span class="story-lang-role">${i === 0 ? t('lang.original') : t('lang.version')}</span>
            <input class="story-lang-name" data-i="${i}" value="${ideaEsc(l.name)}" placeholder="${i === 0 ? t('lang.name.main.placeholder') : t('lang.name.placeholder')}">
            ${i === 0 ? '<span class="story-lang-del-spacer"></span>' : `<button class="tree-icon-btn del" data-del="${i}" title="${t('lang.remove')}" aria-label="${t('lang.remove')}">&times;</button>`}
          </div>`).join('')}
      </div>
      <div class="story-lang-row story-lang-new">
        <input class="story-lang-name" id="story-lang-new" placeholder="${t('lang.new.placeholder')}">
        <button class="btn-secondary" id="story-lang-addbtn">${t('lang.add.btn')}</button>
      </div>
      <div style="display:flex;justify-content:flex-end;margin-top:18px">
        <button class="btn-primary" id="story-lang-done">${t('popover.done')}</button>
      </div>`;

    c.querySelectorAll('.story-lang-name[data-i]').forEach(inp =>
      inp.addEventListener('input', () => { draft[Number(inp.dataset.i)].name = inp.value; }));
    c.querySelectorAll('[data-del]').forEach(btn => btn.addEventListener('click', () => {
      const l = draft[Number(btn.dataset.del)];
      if (!confirm(t('lang.remove.confirm').replace('{name}', l.name || t('lang.version')))) return;
      removed.push(l.id);
      draft.splice(Number(btn.dataset.del), 1);
      render();
    }));
    const newInput = c.querySelector('#story-lang-new');
    const add = () => {
      const name = newInput.value.trim();
      if (!name) { newInput.focus(); return; }
      addedId = 'l' + Date.now().toString(36);
      draft.push({ id: addedId, name });
      render();
      c.querySelector('#story-lang-new').focus();
    };
    c.querySelector('#story-lang-addbtn').addEventListener('click', add);
    newInput.addEventListener('keydown', e => { if (e.key === 'Enter') { e.preventDefault(); add(); } });
    c.querySelector('#story-lang-done').addEventListener('click', () => {
      // An unsubmitted name in the "new" field counts as added.
      if (newInput.value.trim()) {
        addedId = 'l' + Date.now().toString(36);
        draft.push({ id: addedId, name: newInput.value.trim() });
      }
      draft.forEach(l => { l.name = (l.name || '').trim(); });
      for (const id of removed) {
        for (const ch of writing.chapters) {
          if (ch.versions) delete ch.versions[id];
          for (const sc of (ch.scenes || [])) if (sc.versions) delete sc.versions[id];
        }
      }
      if (draft.length < 2 && !draft[0].name) { delete writing.languages; delete writing.activeLang; }
      else writing.languages = draft;
      if (!storyLanguages().some(l => l.id === writing.activeLang)) delete writing.activeLang;
      // A freshly added language is where the author wants to go next.
      if (addedId && draft.some(l => l.id === addedId)) writing.activeLang = addedId;
      closeModal();
      saveProject();
      renderStoryLangBar();
      renderChapterTree();
      renderEditor();
    });
  }
  render();
  openModal(c);
}

// Scene statuses are per project (see sceneStatuses() in SETTINGS); scenes
// without a known status count as the first one.

// Language version the open editor shows; flushes write back into it even if
// writing.activeLang has changed in the meantime.
let editorLang = null;

// Read the live editor DOM back into state (call before switching scenes)
function flushEditor() {
  const ms = document.getElementById('manuscript');
  if (ms && activeChapterId && activeSceneId) {
    const { scene } = findScene(activeChapterId, activeSceneId);
    if (scene) setTextIn(scene, 'content', ms.innerHTML, editorLang || activeStoryLang());
  }
}

let dragKind = null;

function renderChapterTree() {
  chapterTree.innerHTML = '';
  if (!writing.chapters.length) {
    chapterTree.innerHTML = `<div class="empty-state" style="padding:30px 12px;font-size:13px">${t('writing.empty.chapters').replace('\n', '<br>')}</div>`;
    return;
  }

  writing.chapters.forEach((ch, ci) => {
    const block = document.createElement('div');
    block.className = 'chapter-block';
    block.dataset.chapter = ch.id;

    const collapsed = !!ch.collapsed;
    block.innerHTML = `
      <div class="chapter-row">
        <span class="chapter-drag" draggable="true" aria-hidden="true" title="${t('writing.drag.chapter')}" style="cursor:grab;color:var(--text-muted);font-size:13px">&#8942;&#8942;</span>
        <button class="chapter-toggle" title="${t('writing.collapse')}" aria-expanded="${!collapsed}" aria-label="${t('writing.collapse')}">${collapsed ? '&#9656;' : '&#9662;'}</button>
        <button class="chapter-color${ch.color ? ' set' : ''}" style="${ch.color ? 'background:' + paletteColor(ch.color) : ''}" title="${t('color.chapter')}" aria-label="${t('color.chapter')}"></button>
        <input class="chapter-title" value="${ideaEsc(textIn(ch, 'title'))}" placeholder="${isMainLang(activeStoryLang()) ? t('writing.chapter.placeholder') : ideaEsc(ch.title || t('writing.chapter.placeholder'))}">
        <div class="chapter-actions">
          <button class="tree-icon-btn del" title="${t('writing.delete.chapter')}">&times;</button>
        </div>
      </div>
      ${ch.target ? targetBarHtml((ch.scenes || []).reduce((n, sc) => n + countWords(sc.content || ''), 0), ch.target, 'chapter-target') : ''}
    `;
    if (ch.color) {
      block.classList.add('has-color');
      block.style.setProperty('--ch-color', paletteColor(ch.color));
    }
    block.querySelector('.chapter-color').addEventListener('click', e => {
      openSwatchPicker(e.currentTarget, ch.color, key => {
        if (key) ch.color = key; else delete ch.color;
        saveProject();
        renderChapterTree();
      });
    });

    // Toggle collapse
    block.querySelector('.chapter-toggle').addEventListener('click', () => {
      ch.collapsed = !ch.collapsed;
      saveProject();
      renderChapterTree();
    });

    if (ch.notes) block.querySelector('.chapter-row').title = ch.notes;

    // Rename chapter
    block.querySelector('.chapter-title').addEventListener('input', e => {
      setTextIn(ch, 'title', e.target.value);
      saveProjectDebounced();
    });

    // Delete chapter
    block.querySelector('.tree-icon-btn.del').addEventListener('click', () => {
      if (!confirm(t('writing.confirm.delete.chapter').replace('{title}', ch.title || t('writing.untitled')))) return;
      const idx = writing.chapters.findIndex(c => c.id === ch.id);
      writing.chapters.splice(idx, 1);
      if (activeChapterId === ch.id) { activeChapterId = null; activeSceneId = null; }
      saveProject();
      renderChapterTree();
      renderEditor();
    });

    // Chapter drag (handle)
    const handle = block.querySelector('.chapter-drag');
    handle.addEventListener('dragstart', e => {
      dragKind = 'chapter';
      e.dataTransfer.effectAllowed = 'move';
      e.dataTransfer.setData('text/plain', 'chapter:' + ch.id);
    });
    handle.addEventListener('dragend', () => { dragKind = null; });
    block.addEventListener('dragover', e => {
      if (dragKind !== 'chapter') return;
      e.preventDefault();
      block.classList.add('drag-over');
    });
    block.addEventListener('dragleave', () => block.classList.remove('drag-over'));
    block.addEventListener('drop', e => {
      if (dragKind !== 'chapter') return;
      e.preventDefault();
      block.classList.remove('drag-over');
      const fromId = e.dataTransfer.getData('text/plain').split(':')[1];
      const from = writing.chapters.findIndex(c => String(c.id) === fromId);
      const to = ci;
      if (from === -1 || from === to) return;
      const [moved] = writing.chapters.splice(from, 1);
      writing.chapters.splice(to, 0, moved);
      saveProject();
      renderChapterTree();
    });

    // Scenes
    if (!collapsed) {
      const list = document.createElement('ul');
      list.className = 'scene-list';
      (ch.scenes || []).forEach((sc, si) => {
        const li = document.createElement('li');
        li.className = 'scene-item' + (sc.id === activeSceneId ? ' active' : '');
        li.dataset.scene = sc.id;
        const povChar = characters.find(c => c.id === sc.pov);
        li.innerHTML = `
          <span class="scene-drag" draggable="true" aria-hidden="true" title="${t('writing.drag.scene')}">&#8942;&#8942;</span>
          <span class="scene-status-dot" style="background:${statusInfo(sceneStatus(sc)).css}"></span>
          ${povChar ? `<span class="scene-pov-badge">${ideaEsc(povInitials(povChar.name))}</span>` : ''}
          <input class="scene-name-input" value="${ideaEsc(textIn(sc, 'title'))}" placeholder="${isMainLang(activeStoryLang()) ? t('writing.scene.placeholder') : ideaEsc(sc.title || t('writing.scene.placeholder'))}">
          <button class="scene-del" title="${t('writing.delete.scene')}" aria-label="${t('writing.delete.scene')}">&times;</button>
          ${sc.target ? targetBarHtml(countWords(sc.content || ''), sc.target, 'scene-target') : ''}
        `;
        const metaTip = [sc.summary, scenePlaceLabel(sc), sc.when].filter(Boolean).join(' · ');
        if (metaTip) li.title = metaTip;

        // Keyboard: Enter/Space opens, ↑↓ moves focus, Alt+↑↓ reorders within
        // the chapter (same splice as drag & drop), ←/→ collapses/expands.
        li.tabIndex = 0;
        li.setAttribute('aria-label', (sc.title || t('writing.untitled.scene')) + (metaTip ? ' — ' + metaTip : ''));
        li.addEventListener('keydown', e => {
          if (e.target !== li) return; // keys inside the name input stay there
          if (e.key === 'Enter' || e.key === ' ') {
            e.preventDefault();
            selectScene(ch.id, sc.id);
          } else if (e.altKey && (e.key === 'ArrowUp' || e.key === 'ArrowDown')) {
            e.preventDefault();
            const from = ch.scenes.findIndex(s => s.id === sc.id);
            const to = e.key === 'ArrowUp' ? from - 1 : from + 1;
            if (to < 0 || to >= ch.scenes.length) return;
            const [moved] = ch.scenes.splice(from, 1);
            ch.scenes.splice(to, 0, moved);
            saveProject();
            renderChapterTree();
            const nli = chapterTree.querySelector(`.scene-item[data-scene="${sc.id}"]`);
            if (nli) nli.focus();
          } else if (e.key === 'ArrowDown' || e.key === 'ArrowUp') {
            e.preventDefault();
            const items = [...chapterTree.querySelectorAll('.scene-item')];
            const next = items[items.indexOf(li) + (e.key === 'ArrowDown' ? 1 : -1)];
            if (next) next.focus();
          } else if (e.key === 'ArrowLeft') {
            e.preventDefault();
            ch.collapsed = true;
            saveProject();
            renderChapterTree();
            const toggle = chapterTree.querySelector(`.chapter-block[data-chapter="${ch.id}"] .chapter-toggle`);
            if (toggle) toggle.focus();
          }
        });

        // Select scene (and focus the manuscript) when clicking empty row area
        li.addEventListener('click', e => {
          if (e.target.closest('.scene-del') || e.target.closest('.scene-name-input') || e.target.closest('.scene-drag')) return;
          selectScene(ch.id, sc.id);
        });

        // Rename scene inline; selecting on focus (without stealing focus to the editor)
        const nameInput = li.querySelector('.scene-name-input');
        nameInput.addEventListener('focus', () => setActiveScene(ch.id, sc.id, false));
        nameInput.addEventListener('input', () => {
          setTextIn(sc, 'title', nameInput.value);
          const headerInput = document.getElementById('scene-title-input');
          if (headerInput && activeSceneId === sc.id) headerInput.value = nameInput.value;
          saveProjectDebounced();
        });

        li.querySelector('.scene-del').addEventListener('click', e => {
          e.stopPropagation();
          const idx = ch.scenes.findIndex(s => s.id === sc.id);
          ch.scenes.splice(idx, 1);
          if (activeSceneId === sc.id) { activeChapterId = null; activeSceneId = null; }
          saveProject();
          renderChapterTree();
          renderEditor();
        });

        // Scene drag (reorder within chapter) — via handle
        const sceneHandle = li.querySelector('.scene-drag');
        sceneHandle.style.cursor = 'grab';
        sceneHandle.style.color = 'var(--text-muted)';
        sceneHandle.style.fontSize = '12px';
        sceneHandle.style.flexShrink = '0';
        sceneHandle.addEventListener('dragstart', e => {
          dragKind = 'scene';
          e.stopPropagation();
          e.dataTransfer.effectAllowed = 'move';
          e.dataTransfer.setData('text/plain', 'scene:' + ch.id + ':' + sc.id);
        });
        sceneHandle.addEventListener('dragend', () => { dragKind = null; });
        li.addEventListener('dragover', e => {
          if (dragKind !== 'scene') return;
          e.preventDefault();
          e.stopPropagation();
          li.classList.add('drag-over');
        });
        li.addEventListener('dragleave', () => li.classList.remove('drag-over'));
        li.addEventListener('drop', e => {
          if (dragKind !== 'scene') return;
          e.preventDefault();
          e.stopPropagation();
          li.classList.remove('drag-over');
          const parts = e.dataTransfer.getData('text/plain').split(':');
          const fromChId = parts[1], fromScId = parts[2];
          if (String(ch.id) !== fromChId) return; // only within same chapter
          const from = ch.scenes.findIndex(s => String(s.id) === fromScId);
          const to = si;
          if (from === -1 || from === to) return;
          const [moved] = ch.scenes.splice(from, 1);
          ch.scenes.splice(to, 0, moved);
          saveProject();
          renderChapterTree();
        });

        list.appendChild(li);
      });

      const addBtn = document.createElement('button');
      addBtn.className = 'add-scene-btn';
      addBtn.innerHTML = t('writing.add.scene');
      addBtn.addEventListener('click', () => {
        const scene = { id: Date.now(), title: t('writing.untitled.scene'), content: '', status: 'draft', summary: '' };
        ch.scenes = ch.scenes || [];
        ch.scenes.push(scene);
        saveProject();
        renderChapterTree();
        setActiveScene(ch.id, scene.id, false);
        const ni = chapterTree.querySelector(`.scene-item[data-scene="${scene.id}"] .scene-name-input`);
        if (ni) { ni.focus(); ni.select(); }
      });
      list.appendChild(addBtn);
      block.appendChild(list);
    }

    chapterTree.appendChild(block);
  });
}

// Switch active scene by toggling classes only (keeps tree DOM + focus intact)
function setActiveScene(chId, scId, focusEditor) {
  if (activeChapterId === chId && activeSceneId === scId) return;
  flushEditor();
  activeChapterId = chId;
  activeSceneId = scId;
  rememberLastScene(chId, scId);
  chapterTree.querySelectorAll('.scene-item').forEach(el => {
    el.classList.toggle('active', el.dataset.scene === String(scId));
  });
  renderEditor();
  if (focusEditor) {
    const ms = document.getElementById('manuscript');
    if (ms) ms.focus();
  }
}

function selectScene(chId, scId) {
  setActiveScene(chId, scId, true);
}

function countWords(html) {
  const tmp = document.createElement('div');
  tmp.innerHTML = html;
  tmp.querySelectorAll('.inline-note').forEach(n => n.remove());
  const text = tmp.textContent.trim();
  return text ? text.split(/\s+/).filter(Boolean).length : 0;
}

function renderEditor() {
  if (!activeChapterId || !activeSceneId) {
    editorPane.innerHTML = `<div class="empty-state" style="margin:auto"><span>&#9998;</span>${t('writing.empty.scene').replace('\n', '<br>')}</div>`;
    return;
  }
  const { scene } = findScene(activeChapterId, activeSceneId);
  if (!scene) {
    editorPane.innerHTML = `<div class="empty-state" style="margin:auto">${t('writing.empty.scene.short')}</div>`;
    return;
  }

  const st = sceneStatus(scene);
  const { chapter } = findScene(activeChapterId, activeSceneId);
  const lang = activeStoryLang();
  const isTranslation = !isMainLang(lang);
  editorLang = lang;
  const planOpen = uiPrefs.planPanel !== false;
  const showOriginal = isTranslation && uiPrefs.showOriginal !== false;
  editorPane.innerHTML = `
    <div class="editor-header">
      <input class="scene-title-input" id="scene-title-input" value="${ideaEsc(textIn(scene, 'title'))}" placeholder="${isTranslation ? ideaEsc(scene.title || t('writing.scene.title.placeholder')) : t('writing.scene.title.placeholder')}">
      ${isTranslation ? `<span class="editor-lang-chip" title="${t('lang.version.title')}">&#127760; ${ideaEsc(storyLangName(lang))}</span>` : ''}
      <button class="scene-status-chip" id="scene-status-chip" style="--st:${statusInfo(st).css}" title="${t('writing.status.cycle')}">${ideaEsc(statusInfo(st).label)}</button>
      <button class="icon-btn plan-toggle${planOpen ? ' on' : ''}${(scene.notes || (chapter && chapter.notes)) ? ' has-notes' : ''}" id="plan-toggle" title="${t('plan.toggle')}" aria-label="${t('plan.toggle')}" aria-pressed="${planOpen}">&#128204;</button>
      <button class="editor-theme-btn" id="theme-toggle" title="${t('editor.theme.toggle')}">&#9790;</button>
      <button class="icon-btn" id="search-toggle" title="${t('editor.search')}">&#128269;</button>
    </div>
    <div class="editor-summary-row">
      <input class="scene-summary-input" id="scene-summary-input" placeholder="${t('writing.summary.placeholder')}" value="${ideaEsc(scene.summary)}">
    </div>
    <div class="editor-meta-row" id="scene-meta-row"></div>
    <div class="format-toolbar">
      <button class="fmt-btn" data-cmd="bold" title="${t('editor.fmt.bold')}"><b>B</b></button>
      <button class="fmt-btn" data-cmd="italic" title="${t('editor.fmt.italic')}"><i>I</i></button>
      <button class="fmt-btn" data-cmd="underline" title="${t('editor.fmt.underline')}"><u>U</u></button>
      <span class="fmt-divider"></span>
      <select class="fmt-select" id="block-format" title="${t('editor.fmt.block')}">
        <option value="P">${t('editor.fmt.normal')}</option>
        <option value="H1">${t('editor.fmt.h1')}</option>
        <option value="H2">${t('editor.fmt.h2')}</option>
        <option value="H3">${t('editor.fmt.h3')}</option>
      </select>
      <span class="fmt-divider"></span>
      <button class="btn-mini" id="insert-note">&#128221; ${t('editor.insert.note')}</button>
      <button class="btn-mini" id="sprint-btn" title="${t('sprint.btn.title')}">&#9201; ${t('sprint.btn')}</button>
      <button class="btn-mini${isFocusMode() ? ' on' : ''}" id="focus-btn" title="${t('focus.btn.title')}">&#9974; ${t('focus.btn')}</button>
      ${isTranslation ? `<button class="btn-mini${showOriginal ? ' on' : ''}" id="original-toggle" title="${t('lang.original.toggle.title')}" aria-pressed="${showOriginal}">&#8646; ${t('lang.original.toggle')}</button>` : ''}
      <span class="editor-spacer"></span>
      <span class="word-count" id="word-count"></span>
    </div>
    <div class="search-bar" id="search-bar" hidden>
      <span class="search-icon">&#128269;</span>
      <input class="search-input" id="search-input" placeholder="${t('writing.search.placeholder')}">
      <button class="icon-btn" id="search-close" title="${t('editor.close')}">&times;</button>
      <div class="search-results" id="search-results"></div>
    </div>
    <div class="editor-body">
      ${showOriginal ? `
      <div class="manuscript-ref" id="manuscript-ref" aria-label="${t('lang.original.ref')}">
        <div class="manuscript-ref-label">${t('lang.original.ref')} · ${ideaEsc(storyLangName(storyLanguages()[0].id))}</div>
        <div class="manuscript-ref-text"></div>
      </div>` : ''}
      <div class="manuscript${projectSettings.indent ? ' indent-paras' : ''}" id="manuscript" contenteditable="true" data-placeholder="${isTranslation ? t('lang.manuscript.placeholder').replace('{lang}', ideaEsc(storyLangName(lang))) : t('editor.manuscript.placeholder')}"></div>
      ${planOpen ? `
      <aside class="plan-panel" aria-label="${t('plan.toggle')}">
        <label class="plan-label" for="plan-chapter">${t('plan.chapter')}
          <span class="plan-sub">${ideaEsc((chapter && chapter.title) || t('writing.untitled.chapter'))}</span></label>
        <textarea class="plan-text" id="plan-chapter" placeholder="${t('plan.chapter.placeholder')}">${ideaEsc((chapter && chapter.notes) || '')}</textarea>
        <label class="plan-target">&#127919; <input type="number" class="plan-target-input" data-for="chapter" min="0" step="100" value="${chapter && chapter.target ? chapter.target : ''}" placeholder="${t('plan.target.placeholder')}"> ${t('plan.target')}</label>
        <label class="plan-label" for="plan-scene">${t('plan.scene')}
          <span class="plan-sub">${ideaEsc(scene.title || t('writing.untitled.scene'))}</span></label>
        <textarea class="plan-text" id="plan-scene" placeholder="${t('plan.scene.placeholder')}">${ideaEsc(scene.notes || '')}</textarea>
        <label class="plan-target">&#127919; <input type="number" class="plan-target-input" data-for="scene" min="0" step="100" value="${scene && scene.target ? scene.target : ''}" placeholder="${t('plan.target.placeholder')}"> ${t('plan.target')}</label>
      </aside>` : ''}
    </div>
  `;

  const titleInput = editorPane.querySelector('#scene-title-input');
  const manuscript = editorPane.querySelector('#manuscript');
  const wordCount = editorPane.querySelector('#word-count');

  manuscript.innerHTML = textIn(scene, 'content', lang);
  wordCount.textContent = wordCountLabel(countWords(manuscript.innerHTML), scene.target);
  renderSceneMetaRow(scene);

  const refText = editorPane.querySelector('.manuscript-ref-text');
  if (refText) refText.innerHTML = scene.content || `<span class="manuscript-ref-empty">${t('lang.original.empty')}</span>`;
  const originalToggle = editorPane.querySelector('#original-toggle');
  if (originalToggle) originalToggle.addEventListener('click', () => {
    flushEditor();
    uiPrefs.showOriginal = !showOriginal;
    saveUiPrefs();
    renderEditor();
  });

  // Chapter & scene notes: planning text ("what should this show?"), shared
  // by every language version and never part of the manuscript exports.
  editorPane.querySelector('#plan-toggle').addEventListener('click', () => {
    flushEditor();
    uiPrefs.planPanel = !planOpen;
    saveUiPrefs();
    renderEditor();
  });
  editorPane.querySelectorAll('.plan-target-input').forEach(inp => inp.addEventListener('input', () => {
    const obj = inp.dataset.for === 'scene' ? scene : chapter;
    if (!obj) return;
    const v = Math.round(Number(inp.value));
    if (v > 0) obj.target = v; else delete obj.target;
    if (obj === scene) wordCount.textContent = wordCountLabel(countWords(manuscript.innerHTML), scene.target);
    saveProjectDebounced();
    clearTimeout(planTargetTimer);
    planTargetTimer = setTimeout(renderChapterTree, 700); // tree bars; focus stays in the input
  }));
  editorPane.querySelectorAll('.plan-text').forEach(ta => {
    ta.addEventListener('input', () => {
      if (ta.id === 'plan-scene') scene.notes = ta.value;
      else if (chapter) {
        chapter.notes = ta.value;
        const row = chapterTree.querySelector(`.chapter-block[data-chapter="${chapter.id}"] .chapter-row`);
        if (row) { if (chapter.notes) row.title = chapter.notes; else row.removeAttribute('title'); }
      }
      saveProjectDebounced();
    });
  });

  function persist() {
    setTextIn(scene, 'content', manuscript.innerHTML, lang);
    scheduleTargetBars(chapter, scene);
    wordCount.textContent = wordCountLabel(countWords(manuscript.innerHTML), scene.target);
    saveProjectDebounced();
  }

  // Status chip cycles through the project's statuses; the tree dot is patched
  // in place (a full renderChapterTree would steal focus, same as the title sync below).
  const statusChip = editorPane.querySelector('#scene-status-chip');
  statusChip.addEventListener('click', () => {
    const ids = sceneStatuses().map(s => s.id);
    const next = ids[(ids.indexOf(sceneStatus(scene)) + 1) % ids.length];
    const info = statusInfo(next);
    scene.status = next;
    statusChip.style.setProperty('--st', info.css);
    statusChip.textContent = info.label;
    const treeDot = chapterTree.querySelector(`.scene-item[data-scene="${scene.id}"] .scene-status-dot`);
    if (treeDot) treeDot.style.background = info.css;
    saveProject();
  });

  const summaryInput = editorPane.querySelector('#scene-summary-input');
  summaryInput.addEventListener('input', () => {
    scene.summary = summaryInput.value;
    const treeItem = chapterTree.querySelector(`.scene-item[data-scene="${scene.id}"]`);
    if (treeItem) treeItem.title = scene.summary;
    saveProjectDebounced();
  });

  titleInput.addEventListener('input', () => {
    setTextIn(scene, 'title', titleInput.value, lang);
    const planSub = editorPane.querySelector('label[for="plan-scene"] .plan-sub');
    if (planSub && !isTranslation) planSub.textContent = titleInput.value || t('writing.untitled.scene');
    // sync the inline name in the tree without rebuilding focus
    const treeInput = chapterTree.querySelector(`.scene-item[data-scene="${scene.id}"] .scene-name-input`);
    if (treeInput && treeInput.value !== titleInput.value) treeInput.value = titleInput.value;
    saveProjectDebounced();
  });

  manuscript.addEventListener('input', persist);
  // Focus mode: typewriter scrolling / paragraph dimming follow the caret.
  ['input', 'keyup', 'mouseup'].forEach(ev => manuscript.addEventListener(ev, () => focusFollowCaret(manuscript)));

  // ── Formatting toolbar (bold / italic / underline) ──
  editorPane.querySelectorAll('.fmt-btn').forEach(btn => {
    // mousedown preventDefault keeps the manuscript selection while clicking the button
    btn.addEventListener('mousedown', e => e.preventDefault());
    btn.addEventListener('click', () => {
      manuscript.focus();
      document.execCommand(btn.dataset.cmd, false, null);
      persist();
    });
  });

  // ── Paragraph format (Normal / H1 / H2 / H3) ──
  const blockSelect = editorPane.querySelector('#block-format');

  function syncBlockFormat() {
    let v = '';
    try { v = (document.queryCommandValue('formatBlock') || '').toLowerCase(); } catch (e) {}
    blockSelect.value = (v === 'h1' || v === 'h2' || v === 'h3') ? v.toUpperCase() : 'P';
  }

  blockSelect.addEventListener('change', () => {
    manuscript.focus();
    document.execCommand('formatBlock', false, blockSelect.value);
    persist();
    syncBlockFormat();
  });

  // keep the dropdown showing the format at the cursor position
  ['keyup', 'mouseup'].forEach(ev => manuscript.addEventListener(ev, syncBlockFormat));

  // Click on existing note chip → edit
  manuscript.addEventListener('click', e => {
    const chip = e.target.closest('.inline-note');
    if (chip) openNotePopover(chip);
  });

  editorPane.querySelector('#insert-note').addEventListener('click', () => insertNoteAtCursor(manuscript));
  editorPane.querySelector('#focus-btn').addEventListener('click', () => setFocusMode(!isFocusMode()));
  editorPane.querySelector('#sprint-btn').addEventListener('click', () => {
    if (sprintState) endSprint(); else openSprintModal();
  });

  // ── Light / Dark editor toggle ──
  const themeToggleBtn = editorPane.querySelector('#theme-toggle');
  const isDarkEditor = () => editorPane.classList.contains('editor-dark');
  if (isDarkEditor()) themeToggleBtn.textContent = '☀️';
  themeToggleBtn.addEventListener('click', () => {
    editorPane.classList.toggle('editor-dark');
    themeToggleBtn.textContent = isDarkEditor() ? '☀️' : '🌙';
  });

  // ── Search across all scenes ──
  const searchBar = editorPane.querySelector('#search-bar');
  const searchInput = editorPane.querySelector('#search-input');
  const searchResults = editorPane.querySelector('#search-results');

  editorPane.querySelector('#search-toggle').addEventListener('click', () => {
    searchBar.hidden = !searchBar.hidden;
    if (!searchBar.hidden) searchInput.focus();
  });
  editorPane.querySelector('#search-close').addEventListener('click', () => {
    searchBar.hidden = true;
    searchResults.innerHTML = '';
    searchInput.value = '';
  });
  searchInput.addEventListener('input', () => runSceneSearch(searchInput.value, searchResults));
}

function plainTextOf(html) {
  const tmp = document.createElement('div');
  tmp.innerHTML = html || '';
  tmp.querySelectorAll('.inline-note').forEach(n => n.remove());
  return tmp.textContent || '';
}

// ── Scene metadata (POV / location / story date) ──
// Optional flat fields on the scene: pov (character id), place ({type:'world',
// id} or a free-text string), when (free text — fictional calendars welcome).
// Chips update in place; a full renderEditor would steal typing focus.
function scenePlaceLabel(scene) {
  if (typeof scene.place === 'string') return scene.place;
  if (scene.place && scene.place.id != null) {
    const w = worldbuilding.entries.find(e => e.id === scene.place.id);
    return w ? (w.title || t('writing.untitled')) : '';
  }
  return '';
}

function povInitials(name) {
  const parts = (name || '').trim().split(/\s+/).filter(Boolean);
  if (!parts.length) return '?';
  return (parts.length > 1 ? parts[0][0] + parts[1][0] : parts[0].slice(0, 2)).toUpperCase();
}

function renderSceneMetaRow(scene) {
  const row = document.getElementById('scene-meta-row');
  if (!row) return;

  // Dangling refs (deleted character / world entry) are cleared lazily here.
  if (scene.pov != null && !characters.find(c => c.id === scene.pov)) delete scene.pov;
  if (scene.place && typeof scene.place === 'object' && !worldbuilding.entries.find(w => w.id === scene.place.id)) delete scene.place;

  const povChar = characters.find(c => c.id === scene.pov);
  const placeLabel = scenePlaceLabel(scene);
  const chip = (id, set, label, clearKey) => `
    <button class="meta-chip${set ? ' set' : ''}" id="${id}">${label}${set ? `<span class="meta-clear" data-clear="${clearKey}" title="${t('scene.meta.clear')}">&times;</span>` : ''}</button>`;

  row.innerHTML =
    chip('meta-pov', !!povChar, `${t('scene.meta.pov')}: ${povChar ? ideaEsc(povChar.name || t('writing.untitled')) : '+'}`, 'pov') +
    chip('meta-place', !!placeLabel, `&#128205; ${placeLabel ? ideaEsc(placeLabel) : '+'}`, 'place') +
    chip('meta-when', !!scene.when, `&#128197; ${scene.when ? ideaEsc(scene.when) : '+'}`, 'when');

  const changed = () => {
    saveProjectDebounced();
    renderSceneMetaRow(scene);
    patchTreeSceneMeta(scene);
  };

  row.querySelectorAll('.meta-clear').forEach(x => x.addEventListener('click', e => {
    e.stopPropagation();
    delete scene[x.dataset.clear];
    changed();
  }));

  row.querySelector('#meta-pov').addEventListener('click', () => {
    openRefPicker(ref => { scene.pov = ref.id; changed(); },
      { types: ['char'], titleKey: 'scene.meta.pov.pick' });
  });

  row.querySelector('#meta-place').addEventListener('click', () => {
    openRefPicker(ref => {
      scene.place = ref.type === 'text' ? ref.value : { type: 'world', id: ref.id };
      changed();
    }, { types: ['world'], allowFreeText: true, titleKey: 'scene.meta.place.pick' });
  });

  row.querySelector('#meta-when').addEventListener('click', () => {
    const chipEl = row.querySelector('#meta-when');
    const input = document.createElement('input');
    input.className = 'meta-when-input';
    input.value = scene.when || '';
    input.placeholder = t('scene.meta.when.placeholder');
    chipEl.replaceWith(input);
    input.focus();
    let cancelled = false;
    input.addEventListener('blur', () => {
      if (!cancelled) {
        const v = input.value.trim();
        if (v) scene.when = v; else delete scene.when;
      }
      changed();
    });
    input.addEventListener('keydown', e => {
      if (e.key === 'Enter') { e.preventDefault(); input.blur(); }
      if (e.key === 'Escape') { e.preventDefault(); cancelled = true; input.blur(); }
    });
  });
}

// Patch the tree row's POV badge and tooltip without a full rebuild.
function patchTreeSceneMeta(scene) {
  const li = chapterTree.querySelector(`.scene-item[data-scene="${scene.id}"]`);
  if (!li) return;
  const povChar = characters.find(c => c.id === scene.pov);
  let badge = li.querySelector('.scene-pov-badge');
  if (!povChar) {
    if (badge) badge.remove();
  } else {
    if (!badge) {
      badge = document.createElement('span');
      badge.className = 'scene-pov-badge';
      li.querySelector('.scene-status-dot').after(badge);
    }
    badge.textContent = povInitials(povChar.name);
  }
  const tip = [scene.summary, scenePlaceLabel(scene), scene.when].filter(Boolean).join(' · ');
  if (tip) li.title = tip; else li.removeAttribute('title');
}

function runSceneSearch(term, container) {
  // NB: not `t` — that would shadow the i18n t() used in the no-results branch
  const q = term.trim().toLowerCase();
  container.innerHTML = '';
  if (!q) return;

  const hits = [];
  writing.chapters.forEach(ch => {
    (ch.scenes || []).forEach(sc => {
      const text = plainTextOf(textIn(sc, 'content'));
      const lowText = text.toLowerCase();
      const inTitle = textIn(sc, 'title').toLowerCase().includes(q);
      const idx = lowText.indexOf(q);
      if (inTitle || idx >= 0) {
        let snippet = '';
        if (idx >= 0) {
          const start = Math.max(0, idx - 30);
          snippet = (start > 0 ? '…' : '') +
            text.substring(start, idx) +
            '【' + text.substr(idx, term.length) + '】' +
            text.substring(idx + term.length, idx + term.length + 30) + '…';
        }
        hits.push({ chId: ch.id, scId: sc.id, chTitle: textIn(ch, 'title') || t('writing.untitled.chapter'), scTitle: textIn(sc, 'title') || t('writing.untitled.scene'), snippet });
      }
    });
  });

  if (!hits.length) {
    container.innerHTML = `<div class="search-noresult">${t('writing.search.noresult')}</div>`;
    return;
  }

  hits.forEach(h => {
    const item = document.createElement('div');
    item.className = 'search-result-item';
    item.innerHTML = `
      <div class="search-result-loc">${ideaEsc(h.chTitle)} &rsaquo; ${ideaEsc(h.scTitle)}</div>
      ${h.snippet ? `<div class="search-result-snippet">${ideaEsc(h.snippet).replace('【', '<mark>').replace('】', '</mark>')}</div>` : ''}
    `;
    item.addEventListener('click', () => {
      selectScene(h.chId, h.scId);
      // best-effort: highlight the term in the freshly opened scene
      setTimeout(() => { try { window.getSelection().removeAllRanges(); window.find(term); } catch (e) {} }, 50);
    });
    container.appendChild(item);
  });
}

// ── Global search (Ctrl+K) ──
// One overlay that searches everything: scenes (title/summary/prose),
// chapters, characters, worldbuilding, beats, timeline cells, and sticky
// notes. Each hit navigates to its page and flashes the target card.
// The index is rebuilt on every open — cheap (plain string concat per item)
// and always current; nothing can change while the overlay has focus.
const GSEARCH_GROUPS = ['scenes', 'chapters', 'characters', 'world', 'beats', 'timeline', 'notes', 'plot'];
const GSEARCH_PER_GROUP = 8;
let gsearchIndex = [];
let gsearchMatches = [];
let gsearchActive = 0;
let gsearchExpanded = new Set();
let gsearchPrevFocus = null;
let gsearchDebounce = null;

// Pulls the searchable strings out of a char/world sections array.
function gsearchSectionText(sections) {
  return (sections || []).map(s => [
    s.title, s.content,
    ...(Array.isArray(s.items) ? s.items.map(it => typeof it === 'string' ? it : (it && (it.label || it.text) || '')) : []),
  ].filter(x => typeof x === 'string' && x).join('\n')).join('\n');
}

function buildSearchIndex() {
  const idx = [];
  const add = (group, label, context, text, go) =>
    idx.push({ group, label, context, low: (text || '').toLowerCase(), raw: text || '', go });

  // Every language version is searchable; the hit opens the scene as-is.
  const versionText = (obj, withContent) => Object.values(obj.versions || {})
    .map(v => [v.title, withContent ? plainTextOf(v.content) : ''].filter(Boolean).join('\n')).join('\n');
  writing.chapters.forEach(ch => {
    add('chapters', ch.title || t('writing.untitled.chapter'), '', [ch.title, ch.notes, versionText(ch, false)].filter(Boolean).join('\n'), () => {
      switchPage('writing');
      const first = (ch.scenes || [])[0];
      if (first) selectScene(ch.id, first.id);
    });
    (ch.scenes || []).forEach(sc => {
      add('scenes', sc.title || t('writing.untitled.scene'), ch.title || '',
        [sc.title, sc.summary, sc.notes, plainTextOf(sc.content), versionText(sc, true)].filter(Boolean).join('\n'),
        () => goToRef({ type: 'scene', id: sc.id }));
    });
  });
  characters.forEach(c => {
    add('characters', c.name || t('writing.untitled'), '',
      [c.name, c.quote, gsearchSectionText(c.sections)].filter(Boolean).join('\n'),
      () => goToRef({ type: 'char', id: c.id }));
  });
  worldbuilding.entries.forEach(w => {
    add('world', w.title || t('writing.untitled'), w.category || '',
      [w.title, gsearchSectionText(w.sections)].filter(Boolean).join('\n'),
      () => goToRef({ type: 'world', id: w.id }));
  });
  beats.forEach((b, i) => {
    const text = [b.text, b.theme].filter(Boolean).join('\n');
    if (!text) return;
    add('beats', beatSceneTitle(b), '', text,
      () => { switchPage('beats'); flashCard(`.beat-card[data-index="${i}"]`); });
  });
  timeline.rows.forEach(row => {
    Object.entries(row.cells || {}).forEach(([colId, text]) => {
      if (!text || typeof text !== 'string') return;
      const col = timeline.columns.find(c => String(c.id) === String(colId));
      add('timeline', [row.title, col && col.title].filter(Boolean).join(' · '), '', text,
        () => { switchPage('timeline'); flashCard(`.tl-cell[data-row="${row.id}"][data-col="${colId}"]`); });
    });
  });
  brainstorm.notes.forEach(n => {
    if (!n.text) return;
    add('notes', n.text.slice(0, 48), '', n.text,
      () => { switchPage('brainstorm'); flashCard(`.bs-note[data-id="${n.id}"]`); });
  });
  plotNotes.notes.forEach(n => {
    if (!n.text) return;
    const cat = plotNotes.categories.find(c => c.id === n.cat);
    add('plot', n.text.slice(0, 48), cat ? plotCatName(cat) : '', n.text,
      () => { plotHideDone = false; switchPage('plot'); flashCard(`.plot-card[data-id="${n.id}"]`); });
  });
  gsearchIndex = idx;
}

function gsearchSnippet(raw, pos, len) {
  const start = Math.max(0, pos - 30);
  const marked = (start > 0 ? '…' : '') +
    raw.substring(start, pos) + '【' + raw.substr(pos, len) + '】' +
    raw.substring(pos + len, pos + len + 40) + (pos + len + 40 < raw.length ? '…' : '');
  return ideaEsc(marked.replace(/\s+/g, ' ')).replace('【', '<mark>').replace('】', '</mark>');
}

function gsearchRender() {
  const resultsEl = document.getElementById('gsearch-results');
  const q = document.getElementById('gsearch-input').value.trim().toLowerCase();
  gsearchMatches = [];
  gsearchActive = 0;
  if (!q) {
    resultsEl.innerHTML = `<div class="gsearch-hint">${t('gsearch.hint')}</div>`;
    return;
  }

  const byGroup = new Map();
  for (const e of gsearchIndex) {
    const pos = e.low.indexOf(q);
    if (pos < 0) continue;
    if (!byGroup.has(e.group)) byGroup.set(e.group, []);
    byGroup.get(e.group).push({ e, pos });
  }

  let html = '';
  for (const group of GSEARCH_GROUPS) {
    const hits = byGroup.get(group);
    if (!hits || !hits.length) continue;
    const shown = gsearchExpanded.has(group) ? hits : hits.slice(0, GSEARCH_PER_GROUP);
    html += `<div class="gsearch-group">${t('gsearch.group.' + group)}</div>`;
    for (const { e, pos } of shown) {
      const i = gsearchMatches.length;
      gsearchMatches.push(e);
      html += `
        <div class="gsearch-row${i === 0 ? ' active' : ''}" data-i="${i}">
          <div class="gsearch-row-label">${ideaEsc(e.label)}${e.context ? `<span class="gsearch-row-ctx">${ideaEsc(e.context)}</span>` : ''}</div>
          <div class="gsearch-row-snippet">${gsearchSnippet(e.raw, pos, q.length)}</div>
        </div>`;
    }
    if (hits.length > shown.length) {
      html += `<button class="gsearch-more" data-group="${group}">${t('gsearch.more').replace('{n}', hits.length - shown.length)}</button>`;
    }
  }
  resultsEl.innerHTML = html || `<div class="gsearch-hint">${t('gsearch.noresults')}</div>`;

  resultsEl.querySelectorAll('.gsearch-row').forEach(row => {
    row.addEventListener('click', () => gsearchGo(Number(row.dataset.i)));
    row.addEventListener('mousemove', () => gsearchSetActive(Number(row.dataset.i)));
  });
  resultsEl.querySelectorAll('.gsearch-more').forEach(btn => {
    btn.addEventListener('click', () => { gsearchExpanded.add(btn.dataset.group); gsearchRender(); });
  });
}

function gsearchSetActive(i) {
  if (i < 0 || i >= gsearchMatches.length) return;
  gsearchActive = i;
  document.querySelectorAll('.gsearch-row').forEach(r =>
    r.classList.toggle('active', Number(r.dataset.i) === i));
}

function gsearchGo(i) {
  const e = gsearchMatches[i];
  if (!e) return;
  closeGlobalSearch(true); // navigating: the target gets the focus
  e.go();
}

function openGlobalSearch() {
  if (tabReadOnly) return;
  buildSearchIndex();
  gsearchExpanded = new Set();
  gsearchPrevFocus = document.activeElement;
  const input = document.getElementById('gsearch-input');
  input.value = '';
  document.getElementById('global-search').hidden = false;
  gsearchRender();
  input.focus();
}

function closeGlobalSearch(skipFocusRestore) {
  document.getElementById('global-search').hidden = true;
  if (!skipFocusRestore && gsearchPrevFocus && typeof gsearchPrevFocus.focus === 'function') {
    try { gsearchPrevFocus.focus(); } catch {}
  }
  gsearchPrevFocus = null;
}

document.getElementById('gsearch-btn').addEventListener('click', openGlobalSearch);
document.getElementById('global-search').addEventListener('mousedown', e => {
  if (e.target === e.currentTarget) closeGlobalSearch();
});
document.getElementById('gsearch-input').addEventListener('input', () => {
  clearTimeout(gsearchDebounce);
  gsearchExpanded = new Set();
  gsearchDebounce = setTimeout(gsearchRender, 150);
});
document.getElementById('gsearch-input').addEventListener('keydown', e => {
  if (e.key === 'ArrowDown') { e.preventDefault(); gsearchSetActive(gsearchActive + 1); gsearchScrollActive(); }
  else if (e.key === 'ArrowUp') { e.preventDefault(); gsearchSetActive(gsearchActive - 1); gsearchScrollActive(); }
  else if (e.key === 'Enter') { e.preventDefault(); gsearchGo(gsearchActive); }
});
function gsearchScrollActive() {
  const el = document.querySelector('.gsearch-row.active');
  if (el) el.scrollIntoView({ block: 'nearest' });
}
document.addEventListener('keydown', e => {
  if ((e.ctrlKey || e.metaKey) && !e.altKey && (e.key === 'k' || e.key === 'K')) {
    e.preventDefault();
    if (document.getElementById('global-search').hidden) openGlobalSearch();
    else closeGlobalSearch();
  } else if (e.key === 'Escape' && !document.getElementById('global-search').hidden) {
    closeGlobalSearch();
  }
});

// ── Writing sprints & streaks ──
// A sprint is a countdown with an optional word target. State is in-memory
// only (a reload simply ends the sprint unrecorded); finished sprints are
// stored on the project (capped at 50). The topbar chip lives in index.html
// so editor re-renders can't kill it.
let sprintState = null;

function startSprint(minutes, target) {
  if (sprintState) return;
  if (typeof flushEditor === 'function') flushEditor();
  sprintState = {
    minutes,
    target: target || 0,
    startWords: snapTotalWords(),
    startedAt: Date.now(),
    endsAt: Date.now() + minutes * 60000,
    lastDelta: 0,
    lastCountAt: Date.now(),
    timer: setInterval(sprintTick, 1000),
  };
  closeModal();
  sprintTick();
}

function sprintTick() {
  if (!sprintState) return;
  const chipEl = document.getElementById('sprint-chip');
  const remaining = Math.max(0, sprintState.endsAt - Date.now());
  // Recount all words at most every 5 s — cheap enough, and typing stays smooth.
  if (Date.now() - sprintState.lastCountAt >= 5000) {
    sprintState.lastCountAt = Date.now();
    if (typeof flushEditor === 'function') flushEditor();
    sprintState.lastDelta = Math.max(0, snapTotalWords() - sprintState.startWords);
  }
  const mm = Math.floor(remaining / 60000);
  const ss = Math.floor((remaining % 60000) / 1000);
  chipEl.hidden = false;
  chipEl.textContent = `⏱ ${mm}:${String(ss).padStart(2, '0')} · +${sprintState.lastDelta}`;
  chipEl.title = t('sprint.chip.title');
  if (remaining <= 0) endSprint();
}

function endSprint() {
  if (!sprintState) return;
  clearInterval(sprintState.timer);
  const s = sprintState;
  sprintState = null;
  document.getElementById('sprint-chip').hidden = true;
  if (typeof flushEditor === 'function') flushEditor();
  const words = Math.max(0, snapTotalWords() - s.startWords);
  const minutesRun = Math.max(1, Math.round((Date.now() - s.startedAt) / 60000));
  sprints.push({ date: new Date().toISOString(), minutes: minutesRun, words, target: s.target });
  if (sprints.length > 50) sprints = sprints.slice(-50);
  saveProject();

  const hit = s.target > 0 && words >= s.target;
  const c = document.createElement('div');
  c.innerHTML = `
    <div class="modal-title">${t('sprint.done.title')}</div>
    <div class="sprint-result">
      <div class="sprint-result-words">${hit ? '\u{1F389} ' : ''}${t('sprint.done.words').replace('{n}', words).replace('{m}', minutesRun)}</div>
      ${s.target ? `<div class="sprint-result-target">${t(hit ? 'sprint.done.target.hit' : 'sprint.done.target.miss').replace('{n}', s.target)}</div>` : ''}
    </div>
    <div style="display:flex;justify-content:flex-end;margin-top:16px"><button class="btn-primary" id="sprint-ok">OK</button></div>`;
  openModal(c);
  c.querySelector('#sprint-ok').addEventListener('click', closeModal);
}

function openSprintModal() {
  const c = document.createElement('div');
  c.innerHTML = `
    <div class="modal-title">${t('sprint.start.title')}</div>
    <div class="sprint-presets">
      ${[15, 25, 45].map(m => `<button class="btn-secondary sprint-preset" data-min="${m}">${m} min</button>`).join('')}
      <input type="number" id="sprint-custom" class="sprint-custom" min="1" max="180" placeholder="${t('sprint.custom')}">
    </div>
    <label class="sprint-target-row">${t('sprint.target')}
      <input type="number" id="sprint-target" min="0" step="50" placeholder="${t('sprint.target.optional')}">
    </label>
    <div style="display:flex;justify-content:flex-end;gap:10px;margin-top:16px">
      <button class="btn-secondary" id="sprint-cancel">${t('btn.cancel')}</button>
      <button class="btn-primary" id="sprint-go">${t('sprint.start')}</button>
    </div>`;
  openModal(c);
  let chosen = 25;
  const presets = c.querySelectorAll('.sprint-preset');
  const mark = () => presets.forEach(b => b.classList.toggle('active', Number(b.dataset.min) === chosen));
  mark();
  presets.forEach(b => b.addEventListener('click', () => {
    chosen = Number(b.dataset.min);
    c.querySelector('#sprint-custom').value = '';
    mark();
  }));
  c.querySelector('#sprint-custom').addEventListener('input', e => {
    const v = Number(e.target.value);
    if (v > 0) { chosen = v; mark(); }
  });
  c.querySelector('#sprint-cancel').addEventListener('click', closeModal);
  c.querySelector('#sprint-go').addEventListener('click', () =>
    startSprint(Math.min(180, Math.max(1, chosen)), Number(c.querySelector('#sprint-target').value) || 0));
}

document.getElementById('sprint-chip').addEventListener('click', endSprint);

// Streaks are computed from wordHistory (cumulative daily totals, UTC dates —
// same convention as snapshotWordHistory). A "writing day" is a day whose
// total rose vs. the previous recorded day; deletions break the streak.
function computeStreaks() {
  const sorted = [...wordHistory].sort((a, b) => a.date.localeCompare(b.date));
  const writingDays = new Set();
  let prev = null;
  for (const e of sorted) {
    if ((prev === null && e.words > 0) || (prev !== null && e.words > prev)) writingDays.add(e.date);
    prev = e.words;
  }
  const dayStr = d => d.toISOString().slice(0, 10);
  let current = 0;
  const cursor = new Date();
  if (!writingDays.has(dayStr(cursor))) cursor.setUTCDate(cursor.getUTCDate() - 1); // today not counted (yet)
  while (writingDays.has(dayStr(cursor))) { current++; cursor.setUTCDate(cursor.getUTCDate() - 1); }
  let best = current;
  for (const d of writingDays) {
    const before = new Date(d + 'T00:00:00Z');
    before.setUTCDate(before.getUTCDate() - 1);
    if (writingDays.has(dayStr(before))) continue; // not a streak start
    let len = 0;
    const c = new Date(d + 'T00:00:00Z');
    while (writingDays.has(dayStr(c))) { len++; c.setUTCDate(c.getUTCDate() + 1); }
    best = Math.max(best, len);
  }
  const today = dayStr(new Date());
  const ti = sorted.findIndex(e => e.date === today);
  const wordsToday = ti >= 0 ? Math.max(0, sorted[ti].words - (ti > 0 ? sorted[ti - 1].words : 0)) : 0;
  return { current, best, wordsToday };
}

// ── Inline notes ──
const notePopover = document.getElementById('note-popover');
const notePopoverText = document.getElementById('note-popover-text');
let currentNoteChip = null;

function makeChip(noteText) {
  const chip = document.createElement('span');
  chip.className = 'inline-note';
  chip.contentEditable = 'false';
  chip.textContent = '\u{1F4DD}';
  chip.dataset.note = noteText || '';
  if (noteText) chip.title = noteText;
  return chip;
}

function insertNoteAtCursor(manuscript) {
  manuscript.focus();
  const sel = window.getSelection();
  const chip = makeChip('');
  if (sel && sel.rangeCount && manuscript.contains(sel.anchorNode)) {
    const range = sel.getRangeAt(0);
    range.collapse(false);
    range.insertNode(chip);
    // caret after chip
    const after = document.createTextNode(' ');
    chip.after(after);
    range.setStartAfter(after);
    range.collapse(true);
    sel.removeAllRanges();
    sel.addRange(range);
  } else {
    manuscript.appendChild(chip);
  }
  // persist
  const { scene } = findScene(activeChapterId, activeSceneId);
  if (scene) scene.content = manuscript.innerHTML;
  saveProjectDebounced();
  openNotePopover(chip);
}

function openNotePopover(chip) {
  currentNoteChip = chip;
  notePopoverText.value = chip.dataset.note || '';
  const rect = chip.getBoundingClientRect();
  notePopover.classList.add('open');
  // position: below the chip, clamped to viewport
  let left = rect.left;
  let top = rect.bottom + 6;
  const pw = 260, ph = 140;
  if (left + pw > window.innerWidth - 10) left = window.innerWidth - pw - 10;
  if (top + ph > window.innerHeight - 10) top = rect.top - ph - 6;
  notePopover.style.left = Math.max(10, left) + 'px';
  notePopover.style.top = Math.max(10, top) + 'px';
  notePopoverText.focus();
}

function closeNotePopover() {
  notePopover.classList.remove('open');
  currentNoteChip = null;
}

notePopoverText.addEventListener('input', () => {
  if (!currentNoteChip) return;
  currentNoteChip.dataset.note = notePopoverText.value;
  currentNoteChip.title = notePopoverText.value;
  const ms = document.getElementById('manuscript');
  const { scene } = findScene(activeChapterId, activeSceneId);
  if (ms && scene) scene.content = ms.innerHTML;
  saveProjectDebounced();
});

document.getElementById('note-popover-done').addEventListener('click', closeNotePopover);

document.getElementById('note-popover-delete').addEventListener('click', () => {
  if (currentNoteChip) {
    currentNoteChip.remove();
    const ms = document.getElementById('manuscript');
    const { scene } = findScene(activeChapterId, activeSceneId);
    if (ms && scene) {
      scene.content = ms.innerHTML;
      const wc = document.getElementById('word-count');
      if (wc) wc.textContent = wordCountLabel(countWords(ms.innerHTML), scene.target);
    }
    saveProjectDebounced();
  }
  closeNotePopover();
});

// Close popover when clicking outside it (and not on a chip)
document.addEventListener('mousedown', e => {
  if (!notePopover.classList.contains('open')) return;
  if (notePopover.contains(e.target)) return;
  if (e.target.closest('.inline-note')) return;
  closeNotePopover();
});

// Add chapter
document.getElementById('add-chapter').addEventListener('click', () => {
  flushEditor();
  const chapter = { id: Date.now(), title: 'Neues Kapitel', collapsed: false, scenes: [] };
  writing.chapters.push(chapter);
  saveProject();
  renderChapterTree();
  // focus the new chapter title
  const input = chapterTree.querySelector(`.chapter-block[data-chapter="${chapter.id}"] .chapter-title`);
  if (input) { input.focus(); input.select(); }
});

// ══════════════════════════════════
// ── BRAINSTORMING (free canvas) ──
// ══════════════════════════════════
const bsCanvas = document.getElementById('bs-canvas');
const bsCanvasWrap = document.getElementById('bs-canvas-wrap');
const bsLinks = document.getElementById('bs-links');
const bsHint = document.getElementById('bs-hint');
const SVGNS = 'http://www.w3.org/2000/svg';
const BS_PALETTE = ['#c8a2ff', '#ffd479', '#7ee0a0', '#7ec8ff', '#ff9eb1'];

let linkingFrom = null;
const noteEls = {}; // id -> element

function setBsHint(text) {
  bsHint.textContent = text || '';
}

const BS_NOTE_W = 210; // matches .bs-note width in CSS
const BS_NOTE_MIN_W = 140;
const BS_NOTE_MAX_W = 520;
const BS_PAD    = 80;  // padding beyond the furthest note

// ── Canvas zoom ──
// CSS `zoom` scales layout too, so the scrollable area stays correct without
// extra bookkeeping. Mouse deltas and scroll offsets are in *screen* pixels
// and must be divided by the zoom factor to land in canvas coordinates.
const BS_ZOOM_MIN = 0.4, BS_ZOOM_MAX = 2, BS_ZOOM_STEP = 0.1;
function bsZoom() { return uiPrefs.bsZoom || 1; }

function applyBsZoom() {
  bsCanvas.style.zoom = bsZoom();
  const label = document.getElementById('bs-zoom-label');
  if (label) label.textContent = Math.round(bsZoom() * 100) + '%';
  expandCanvas();
}

function setBsZoom(z) {
  uiPrefs.bsZoom = Math.round(clamp(z, BS_ZOOM_MIN, BS_ZOOM_MAX) * 10) / 10;
  saveUiPrefs();
  applyBsZoom();
}

document.getElementById('bs-zoom-in').addEventListener('click', () => setBsZoom(bsZoom() + BS_ZOOM_STEP));
document.getElementById('bs-zoom-out').addEventListener('click', () => setBsZoom(bsZoom() - BS_ZOOM_STEP));
document.getElementById('bs-zoom-label').addEventListener('click', () => setBsZoom(1));

// Ctrl/Cmd + Mausrad zoomt das Board statt der Browserseite.
document.getElementById('bs-canvas-wrap').addEventListener('wheel', e => {
  if (!e.ctrlKey && !e.metaKey) return;
  e.preventDefault();
  setBsZoom(bsZoom() + (e.deltaY < 0 ? BS_ZOOM_STEP : -BS_ZOOM_STEP));
}, { passive: false });

applyBsZoom(); // restore the saved zoom on boot

// ── Multi-select: drag a rectangle on empty canvas, move notes as a group ──
const bsSelected = new Set();

function bsClearSelection() {
  bsSelected.clear();
  bsCanvas.querySelectorAll('.bs-note.bs-selected').forEach(el => el.classList.remove('bs-selected'));
}

function bsApplySelectionClasses() {
  brainstorm.notes.forEach(n => {
    const el = noteEls[n.id];
    if (el) el.classList.toggle('bs-selected', bsSelected.has(n.id));
  });
}

bsCanvas.addEventListener('mousedown', e => {
  if (e.button !== 0) return;
  if (e.target !== bsCanvas && e.target !== bsLinks) return; // only empty areas
  e.preventDefault();
  const z = bsZoom();
  const rect = bsCanvas.getBoundingClientRect(); // visual (zoomed) box
  const startX = (e.clientX - rect.left) / z;
  const startY = (e.clientY - rect.top) / z;
  let marquee = null;
  let moved = false;

  function move(ev) {
    const curX = (ev.clientX - rect.left) / z;
    const curY = (ev.clientY - rect.top) / z;
    if (!moved && Math.abs(curX - startX) < 4 && Math.abs(curY - startY) < 4) return;
    moved = true;
    if (!marquee) {
      marquee = document.createElement('div');
      marquee.className = 'bs-marquee';
      bsCanvas.appendChild(marquee);
    }
    const x = Math.min(startX, curX), y = Math.min(startY, curY);
    const w = Math.abs(curX - startX), h = Math.abs(curY - startY);
    Object.assign(marquee.style, { left: x + 'px', top: y + 'px', width: w + 'px', height: h + 'px' });
    // live highlight: every note whose box intersects the rectangle
    bsSelected.clear();
    brainstorm.notes.forEach(n => {
      const el = noteEls[n.id];
      if (!el) return;
      const nx = n.x || 0, ny = n.y || 0;
      if (nx < x + w && nx + el.offsetWidth > x && ny < y + h && ny + el.offsetHeight > y) bsSelected.add(n.id);
    });
    bsApplySelectionClasses();
  }
  function up() {
    document.removeEventListener('mousemove', move);
    document.removeEventListener('mouseup', up);
    if (marquee) marquee.remove();
    if (!moved) bsClearSelection(); // plain click on empty space deselects
  }
  document.addEventListener('mousemove', move);
  document.addEventListener('mouseup', up);
});

function expandCanvas() {
  const wrapW = bsCanvasWrap.clientWidth / bsZoom();
  const wrapH = bsCanvasWrap.clientHeight / bsZoom();
  let maxX = wrapW, maxY = wrapH;
  brainstorm.notes.forEach(n => {
    const el = noteEls[n.id];
    const h = el ? el.offsetHeight : 100;
    const w = el ? el.offsetWidth : BS_NOTE_W;
    maxX = Math.max(maxX, (n.x || 0) + w + BS_PAD);
    maxY = Math.max(maxY, (n.y || 0) + h + BS_PAD);
  });
  bsCanvas.style.width  = maxX + 'px';
  bsCanvas.style.height = maxY + 'px';
  bsLinks.setAttribute('width',  maxX);
  bsLinks.setAttribute('height', maxY);
}

function renderBrainstorm() {
  // remove existing note elements (keep the svg)
  bsCanvas.querySelectorAll('.bs-note, .bs-empty').forEach(n => n.remove());
  for (const k in noteEls) delete noteEls[k];

  if (!brainstorm.notes.length) {
    const empty = document.createElement('div');
    empty.className = 'bs-empty';
    empty.innerHTML = t('notes.empty').replace(/\n/g, '<br>');
    bsCanvas.appendChild(empty);
  }

  brainstorm.notes.forEach(note => bsCanvas.appendChild(createNoteEl(note)));
  drawLinks();
  requestAnimationFrame(expandCanvas);
}

function createNoteEl(note) {
  const el = document.createElement('div');
  el.className = 'bs-note';
  el.dataset.id = note.id;
  el.style.left = (note.x || 0) + 'px';
  el.style.top = (note.y || 0) + 'px';
  el.style.setProperty('--note', note.color || BS_PALETTE[0]);
  if (bsSelected.has(note.id)) el.classList.add('bs-selected'); // survive re-renders
  applyNoteScale(el, note);

  el.innerHTML = `
    <div class="bs-note-header">
      <button class="bs-note-swatch" title="${t('timeline.change.color')}"></button>
      <div class="bs-note-spacer"></div>
      <label class="bs-note-btn img" title="${t('notes.btn.image')}">&#128247;<input type="file" accept="image/*" class="bs-note-img-input" style="display:none"></label>
      <button class="bs-note-btn hyperlink" title="${t('notes.btn.hyperlink')}">&#127760;</button>
      <button class="bs-note-btn ref" title="${t('notes.btn.ref')}">&#128278;</button>
      <button class="bs-note-btn link" title="${t('notes.btn.link')}">&#128279;</button>
      <button class="bs-note-btn del" title="${t('notes.btn.delete')}">&times;</button>
    </div>
    <div class="bs-note-img-wrap"></div>
    <textarea class="bs-note-text" placeholder="${t('notes.note.placeholder')}">${ideaEsc(note.text)}</textarea>
    <div class="bs-note-refs"></div>
    <div class="bs-note-links"></div>
    <div class="bs-note-resize" title="${t('notes.btn.resize')}"></div>
  `;

  const textarea = el.querySelector('.bs-note-text');
  requestAnimationFrame(() => autoResize(textarea));
  textarea.addEventListener('input', () => {
    note.text = textarea.value;
    autoResize(textarea);
    drawLinks();
    saveProjectDebounced();
  });

  // Image: render existing, and wire the header picker
  const imgWrap = el.querySelector('.bs-note-img-wrap');
  function renderNoteImage() {
    imgWrap.innerHTML = '';
    if (!note.image) return;
    const img = document.createElement('img');
    img.className = 'bs-note-img';
    img.src = note.image;
    img.alt = '';
    const rm = document.createElement('button');
    rm.className = 'bs-note-img-rm';
    rm.title = t('notes.image.remove');
    rm.textContent = '×';
    rm.addEventListener('click', e => {
      e.stopPropagation();
      note.image = '';
      renderNoteImage();
      drawLinks();
      saveProject();
    });
    imgWrap.appendChild(img);
    imgWrap.appendChild(rm);
  }
  renderNoteImage();

  const imgInput = el.querySelector('.bs-note-img-input');
  imgInput.addEventListener('click', e => e.stopPropagation());
  imgInput.addEventListener('change', () => {
    const file = imgInput.files && imgInput.files[0];
    if (!file) return;
    const reader = new FileReader();
    reader.onload = () => {
      note.image = reader.result;
      renderNoteImage();
      drawLinks();
      saveProject();
    };
    reader.readAsDataURL(file);
    imgInput.value = '';
  });

  // Hyperlinks: attach one or more clickable links to the note
  const linksWrap = el.querySelector('.bs-note-links');
  if (!Array.isArray(note.hyperlinks)) note.hyperlinks = [];
  const editingLinks = new WeakSet();

  function renderNoteLinks() {
    linksWrap.innerHTML = '';
    note.hyperlinks.forEach(lk => {
      const row = document.createElement('div');
      row.className = 'bs-note-link';
      if (editingLinks.has(lk)) {
        const label = document.createElement('input');
        label.type = 'text';
        label.className = 'bs-note-link-input label';
        label.placeholder = t('notes.hyperlink.label');
        label.value = lk.label || '';
        const url = document.createElement('input');
        url.type = 'url';
        url.className = 'bs-note-link-input url';
        url.placeholder = t('notes.hyperlink.url');
        url.value = lk.url || '';
        const done = document.createElement('button');
        done.className = 'bs-note-link-done';
        done.textContent = '✓';
        done.title = t('notes.hyperlink.done');
        const commit = () => {
          lk.url = normalizeUrl(url.value.trim());
          lk.label = label.value.trim();
          if (!lk.url) note.hyperlinks = note.hyperlinks.filter(x => x !== lk);
          editingLinks.delete(lk);
          renderNoteLinks();
          drawLinks();
          expandCanvas();
          saveProject();
        };
        const cancel = () => {
          if (!lk.url) note.hyperlinks = note.hyperlinks.filter(x => x !== lk);
          editingLinks.delete(lk);
          renderNoteLinks();
          drawLinks();
          expandCanvas();
        };
        [label, url].forEach(inp => {
          inp.addEventListener('click', e => e.stopPropagation());
          inp.addEventListener('keydown', e => {
            if (e.key === 'Enter') { e.preventDefault(); commit(); }
            else if (e.key === 'Escape') { e.preventDefault(); cancel(); }
          });
        });
        done.addEventListener('click', e => { e.stopPropagation(); commit(); });
        row.appendChild(label);
        row.appendChild(url);
        row.appendChild(done);
      } else {
        const a = document.createElement('a');
        a.className = 'bs-note-link-a';
        a.href = lk.url;
        a.target = '_blank';
        a.rel = 'noopener noreferrer';
        a.textContent = lk.label || lk.url;
        a.title = lk.url;
        a.addEventListener('click', e => e.stopPropagation());
        const edit = document.createElement('button');
        edit.className = 'bs-note-link-edit';
        edit.textContent = '✎';
        edit.title = t('notes.hyperlink.edit');
        edit.addEventListener('click', e => {
          e.stopPropagation();
          editingLinks.add(lk);
          renderNoteLinks();
        });
        const rm = document.createElement('button');
        rm.className = 'bs-note-link-rm';
        rm.textContent = '×';
        rm.title = t('notes.hyperlink.remove');
        rm.addEventListener('click', e => {
          e.stopPropagation();
          note.hyperlinks = note.hyperlinks.filter(x => x !== lk);
          renderNoteLinks();
          drawLinks();
          expandCanvas();
          saveProject();
        });
        row.appendChild(a);
        row.appendChild(edit);
        row.appendChild(rm);
      }
      linksWrap.appendChild(row);
    });
  }
  renderNoteLinks();

  // Internal references: chips that jump to a scene, character, or world entry
  const refsWrap = el.querySelector('.bs-note-refs');
  if (!Array.isArray(note.refs)) note.refs = [];
  const REF_ICONS = { scene: '\u{1F4C4}', char: '\u{1F464}', world: '\u{1F30D}' };

  function renderNoteRefs() {
    refsWrap.innerHTML = '';
    note.refs.forEach(ref => {
      const target = resolveRef(ref);
      if (!target) return; // target was deleted — chip simply disappears
      const row = document.createElement('div');
      row.className = 'bs-note-ref';
      const go = document.createElement('button');
      go.className = 'bs-note-ref-a';
      go.textContent = (REF_ICONS[ref.type] || '') + ' ' + target.label;
      go.title = t('notes.btn.ref');
      go.addEventListener('click', e => {
        e.stopPropagation();
        goToRef(ref);
      });
      const rm = document.createElement('button');
      rm.className = 'bs-note-ref-rm';
      rm.textContent = '×';
      rm.title = t('notes.ref.remove');
      rm.addEventListener('click', e => {
        e.stopPropagation();
        note.refs = note.refs.filter(x => x !== ref);
        renderNoteRefs();
        drawLinks();
        expandCanvas();
        saveProject();
      });
      row.appendChild(go);
      row.appendChild(rm);
      refsWrap.appendChild(row);
    });
  }
  renderNoteRefs();

  el.querySelector('.bs-note-btn.ref').addEventListener('click', e => {
    e.stopPropagation();
    openRefPicker(ref => {
      if (!note.refs.some(r => r.type === ref.type && r.id === ref.id)) note.refs.push(ref);
      renderNoteRefs();
      drawLinks();
      expandCanvas();
      saveProject();
    });
  });

  el.querySelector('.bs-note-btn.hyperlink').addEventListener('click', e => {
    e.stopPropagation();
    const lk = { url: '', label: '' };
    note.hyperlinks.push(lk);
    editingLinks.add(lk);
    renderNoteLinks();
    const urlInput = linksWrap.querySelector('.bs-note-link:last-child .bs-note-link-input.url');
    if (urlInput) urlInput.focus();
    drawLinks();
    expandCanvas();
  });

  // Color cycle
  el.querySelector('.bs-note-swatch').addEventListener('click', () => {
    const idx = BS_PALETTE.indexOf(note.color);
    note.color = BS_PALETTE[(idx + 1) % BS_PALETTE.length];
    el.style.setProperty('--note', note.color);
    saveProjectDebounced();
  });

  // Delete note (and its links)
  el.querySelector('.bs-note-btn.del').addEventListener('click', () => {
    brainstorm.notes = brainstorm.notes.filter(n => n.id !== note.id);
    brainstorm.links = brainstorm.links.filter(l => l.from !== note.id && l.to !== note.id);
    if (linkingFrom === note.id) cancelLinking();
    saveProject();
    renderBrainstorm();
  });

  // Keyboard: tab to a note, arrows move it (Shift = fine steps), Delete
  // removes it (confirmed — no drag-out-of-trouble on the keyboard), Esc blurs.
  el.tabIndex = 0;
  el.addEventListener('keydown', e => {
    if (e.target !== el) return; // typing in the textarea keeps its keys
    if (e.key === 'Escape') { el.blur(); return; }
    if (e.key === 'Delete' || e.key === 'Backspace') {
      e.preventDefault();
      if (confirm(t('notes.confirm.delete'))) el.querySelector('.bs-note-btn.del').click();
      return;
    }
    const step = e.shiftKey ? 1 : 10;
    const dx = e.key === 'ArrowLeft' ? -step : e.key === 'ArrowRight' ? step : 0;
    const dy = e.key === 'ArrowUp' ? -step : e.key === 'ArrowDown' ? step : 0;
    if (!dx && !dy) return;
    e.preventDefault();
    note.x = Math.max(0, (note.x || 0) + dx);
    note.y = Math.max(0, (note.y || 0) + dy);
    el.style.left = note.x + 'px';
    el.style.top = note.y + 'px';
    drawLinks();
    saveProjectDebounced();
  });

  // Start linking
  el.querySelector('.bs-note-btn.link').addEventListener('click', e => {
    e.stopPropagation();
    if (linkingFrom === note.id) { cancelLinking(); return; }
    linkingFrom = note.id;
    bsCanvas.classList.add('linking');
    document.querySelectorAll('.bs-note').forEach(n => {
      n.classList.toggle('linking-from', n.dataset.id == note.id);
      if (n.dataset.id != note.id) n.classList.add('link-target');
    });
    setBsHint('Klicke eine andere Notiz, um sie zu verbinden (Esc zum Abbrechen)');
  });

  // Complete linking when clicking a target note
  el.addEventListener('click', () => {
    if (linkingFrom && linkingFrom !== note.id) {
      addLink(linkingFrom, note.id);
      cancelLinking();
    }
  });

  // Drag via header — a selected note drags the whole selection along
  const header = el.querySelector('.bs-note-header');
  header.addEventListener('mousedown', e => {
    if (e.target.closest('.bs-note-btn') || e.target.closest('.bs-note-swatch')) return;
    e.preventDefault();
    const startX = e.clientX, startY = e.clientY;
    if (!bsSelected.has(note.id)) bsClearSelection(); // dragging an unselected note breaks the group
    const group = bsSelected.has(note.id)
      ? brainstorm.notes.filter(n => bsSelected.has(n.id))
      : [note];
    const origins = group.map(n => ({ n, x: n.x || 0, y: n.y || 0 }));
    el.style.zIndex = 10;

    function move(ev) {
      const dx = (ev.clientX - startX) / bsZoom();
      const dy = (ev.clientY - startY) / bsZoom();
      origins.forEach(o => {
        o.n.x = Math.max(0, o.x + dx);
        o.n.y = Math.max(0, o.y + dy);
        const gel = noteEls[o.n.id];
        if (gel) { gel.style.left = o.n.x + 'px'; gel.style.top = o.n.y + 'px'; }
      });
      drawLinks();
      expandCanvas();
    }
    function up() {
      document.removeEventListener('mousemove', move);
      document.removeEventListener('mouseup', up);
      el.style.zIndex = '';
      saveProjectDebounced();
    }
    document.addEventListener('mousemove', move);
    document.addEventListener('mouseup', up);
  });

  // Resize / scale via bottom-right handle
  el.querySelector('.bs-note-resize').addEventListener('mousedown', e => {
    e.preventDefault();
    e.stopPropagation();
    const startX = e.clientX;
    const origW = note.w || BS_NOTE_W;
    el.style.zIndex = 10;

    function move(ev) {
      const w = Math.round(clamp(origW + (ev.clientX - startX) / bsZoom(), BS_NOTE_MIN_W, BS_NOTE_MAX_W));
      note.w = w;
      applyNoteScale(el, note);
      autoResize(textarea);
      drawLinks();
      expandCanvas();
    }
    function up() {
      document.removeEventListener('mousemove', move);
      document.removeEventListener('mouseup', up);
      el.style.zIndex = '';
      saveProjectDebounced();
    }
    document.addEventListener('mousemove', move);
    document.addEventListener('mouseup', up);
  });

  noteEls[note.id] = el;
  return el;
}

function clamp(v, min, max) { return Math.min(max, Math.max(min, v)); }

// Adds a scheme when the user typed a bare domain, leaving mailto:/other
// schemes and already-qualified URLs untouched. Empty input stays empty.
function normalizeUrl(url) {
  if (!url) return '';
  if (/^[a-z][a-z0-9+.-]*:/i.test(url) || url.startsWith('//')) return url;
  return 'https://' + url;
}

// Applies a note's stored width and scales its text/handles proportionally,
// so widening a note enlarges the whole card (a genuine "scale").
function applyNoteScale(el, note) {
  const w = note.w || BS_NOTE_W;
  el.style.width = w + 'px';
  el.style.setProperty('--note-scale', (w / BS_NOTE_W).toFixed(3));
}

function addLink(fromId, toId) {
  const exists = brainstorm.links.some(l =>
    (l.from === fromId && l.to === toId) || (l.from === toId && l.to === fromId));
  if (exists) return;
  brainstorm.links.push({ id: Date.now(), from: fromId, to: toId });
  saveProject();
  drawLinks();
}

function cancelLinking() {
  linkingFrom = null;
  bsCanvas.classList.remove('linking');
  document.querySelectorAll('.bs-note').forEach(n => n.classList.remove('linking-from', 'link-target'));
  setBsHint('');
}

function noteCenter(id) {
  const el = noteEls[id];
  if (!el) return null;
  return {
    x: el.offsetLeft + el.offsetWidth / 2,
    y: el.offsetTop + el.offsetHeight / 2
  };
}

function drawLinks() {
  // clear all line groups
  bsLinks.innerHTML = '';
  brainstorm.links.forEach(link => {
    const a = noteCenter(link.from);
    const b = noteCenter(link.to);
    if (!a || !b) return;
    const mx = (a.x + b.x) / 2, my = (a.y + b.y) / 2;

    const line = document.createElementNS(SVGNS, 'line');
    line.setAttribute('class', 'bs-link-line');
    line.setAttribute('x1', a.x); line.setAttribute('y1', a.y);
    line.setAttribute('x2', b.x); line.setAttribute('y2', b.y);

    const hit = document.createElementNS(SVGNS, 'line');
    hit.setAttribute('class', 'bs-link-hit');
    hit.setAttribute('x1', a.x); hit.setAttribute('y1', a.y);
    hit.setAttribute('x2', b.x); hit.setAttribute('y2', b.y);
    hit.addEventListener('click', () => openLinkEditor(link, mx, my));

    bsLinks.appendChild(line);
    bsLinks.appendChild(hit);

    if (link.label) {
      const label = document.createElementNS(SVGNS, 'text');
      label.setAttribute('class', 'bs-link-label');
      label.setAttribute('x', mx);
      label.setAttribute('y', my);
      label.textContent = link.label;
      label.addEventListener('click', () => openLinkEditor(link, mx, my));
      bsLinks.appendChild(label);
    }
  });
}

// Inline editor for a connection: rename its label or delete the line.
function openLinkEditor(link, x, y) {
  closeLinkEditor();
  const box = document.createElement('div');
  box.className = 'bs-link-editor';
  box.id = 'bs-link-editor';
  box.style.left = x + 'px';
  box.style.top = y + 'px';

  const input = document.createElement('input');
  input.type = 'text';
  input.className = 'bs-link-editor-input';
  input.placeholder = t('notes.link.label.placeholder');
  input.value = link.label || '';

  const del = document.createElement('button');
  del.className = 'bs-link-editor-del';
  del.title = t('notes.link.delete');
  del.innerHTML = '&times;';
  del.addEventListener('click', () => {
    brainstorm.links = brainstorm.links.filter(l => l.id !== link.id);
    closeLinkEditor();
    saveProject();
    drawLinks();
  });

  input.addEventListener('input', () => {
    link.label = input.value;
    saveProjectDebounced();
    drawLinks();
  });
  input.addEventListener('keydown', e => {
    if (e.key === 'Enter' || e.key === 'Escape') { e.preventDefault(); closeLinkEditor(); saveProject(); }
  });

  box.appendChild(input);
  box.appendChild(del);
  bsCanvas.appendChild(box);
  input.focus();
  input.select();
}

function closeLinkEditor() {
  const existing = document.getElementById('bs-link-editor');
  if (existing) existing.remove();
}

// Dismiss the link editor when clicking elsewhere on the canvas.
bsCanvas.addEventListener('mousedown', e => {
  if (!e.target.closest('.bs-link-editor') && !e.target.closest('.bs-link-hit') && !e.target.closest('.bs-link-label')) {
    closeLinkEditor();
  }
});

// Add note
document.getElementById('add-note-bs').addEventListener('click', () => {
  const note = {
    id: Date.now(),
    x: bsCanvasWrap.scrollLeft / bsZoom() + 40 + Math.floor(Math.random() * 120),
    y: bsCanvasWrap.scrollTop / bsZoom()  + 40 + Math.floor(Math.random() * 80),
    text: '',
    color: BS_PALETTE[brainstorm.notes.length % BS_PALETTE.length]
  };
  brainstorm.notes.push(note);
  saveProject();
  const empty = bsCanvas.querySelector('.bs-empty');
  if (empty) empty.remove();
  const el = createNoteEl(note);
  bsCanvas.appendChild(el);
  el.querySelector('.bs-note-text').focus();
  requestAnimationFrame(expandCanvas);
});

// Cancel linking on empty-canvas click or Esc
bsCanvas.addEventListener('click', e => {
  if (linkingFrom && (e.target === bsCanvas || e.target === bsLinks)) cancelLinking();
});
document.addEventListener('keydown', e => {
  if (e.key === 'Escape') {
    if (linkingFrom) cancelLinking();
    if (bsSelected.size) bsClearSelection();
  }
});

// ══════════════════════════════════
// ── TIMELINE (story strands) ──
// ══════════════════════════════════
const tlGrid = document.getElementById('tl-grid');
const tlWrap = document.getElementById('tl-wrap');
const TL_PALETTE = ['#c8a2ff', '#ffd479', '#7ee0a0', '#7ec8ff', '#ff9eb1'];

// Segmented view switch (two or more buttons). views: [[value, labelKey]].
function renderSegTabs(host, views, current, onPick) {
  if (!host) return;
  host.innerHTML = views.map(([v, k]) =>
    `<button class="seg-tab${v === current ? ' on' : ''}" role="tab" aria-selected="${v === current}" data-v="${v}">${t(k)}</button>`).join('');
  host.querySelectorAll('.seg-tab').forEach(b => b.addEventListener('click', () => { if (b.dataset.v !== current) onPick(b.dataset.v); }));
}

function renderTimeline() {
  const view = uiPrefs.tlView === 'chapters' ? 'chapters' : 'strands';
  renderSegTabs(document.getElementById('tl-view-tabs'),
    [['strands', 'timeline.view.strands'], ['chapters', 'timeline.view.chapters']], view, v => {
      uiPrefs.tlView = v;
      saveUiPrefs();
      renderTimeline();
    });
  const legend = document.getElementById('tl-legend');
  if (legend) {
    legend.hidden = view !== 'chapters' || !writing.chapters.length;
    legend.textContent = t('timeline.ch.legend').replace('{n}', PROMISE_QUIET);
  }
  tlWrap.classList.toggle('tlc-mode', view === 'chapters');
  if (view === 'chapters') { renderTimelineChapters(); return; }

  tlGrid.innerHTML = '';
  const cols = timeline.columns;
  const ncols = cols.length;

  tlGrid.style.gridTemplateColumns = `160px repeat(${ncols}, 190px) 70px`;

  // ── Header row ──
  const corner = document.createElement('div');
  corner.className = 'tl-corner tl-colhead';
  tlGrid.appendChild(corner);

  cols.forEach(col => {
    const head = document.createElement('div');
    head.className = 'tl-colhead';
    head.innerHTML = `
      <button class="tl-col-del" title="${t('timeline.delete.col')}">&times;</button>
      <input class="tl-colhead-input" value="${(col.title || '').replace(/"/g, '&quot;')}" placeholder="${t('timeline.col.placeholder')}">
    `;
    head.querySelector('.tl-colhead-input').addEventListener('input', e => {
      col.title = e.target.value;
      saveProjectDebounced();
    });
    head.querySelector('.tl-col-del').addEventListener('click', () => {
      timeline.columns = timeline.columns.filter(c => c.id !== col.id);
      timeline.rows.forEach(r => {
        delete r.cells[col.id];
        if (r.cellLinks) delete r.cellLinks[col.id];
      });
      saveProject();
      renderTimeline();
    });
    tlGrid.appendChild(head);
  });

  // add-column button (header, last cell)
  const addColCell = document.createElement('div');
  addColCell.className = 'tl-addcol';
  addColCell.innerHTML = `<button class="tl-add-btn" title="${t('timeline.add.col')}">+</button>`;
  addColCell.querySelector('.tl-add-btn').addEventListener('click', addColumn);
  tlGrid.appendChild(addColCell);

  // ── Strand rows ──
  let tlDragId = null;

  timeline.rows.forEach(row => {
    if (!row.cells) row.cells = {};

    const label = document.createElement('div');
    label.className = 'tl-rowlabel';
    label.draggable = true;
    label.dataset.rowId = row.id;
    label.innerHTML = `
      <span class="tl-row-handle" title="Drag to reorder">⠿</span>
      <button class="tl-row-swatch" title="${t('timeline.change.color')}"></button>
      <input class="tl-rowlabel-input" value="${(row.title || '').replace(/"/g, '&quot;')}" placeholder="${t('timeline.row.placeholder')}">
      <button class="tl-row-del" title="${t('timeline.delete.row')}">&times;</button>
    `;
    label.style.setProperty('--row', row.color || TL_PALETTE[0]);

    label.addEventListener('dragstart', e => {
      tlDragId = row.id;
      e.dataTransfer.effectAllowed = 'move';
      setTimeout(() => label.classList.add('tl-row-dragging'), 0);
    });
    label.addEventListener('dragend', () => {
      tlDragId = null;
      label.classList.remove('tl-row-dragging');
      document.querySelectorAll('.tl-rowlabel').forEach(el => el.classList.remove('tl-row-drag-over'));
    });
    label.addEventListener('dragover', e => {
      if (tlDragId == null || tlDragId === row.id) return;
      e.preventDefault();
      e.dataTransfer.dropEffect = 'move';
      document.querySelectorAll('.tl-rowlabel').forEach(el => el.classList.remove('tl-row-drag-over'));
      label.classList.add('tl-row-drag-over');
    });
    label.addEventListener('dragleave', () => {
      label.classList.remove('tl-row-drag-over');
    });
    label.addEventListener('drop', e => {
      e.preventDefault();
      label.classList.remove('tl-row-drag-over');
      if (tlDragId == null || tlDragId === row.id) return;
      const fromIdx = timeline.rows.findIndex(r => r.id === tlDragId);
      const toIdx   = timeline.rows.findIndex(r => r.id === row.id);
      if (fromIdx === -1 || toIdx === -1) return;
      const [moved] = timeline.rows.splice(fromIdx, 1);
      timeline.rows.splice(toIdx, 0, moved);
      saveProject();
      renderTimeline();
    });

    label.querySelector('.tl-rowlabel-input').addEventListener('input', e => {
      row.title = e.target.value;
      saveProjectDebounced();
    });
    label.querySelector('.tl-row-swatch').addEventListener('click', () => {
      const idx = TL_PALETTE.indexOf(row.color);
      row.color = TL_PALETTE[(idx + 1) % TL_PALETTE.length];
      saveProject();
      renderTimeline();
    });
    label.querySelector('.tl-row-del').addEventListener('click', () => {
      timeline.rows = timeline.rows.filter(r => r.id !== row.id);
      saveProject();
      renderTimeline();
    });
    tlGrid.appendChild(label);

    cols.forEach(col => {
      const cell = document.createElement('div');
      cell.className = 'tl-cell';
      cell.style.setProperty('--row', row.color || TL_PALETTE[0]);
      const hasCard = Object.prototype.hasOwnProperty.call(row.cells, col.id);

      if (hasCard) {
        const card = document.createElement('div');
        card.className = 'tl-card';
        let linkedScene = (row.cellLinks && row.cellLinks[col.id] != null)
          ? findSceneAnywhere(row.cellLinks[col.id]) : {};
        if (row.cellLinks && row.cellLinks[col.id] != null && !linkedScene.scene) {
          delete row.cellLinks[col.id]; // scene was deleted
          linkedScene = {};
        }
        card.innerHTML = `
          <button class="tl-card-del" title="${t('timeline.delete.card')}">&times;</button>
          <textarea class="tl-card-text" placeholder="${t('timeline.card.placeholder')}">${ideaEsc(row.cells[col.id])}</textarea>
          <div class="tl-card-scene">${linkedScene.scene
            ? `<button class="tl-scene-chip" title="${t('beats.drafted.jump')}">&#10003; ${ideaEsc(linkedScene.scene.title || t('writing.untitled.scene'))}</button>
               <button class="tl-scene-unlink" title="${t('beats.unlink')}">&times;</button>`
            : `<button class="tl-scene-link" title="${t('picker.scene.title')}">&#128279; ${t('timeline.link.scene')}</button>`}</div>
        `;
        const ta = card.querySelector('.tl-card-text');
        requestAnimationFrame(() => autoResize(ta));
        ta.addEventListener('input', () => {
          row.cells[col.id] = ta.value;
          autoResize(ta);
          saveProjectDebounced();
        });
        card.querySelector('.tl-card-del').addEventListener('click', () => {
          delete row.cells[col.id];
          if (row.cellLinks) delete row.cellLinks[col.id];
          saveProject();
          renderTimeline();
        });
        const chip = card.querySelector('.tl-scene-chip');
        if (chip) chip.addEventListener('click', () => {
          switchPage('writing');
          selectScene(linkedScene.chapter.id, linkedScene.scene.id);
        });
        const unlink = card.querySelector('.tl-scene-unlink');
        if (unlink) unlink.addEventListener('click', () => {
          delete row.cellLinks[col.id];
          saveProject();
          renderTimeline();
        });
        const linkBtn = card.querySelector('.tl-scene-link');
        if (linkBtn) linkBtn.addEventListener('click', () => openScenePicker(scId => {
          row.cellLinks = row.cellLinks || {};
          row.cellLinks[col.id] = scId;
          saveProject();
          renderTimeline();
        }));
        cell.appendChild(card);
      } else {
        cell.classList.add('empty');
        cell.addEventListener('click', () => {
          row.cells[col.id] = '';
          saveProject();
          renderTimeline();
          const newCell = tlGrid.querySelector(`.tl-cell[data-row="${row.id}"][data-col="${col.id}"] .tl-card-text`);
          if (newCell) newCell.focus();
        });
      }
      cell.dataset.row = row.id;
      cell.dataset.col = col.id;
      tlGrid.appendChild(cell);
    });

    // filler under the add-column track
    const filler = document.createElement('div');
    tlGrid.appendChild(filler);
  });

  // ── Footer: add-row ──
  const addRowCell = document.createElement('div');
  addRowCell.className = 'tl-addrow';
  addRowCell.innerHTML = `<button class="tl-add-btn" title="${t('timeline.add.row')}">+</button>`;
  addRowCell.querySelector('.tl-add-btn').addEventListener('click', addRow);
  tlGrid.appendChild(addRowCell);

  // empty-state hint
  if (ncols === 0 && timeline.rows.length === 0) {
    const hint = document.createElement('div');
    hint.style.cssText = 'grid-column:1 / -1; padding:40px 20px; text-align:center; color:var(--text-muted); font-size:14px; line-height:1.7;';
    hint.innerHTML = t('timeline.hint').replace(/\n/g, '<br>').replace(/\+/g, '<strong>+</strong>');
    tlGrid.appendChild(hint);
  }
}

function addColumn() {
  timeline.columns.push({ id: Date.now(), title: t('timeline.col.placeholder') + ' ' + (timeline.columns.length + 1) });
  saveProject();
  renderTimeline();
}

function addRow() {
  timeline.rows.push({
    id: Date.now(),
    title: t('timeline.new.row'),
    color: TL_PALETTE[timeline.rows.length % TL_PALETTE.length],
    cells: {}
  });
  saveProject();
  renderTimeline();
  const inputs = tlGrid.querySelectorAll('.tl-rowlabel-input');
  const last = inputs[inputs.length - 1];
  if (last) { last.focus(); last.select(); }
}

// ══════════════════════════════════
// ── BOOK COVER (project sidebar) ──
// ══════════════════════════════════
const coverFileInput = document.createElement('input');
coverFileInput.type = 'file';
coverFileInput.accept = 'image/*';
coverFileInput.style.display = 'none';
document.body.appendChild(coverFileInput);

function renderCover() {
  const el = document.getElementById('proj-cover');
  if (!el) return;
  if (!bookCover) {
    el.className = 'proj-cover empty';
    el.innerHTML = `<button class="proj-cover-add" id="cover-add" title="${t('cover.add.title')}">${t('cover.add')}</button>`;
    el.querySelector('#cover-add').addEventListener('click', () => coverFileInput.click());
    return;
  }
  el.className = 'proj-cover';
  el.innerHTML = `
    <img src="${bookCover.image}" alt="${t('cover.alt')}">
    <div class="proj-cover-actions">
      <button class="proj-cover-btn" id="cover-replace">${t('cover.replace')}</button>
      <button class="proj-cover-btn danger" id="cover-remove">${t('cover.remove')}</button>
    </div>`;
  el.querySelector('#cover-replace').addEventListener('click', () => coverFileInput.click());
  el.querySelector('#cover-remove').addEventListener('click', () => {
    if (!confirm(t('cover.remove.confirm'))) return;
    bookCover = null;
    saveProject();
    renderCover();
  });
}

coverFileInput.addEventListener('change', async () => {
  const file = coverFileInput.files && coverFileInput.files[0];
  coverFileInput.value = '';
  if (!file) return;
  const result = await uploadImage(file);
  if (typeof result.path !== 'string' || !result.path.startsWith('data:image/')) return;
  bookCover = { id: 'cover', image: result.path };
  saveProject();
  renderCover();
});

// ══════════════════════════════════
// ── PLOT NOTES (categorised planning board) ──
// ══════════════════════════════════
// One column per category; notes are plain text with an optional "settled"
// tick, links to scenes/characters/places, and clickable web links.
// Order in plotNotes.notes is the display order within each column.
const PLOT_BUILTIN_KEYS = ['ideas', 'questions', 'research', 'sources'];
const PLOT_COLORS = ['var(--c-amber)', 'var(--c-rose)', 'var(--c-teal)', 'var(--c-blue)',
  'var(--c-purple)', 'var(--c-sage)', 'var(--c-terracotta)', 'var(--c-violet)'];
const PLOT_REF_ICONS = { scene: '\u{1F4C4}', char: '\u{1F464}', world: '\u{1F30D}' };
let plotHideDone = false;
let plotDragId = null;

function plotNotesFromData(d) {
  if (!d || !Array.isArray(d.categories)) return plotNotesDefault();
  const categories = d.categories
    .filter(c => c && typeof c.id === 'string')
    .map(c => {
      const cat = { id: c.id, name: typeof c.name === 'string' ? c.name : '' };
      if (PLOT_BUILTIN_KEYS.includes(c.key)) cat.key = c.key;
      if (PALETTE_KEYS.includes(c.color)) cat.color = c.color;
      return cat;
    });
  const ids = new Set(categories.map(c => c.id));
  const notes = (Array.isArray(d.notes) ? d.notes : [])
    .filter(n => n && ids.has(n.cat))
    .map(n => ({
      id: String(n.id),
      cat: n.cat,
      text: typeof n.text === 'string' ? n.text : '',
      done: !!n.done,
      refs: (Array.isArray(n.refs) ? n.refs : [])
        .filter(r => r && PLOT_REF_ICONS[r.type] && typeof r.id === 'number')
        .map(r => ({ type: r.type, id: r.id })),
    }));
  return { categories, notes };
}

function plotCatName(cat) {
  return cat.name || (cat.key ? t('plot.cat.' + cat.key) : t('plot.cat.new'));
}

function plotCatColor(cat) {
  if (cat.color) return paletteColor(cat.color);
  if (cat.key) return PLOT_COLORS[PLOT_BUILTIN_KEYS.indexOf(cat.key)];
  let h = 0;
  for (const ch of cat.id) h = (h * 31 + ch.charCodeAt(0)) | 0;
  return PLOT_COLORS[4 + Math.abs(h) % 4];
}

// Moves a note into a category, before another note (or to the column's end).
function plotMoveNote(id, catId, beforeId) {
  const i = plotNotes.notes.findIndex(n => n.id === id);
  if (i < 0) return;
  const [note] = plotNotes.notes.splice(i, 1);
  note.cat = catId;
  let at = beforeId ? plotNotes.notes.findIndex(n => n.id === beforeId) : -1;
  if (at < 0) {
    let last = -1;
    plotNotes.notes.forEach((n, k) => { if (n.cat === catId) last = k; });
    at = last + 1 || plotNotes.notes.length;
  }
  plotNotes.notes.splice(at, 0, note);
}

function renderPlotNotes() {
  const page = document.getElementById('page-plot');
  if (!page) return;
  const view = uiPrefs.plotView === 'promises' ? 'promises' : 'board';
  const tabs = host => renderSegTabs(host, [['board', 'promise.tab.board'], ['promises', 'promise.tab.list']], view, v => {
    uiPrefs.plotView = v;
    saveUiPrefs();
    renderPlotNotes();
  });
  if (view === 'promises') {
    page.innerHTML = `
      <div class="page-header">
        <h1>${t('nav.plot')}</h1>
        <div class="seg-tabs" role="tablist"></div>
      </div>
      <div class="pr-view"></div>`;
    tabs(page.querySelector('.seg-tabs'));
    renderPromisesView(page.querySelector('.pr-view'));
    return;
  }
  page.innerHTML = `
    <div class="page-header">
      <div>
        <h1>${t('nav.plot')}</h1>
        <p class="plot-intro">${t('plot.intro')}</p>
      </div>
      <div class="seg-tabs" role="tablist"></div>
      <div class="plot-toolbar">
        <label class="plot-hide-done"><input type="checkbox" id="plot-hide-done" ${plotHideDone ? 'checked' : ''}> ${t('plot.hide.done')}</label>
        <button class="btn-primary" id="plot-add-cat">${t('plot.cat.add')}</button>
      </div>
    </div>
    <div class="plot-board" id="plot-board"></div>`;
  tabs(page.querySelector('.seg-tabs'));

  page.querySelector('#plot-hide-done').addEventListener('change', e => {
    plotHideDone = e.target.checked;
    renderPlotNotes();
  });
  page.querySelector('#plot-add-cat').addEventListener('click', () => {
    const cat = { id: 'pc-' + ideaGenId(), name: '' };
    plotNotes.categories.push(cat);
    saveProject();
    renderPlotNotes();
    const inp = page.querySelector(`.plot-col[data-cat="${cat.id}"] .plot-col-name`);
    if (inp) inp.focus();
  });

  const board = page.querySelector('#plot-board');
  if (!plotNotes.categories.length) {
    board.innerHTML = `<div class="empty-state">${t('plot.empty')}</div>`;
    return;
  }
  plotNotes.categories.forEach(cat => board.appendChild(renderPlotColumn(cat)));
  requestAnimationFrame(() => board.querySelectorAll('.plot-text').forEach(autoResize));
}

function renderPlotColumn(cat) {
  const col = document.createElement('section');
  col.className = 'plot-col';
  col.dataset.cat = cat.id;
  col.style.setProperty('--plot-color', plotCatColor(cat));
  const notes = plotNotes.notes.filter(n => n.cat === cat.id);
  const visible = plotHideDone ? notes.filter(n => !n.done) : notes;
  col.innerHTML = `
    <header class="plot-col-head">
      <button class="plot-col-dot" title="${t('color.pick')}" aria-label="${t('color.pick')}"></button>
      <input class="plot-col-name" value="${ideaEsc(plotCatName(cat))}" placeholder="${t('plot.cat.name')}" aria-label="${t('plot.cat.name')}">
      <span class="plot-col-count">${notes.length}</span>
      <button class="tree-icon-btn del plot-col-del" title="${t('plot.cat.delete')}" aria-label="${t('plot.cat.delete')}">&times;</button>
    </header>
    ${cat.key && !cat.name ? `<p class="plot-col-hint">${t('plot.cat.' + cat.key + '.hint')}</p>` : ''}
    <div class="plot-cards"></div>
    <button class="plot-add">${t('plot.note.add')}</button>`;

  const nameInput = col.querySelector('.plot-col-name');
  nameInput.addEventListener('input', () => {
    const v = nameInput.value;
    // Typing the built-in name back (or clearing it) returns to the translated default.
    cat.name = cat.key && (!v.trim() || v.trim() === t('plot.cat.' + cat.key)) ? '' : v;
    saveProjectDebounced();
  });
  nameInput.addEventListener('keydown', e => { if (e.key === 'Enter') nameInput.blur(); });
  col.querySelector('.plot-col-dot').addEventListener('click', e => {
    openSwatchPicker(e.currentTarget, cat.color, key => {
      if (key) cat.color = key; else delete cat.color;
      saveProject();
      renderPlotNotes();
    }, { noneKey: 'color.default' });
  });

  col.querySelector('.plot-col-del').addEventListener('click', () => {
    if (notes.length && !confirm(t('plot.cat.delete.confirm').replace('{name}', plotCatName(cat)).replace('{n}', notes.length))) return;
    plotNotes.categories = plotNotes.categories.filter(c => c !== cat);
    plotNotes.notes = plotNotes.notes.filter(n => n.cat !== cat.id);
    saveProject();
    renderPlotNotes();
  });

  col.querySelector('.plot-add').addEventListener('click', () => {
    const note = { id: ideaGenId(), cat: cat.id, text: '', done: false, refs: [] };
    plotNotes.notes.push(note);
    plotMoveNote(note.id, cat.id, null); // place it at the end of this column
    saveProject();
    renderPlotNotes();
    const ta = document.querySelector(`.plot-card[data-id="${note.id}"] .plot-text`);
    if (ta) ta.focus();
  });

  const cardsEl = col.querySelector('.plot-cards');
  visible.forEach(n => cardsEl.appendChild(renderPlotCard(n)));

  // Drop target: the card under the pointer decides the position.
  const clearMarks = () => col.querySelectorAll('.drop-before').forEach(x => x.classList.remove('drop-before'));
  const dropBeforeCard = y => [...cardsEl.querySelectorAll('.plot-card:not(.dragging)')]
    .find(c => { const r = c.getBoundingClientRect(); return y < r.top + r.height / 2; });
  col.addEventListener('dragover', e => {
    if (!plotDragId) return;
    e.preventDefault();
    col.classList.add('drag-over');
    clearMarks();
    const before = dropBeforeCard(e.clientY);
    if (before) before.classList.add('drop-before');
  });
  col.addEventListener('dragleave', e => {
    if (col.contains(e.relatedTarget)) return;
    col.classList.remove('drag-over');
    clearMarks();
  });
  col.addEventListener('drop', e => {
    if (!plotDragId) return;
    e.preventDefault();
    const before = dropBeforeCard(e.clientY);
    plotMoveNote(plotDragId, cat.id, before ? before.dataset.id : null);
    plotDragId = null;
    saveProject();
    renderPlotNotes();
  });
  return col;
}

function renderPlotCard(note) {
  const card = document.createElement('div');
  card.className = 'plot-card' + (note.done ? ' done' : '');
  card.dataset.id = note.id;
  card.innerHTML = `
    <div class="plot-card-row">
      <span class="plot-drag" draggable="true" title="${t('plot.note.drag')}" aria-hidden="true">&#8942;&#8942;</span>
      <input type="checkbox" class="plot-done" ${note.done ? 'checked' : ''} title="${t('plot.note.done')}" aria-label="${t('plot.note.done')}">
      <textarea class="plot-text" rows="1" placeholder="${t('plot.note.placeholder')}" aria-label="${t('plot.note.placeholder')}">${ideaEsc(note.text)}</textarea>
      <div class="plot-card-actions">
        <button class="plot-card-btn" data-act="link" title="${t('plot.note.link')}" aria-label="${t('plot.note.link')}">&#128279;</button>
        <button class="plot-card-btn del" data-act="del" title="${t('plot.note.delete')}" aria-label="${t('plot.note.delete')}">&times;</button>
      </div>
    </div>
    <div class="plot-card-extras"></div>`;

  const ta = card.querySelector('.plot-text');
  const extras = card.querySelector('.plot-card-extras');

  // Chips for linked scenes/characters/places, plus any web links in the text.
  function renderExtras() {
    extras.innerHTML = '';
    note.refs.forEach(ref => {
      const target = resolveRef(ref);
      if (!target) return; // target deleted — the chip simply disappears
      const chip = document.createElement('span');
      chip.className = 'plot-ref';
      chip.innerHTML = `<button class="plot-ref-go">${PLOT_REF_ICONS[ref.type]} ${ideaEsc(target.label)}</button><button class="plot-ref-rm" title="${t('notes.ref.remove')}" aria-label="${t('notes.ref.remove')}">&times;</button>`;
      chip.querySelector('.plot-ref-go').addEventListener('click', () => goToRef(ref));
      chip.querySelector('.plot-ref-rm').addEventListener('click', () => {
        note.refs = note.refs.filter(r => r !== ref);
        saveProject();
        renderExtras();
      });
      extras.appendChild(chip);
    });
    const urls = [...new Set(note.text.match(/https?:\/\/[^\s<>"'()\[\]]+/g) || [])].slice(0, 5);
    urls.forEach(url => {
      let host = url;
      try { host = new URL(url).hostname.replace(/^www\./, ''); } catch {}
      const a = document.createElement('a');
      a.className = 'plot-url';
      a.href = url;
      a.target = '_blank';
      a.rel = 'noopener noreferrer';
      a.textContent = '↗ ' + host;
      a.title = url;
      extras.appendChild(a);
    });
    extras.hidden = !extras.children.length;
  }
  renderExtras();

  ta.addEventListener('input', () => {
    note.text = ta.value;
    autoResize(ta);
    saveProjectDebounced();
    renderExtras();
  });

  // Alt+↑/↓ reorders, Alt+←/→ moves to the neighbouring category.
  ta.addEventListener('keydown', e => {
    if (!e.altKey || !['ArrowUp', 'ArrowDown', 'ArrowLeft', 'ArrowRight'].includes(e.key)) return;
    e.preventDefault();
    const cats = plotNotes.categories;
    const ci = cats.findIndex(c => c.id === note.cat);
    if (e.key === 'ArrowLeft' || e.key === 'ArrowRight') {
      const target = cats[ci + (e.key === 'ArrowLeft' ? -1 : 1)];
      if (!target) return;
      plotMoveNote(note.id, target.id, null);
    } else {
      const same = plotNotes.notes.filter(n => n.cat === note.cat);
      const si = same.indexOf(note);
      if (e.key === 'ArrowUp' && si > 0) plotMoveNote(note.id, note.cat, same[si - 1].id);
      else if (e.key === 'ArrowDown' && si < same.length - 1) plotMoveNote(note.id, note.cat, same[si + 2] ? same[si + 2].id : null);
      else return;
    }
    saveProject();
    renderPlotNotes();
    const again = document.querySelector(`.plot-card[data-id="${note.id}"] .plot-text`);
    if (again) again.focus();
  });

  card.querySelector('.plot-done').addEventListener('change', e => {
    note.done = e.target.checked;
    card.classList.toggle('done', note.done);
    saveProject();
    if (plotHideDone && note.done) renderPlotNotes();
  });

  card.querySelector('[data-act="link"]').addEventListener('click', () => {
    openRefPicker(ref => {
      if (!note.refs.some(r => r.type === ref.type && r.id === ref.id)) note.refs.push(ref);
      saveProject();
      renderExtras();
    });
  });

  card.querySelector('[data-act="del"]').addEventListener('click', () => {
    if (note.text.trim() && !confirm(t('plot.note.delete.confirm'))) return;
    plotNotes.notes = plotNotes.notes.filter(n => n !== note);
    saveProject();
    renderPlotNotes();
  });

  const handle = card.querySelector('.plot-drag');
  handle.addEventListener('dragstart', e => {
    plotDragId = note.id;
    e.dataTransfer.effectAllowed = 'move';
    e.dataTransfer.setData('text/plain', 'plot:' + note.id);
    e.dataTransfer.setDragImage(card, 12, 12);
    requestAnimationFrame(() => card.classList.add('dragging'));
  });
  handle.addEventListener('dragend', () => {
    plotDragId = null;
    card.classList.remove('dragging');
    document.querySelectorAll('.plot-col.drag-over').forEach(c => c.classList.remove('drag-over'));
    document.querySelectorAll('.plot-card.drop-before').forEach(c => c.classList.remove('drop-before'));
  });
  return card;
}

// ══════════════════════════════════
// ── PROMISES (promise → progress → payoff) ──
// ══════════════════════════════════
// Every mystery, romance or quest a story opens is a promise to the reader.
// Each promise marks manuscript chapters as setup, progress or payoff; a long
// unmarked stretch means the thread has gone quiet. Edited in two places that
// share this data: the list in Plot Notes and the Timeline's chapter view.
const PROMISE_TYPES = ['mystery', 'romance', 'quest', 'conflict', 'change', 'other'];
const PROMISE_TYPE_COLORS = { mystery: 'var(--c-purple)', romance: 'var(--c-rose)', quest: 'var(--c-amber)',
  conflict: 'var(--c-terracotta)', change: 'var(--c-teal)', other: 'var(--c-blue)' };
const PROMISE_KINDS = ['setup', 'progress', 'payoff'];
const PROMISE_SYMBOLS = { setup: '◆', progress: '●', payoff: '★' };
const PROMISE_QUIET = 3; // this many unmarked chapters in a row = "gone quiet"

function promisesFromData(d) {
  if (!Array.isArray(d)) return [];
  return d.filter(p => p && typeof p === 'object').map(p => {
    const marks = {};
    if (p.marks && typeof p.marks === 'object' && !Array.isArray(p.marks)) {
      for (const [chId, kind] of Object.entries(p.marks)) if (PROMISE_KINDS.includes(kind)) marks[chId] = kind;
    }
    return {
      id: typeof p.id === 'string' ? p.id : 'pr-' + ideaGenId(),
      title: typeof p.title === 'string' ? p.title : '',
      type: PROMISE_TYPES.includes(p.type) ? p.type : 'other',
      marks,
    };
  });
}

function newPromise() {
  const p = { id: 'pr-' + ideaGenId(), title: '', type: 'mystery', marks: {} };
  promises.push(p);
  return p;
}

function promiseColor(p) { return PROMISE_TYPE_COLORS[p.type] || PROMISE_TYPE_COLORS.other; }

function chapterShortLabel(i) { return t('promise.chapter.label').replace('{n}', i + 1); }
function chapterTitleText(ch) { return textIn(ch, 'title') || ch.title || t('writing.untitled'); }

// The kind of mark a promise has in a chapter (ignores marks of deleted chapters).
function promiseMark(p, ch) { return p.marks[ch.id] || null; }

// Quiet stretches: runs of PROMISE_QUIET+ unmarked chapters after the first
// mark and before the last payoff (or, while unpaid, up to the manuscript's end).
function promiseGaps(p, chapters = writing.chapters) {
  const marked = [];
  chapters.forEach((ch, i) => { if (promiseMark(p, ch)) marked.push(i); });
  const quiet = new Map(); // chapter index → the gap it belongs to
  let longest = null;
  if (!marked.length) return { quiet, longest };
  const payoffs = marked.filter(i => promiseMark(p, chapters[i]) === 'payoff');
  const end = payoffs.length ? Math.max(...payoffs) : chapters.length;
  const stops = marked.filter(i => i <= end);
  if (!payoffs.length) stops.push(chapters.length);
  for (let k = 1; k < stops.length; k++) {
    const a = stops[k - 1], b = stops[k], len = b - a - 1;
    if (len < PROMISE_QUIET) continue;
    const gap = { len, from: a + 1, to: b - 1 };
    for (let i = a + 1; i < b; i++) quiet.set(i, gap);
    if (!longest || len > longest.len) longest = gap;
  }
  return { quiet, longest };
}

function promiseStatus(p) {
  const kinds = writing.chapters.map(ch => promiseMark(p, ch)).filter(Boolean);
  if (!kinds.length) return 'unplaced';
  return kinds.includes('payoff') ? 'paid' : 'open';
}

function promiseQuietText(gap) {
  return t('promise.quiet').replace('{n}', gap.len)
    .replace('{from}', chapterShortLabel(gap.from)).replace('{to}', chapterShortLabel(gap.to));
}

// Plot Notes → "Promises" tab: one card per promise with its three stages.
function renderPromisesView(host) {
  const chapters = writing.chapters;
  host.innerHTML = `
    <div class="pr-head">
      <p class="pr-intro">${t('promise.intro')}</p>
      <div class="pr-head-actions">
        <button class="ip-tool-btn" id="pr-to-timeline">${t('promise.to.timeline')}</button>
        <button class="btn-primary" id="pr-add">${t('promise.add')}</button>
      </div>
    </div>
    ${chapters.length ? '' : `<p class="pr-note">${t('promise.no.chapters')}</p>`}
    ${promises.length ? '' : `<div class="empty-state">${t('promise.empty')}</div>`}
    <div class="pr-list"></div>`;

  host.querySelector('#pr-add').addEventListener('click', () => {
    const p = newPromise();
    saveProject();
    renderPromisesView(host);
    const inp = host.querySelector(`.pr-card[data-id="${p.id}"] .pr-title`);
    if (inp) inp.focus();
  });
  host.querySelector('#pr-to-timeline').addEventListener('click', () => {
    uiPrefs.tlView = 'chapters';
    saveUiPrefs();
    switchPage('timeline');
  });

  const list = host.querySelector('.pr-list');
  promises.forEach(p => list.appendChild(renderPromiseCard(p, host)));
}

function renderPromiseCard(p, host) {
  const chapters = writing.chapters;
  const card = document.createElement('div');
  card.className = 'pr-card';
  card.dataset.id = p.id;
  card.style.setProperty('--pr-color', promiseColor(p));
  const status = promiseStatus(p);
  const { longest } = promiseGaps(p);
  card.innerHTML = `
    <div class="pr-card-head">
      <span class="pr-dot" aria-hidden="true"></span>
      <input class="pr-title" value="${ideaEsc(p.title)}" placeholder="${t('promise.title.placeholder')}" aria-label="${t('promise.title.placeholder')}">
      <select class="pr-type" aria-label="${t('promise.type.label')}">
        ${PROMISE_TYPES.map(ty => `<option value="${ty}"${p.type === ty ? ' selected' : ''}>${t('promise.type.' + ty)}</option>`).join('')}
      </select>
      <button class="tree-icon-btn del pr-del" title="${t('promise.delete')}" aria-label="${t('promise.delete')}">&times;</button>
    </div>
    <div class="pr-stages">
      ${PROMISE_KINDS.map(kind => `
        <div class="pr-stage" data-kind="${kind}">
          <div class="pr-stage-label"><span class="pr-sym">${PROMISE_SYMBOLS[kind]}</span> ${t('promise.kind.' + kind)}</div>
          <div class="pr-chips">${chapters.map((ch, i) => promiseMark(p, ch) === kind
            ? `<span class="pr-chip" title="${ideaEsc(chapterTitleText(ch))}">${chapterShortLabel(i)}<button class="pr-chip-rm" data-ch="${ch.id}" title="${t('promise.remove.chapter')}" aria-label="${t('promise.remove.chapter')}">&times;</button></span>`
            : '').join('')}</div>
          ${chapters.length ? `<select class="pr-add-ch" aria-label="${t('promise.add.chapter')}">
            <option value="">${t('promise.add.chapter')}</option>
            ${chapters.map((ch, i) => promiseMark(p, ch) === kind ? '' : `<option value="${ch.id}">${chapterShortLabel(i)} · ${ideaEsc(chapterTitleText(ch))}</option>`).join('')}
          </select>` : ''}
        </div>`).join('')}
    </div>
    <div class="pr-status">
      <span class="pr-badge pr-badge-${status}">${t('promise.status.' + status)}</span>
      ${longest ? `<span class="pr-quiet">&#9888; ${promiseQuietText(longest)}</span>` : ''}
    </div>`;

  card.querySelector('.pr-title').addEventListener('input', e => { p.title = e.target.value; saveProjectDebounced(); });
  card.querySelector('.pr-type').addEventListener('change', e => {
    p.type = e.target.value;
    card.style.setProperty('--pr-color', promiseColor(p));
    saveProject();
  });
  card.querySelector('.pr-del').addEventListener('click', () => {
    if ((p.title.trim() || Object.keys(p.marks).length) && !confirm(t('promise.delete.confirm'))) return;
    promises = promises.filter(x => x !== p);
    saveProject();
    renderPromisesView(host);
  });
  card.querySelectorAll('.pr-add-ch').forEach(sel => sel.addEventListener('change', () => {
    if (!sel.value) return;
    p.marks[sel.value] = sel.closest('.pr-stage').dataset.kind;
    saveProject();
    card.replaceWith(renderPromiseCard(p, host));
  }));
  card.querySelectorAll('.pr-chip-rm').forEach(btn => btn.addEventListener('click', () => {
    delete p.marks[btn.dataset.ch];
    saveProject();
    card.replaceWith(renderPromiseCard(p, host));
  }));
  return card;
}

// Timeline → "Chapters & promises": manuscript chapters as columns, a POV row,
// then one row per promise. Clicking a cell cycles progress → setup → payoff → none.
function renderTimelineChapters() {
  const chapters = writing.chapters;
  tlGrid.innerHTML = '';
  if (!chapters.length) {
    tlGrid.style.gridTemplateColumns = '1fr';
    tlGrid.innerHTML = `<div class="tlc-empty">${t('timeline.ch.empty')}</div>`;
    return;
  }
  tlGrid.style.gridTemplateColumns = `180px repeat(${chapters.length}, minmax(96px, 130px))`;
  const add = el => { tlGrid.appendChild(el); return el; };
  const div = (cls, html = '') => { const d = document.createElement('div'); d.className = cls; d.innerHTML = html; return d; };

  // Header: chapter numbers + titles (click opens the chapter's first scene).
  add(div('tlc-corner'));
  chapters.forEach((ch, i) => {
    const head = add(div('tlc-chhead'));
    const btn = document.createElement('button');
    btn.className = 'tlc-chbtn';
    btn.title = t('timeline.ch.open') + ': ' + chapterTitleText(ch);
    btn.innerHTML = `<span class="tlc-chnum">${chapterShortLabel(i)}</span><span class="tlc-chtitle">${ideaEsc(chapterTitleText(ch))}</span>`;
    btn.addEventListener('click', () => {
      const first = (ch.scenes || [])[0];
      switchPage('writing');
      if (first) selectScene(ch.id, first.id);
    });
    head.appendChild(btn);
  });

  // POV row: an explicit chapter POV wins; otherwise the scenes' POVs.
  add(div('tlc-rowlabel tlc-povlabel', `<span>${t('scene.meta.pov')}</span>`));
  const charColor = c => PLOT_COLORS[Math.max(0, characters.indexOf(c)) % PLOT_COLORS.length];
  chapters.forEach(ch => {
    const explicit = ch.pov != null ? characters.find(c => c.id === ch.pov) : null;
    const fromScenes = explicit ? [] : [...new Set((ch.scenes || []).map(s => s.pov))]
      .map(id => characters.find(c => c.id === id)).filter(Boolean);
    const cell = add(div('tlc-cell tlc-pov' + (explicit || fromScenes.length ? '' : ' empty')));
    cell.title = explicit ? t('timeline.ch.pov.set') : fromScenes.length ? t('timeline.ch.pov.fromScenes') : t('timeline.ch.pov.set');
    const shown = explicit ? [explicit] : fromScenes;
    cell.innerHTML = shown.length
      ? shown.map(c => `<span class="tlc-pov-chip${explicit ? ' explicit' : ''}" style="--pov:${charColor(c)}">${ideaEsc(c.name || t('writing.untitled'))}${explicit ? `<span class="tlc-pov-clear" title="${t('scene.meta.clear')}">&times;</span>` : ''}</span>`).join('')
      : '<span class="tlc-plus">+</span>';
    cell.addEventListener('click', e => {
      if (e.target.closest('.tlc-pov-clear')) {
        delete ch.pov;
        saveProject();
        renderTimeline();
        return;
      }
      openRefPicker(ref => { ch.pov = ref.id; saveProject(); renderTimeline(); },
        { types: ['char'], titleKey: 'timeline.ch.pov.pick' });
    });
  });

  // One row per promise.
  promises.forEach(p => {
    const label = add(div('tlc-rowlabel'));
    label.style.setProperty('--pr-color', promiseColor(p));
    label.innerHTML = `<span class="pr-dot" title="${t('promise.type.' + p.type)}"></span>
      <input class="tlc-prtitle" value="${ideaEsc(p.title)}" placeholder="${t('promise.untitled')}" aria-label="${t('promise.title.placeholder')}">`;
    label.querySelector('.tlc-prtitle').addEventListener('input', e => { p.title = e.target.value; saveProjectDebounced(); });
    const { quiet, longest } = promiseGaps(p);
    if (longest) label.title = promiseQuietText(longest);
    chapters.forEach((ch, i) => {
      const kind = promiseMark(p, ch);
      const cell = add(document.createElement('button'));
      cell.className = 'tlc-cell tlc-mark' + (kind ? ' ' + kind : '') + (quiet.has(i) ? ' quiet' : '');
      cell.style.setProperty('--pr-color', promiseColor(p));
      cell.textContent = kind ? PROMISE_SYMBOLS[kind] : '';
      cell.title = kind ? t('promise.kind.' + kind) : (quiet.has(i) ? promiseQuietText(quiet.get(i)) : t('timeline.ch.cell.empty'));
      cell.addEventListener('click', () => {
        const next = { '': 'progress', progress: 'setup', setup: 'payoff', payoff: '' }[kind || ''];
        if (next) p.marks[ch.id] = next; else delete p.marks[ch.id];
        saveProject();
        renderTimeline();
      });
    });
  });

  // Footer: add a promise right here.
  const addCell = add(div('tlc-addrow'));
  addCell.innerHTML = `<button class="tlc-add-btn">${t('promise.add')}</button>`;
  addCell.querySelector('button').addEventListener('click', () => {
    newPromise();
    saveProject();
    renderTimeline();
    const inputs = tlGrid.querySelectorAll('.tlc-prtitle');
    if (inputs.length) inputs[inputs.length - 1].focus();
  });
}

// ══════════════════════════════════
// ── PROJECT SAVE / LOAD ──
// ══════════════════════════════════
const projectTitle = document.getElementById('proj-title');
const blurbInput = document.getElementById('project-blurb');

blurbInput.addEventListener('input', () => {
  projectBlurb = blurbInput.value;
  saveProject();
});

function updateProjectLabel() {
  const el = document.getElementById('proj-title');
  if (el) el.textContent = currentProjectName || t('project.untitled');
}

// The sidebar title doubles as the project name: editing it renames the saved
// project (or creates it, if this workspace was never named) and the export
// filename follows along automatically, since exportProjectToFile() already
// uses currentProjectName.
function commitProjectTitle(rawName) {
  const fallback = t('project.untitled');
  let newName = (rawName || '').trim() || fallback;
  const prevName = currentProjectName || fallback;
  if (newName === prevName) { updateProjectLabel(); return; }

  const store = readProjectsStore();
  if (currentProjectName && store[currentProjectName]) {
    const finalName = uniqueProjectName(newName, currentProjectName);
    store[finalName] = store[currentProjectName];
    store[finalName].modified = new Date().toISOString();
    if (finalName !== currentProjectName) delete store[currentProjectName];
    writeProjectsStore(store);
    setCurrentProjectName(finalName);
    updateProjectLabel();
  } else {
    const finalName = uniqueProjectName(newName);
    saveProjectAs(finalName); // also adopts the name + persists the pointer
    updateProjectLabel();
  }
}

// Scene content is stored as editor HTML and rendered with innerHTML, so
// anything arriving from an imported .json must be scrubbed of script vectors
// first. A <template> parses without executing anything.
function sanitizeHtml(html) {
  if (typeof html !== 'string' || !html) return '';
  const tpl = document.createElement('template');
  tpl.innerHTML = html;
  tpl.content.querySelectorAll('script, style, iframe, object, embed, link, meta, base, form').forEach(el => el.remove());
  tpl.content.querySelectorAll('*').forEach(el => {
    for (const attr of [...el.attributes]) {
      const name = attr.name.toLowerCase();
      if (name.startsWith('on') || name === 'srcdoc') { el.removeAttribute(attr.name); continue; }
      if (name === 'href' || name === 'src' || name === 'xlink:href') {
        const value = attr.value.replace(/\s+/g, '').toLowerCase();
        if (value.startsWith('javascript:') || value.startsWith('vbscript:')) el.removeAttribute(attr.name);
      }
    }
  });
  return tpl.innerHTML;
}

function applyProjectData(data) {
  beats = data.beats || [];
  characters = data.characters || [];
  moodImages = data.moodboard || [];
  projectBlurb = data.blurb || '';
  blurbInput.value = projectBlurb;
  projectSettings = projectSettingsFromData(data.settings);
  bookCover = data.cover && typeof data.cover.image === 'string' && data.cover.image.startsWith('data:image/')
    ? { id: 'cover', image: data.cover.image } : null;
  writing = data.writing && Array.isArray(data.writing.chapters) ? data.writing : { chapters: [] };
  // Story languages: keep only well-formed entries; versions of other
  // languages are scrubbed exactly like the original text.
  if (Array.isArray(writing.languages)) {
    writing.languages = writing.languages
      .filter(l => l && typeof l.id === 'string')
      .map(l => ({ id: l.id, name: typeof l.name === 'string' ? l.name : '' }));
    if (!writing.languages.length) delete writing.languages;
  } else delete writing.languages;
  const cleanVersions = (v, withContent) => {
    if (!v || typeof v !== 'object' || Array.isArray(v)) return undefined;
    const out = {};
    for (const [id, ver] of Object.entries(v)) {
      if (!ver || typeof ver !== 'object') continue;
      out[id] = { title: typeof ver.title === 'string' ? ver.title : '' };
      if (withContent) out[id].content = sanitizeHtml(ver.content);
    }
    return out;
  };
  writing.chapters = writing.chapters
    .filter(ch => ch && typeof ch === 'object')
    .map(ch => ({
      ...ch,
      notes: typeof ch.notes === 'string' ? ch.notes : '',
      versions: cleanVersions(ch.versions, false),
      scenes: (Array.isArray(ch.scenes) ? ch.scenes : [])
        .filter(sc => sc && typeof sc === 'object')
        .map(sc => {
          const out = { ...sc, content: sanitizeHtml(sc.content), versions: cleanVersions(sc.versions, true) };
          if (!out.versions) delete out.versions;
          if (typeof out.notes !== 'string') delete out.notes;
          // Scene metadata is optional; drop malformed values from imports.
          if (typeof out.pov !== 'number') delete out.pov;
          if (out.place != null && typeof out.place !== 'string' &&
              !(typeof out.place === 'object' && typeof out.place.id === 'number')) delete out.place;
          if (out.when != null && typeof out.when !== 'string') out.when = String(out.when);
          return out;
        }),
    }));
  const validTarget = v => typeof v === 'number' && isFinite(v) && v > 0;
  writing.chapters.forEach(ch => {
    if (!ch.versions) delete ch.versions;
    if (!ch.notes) delete ch.notes;
    if (!validTarget(ch.target)) delete ch.target;
    if (!PALETTE_KEYS.includes(ch.color)) delete ch.color;
    if (typeof ch.pov !== 'number') delete ch.pov; // optional chapter POV (timeline chapter view)
    ch.scenes.forEach(sc => { if (!validTarget(sc.target)) delete sc.target; });
  });
  // Select first available scene, if any
  activeChapterId = null;
  activeSceneId = null;
  for (const ch of writing.chapters) {
    if (ch.scenes && ch.scenes.length) {
      activeChapterId = ch.id;
      activeSceneId = ch.scenes[0].id;
      break;
    }
  }
  brainstorm = data.brainstorm && Array.isArray(data.brainstorm.notes)
    ? { notes: data.brainstorm.notes, links: data.brainstorm.links || [] }
    : { notes: [], links: [] };
  plotNotes = plotNotesFromData(data.plotNotes);
  promises = promisesFromData(data.promises);
  timeline = data.timeline && Array.isArray(data.timeline.rows)
    ? { columns: data.timeline.columns || [], rows: data.timeline.rows }
    : { columns: [], rows: [] };
  inspiration = Array.isArray(data.inspiration) ? data.inspiration : [];
  todos = Array.isArray(data.todos) ? data.todos : [];
  writingGoal = data.writingGoal || 0;
  wordHistory = Array.isArray(data.wordHistory) ? data.wordHistory : [];
  sprints = Array.isArray(data.sprints) ? data.sprints.slice(-50) : [];
  selectedStructure = data.selectedStructure || null;
  if (selectedStructure && STRUCTURES[selectedStructure]) syncBeatsToStructure(selectedStructure);
  worldbuilding = data.worldbuilding && Array.isArray(data.worldbuilding.entries)
    ? { entries: data.worldbuilding.entries, customCategories: data.worldbuilding.customCategories || [], hiddenBuiltins: data.worldbuilding.hiddenBuiltins || [] }
    : { entries: [], customCategories: [], hiddenBuiltins: [] };
  wbFilter = 'Alle';
  ideaMap = data.ideaMap && Array.isArray(data.ideaMap.nodes) ? data.ideaMap : { nodes: [] };
  redThread = redThreadFromData(data.redThread);
  ideaWorkshops = {
    develop: ideaWorkshopFromData((data.ideaWorkshops || {}).develop || data.ideaDevelop, 'develop'),
    char: ideaWorkshopFromData((data.ideaWorkshops || {}).char, 'char'),
  };
  storyTheme = data.storyTheme && typeof data.storyTheme === 'object'
    ? { statement: '', question: '', claim: '', lesson: '', belief: '', motif: '', message: '', ...data.storyTheme }
    : { statement: '', question: '', claim: '', lesson: '', belief: '', motif: '', message: '' };
  if (structureSelect) {
    structureSelect.value = selectedStructure || '';
  }
  renderBeats();
  renderCharacters();
  renderMoodboard();
  renderStoryLangBar();
  renderChapterTree();
  renderEditor();
  renderBrainstorm();
  renderPlotNotes();
  renderTimeline();
  renderInspiration();
  renderTodos();
  renderCover();
  updateProjectLabel();
}

// ══════════════════════════════════
// ── SIDEBAR: Inspiration & To-dos ──
// ══════════════════════════════════
const inspirationGrid = document.getElementById('inspiration-grid');
const todoList = document.getElementById('todo-list');
const todoInput = document.getElementById('todo-input');

// Inspiration mini-moodboard
const inspFileInput = document.createElement('input');
inspFileInput.type = 'file';
inspFileInput.accept = 'image/*';
inspFileInput.multiple = true;
inspFileInput.style.display = 'none';
document.body.appendChild(inspFileInput);

function renderInspiration() {
  inspirationGrid.innerHTML = '';
  if (!inspiration.length) {
    inspirationGrid.innerHTML = `<div class="insp-empty">${t('sidebar.insp.empty')}</div>`;
    return;
  }
  inspiration.forEach((img, i) => {
    const item = document.createElement('div');
    item.className = 'insp-item';
    item.innerHTML = `
      <img src="${img.src}" alt="Inspiration">
      <button class="insp-del" title="${t('beat.delete.title')}">&times;</button>
    `;
    item.querySelector('.insp-del').addEventListener('click', async () => {
      const file = inspiration[i].src.split('/').pop();
      await deleteImage(file);
      inspiration.splice(i, 1);
      await saveProject();
      renderInspiration();
    });
    inspirationGrid.appendChild(item);
  });
}

document.getElementById('add-inspiration').addEventListener('click', () => inspFileInput.click());

inspFileInput.addEventListener('change', async e => {
  const files = Array.from(e.target.files);
  for (const file of files) {
    const result = await uploadImage(file);
    inspiration.push({ id: Date.now() + Math.random(), src: result.path });
  }
  await saveProject();
  renderInspiration();
  inspFileInput.value = '';
});

// To-do list
function renderTodos() {
  todoList.innerHTML = '';
  todos.forEach((todo, i) => {
    const item = document.createElement('div');
    item.className = 'todo-item' + (todo.done ? ' done' : '');
    item.innerHTML = `
      <input type="checkbox" class="todo-check" ${todo.done ? 'checked' : ''}>
      <span class="todo-text" contenteditable="true"></span>
      <button class="todo-del" title="${t('beat.delete.title')}">&times;</button>
    `;
    item.querySelector('.todo-text').textContent = todo.text;

    item.querySelector('.todo-check').addEventListener('change', e => {
      todos[i].done = e.target.checked;
      item.classList.toggle('done', e.target.checked);
      saveProject();
    });

    const textEl = item.querySelector('.todo-text');
    textEl.addEventListener('input', () => {
      todos[i].text = textEl.textContent;
      saveProjectDebounced();
    });

    item.querySelector('.todo-del').addEventListener('click', () => {
      todos.splice(i, 1);
      saveProject();
      renderTodos();
    });

    todoList.appendChild(item);
  });
}

todoInput.addEventListener('keydown', e => {
  if (e.key === 'Enter' && todoInput.value.trim()) {
    todos.push({ id: Date.now(), text: todoInput.value.trim(), done: false });
    todoInput.value = '';
    saveProject();
    renderTodos();
  }
});

// New project button
document.getElementById('btn-new-project').addEventListener('click', () => {
  const container = document.createElement('div');
  container.innerHTML = `
    <div class="modal-title">${t('new.modal.title')}</div>
    <div class="modal-empty">${t('new.modal.confirm')}</div>
    <div style="display:flex;gap:12px;justify-content:flex-end;margin-top:20px">
      <button class="btn-secondary" id="new-cancel">${t('btn.cancel')}</button>
      <button class="btn-primary" id="new-confirm">${t('new.modal.create')}</button>
    </div>
  `;
  openModal(container);

  container.querySelector('#new-cancel').addEventListener('click', closeModal);
  container.querySelector('#new-confirm').addEventListener('click', () => {
    if (typeof flushEditor === 'function') flushEditor();
    takeSnapshot(); // the project being replaced stays restorable

    // An empty project through the regular loader: every field falls back to
    // its default there, so nothing (plot notes, theme, cover, settings, or any
    // field added later) can carry over from the project being replaced.
    setCurrentProjectName(null);
    applyProjectData({});
    updateProjectLabel();
    renderPageHooks(activePageName()); // pages the loader doesn't redraw (theme, stats…)

    saveProject();
    closeModal();
  });
});

// ── Word export (.docx via the vendored docx library) ──
// Converts a scene's editor HTML (p/div/h1-h3 blocks; b/strong, i/em, u, br
// inline; span.inline-note margin notes) into docx Paragraph objects.
// Margin notes are working notes, not manuscript — they are dropped.
function sceneHtmlToParagraphs(html, opts = {}) {
  const { Paragraph, TextRun, HeadingLevel } = docx;
  const HEADINGS = { H1: HeadingLevel.HEADING_1, H2: HeadingLevel.HEADING_2, H3: HeadingLevel.HEADING_3 };
  const BLOCKS = new Set(['P', 'DIV', 'H1', 'H2', 'H3', 'H4', 'H5', 'H6', 'BLOCKQUOTE', 'UL', 'OL', 'LI']);

  function runsForNode(node, fmt) {
    if (node.nodeType === Node.TEXT_NODE) {
      return node.textContent ? [new TextRun({ text: node.textContent, ...fmt })] : [];
    }
    if (node.nodeType !== Node.ELEMENT_NODE || node.classList.contains('inline-note')) return [];
    const tag = node.tagName;
    if (tag === 'BR') return [new TextRun({ text: '', break: 1 })];
    const next = { ...fmt };
    if (tag === 'B' || tag === 'STRONG') next.bold = true;
    if (tag === 'I' || tag === 'EM') next.italics = true;
    if (tag === 'U') next.underline = {};
    const runs = [];
    for (const child of node.childNodes) runs.push(...runsForNode(child, next));
    return runs;
  }

  const tpl = document.createElement('template');
  tpl.innerHTML = html || '';
  const paragraphs = [];
  let loose = []; // top-level text/inline nodes collect into an implicit paragraph
  // Book-style first-line indent (project setting): never on the first
  // paragraph of a scene or right after a heading.
  let afterHeading = true;
  const para = (children, heading) => {
    const indent = opts.indent && !heading && children.length && !afterHeading ? { firstLine: 340 } : undefined;
    if (heading || children.length) afterHeading = !!heading;
    paragraphs.push(new Paragraph({ children, heading, indent }));
  };

  const flushLoose = () => {
    if (loose.length) { para(loose); loose = []; }
  };

  for (const node of tpl.content.childNodes) {
    if (node.nodeType === Node.ELEMENT_NODE && BLOCKS.has(node.tagName)) {
      flushLoose();
      let runs = runsForNode(node, {});
      // "<div><br></div>" is the editor's empty line — one empty paragraph, not two
      if (runs.length === 1 && node.children.length === 1 && node.children[0].tagName === 'BR') runs = [];
      para(runs, HEADINGS[node.tagName]);
    } else if (node.nodeType === Node.ELEMENT_NODE && node.tagName === 'BR') {
      flushLoose();
    } else {
      loose.push(...runsForNode(node, {}));
    }
  }
  flushLoose();
  return paragraphs;
}

async function exportToDocx(chapters = null, filenameBase = null, opts = {}) {
  if (typeof docx === 'undefined') { showToast('export.docx.unavailable'); return; }
  if (typeof flushEditor === 'function') flushEditor();
  chapters = chapters || writing.chapters;

  const { Document, Packer, Paragraph, TextRun, HeadingLevel, AlignmentType } = docx;
  const projectTitle = document.getElementById('proj-title').textContent || t('project.untitled');

  const children = [];
  // Cover on its own first page, scaled to fit the page (max ~15 × 22 cm).
  if (opts.cover && bookCover) {
    try {
      const { ImageRun, PageBreak } = docx;
      const img = await new Promise((resolve, reject) => {
        const i = new Image();
        i.onload = () => resolve(i);
        i.onerror = reject;
        i.src = bookCover.image;
      });
      const scale = Math.min(560 / img.naturalWidth, 820 / img.naturalHeight, 1.5);
      children.push(new Paragraph({
        alignment: AlignmentType.CENTER,
        children: [
          new ImageRun({ data: bookCover.image, transformation: { width: img.naturalWidth * scale, height: img.naturalHeight * scale } }),
          new PageBreak(),
        ],
      }));
    } catch (e) {
      console.warn('Cover could not be added to the export:', e);
    }
  }
  children.push(
    new Paragraph({
      heading: HeadingLevel.TITLE,
      alignment: AlignmentType.CENTER,
      children: [new TextRun(projectTitle)],
    }),
  );
  const sep = exportSceneBreak();
  chapters.forEach((chapter, ci) => {
    children.push(new Paragraph({
      heading: HeadingLevel.HEADING_1,
      children: [new TextRun(exportChapterHeading(chapter, ci))],
    }));
    (chapter.scenes || []).forEach((scene, si) => {
      if (sep === null) {
        if (chapter.scenes.length > 1 || scene.title) {
          children.push(new Paragraph({
            heading: HeadingLevel.HEADING_2,
            children: [new TextRun(scene.title || t('writing.untitled.scene'))],
          }));
        }
      } else if (si > 0) {
        children.push(new Paragraph({
          alignment: AlignmentType.CENTER,
          spacing: { before: 240, after: 240 },
          children: sep ? [new TextRun(sep)] : [],
        }));
      }
      children.push(...sceneHtmlToParagraphs(scene.content || '', { indent: projectSettings.indent }));
    });
  });

  try {
    const ex = projectSettings.export;
    const doc = new Document({
      styles: { default: { document: {
        run: { font: ex.font, size: ex.size * 2 },
        paragraph: { spacing: { line: Math.round(240 * ex.lineSpacing) } },
      } } },
      sections: [{ children }],
    });
    const blob = await Packer.toBlob(doc);
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = (filenameBase || (currentProjectName || projectTitle || 'export').replace(/[<>:"/\\|?*]/g, '_')) + '.docx';
    a.click();
    URL.revokeObjectURL(url);
  } catch (e) {
    console.warn('docx export failed:', e);
    showToast('toast.export.error');
  }
}

// ── Manuscript exports (.md / .txt / single chapter) ──
// Library-independent sibling of sceneHtmlToParagraphs: converts a scene's
// editor HTML into plain blocks the text exporters can walk. Same rules:
// p/div/h1-h3 blocks, b/i/u inline, inline notes dropped, "<div><br></div>"
// is one empty line.
function sceneHtmlToBlocks(html) {
  const BLOCKS = new Set(['P', 'DIV', 'H1', 'H2', 'H3', 'H4', 'H5', 'H6', 'BLOCKQUOTE', 'UL', 'OL', 'LI']);
  const HEADINGS = { H1: 'h1', H2: 'h2', H3: 'h3' };

  function runsForNode(node, fmt) {
    if (node.nodeType === Node.TEXT_NODE) {
      return node.textContent ? [{ text: node.textContent, ...fmt }] : [];
    }
    if (node.nodeType !== Node.ELEMENT_NODE || node.classList.contains('inline-note')) return [];
    const tag = node.tagName;
    if (tag === 'BR') return [{ text: '\n' }];
    const next = { ...fmt };
    if (tag === 'B' || tag === 'STRONG') next.bold = true;
    if (tag === 'I' || tag === 'EM') next.italics = true;
    if (tag === 'U') next.underline = true;
    const runs = [];
    for (const child of node.childNodes) runs.push(...runsForNode(child, next));
    return runs;
  }

  const tpl = document.createElement('template');
  tpl.innerHTML = html || '';
  const blocks = [];
  let loose = [];
  const flushLoose = () => {
    if (loose.length) { blocks.push({ type: 'p', runs: loose }); loose = []; }
  };
  for (const node of tpl.content.childNodes) {
    if (node.nodeType === Node.ELEMENT_NODE && BLOCKS.has(node.tagName)) {
      flushLoose();
      let runs = runsForNode(node, {});
      if (runs.length === 1 && node.children.length === 1 && node.children[0].tagName === 'BR') runs = [];
      blocks.push({ type: HEADINGS[node.tagName] || 'p', runs });
    } else if (node.nodeType === Node.ELEMENT_NODE && node.tagName === 'BR') {
      flushLoose();
    } else {
      loose.push(...runsForNode(node, {}));
    }
  }
  flushLoose();
  return blocks;
}

// Minimal escaping: defuse markers that would change Markdown structure.
// Prose almost never needs more; over-escaping makes the file ugly.
function mdEscape(text) {
  return text.replace(/([*_`\\])/g, '\\$1').replace(/^(\s*)([#>+-])/, '$1\\$2');
}

function runsToMarkdown(runs) {
  return runs.map(r => {
    let text = mdEscape(r.text);
    if (!text.trim()) return text; // whitespace-only: markers would break emphasis
    if (r.underline) text = '<u>' + text + '</u>';
    if (r.italics) text = '*' + text + '*';
    if (r.bold) text = '**' + text + '**';
    return text;
  }).join('');
}

// Hierarchy: # project / ## chapter / ### scene; headings typed inside a
// scene are demoted below the scene level so the outline stays a tree.
const MD_INNER_HEADINGS = { h1: '#### ', h2: '##### ', h3: '###### ' };

function manuscriptToMarkdown(chapters, projectTitle) {
  const lines = ['# ' + mdEscape(projectTitle)];
  const sep = exportSceneBreak();
  chapters.forEach((chapter, ci) => {
    lines.push('', '## ' + mdEscape(exportChapterHeading(chapter, ci)));
    (chapter.scenes || []).forEach((scene, si) => {
      if (sep === null) {
        if (chapter.scenes.length > 1 || scene.title) {
          lines.push('', '### ' + mdEscape(scene.title || t('writing.untitled.scene')));
        }
      } else if (si > 0) {
        lines.push('', sep ? mdEscape(sep) : '&nbsp;'); // a bare blank line would vanish
      }
      lines.push('');
      for (const b of sceneHtmlToBlocks(scene.content || '')) {
        lines.push((MD_INNER_HEADINGS[b.type] || '') + runsToMarkdown(b.runs), '');
      }
    });
  });
  return lines.join('\n').replace(/\n{3,}/g, '\n\n').trim() + '\n';
}

function manuscriptToText(chapters, projectTitle) {
  const out = [projectTitle];
  const sep = exportSceneBreak();
  chapters.forEach((chapter, ci) => {
    out.push('', '———', '', exportChapterHeading(chapter, ci), '');
    (chapter.scenes || []).forEach((scene, si) => {
      if (sep === null) {
        if (chapter.scenes.length > 1 || scene.title) {
          out.push('', '· ' + (scene.title || t('writing.untitled.scene')), '');
        }
      } else if (si > 0) {
        out.push('', sep, '');
      }
      for (const b of sceneHtmlToBlocks(scene.content || '')) {
        out.push(b.runs.map(r => r.text).join(''));
      }
    });
  });
  return out.join('\n').replace(/\n{3,}/g, '\n\n').trim() + '\n';
}

function downloadTextFile(filename, mime, text) {
  const blob = new Blob([text], { type: mime + ';charset=utf-8' });
  const url = URL.createObjectURL(blob);
  const a = document.createElement('a');
  a.href = url;
  a.download = filename;
  a.click();
  URL.revokeObjectURL(url);
}

function openExportModal() {
  if (typeof flushEditor === 'function') flushEditor();
  const activeIdx = Math.max(0, writing.chapters.findIndex(ch => ch.id === activeChapterId));
  const langs = storyLanguages();
  const chapterOpts = writing.chapters.map((ch, i) =>
    `<option value="${i}" ${i === activeIdx ? 'selected' : ''}>${ideaEsc(ch.title) || t('writing.untitled.chapter')}</option>`).join('');

  const c = document.createElement('div');
  c.innerHTML = `
    <div class="modal-title">${t('export.manuscript.title')}</div>
    <div class="export-scope">
      <label><input type="radio" name="exp-scope" value="all" checked> ${t('export.scope.all')}</label>
      <label><input type="radio" name="exp-scope" value="chapter" ${writing.chapters.length ? '' : 'disabled'}> ${t('export.scope.chapter')}</label>
      <select id="exp-chapter" class="fmt-select" disabled>${chapterOpts}</select>
    </div>
    ${langs.length > 1 ? `
    <div class="export-scope">
      <label>${t('export.lang')}
        <select id="exp-lang" class="fmt-select">${langs.map(l =>
          `<option value="${ideaEsc(l.id)}" ${l.id === activeStoryLang() ? 'selected' : ''}>${ideaEsc(l.name || t('lang.original'))}</option>`).join('')}</select>
      </label>
    </div>` : ''}
    ${bookCover ? `
    <div class="export-scope">
      <label><input type="checkbox" id="exp-cover" checked> ${t('export.cover')}</label>
    </div>` : ''}
    <div class="export-formats">
      <button class="btn-primary" data-fmt="docx">.docx</button>
      <button class="btn-secondary" data-fmt="md">.md</button>
      <button class="btn-secondary" data-fmt="txt">.txt</button>
    </div>`;
  openModal(c);

  const chapterSel = c.querySelector('#exp-chapter');
  c.querySelectorAll('input[name="exp-scope"]').forEach(r =>
    r.addEventListener('change', () => { chapterSel.disabled = r.value !== 'chapter' || !r.checked; }));

  c.querySelectorAll('[data-fmt]').forEach(btn => btn.addEventListener('click', () => {
    const scope = c.querySelector('input[name="exp-scope"]:checked').value;
    const langSel = c.querySelector('#exp-lang');
    const lang = langSel ? langSel.value : activeStoryLang();
    const coverBox = c.querySelector('#exp-cover');
    const chapters = chaptersInLang(scope === 'chapter'
      ? [writing.chapters[Number(chapterSel.value)]].filter(Boolean)
      : writing.chapters, lang);
    if (!chapters.length) { closeModal(); return; }
    const projectTitle = document.getElementById('proj-title').textContent || t('project.untitled');
    const suffix = (scope === 'chapter' ? ' — ' + (chapters[0].title || t('writing.untitled.chapter')) : '') +
      (langs.length > 1 ? ' (' + storyLangName(lang) + ')' : '');
    const base = ((currentProjectName || projectTitle || 'export') + suffix).replace(/[<>:"/\\|?*]/g, '_');
    closeModal();
    if (btn.dataset.fmt === 'docx') exportToDocx(chapters, base, { cover: !!(coverBox && coverBox.checked) });
    else if (btn.dataset.fmt === 'md') downloadTextFile(base + '.md', 'text/markdown', manuscriptToMarkdown(chapters, projectTitle));
    else downloadTextFile(base + '.txt', 'text/plain', manuscriptToText(chapters, projectTitle));
  }));
}

document.getElementById('btn-export-manuscript').addEventListener('click', openExportModal);
document.getElementById('btn-export-project').addEventListener('click', exportProjectToFile);
document.getElementById('btn-import-project').addEventListener('click', importProjectFromFile);
document.getElementById('save-warning-backup').addEventListener('click', exportProjectToFile);
document.getElementById('btn-delete-all').addEventListener('click', openDeleteAllModal);
document.getElementById('btn-vault').addEventListener('click', openVaultModal);

// Sidebar title: click to rename — doubles as the project name (and export filename)
const projTitleEl = document.getElementById('proj-title');
projTitleEl.addEventListener('keydown', e => {
  if (e.key === 'Enter') { e.preventDefault(); projTitleEl.blur(); }
  if (e.key === 'Escape') { e.preventDefault(); updateProjectLabel(); projTitleEl.blur(); }
});
projTitleEl.addEventListener('blur', () => commitProjectTitle(projTitleEl.textContent));

// Load button
// ── Init: load from server ──
(async function init() {
  if (vault.cfg) await vaultBootUnlock(); // encrypted: nothing loads before the passphrase
  loadIdeaPool();
  if (tabGuard) await tabGuard.negotiate(); // multi-tab guard: decide writer/read-only first
  const data = await loadInitialProject();
  projectReady = true; // loaded — saving is safe from here on
  applyProjectData(data);
  if (uiPrefs.startPage === 'last') openLastScene();
  // The home page rendered while still locked (empty) — show the projects now.
  if (vault.cfg && document.getElementById('page-home').classList.contains('active')) renderHome();
})();
