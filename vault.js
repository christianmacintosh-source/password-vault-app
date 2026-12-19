/*
 * Vault format and crypto for the phone app.
 * Reads and writes exactly the same .pwv files as the desktop app
 * (vault_core.py): scrypt key, AES-256-GCM, header bound as associated data.
 */
"use strict";

(function (root) {
  const MAGIC = "PWVAULT";
  const FORMAT_VERSION = 1;
  const DEFAULT_KDF = { name: "scrypt", n: 2 ** 17, r: 8, p: 1 };
  const MIN_MASTER_LENGTH = 10;
  const subtle = () => root.crypto.subtle;
  const enc = new TextEncoder();
  const dec = new TextDecoder();

  class VaultError extends Error {}
  class WrongPasswordError extends VaultError {}
  class CorruptVaultError extends VaultError {}

  // ---- helpers ------------------------------------------------------------

  function b64e(bytes) {
    let s = "";
    for (let i = 0; i < bytes.length; i++) s += String.fromCharCode(bytes[i]);
    return btoa(s);
  }

  function b64d(str) {
    if (typeof str !== "string" || !/^[A-Za-z0-9+/]*={0,2}$/.test(str)) {
      throw new CorruptVaultError("Bad base64 data in vault file.");
    }
    const s = atob(str);
    const out = new Uint8Array(s.length);
    for (let i = 0; i < s.length; i++) out[i] = s.charCodeAt(i);
    return out;
  }

  // Same bytes as Python json.dumps(sort_keys=True, separators=(",", ":")).
  function canonical(v) {
    if (Array.isArray(v)) return "[" + v.map(canonical).join(",") + "]";
    if (v && typeof v === "object") {
      return "{" + Object.keys(v).sort().map(k => JSON.stringify(k) + ":" + canonical(v[k])).join(",") + "}";
    }
    return JSON.stringify(v);
  }

  function randomBytes(n) {
    return root.crypto.getRandomValues(new Uint8Array(n));
  }

  function newId() {
    return Array.from(randomBytes(16), b => b.toString(16).padStart(2, "0")).join("");
  }

  // ---- key derivation (pluggable so tests can run scrypt directly) ---------

  let scryptImpl = null;  // async (passwordBytes, saltBytes, n, r, p) => Uint8Array(32)

  function setScrypt(fn) { scryptImpl = fn; }

  function workerScrypt(url) {
    let worker = null, seq = 0;
    const pending = new Map();
    return (password, salt, n, r, p) => {
      if (!worker) {
        worker = new Worker(url);
        worker.onmessage = (ev) => {
          const { id, key, error } = ev.data;
          const cb = pending.get(id);
          pending.delete(id);
          if (cb) error ? cb.reject(new VaultError(error)) : cb.resolve(new Uint8Array(key));
        };
      }
      return new Promise((resolve, reject) => {
        const id = ++seq;
        pending.set(id, { resolve, reject });
        worker.postMessage({ id, password, salt, n, r, p });
      });
    };
  }

  async function deriveKey(password, salt, kdf) {
    if (!kdf || kdf.name !== "scrypt") throw new CorruptVaultError("Unsupported key function.");
    const pw = enc.encode(password);
    const raw = await scryptImpl(pw, salt, kdf.n, kdf.r, kdf.p);
    const key = await subtle().importKey("raw", raw, "AES-GCM", false, ["encrypt", "decrypt"]);
    raw.fill(0);
    return key;
  }

  // ---- open / seal ---------------------------------------------------------

  function parse(docText) {
    let doc;
    try { doc = JSON.parse(docText); } catch (e) { throw new CorruptVaultError("This file is not a password vault."); }
    const header = doc && doc.header;
    if (!header || header.magic !== MAGIC) throw new CorruptVaultError("This file is not a password vault.");
    if (header.version !== FORMAT_VERSION) throw new CorruptVaultError("This vault was made by a newer version of the app.");
    return { header, salt: b64d(header.salt), nonce: b64d(doc.nonce), ciphertext: b64d(doc.ciphertext) };
  }

  async function open(docText, password) {
    const { header, salt, nonce, ciphertext } = parse(docText);
    const key = await deriveKey(password, salt, header.kdf);
    let plain;
    try {
      plain = await subtle().decrypt({ name: "AES-GCM", iv: nonce, additionalData: enc.encode(canonical(header)) }, key, ciphertext);
    } catch (e) {
      throw new WrongPasswordError("Wrong master password (or the file has been changed).");
    }
    const payload = JSON.parse(dec.decode(plain));
    return { key, header, entries: (payload.entries || []).map(normalizeEntry) };
  }

  async function seal(key, header, entries) {
    const nonce = randomBytes(12);
    const payload = enc.encode(JSON.stringify({ entries }));
    const ct = new Uint8Array(await subtle().encrypt(
      { name: "AES-GCM", iv: nonce, additionalData: enc.encode(canonical(header)) }, key, payload));
    return JSON.stringify({ header, nonce: b64e(nonce), ciphertext: b64e(ct) });
  }

  function checkMaster(password) {
    if ([...password].length < MIN_MASTER_LENGTH) {
      throw new VaultError(`Master password must be at least ${MIN_MASTER_LENGTH} characters.`);
    }
  }

  async function newHeaderAndKey(password, kdf) {
    checkMaster(password);
    const salt = randomBytes(16);
    const header = { magic: MAGIC, version: FORMAT_VERSION, kdf: { ...(kdf || DEFAULT_KDF) }, salt: b64e(salt) };
    const key = await deriveKey(password, salt, header.kdf);
    return { header, key };
  }

  async function create(password, kdf) {
    const { header, key } = await newHeaderAndKey(password, kdf);
    return { header, key, entries: [], docText: await seal(key, header, []) };
  }

  // ---- entries ------------------------------------------------------------

  function now() { return Date.now() / 1000; }

  function normalizeEntry(e) {
    return {
      title: String(e.title || ""), username: String(e.username || ""), password: String(e.password || ""),
      url: String(e.url || ""), notes: String(e.notes || ""),
      id: e.id || newId(), created: e.created || now(), modified: e.modified || now(),
    };
  }

  function newEntry(fields) {
    const t = now();
    return normalizeEntry({ ...fields, id: newId(), created: t, modified: t });
  }

  function search(entries, text) {
    const t = (text || "").trim().toLowerCase();
    const sorted = [...entries].sort((a, b) => a.title.toLowerCase().localeCompare(b.title.toLowerCase()));
    if (!t) return sorted;
    return sorted.filter(e => [e.title, e.username, e.url].some(f => f.toLowerCase().includes(t)));
  }

  // ---- password generator and strength (same rules as desktop) ------------

  const AMBIGUOUS = new Set("Il1O0o");
  const SYMBOLS = "!@#$%^&*()-_=+[]{};:,.?/";

  function randBelow(n) {
    // Unbiased random integer in [0, n).
    const max = Math.floor(0x100000000 / n) * n;
    const buf = new Uint32Array(1);
    do { root.crypto.getRandomValues(buf); } while (buf[0] >= max);
    return buf[0] % n;
  }

  function generatePassword(length = 20, opts = {}) {
    const o = { upper: true, lower: true, digits: true, symbols: true, avoidAmbiguous: true, ...opts };
    let pools = [];
    if (o.lower) pools.push("abcdefghijklmnopqrstuvwxyz");
    if (o.upper) pools.push("ABCDEFGHIJKLMNOPQRSTUVWXYZ");
    if (o.digits) pools.push("0123456789");
    if (o.symbols) pools.push(SYMBOLS);
    if (!pools.length) throw new VaultError("Pick at least one character type.");
    if (o.avoidAmbiguous) pools = pools.map(p => [...p].filter(c => !AMBIGUOUS.has(c)).join(""));
    if (length < pools.length) throw new VaultError(`Length must be at least ${pools.length}.`);
    const alphabet = pools.join("");
    const chars = pools.map(p => p[randBelow(p.length)]);
    while (chars.length < length) chars.push(alphabet[randBelow(alphabet.length)]);
    for (let i = chars.length - 1; i > 0; i--) {
      const j = randBelow(i + 1);
      [chars[i], chars[j]] = [chars[j], chars[i]];
    }
    return chars.join("");
  }

  function strength(pw) {
    if (!pw) return [0, "Empty"];
    const variety = [/[a-z]/, /[A-Z]/, /[0-9]/, /[^A-Za-z0-9]/].filter(re => re.test(pw)).length;
    const n = [...pw].length;
    let score = (n >= 8) + (n >= 12) + (n >= 16) + (variety >= 3);
    if (n < 8) score = 0;
    return [score, ["Very weak", "Weak", "Fair", "Strong", "Very strong"][score]];
  }

  const api = {
    MAGIC, FORMAT_VERSION, DEFAULT_KDF, MIN_MASTER_LENGTH, SYMBOLS, AMBIGUOUS,
    VaultError, WrongPasswordError, CorruptVaultError,
    setScrypt, workerScrypt, canonical, b64e, b64d,
    open, seal, create, newHeaderAndKey, checkMaster,
    newEntry, normalizeEntry, search, generatePassword, strength,
  };
  if (typeof module !== "undefined" && module.exports) module.exports = api;
  else root.PV = api;
})(typeof globalThis !== "undefined" ? globalThis : this);
