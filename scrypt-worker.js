/*
 * scrypt (RFC 7914) in plain JavaScript.
 *
 * Browsers have AES-GCM and PBKDF2 built in (Web Crypto) but not scrypt, so it
 * is implemented here to stay compatible with the desktop vault format.
 * PBKDF2-HMAC-SHA256 comes from Web Crypto; only the memory-hard ROMix part
 * is done in JS.
 *
 * Runs as a Web Worker in the browser (so the screen doesn't freeze while it
 * works) and as a module under Node for tests.
 */
"use strict";

async function pbkdf2Sha256(password, salt, iterations, bytes) {
  const subtle = (globalThis.crypto && globalThis.crypto.subtle);
  const base = await subtle.importKey("raw", password, "PBKDF2", false, ["deriveBits"]);
  const bits = await subtle.deriveBits(
    { name: "PBKDF2", hash: "SHA-256", salt, iterations }, base, bytes * 8);
  return new Uint8Array(bits);
}

function salsa20_8(B) {
  // B: Uint32Array(16), modified in place.
  const x = B.slice(0, 16);
  const R = (a, b) => (a << b) | (a >>> (32 - b));
  for (let i = 0; i < 8; i += 2) {
    x[4] ^= R(x[0] + x[12], 7);  x[8] ^= R(x[4] + x[0], 9);
    x[12] ^= R(x[8] + x[4], 13); x[0] ^= R(x[12] + x[8], 18);
    x[9] ^= R(x[5] + x[1], 7);   x[13] ^= R(x[9] + x[5], 9);
    x[1] ^= R(x[13] + x[9], 13); x[5] ^= R(x[1] + x[13], 18);
    x[14] ^= R(x[10] + x[6], 7); x[2] ^= R(x[14] + x[10], 9);
    x[6] ^= R(x[2] + x[14], 13); x[10] ^= R(x[6] + x[2], 18);
    x[3] ^= R(x[15] + x[11], 7); x[7] ^= R(x[3] + x[15], 9);
    x[11] ^= R(x[7] + x[3], 13); x[15] ^= R(x[11] + x[7], 18);
    x[1] ^= R(x[0] + x[3], 7);   x[2] ^= R(x[1] + x[0], 9);
    x[3] ^= R(x[2] + x[1], 13);  x[0] ^= R(x[3] + x[2], 18);
    x[6] ^= R(x[5] + x[4], 7);   x[7] ^= R(x[6] + x[5], 9);
    x[4] ^= R(x[7] + x[6], 13);  x[5] ^= R(x[4] + x[7], 18);
    x[11] ^= R(x[10] + x[9], 7); x[8] ^= R(x[11] + x[10], 9);
    x[9] ^= R(x[8] + x[11], 13); x[10] ^= R(x[9] + x[8], 18);
    x[12] ^= R(x[15] + x[14], 7); x[13] ^= R(x[12] + x[15], 9);
    x[14] ^= R(x[13] + x[12], 13); x[15] ^= R(x[14] + x[13], 18);
  }
  for (let i = 0; i < 16; i++) B[i] = (B[i] + x[i]) | 0;
}

function blockMix(B, Y, r) {
  // B, Y: Uint32Array(32*r). Result written back into B.
  const X = B.slice((2 * r - 1) * 16, 2 * r * 16);
  for (let i = 0; i < 2 * r; i++) {
    for (let k = 0; k < 16; k++) X[k] ^= B[i * 16 + k];
    salsa20_8(X);
    // Even blocks go to the first half, odd blocks to the second half.
    const dest = ((i & 1) ? r + (i >> 1) : (i >> 1)) * 16;
    Y.set(X, dest);
  }
  B.set(Y);
}

function roMix(B, r, N, V, Y) {
  const words = 32 * r;
  for (let i = 0; i < N; i++) {
    V.set(B, i * words);
    blockMix(B, Y, r);
  }
  for (let i = 0; i < N; i++) {
    const j = B[(2 * r - 1) * 16] & (N - 1);  // Integerify, N is a power of 2
    const off = j * words;
    for (let k = 0; k < words; k++) B[k] ^= V[off + k];
    blockMix(B, Y, r);
  }
}

function bytesToWordsLE(bytes) {
  const w = new Uint32Array(bytes.length / 4);
  for (let i = 0; i < w.length; i++) {
    w[i] = bytes[4 * i] | (bytes[4 * i + 1] << 8) | (bytes[4 * i + 2] << 16) | (bytes[4 * i + 3] << 24);
  }
  return w;
}

function wordsToBytesLE(words, out, offset) {
  for (let i = 0; i < words.length; i++) {
    const v = words[i];
    out[offset + 4 * i] = v & 0xff;
    out[offset + 4 * i + 1] = (v >>> 8) & 0xff;
    out[offset + 4 * i + 2] = (v >>> 16) & 0xff;
    out[offset + 4 * i + 3] = (v >>> 24) & 0xff;
  }
}

async function scrypt(password, salt, N, r, p, dkLen) {
  if (!(N > 1 && (N & (N - 1)) === 0)) throw new Error("scrypt N must be a power of 2");
  const blockBytes = 128 * r;
  const B = await pbkdf2Sha256(password, salt, 1, p * blockBytes);
  const V = new Uint32Array(32 * r * N);
  const Y = new Uint32Array(32 * r);
  for (let i = 0; i < p; i++) {
    const Bi = bytesToWordsLE(B.subarray(i * blockBytes, (i + 1) * blockBytes));
    roMix(Bi, r, N, V, Y);
    wordsToBytesLE(Bi, B, i * blockBytes);
  }
  V.fill(0);
  const out = await pbkdf2Sha256(password, B, 1, dkLen);
  B.fill(0);
  return out;
}

if (typeof module !== "undefined" && module.exports) {
  module.exports = { scrypt };
} else if (typeof self !== "undefined" && typeof self.postMessage === "function") {
  // Web Worker: { id, password: Uint8Array, salt: Uint8Array, n, r, p }
  self.onmessage = async (ev) => {
    const { id, password, salt, n, r, p } = ev.data;
    try {
      const key = await scrypt(password, salt, n, r, p, 32);
      password.fill(0);
      self.postMessage({ id, key }, [key.buffer]);
    } catch (err) {
      self.postMessage({ id, error: String(err && err.message || err) });
    }
  };
}
