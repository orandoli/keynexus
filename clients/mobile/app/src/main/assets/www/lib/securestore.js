/**
 * 本地安全存储辅助：PBKDF2 PIN 密钥派生 + AES-GCM 密封（替代明文 PIN 存储）。
 * 与 tools/extension/src/lib/securestore.js 保持同步（sync-shared-libs / sync-mobile-assets）。
 */

export function randomSalt(len = 16) {
  const a = new Uint8Array(len);
  crypto.getRandomValues(a);
  return a;
}

export function b64(bytes) {
  let s = "";
  bytes.forEach((b) => (s += String.fromCharCode(b)));
  return btoa(s);
}

export function unb64(s) {
  const bin = atob(s);
  const a = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) a[i] = bin.charCodeAt(i);
  return a;
}

export async function derivePinKey(pin, salt, iterations = 210000) {
  const base = await crypto.subtle.importKey(
    "raw",
    new TextEncoder().encode(pin),
    "PBKDF2",
    false,
    ["deriveKey"],
  );
  return crypto.subtle.deriveKey(
    { name: "PBKDF2", salt, iterations, hash: "SHA-256" },
    base,
    { name: "AES-GCM", length: 256 },
    false,
    ["encrypt", "decrypt"],
  );
}

export async function sealJson(key, obj) {
  const iv = randomSalt(12);
  const ct = new Uint8Array(
    await crypto.subtle.encrypt({ name: "AES-GCM", iv }, key, new TextEncoder().encode(JSON.stringify(obj))),
  );
  return { v: 1, iv: b64(iv), ct: b64(ct) };
}

export async function openJson(key, sealed) {
  const seal = typeof sealed === "string" ? JSON.parse(sealed) : sealed;
  const pt = await crypto.subtle.decrypt(
    { name: "AES-GCM", iv: unb64(seal.iv) },
    key,
    unb64(seal.ct),
  );
  return JSON.parse(new TextDecoder().decode(pt));
}

let deviceWrapKeyCache = null;

export async function getDeviceWrapKey() {
  if (deviceWrapKeyCache) return deviceWrapKeyCache;
  deviceWrapKeyCache = await crypto.subtle.generateKey({ name: "AES-GCM", length: 256 }, false, [
    "encrypt",
    "decrypt",
  ]);
  return deviceWrapKeyCache;
}

export async function keyFingerprint(rawBytes) {
  const digest = await crypto.subtle.digest("SHA-256", rawBytes);
  return b64(new Uint8Array(digest));
}
