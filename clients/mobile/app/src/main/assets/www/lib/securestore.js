/**
 * 设备绑定的安全存储辅助：WebCrypto AES-GCM 封装 + IndexedDB 保存的不可导出封装密钥。
 * 同时提供基于 PIN 的 PBKDF2 派生加密，用于锁屏/敏感二次验证。
 */
import {
  bytesToB64,
  b64ToBytes,
  randomBytes,
  sha256,
  toHex,
  utf8,
  fromUtf8,
} from "./crypto.js";

export const b64 = bytesToB64;
export const unb64 = b64ToBytes;

export function randomSalt(n = 16) {
  return randomBytes(n);
}

/* ------------------------------------------------------------- 设备封装密钥（IndexedDB） */

const wrapKeyCache = new Map(); // dbName -> Promise<CryptoKey>

function generateWrapKey() {
  return crypto.subtle.generateKey({ name: "AES-GCM", length: 256 }, false, [
    "encrypt",
    "decrypt",
  ]);
}

function loadWrapKeyFromIdb(dbName) {
  return new Promise((resolve, reject) => {
    let req;
    try {
      req = indexedDB.open(dbName, 1);
    } catch (err) {
      reject(err);
      return;
    }
    req.onupgradeneeded = () => {
      const db = req.result;
      if (!db.objectStoreNames.contains("keys")) db.createObjectStore("keys");
    };
    req.onerror = () => reject(req.error || new Error("IndexedDB 打开失败"));
    req.onsuccess = () => {
      const db = req.result;
      // 先在事务外生成新密钥，事务回调里只做同步操作，
      // 否则 await 会让事务自动提交，store.put 会抛 TransactionInactiveError。
      generateWrapKey()
        .then((freshKey) => {
          const tx = db.transaction("keys", "readwrite");
          const store = tx.objectStore("keys");
          const getReq = store.get("wrap");
          getReq.onsuccess = () => {
            if (getReq.result instanceof CryptoKey) {
              resolve(getReq.result);
            } else {
              store.put(freshKey, "wrap");
              resolve(freshKey);
            }
          };
          getReq.onerror = () => reject(getReq.error || new Error("读取封装密钥失败"));
          tx.oncomplete = () => db.close();
          tx.onerror = () => {
            db.close();
            reject(tx.error || new Error("写入封装密钥失败"));
          };
          tx.onabort = () => {
            db.close();
            reject(tx.error || new Error("封装密钥事务中止"));
          };
        })
        .catch(reject);
    };
  });
}

export async function getDeviceWrapKey(dbName = "keynexus_secure_v1") {
  if (wrapKeyCache.has(dbName)) return wrapKeyCache.get(dbName);
  let p;
  if (typeof indexedDB === "undefined") {
    // Node 单测/无 IndexedDB 环境：退回内存缓存密钥（同样是不可导出的 CryptoKey）
    p = generateWrapKey();
  } else {
    p = loadWrapKeyFromIdb(dbName).catch((err) => {
      wrapKeyCache.delete(dbName);
      throw err;
    });
  }
  wrapKeyCache.set(dbName, p);
  return p;
}

/* ------------------------------------------------------------------ 封装/解封 */

export async function sealJson(cryptoKey, obj) {
  const iv = randomBytes(12);
  const ct = await crypto.subtle.encrypt(
    { name: "AES-GCM", iv },
    cryptoKey,
    utf8(JSON.stringify(obj)),
  );
  return { v: 1, iv: bytesToB64(iv), ct: bytesToB64(new Uint8Array(ct)) };
}

export async function openJson(cryptoKey, sealed) {
  if (!sealed || sealed.v !== 1 || typeof sealed.iv !== "string" || typeof sealed.ct !== "string") {
    throw new Error("解封失败：封装备格式无效（需要 v=1 且 iv/ct 为 base64 字符串）");
  }
  const plain = await crypto.subtle.decrypt(
    { name: "AES-GCM", iv: b64ToBytes(sealed.iv) },
    cryptoKey,
    b64ToBytes(sealed.ct),
  );
  return JSON.parse(fromUtf8(new Uint8Array(plain)));
}

/* -------------------------------------------------------------------- PIN 派生 */

export async function derivePinKey(pin, saltBytes, iterations = 210000) {
  const baseKey = await crypto.subtle.importKey(
    "raw",
    utf8(String(pin)),
    "PBKDF2",
    false,
    ["deriveKey"],
  );
  return crypto.subtle.deriveKey(
    {
      name: "PBKDF2",
      salt: saltBytes,
      iterations: Number(iterations) || 210000,
      hash: "SHA-256",
    },
    baseKey,
    { name: "AES-GCM", length: 256 },
    false,
    ["encrypt", "decrypt"],
  );
}

/* -------------------------------------------------------------------- 指纹 */

export async function keyFingerprint(symmetricKey) {
  const raw = symmetricKey instanceof Uint8Array ? symmetricKey : symmetricKey.key;
  const digest = await sha256(raw);
  return toHex(digest.subarray(0, 16));
}
