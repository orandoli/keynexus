/**
 * 设备封装与 PIN 加密（securestore）单元测试。
 * 运行：node test/securestore.test.mjs
 */
import assert from "node:assert/strict";
import {
  b64,
  unb64,
  randomSalt,
  getDeviceWrapKey,
  sealJson,
  openJson,
  derivePinKey,
  keyFingerprint,
} from "../src/lib/securestore.js";
import { SymmetricCryptoKey } from "../src/lib/crypto.js";

let pass = 0;
let fail = 0;
const failures = [];

async function test(name, fn) {
  try {
    await fn();
    pass++;
    console.log("PASS " + name);
  } catch (err) {
    fail++;
    failures.push([name, err]);
    console.log("FAIL " + name + " — " + (err && err.message));
  }
}

async function aesKey() {
  return crypto.subtle.generateKey({ name: "AES-GCM", length: 256 }, false, [
    "encrypt",
    "decrypt",
  ]);
}

await test("sealJson/openJson 往返（嵌套 + Unicode + 数组）", async () => {
  const key = await aesKey();
  const obj = {
    user: "张伟",
    nested: { a: [1, 2, 3], b: { c: "日本語テキスト 🔑" } },
    list: ["α", "β", { x: null }],
  };
  const sealed = await sealJson(key, obj);
  assert.equal(sealed.v, 1);
  assert.equal(typeof sealed.iv, "string");
  assert.equal(typeof sealed.ct, "string");
  const opened = await openJson(key, sealed);
  assert.deepEqual(opened, obj);
});

await test("不同密钥解封会抛错", async () => {
  const sealed = await sealJson(await aesKey(), { secret: 42 });
  const wrongKey = await aesKey();
  await assert.rejects(() => openJson(wrongKey, sealed));
});

await test("篡改 ct 会抛错", async () => {
  const key = await aesKey();
  const sealed = await sealJson(key, { a: 1 });
  const raw = unb64(sealed.ct);
  raw[0] ^= 0xff;
  const tampered = { ...sealed, ct: b64(raw) };
  await assert.rejects(() => openJson(key, tampered));
});

await test("derivePinKey：正确 PIN 可解，错误 PIN 抛错", async () => {
  const salt = randomSalt(16);
  const good = await derivePinKey("123456", salt, 1000);
  const sealed = await sealJson(good, { pin: "ok" });
  assert.deepEqual(await openJson(await derivePinKey("123456", salt, 1000), sealed), {
    pin: "ok",
  });
  const badKey = await derivePinKey("000000", salt, 1000);
  await assert.rejects(() => openJson(badKey, sealed));
});

await test("keyFingerprint 确定性、区分性、长度 32 且不泄露原始密钥", async () => {
  const raw = new Uint8Array(32);
  crypto.getRandomValues(raw);
  const sym = new SymmetricCryptoKey(raw);
  const f1 = await keyFingerprint(sym);
  const f2 = await keyFingerprint(sym);
  assert.equal(f1, f2);
  const other = new Uint8Array(32);
  crypto.getRandomValues(other);
  const f3 = await keyFingerprint(new SymmetricCryptoKey(other));
  assert.notEqual(f1, f3);
  assert.equal(f1.length, 32);
  assert.match(f1, /^[0-9a-f]{32}$/);
  // 也接受裸 Uint8Array
  assert.equal(await keyFingerprint(raw), f1);
  // 不等于原始密钥的 hex / base64 表示
  const hex = Array.from(raw, (b) => b.toString(16).padStart(2, "0")).join("");
  assert.notEqual(f1, hex);
  assert.notEqual(f1, b64(raw));
});

await test("getDeviceWrapKey 返回缓存的不可导出密钥并可往返加解密", async () => {
  const k1 = await getDeviceWrapKey("keynexus_test_db");
  assert.ok(k1 instanceof CryptoKey);
  assert.equal(k1.extractable, false);
  const k2 = await getDeviceWrapKey("keynexus_test_db");
  assert.equal(k1, k2, "同一 dbName 应返回缓存密钥");
  const sealed = await sealJson(k1, { hello: "world" });
  assert.deepEqual(await openJson(k1, sealed), { hello: "world" });
});

console.log("");
if (failures.length) {
  for (const [name, err] of failures) console.error(name + "\n" + (err && err.stack));
}
console.log(`${pass} 通过, ${fail} 失败`);
process.exit(fail === 0 ? 0 : 1);
