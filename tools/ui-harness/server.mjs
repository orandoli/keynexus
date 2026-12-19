/**
 * KeyNexus 开发专用视觉巡检台（零外部依赖，Node 24 ESM）
 *
 * 一个进程同时提供：
 *  - 四个客户端的静态文件（web / mobile / desktop / ext），并按需注入平台 shim
 *  - 内存版 Mock Vaultwarden API（与扩展端后台测试同款加密夹具）
 *
 * 跑法：node tools/ui-harness/server.mjs
 */
import http from "node:http";
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";
import {
  deriveMasterKey, hashMasterPassword, stretchKey, encryptText, encryptBytes,
  randomBytes, SymmetricCryptoKey,
} from "../extension/src/lib/crypto.js";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const ROOT = path.resolve(__dirname, "../..");
const PORT = Number(process.env.PORT || 18765);
const HOST = "127.0.0.1";
const BASE = `http://${HOST}:${PORT}`;

/* ------------------------------------------------------------ 加密夹具（同 background.test.mjs） */
const EMAIL = "demo@keynexus.local";
const PASSWORD = "specimen-demo-2026";
const ITER = 10000;
const USER_ID = "11111111-1111-1111-1111-111111111111";
const KEY_ID = "22222222-2222-2222-2222-222222222222";

const masterKey = await deriveMasterKey(PASSWORD, EMAIL, { kdf: 0, iterations: ITER });
const passwordHash = await hashMasterPassword(masterKey, PASSWORD);
const stretched = await stretchKey(masterKey);
const userKey = new SymmetricCryptoKey(randomBytes(64));

/* ------------------------------------------------------------ 演示数据 */
const FOLDERS = [
  { id: "f0000000-0000-0000-0000-000000000001", name: await encryptText(userKey, "工作与云端"), revisionDate: "2026-01-01T00:00:00Z" },
  { id: "f0000000-0000-0000-0000-000000000002", name: await encryptText(userKey, "个人常用"), revisionDate: "2026-01-01T00:00:00Z" },
];
const F_WORK = FOLDERS[0].id;
const F_PERSONAL = FOLDERS[1].id;

const scopeCache = {};
async function field(namePlain, valuePlain) {
  return {
    type: 0,
    name: await encryptText(userKey, namePlain),
    value: await encryptText(userKey, valuePlain),
  };
}
async function scopeF(scope) {
  if (!scopeCache[scope]) scopeCache[scope] = await field("_pwdsv_scope", scope);
  return scopeCache[scope];
}

async function loginCipher({ id, name, username, password, uris, totp, scope, favorite = false, folderId = null, notes = null }) {
  return {
    id,
    type: 1,
    favorite,
    folderId,
    organizationId: null,
    revisionDate: "2026-01-01T00:00:00Z",
    name: await encryptText(userKey, name),
    notes: notes ? await encryptText(userKey, notes) : null,
    fields: [await scopeF(scope)],
    login: {
      username: await encryptText(userKey, username),
      password: await encryptText(userKey, password),
      totp: totp ? await encryptText(userKey, totp) : null,
      uris: [],
    },
  };
}

const ciphersDb = new Map();
const defs = [
  // universal
  { id: "c1000000-0000-0000-0000-000000000001", name: "GitHub", username: "octocat", password: "gh-p@ss-universal-01", scope: "universal", favorite: true, folderId: F_WORK, totp: "otpauth://totp/GitHub:octocat?secret=JBSWY3DPEHPK3PXP&issuer=GitHub", uris: ["https://github.com/login"] },
  { id: "c1000000-0000-0000-0000-000000000002", name: "Google", username: "demo.keynexus@gmail.com", password: "g00gle-p@ss-02", scope: "universal", folderId: F_PERSONAL, uris: ["https://accounts.google.com"] },
  { id: "c1000000-0000-0000-0000-000000000003", name: "Bitbucket", username: "demo-team", password: "bit-bucket-p@ss-03", scope: "universal", folderId: F_WORK, uris: ["https://bitbucket.org/account/signin/"] },
  // web
  { id: "c2000000-0000-0000-0000-000000000001", name: "UCloud Console", username: "ucloud-admin", password: "ucloud-p@ss-04", scope: "web", folderId: F_WORK, uris: ["https://console.ucloud.cn/"] },
  { id: "c2000000-0000-0000-0000-000000000002", name: "Cloudflare", username: "ops@keynexus.local", password: "cf-p@ss-05", scope: "web", folderId: F_WORK, totp: "otpauth://totp/Cloudflare:ops?secret=KRSXG5CTMVRXEZLU&issuer=Cloudflare", uris: ["https://dash.cloudflare.com/login"] },
  { id: "c2000000-0000-0000-0000-000000000003", name: "Linear", username: "pm@keynexus.local", password: "linear-p@ss-06", scope: "web", folderId: F_WORK, uris: ["https://linear.app/login"] },
  // desktop
  { id: "c3000000-0000-0000-0000-000000000001", name: "WeChat PC", username: "wx_demo", password: "wechat-pc-p@ss-07", scope: "desktop", folderId: F_PERSONAL, uris: ["app://WeChat.exe"] },
  { id: "c3000000-0000-0000-0000-000000000002", name: "Steam", username: "steam_demo", password: "steam-p@ss-08", scope: "desktop", folderId: F_PERSONAL, uris: ["app://steam.exe"] },
  { id: "c3000000-0000-0000-0000-000000000003", name: "VS Code Token", username: "vscode@keynexus.local", password: "vscode-token-09", scope: "desktop", folderId: F_WORK, uris: ["app://Code.exe"] },
  // mobile
  { id: "c4000000-0000-0000-0000-000000000001", name: "WeChat Mobile", username: "wx_demo", password: "wechat-mobile-p@ss-10", scope: "mobile", favorite: true, folderId: F_PERSONAL, uris: ["androidapp://com.tencent.mm"] },
  { id: "c4000000-0000-0000-0000-000000000002", name: "Alipay", username: "demo@keynexus.local", password: "alipay-p@ss-11", scope: "mobile", folderId: F_PERSONAL, uris: ["androidapp://com.eg.android.AlipayGphone"] },
  { id: "c4000000-0000-0000-0000-000000000003", name: "Bank App", username: "6222****8888", password: "bank-p@ss-12", scope: "mobile", folderId: F_PERSONAL, totp: "otpauth://totp/BankApp:8888?secret=MFRGGZDFMZTWQ2LK&issuer=Bank", uris: ["androidapp://com.example.bankapp"] },
];
for (const d of defs) {
  const { uris, ...rest } = d;
  const c = await loginCipher(rest);
  c.login.uris = [];
  for (const u of uris) c.login.uris.push({ match: null, uri: await encryptText(userKey, u) });
  ciphersDb.set(c.id, c);
}
let idSeq = 100;
const newId = () => `c9000000-0000-0000-0000-${String(++idSeq).padStart(12, "0")}`;

/* ------------------------------------------------------------ 工具 */
function mime(p) {
  const ext = path.extname(p).toLowerCase();
  return {
    ".html": "text/html; charset=utf-8",
    ".js": "text/javascript; charset=utf-8",
    ".mjs": "text/javascript; charset=utf-8",
    ".css": "text/css; charset=utf-8",
    ".png": "image/png",
    ".svg": "image/svg+xml",
    ".json": "application/json; charset=utf-8",
    ".ico": "image/x-icon",
    ".webp": "image/webp",
  }[ext] || "application/octet-stream";
}

function json(res, status, obj) {
  const body = JSON.stringify(obj);
  res.writeHead(status, { "content-type": "application/json; charset=utf-8", "content-length": Buffer.byteLength(body) });
  res.end(body);
}

async function readBody(req) {
  const chunks = [];
  for await (const c of req) chunks.push(c);
  return Buffer.concat(chunks).toString("utf8");
}

/* ------------------------------------------------------------ 静态文件路由 */
const STATIC = [
  ["/web/", path.join(ROOT, "clients/web/src")],
  ["/mobile/", path.join(ROOT, "clients/mobile/app/src/main/assets/www")],
  ["/desktop/", path.join(ROOT, "clients/desktop/src")],
  ["/ext/", path.join(ROOT, "tools/extension/src")],
  ["/__harness/", __dirname],
];

function injectHtml(absPath, html) {
  const abs = absPath;
  if (abs === "/desktop/index.html" || abs === "/desktop/hud.html") {
    return html.replace("<head>", '<head>\n<script src="/__harness/tauri-shim.js"></script>');
  }
  if (abs === "/ext/popup.html" || abs === "/ext/options.html") {
    html = html.replace("<head>", '<head>\n<script src="/__harness/chrome-shim.js"></script>');
    // ext-boot.js 使用 ESM（import "/ext/background.js"），须保持 type="module"，
    // 且置于页面模块脚本（popup.js / options.js）之前以保证先执行
    html = html.replace(/(<script\b[^>]*type="module"[^>]*>)/,
      '<script type="module" src="/__harness/ext-boot.js"></script>\n$1');
    if (!html.includes("/__harness/ext-boot.js")) {
      html = html.replace("</body>", '<script type="module" src="/__harness/ext-boot.js"></script>\n</body>');
    }
    return html;
  }
  return html;
}

function serveStatic(res, dir, rel, urlPath) {
  const file = path.join(dir, rel);
  if (!file.startsWith(dir)) return json(res, 403, { error: "forbidden" });
  fs.readFile(file, (err, buf) => {
    if (err) return json(res, 404, { error: "not_found" });
    let body = buf;
    if (file.endsWith(".html")) body = Buffer.from(injectHtml(urlPath, buf.toString("utf8")));
    res.writeHead(200, { "content-type": mime(file), "content-length": body.length, "cache-control": "no-store" });
    res.end(body);
  });
}

/* ------------------------------------------------------------ Mock API */
async function handleApi(req, res, url) {
  const p = url.pathname;

  if (p === "/" ) {
    const html = `<!doctype html><html lang="zh-CN"><head><meta charset="utf-8"><title>KeyNexus UI Harness</title>
<style>body{font-family:system-ui,sans-serif;max-width:720px;margin:40px auto;padding:0 20px;line-height:1.7}code{background:#f2f2f2;padding:2px 6px;border-radius:4px}</style></head>
<body><h1>KeyNexus UI Harness</h1>
<p>演示账号：<code>demo@keynexus.local</code> / <code>specimen-demo-2026</code>（无 2FA）</p>
<ul>
<li><a href="/web/index.html">Web 客户端</a></li>
<li><a href="/desktop/index.html">桌面客户端</a>（Tauri shim）</li>
<li><a href="/desktop/hud.html">桌面 HUD</a></li>
<li><a href="/mobile/index.html">移动客户端</a></li>
<li><a href="/ext/popup.html">浏览器扩展 Popup</a>（Chrome shim）</li>
<li><a href="/ext/options.html">浏览器扩展 Options</a></li>
</ul></body></html>`;
    res.writeHead(200, { "content-type": "text/html; charset=utf-8" });
    return res.end(html);
  }

  if (p === "/identity/accounts/prelogin") {
    return json(res, 200, { kdf: 0, kdfIterations: ITER, kdfSettings: { iterations: ITER, kdfType: 0 } });
  }

  if (p === "/identity/connect/token") {
    const form = Object.fromEntries(new URLSearchParams(await readBody(req)));
    if (form.grant_type === "refresh_token") {
      return json(res, 200, { access_token: "harness-tok-refresh", refresh_token: "harness-ref-2", expires_in: 3600, token_type: "Bearer" });
    }
    if (form.password !== passwordHash) {
      return json(res, 400, { error: "invalid_grant", error_description: "用户名或密码错误" });
    }
    return json(res, 200, { access_token: "harness-tok-1", refresh_token: "harness-ref-1", expires_in: 3600, token_type: "Bearer" });
  }

  if (p === "/api/config") {
    return json(res, 200, { version: "2.3.0", environment: { vault: BASE } });
  }

  if (p === "/api/sync") {
    return json(res, 200, {
      profile: {
        id: USER_ID,
        email: EMAIL,
        name: "Demo",
        key: await encryptBytes(stretched, userKey.key),
        securityStamp: "stamp-1",
        organizations: [],
      },
      userDecryption: { userKeyId: KEY_ID },
      folders: FOLDERS,
      ciphers: [...ciphersDb.values()],
      domains: { equivalentDomains: [["github.com", "github.io"]], globalEquivalentDomains: [] },
      object: "list",
    });
  }

  if (p === "/api/ciphers" && req.method === "POST") {
    const body = JSON.parse(await readBody(req) || "{}");
    const c = { ...body, id: newId(), revisionDate: new Date().toISOString() };
    ciphersDb.set(c.id, c);
    return json(res, 200, c);
  }

  if (p === "/api/ciphers/import" && req.method === "POST") {
    const body = JSON.parse(await readBody(req) || "{}");
    for (const c of body.ciphers || body.items || []) ciphersDb.set(newId(), { ...c, id: newId() });
    return json(res, 200, {});
  }

  const m = p.match(/^\/api\/ciphers\/([^/]+)$/);
  if (m) {
    const id = m[1];
    if (req.method === "PUT") {
      if (!ciphersDb.has(id)) return json(res, 404, { error: "not_found" });
      const body = JSON.parse(await readBody(req) || "{}");
      const c = { ...body, id, revisionDate: new Date().toISOString() };
      ciphersDb.set(id, c);
      return json(res, 200, c);
    }
    if (req.method === "DELETE") {
      ciphersDb.delete(id);
      return json(res, 200, {});
    }
  }

  if (p === "/client-releases/latest.json" || p === "/notifications/hub") {
    return json(res, 404, { error: "not_found" });
  }

  json(res, 404, { error: "not_found", path: p });
}

/* ------------------------------------------------------------ Server */
const server = http.createServer(async (req, res) => {
  try {
    const url = new URL(req.url, BASE);
    const prefix = STATIC.find(([pre]) => url.pathname.startsWith(pre));
    if (prefix && !url.pathname.startsWith("/api/") && !url.pathname.startsWith("/identity/")) {
      return serveStatic(res, prefix[1], url.pathname.slice(prefix[0].length), url.pathname);
    }
    await handleApi(req, res, url);
  } catch (err) {
    json(res, 500, { error: "harness_error", message: String(err && err.stack || err) });
  }
});

server.listen(PORT, HOST, () => {
  console.log(`KeyNexus UI Harness 已启动：${BASE}`);
  console.log(`  演示账号：${EMAIL} / ${PASSWORD}`);
  for (const u of ["/web/index.html", "/desktop/index.html", "/desktop/hud.html", "/mobile/index.html", "/ext/popup.html", "/ext/options.html"]) {
    console.log(`  ${BASE}${u}`);
  }
});
