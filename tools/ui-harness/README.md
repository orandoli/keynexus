# KeyNexus UI 巡检台（tools/ui-harness）

开发专用的登录后视觉巡检环境：**零外部 npm 依赖**，一个 Node 进程同时托管四个客户端的静态页面，并在同源提供内存版 Mock Vaultwarden API，让 Web / 桌面 / 移动 / 扩展四端都能在真实浏览器里完成登录并检查界面。

## 运行

```bash
node tools/ui-harness/server.mjs
# 可选：PORT=18766 node tools/ui-harness/server.mjs
```

启动后访问 <http://127.0.0.1:18765/>，总览页提供全部入口：

| 入口 | 地址 | 说明 |
| --- | --- | --- |
| 总览 | `/` | 入口与演示凭据 |
| Web 客户端 | `/web/index.html` | 直接静态托管 |
| 桌面客户端 | `/desktop/index.html` | 自动注入 `tauri-shim.js` |
| 桌面 HUD | `/desktop/hud.html` | `get_hud_payload` 返回示例匹配结果 |
| 移动客户端 | `/mobile/index.html` | 直接静态托管 |
| 扩展 Popup | `/ext/popup.html` | 注入 `chrome-shim.js` + `ext-boot.js` |
| 扩展 Options | `/ext/options.html` | 同上 |

## 演示账号

- 邮箱：`demo@keynexus.local`
- 主密码：`specimen-demo-2026`
- KDF：PBKDF2-SHA256，10000 次迭代，无 2FA，登录后直接进入密码库。

## Mock 数据

内置 2 个文件夹（`工作与云端`、`个人常用`）与 12 条密码，覆盖四态作用域（`_pwdsv_scope` 自定义字段）：

- **universal**：GitHub（带 TOTP、星标）、Google、Bitbucket
- **web**：UCloud Console、Cloudflare（带 TOTP）、Linear
- **desktop**：WeChat PC（`app://WeChat.exe`）、Steam（`app://steam.exe`）、VS Code Token
- **mobile**：WeChat Mobile（`androidapp://com.tencent.mm`、星标）、Alipay、Bank App（带 TOTP）

所有密码字段均使用与扩展端后台测试一致的加密夹具真实加密（PBKDF2 派生主密钥 → 拉伸密钥加密用户密钥 → 用户密钥加密条目），客户端的完整解密链路会被真实执行。

## 注意

- 仅供本机开发巡检，切勿暴露到公网。
- 数据保存在内存中，重启即重置。
- `chrome.storage` 为内存实现，刷新页面即清空。
