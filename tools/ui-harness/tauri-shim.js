/**
 * 浏览器内 Tauri API 打桩：让 desktop 客户端（index.html / hud.html）
 * 可以在普通浏览器中加载运行，用于视觉巡检。
 */
(function () {
  "use strict";

  function liveTotp() {
    return String(100000 + Math.floor(Math.random() * 900000));
  }

  const hudPayload = {
    exe: "WeChat.exe",
    exeName: "WeChat.exe",
    title: "WeChat",
    matched: true,
    locked: false,
    candidates: [
      { id: "c3000000-0000-0000-0000-000000000001", name: "WeChat PC", username: "wx_demo", password: "wechat-pc-p@ss-07", totpCode: liveTotp(), totpLeft: 22 },
      { id: "c3000000-0000-0000-0000-000000000002", name: "Steam", username: "steam_demo", password: "steam-p@ss-08" },
    ],
  };

  async function invoke(cmd, args) {
    switch (cmd) {
      case "http_request": {
        const req = args?.req || args || {};
        const r = await fetch(req.url, {
          method: req.method || "GET",
          headers: req.headers || {},
          body: req.body,
        });
        return { status: r.status, body: await r.text() };
      }
      case "load_auto_session":
        return null;
      case "pin_vault_status":
        return { configured: false, email: null, serverUrl: null, remainingAttempts: 5 };
      case "get_app_version":
        return "2.3.0";
      case "get_hud_payload":
        return hudPayload;
      case "list_running_apps":
        return [];
      case "save_auto_session":
      case "clear_auto_session":
      case "load_ai_providers_config":
      case "save_ai_providers_config":
      case "update_watcher_state":
      case "hide_hud_window":
      case "copy_secret_secure":
      default:
        return null;
    }
  }

  window.__TAURI__ = {
    core: { invoke },
    event: { listen: async () => () => {} },
  };
})();
