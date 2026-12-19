/**
 * 浏览器内 chrome.* API 打桩：让扩展页面（popup / options）
 * 连同后台脚本（经 ext-boot.js 引入）在同一个页面上下文中运行。
 */
(function () {
  "use strict";

  const localStore = new Map();
  const sessionStore = new Map();
  let messageListener = null;
  const pendingMessages = [];

  function area(store) {
    return {
      async get(key) {
        if (key === undefined || key === null) return Object.fromEntries(store);
        const keys = Array.isArray(key) ? key : [key];
        const out = {};
        for (const k of keys) if (store.has(k)) out[k] = structuredClone(store.get(k));
        return out;
      },
      async set(patch) {
        for (const [k, v] of Object.entries(patch)) store.set(k, structuredClone(v));
      },
      async remove(key) {
        for (const k of Array.isArray(key) ? key : [key]) store.delete(k);
      },
      async clear() {
        store.clear();
      },
    };
  }

  const fakeSender = { tab: { id: 1 }, url: "https://github.com/login" };

  function dispatch(msg, cb) {
    try {
      const out = messageListener(msg, fakeSender, cb);
      if (out && typeof out.then === "function") out.then((v) => cb && cb(v)).catch(() => {});
    } catch (e) {
      cb && cb(undefined);
    }
  }

  globalThis.chrome = {
    storage: { local: area(localStore), session: area(sessionStore) },
    runtime: {
      onMessage: {
        addListener(fn) {
          messageListener = fn;
          for (const [msg, cb] of pendingMessages.splice(0)) dispatch(msg, cb);
        },
      },
      sendMessage(msg, cb) {
        if (typeof msg === "string") { msg = { type: msg }; }
        if (!messageListener) pendingMessages.push([msg, cb]);
        else dispatch(msg, cb);
      },
      getManifest: () => ({ version: "2.3.0" }),
      lastError: null,
      openOptionsPage: () => {},
      onInstalled: { addListener() {} },
      onStartup: { addListener() {} },
    },
    tabs: {
      query: async () => [{ id: 1, url: "https://github.com/login", title: "GitHub" }],
      sendMessage: async () => {},
    },
    alarms: { create() {}, onAlarm: { addListener() {} } },
    contextMenus: {
      removeAll: (cb) => cb && cb(),
      create() {},
      onClicked: { addListener() {} },
    },
    commands: { onCommand: { addListener() {} } },
  };
})();
