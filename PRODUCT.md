# Product

<!-- impeccable:product-schema 1 -->

## Platform

adaptive

## Users
A technical self-hoster and researcher managing personal accounts, cloud servers, lab tools, and daily logins across a Windows workstation, Chrome/Edge browser, Web vault, and Android phone under daylight desk lighting (primary) and evening sessions (secondary).

## Product Purpose
KeyNexus is a self-hosted, zero-knowledge Bitwarden/Vaultwarden-compatible password vault that keeps all four clients synchronized under one end-to-end encrypted key, opens instantaneously without repetitive master-password prompts on trusted personal devices, and bridges browser autofill, Windows foreground-app auto-type HUD, Android AutofillService, TOTP authenticator codes, and AI multi-format file/screenshot credential extraction.

## Positioning
Four-scope device routing (三端通用 / 网页端 / 电脑端 / 手机端) plus local zero-knowledge AI extraction from screenshots, PDFs, spreadsheets, and documents through a self-hosted authenticated relay — all inside one cohesive four-client vault without third-party cloud lock-in.

## Operating Context
- Self-hosted backend on user's UCloud server (`https://152.32.234.200:8443`), using Caddy + Vaultwarden-compatible API + authenticated `/ai-relay`.
- Four active surfaces sharing the same Chinese terminology and product capabilities:
  1. Web Vault (`clients/web/src/`) — full desktop/browser management, 4-scope sidebar, TOTP authenticator, AI importer workbench, DSH multi-model provider catalog, settings.
  2. Windows Desktop (`clients/desktop/src/` + Tauri/Win32 Rust + floating `hud.html`) — Win32 foreground app watcher, no-focus auto-type HUD, SendInput typing, anti-Win+V secure clipboard, DPAPI persistent session & optional PIN quick unlock.
  3. Chrome / Edge MV3 Extension (`tools/extension/src/` — `popup.html`, `options.html`) — 5-tab quick lookup (`当前站 / 通用 / 电脑 / 手机 / 全部`), 1-click fill/copy, credential capture, persistent `chrome.storage.local` session.
  4. Android Mobile (`clients/mobile/app/src/main/assets/www/` + `MainActivity.kt` + `PwdsvAutofillService.kt`) — WebView + Android Keystore encrypted persistence + native AutofillService + biometric/PIN support + mobile AI capture.

## Capabilities and Constraints
- **Preserve all existing capabilities, routes, DOM workflows, 4-scope taxonomy, TOTP, AI multi-format import, and Chinese UI copy scope.**
- **Authentication & Instant Launch Contract (confirmed by user):** All four clients must open directly into the vault on startup using a locally encrypted offline snapshot (Windows DPAPI, Android Keystore, Web AES-GCM encrypted `localStorage` cache under `userKey`, Extension `chrome.storage.local`) while silently refreshing tokens and syncing in the background; only explicit manual lock/sign-out or confirmed server token revocation requires re-entering the master password.
- **Theme Commitment (confirmed by user):** Light mode is the primary daily default across all four clients, paired with an equal-precision dark mode twin (synchronized with Android system bars and Windows HUD).
- Plain zero-build ES Modules + HTML/CSS across all four clients (no bundler step required for Web/Desktop/Mobile/Extension).

## Brand Commitments
- Product name: **KeyNexus** (existing app icon assets in `src/static/images/pwdsv-icon.png`, `src/static/images/pwdsv-favicon.png`, and `tools/extension/src/icons/`).
- Mode: Operate (precision utility vault; scannability, tactile clarity, and single-click credential speed outrank ornament).

## Product Principles
1. **Zero-Friction Trusted Access:** Trusted devices open straight into decrypted credentials in milliseconds, offline or online, never losing sessions to token-refresh races or transient disconnects.
2. **One Vault, Four Native Fits:** Web, Windows Desktop (+ HUD), Chrome Extension, and Android Mobile share one unmistakable visual identity while honoring each surface's viewport density and native chrome.
3. **Calm Precision Over SaaS Noise:** Crisp hierarchy, tabular codes, clear 4-scope differentiation, and immediate primary actions (copy, fill, TOTP, search) without modal clutter or glowing gimmicks.
4. **Honest Security State:** Sync status, offline cache mode, strength, and scope are always legible at a glance without alarmist decoration.
