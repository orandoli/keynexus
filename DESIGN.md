# Design System — KeyNexus Specimen Archive (v2.3.0)

> Mode: **Operate** | Platform: **Adaptive (Web, Windows Desktop + HUD, Chrome/Edge MV3 Extension, Android WebView + System Bars)**

---

## 1. Visual Thesis & Identity

KeyNexus rejects the dark-slate neon-blue SaaS password-manager cliché in favor of a daylight-first **Specimen Archive**: pressed cotton-rag paper surfaces (`#f4f2ec`), warm linen navigation rails (`#eae6dc`), archival bone record cards (`#fcfbf7`), iron-gall ink (`#1a1c19`), and botanical forest green (`#1b5e43`) reserved strictly for primary actions and active selection. Every surface pairs with an equal-precision **Deep Moss Charcoal** dark twin (`#111512` / `#151a16` / `#1a211c` / `#34b37e`) with first-run one-time migration (`themeSchema: "specimen-v1"`) to the Light daily default while preserving any subsequent user theme choice.

---

## 2. Color Tokens

### Primary Daily Theme — Botanical Cotton Light (`[data-theme="light"]`, `:root`)

| Role | Token | Value | Usage |
| :--- | :--- | :--- | :--- |
| App Ground | `--bg` | `#f4f2ec` | Root background, detail viewport |
| Navigation Rail | `--sidebar` | `#eae6dc` | Scope sidebar, topbars, mobile bottom nav |
| Index List Ground | `--list-bg` | `#f0ede5` (Web/Desktop) / `#f8f6f0` (Popup) | Searchable credential index column |
| Archival Card | `--panel` / `--panel-elevated` | `#fcfbf7` / `#ffffff` | Detail sheet, auth card, settings & AI workbench cards |
| Hover Tint | `--panel-hover` | `#f5f2ea` | Row and control hover states |
| Input Well | `--input-bg` | `#ffffff` (Web/Desktop) / `#fcfbf7` (Popup) | Text inputs, search bar, preview table |
| Hairlines | `--line` / `--line-strong` | `rgba(26, 28, 25, 0.09)` / `0.18` | 1px card borders, row dividers |
| Primary Ink | `--text` | `#1a1c19` (`#18251f` Popup / `#1a211c` Mobile) | Headings, credential titles, values |
| Secondary Ink | `--text-secondary` | `#4a5048` | Field labels, secondary copy |
| Muted Ink | `--muted` | `#545b52` | Counts, hints, placeholders (≥4.5:1 AA on `#f4f2ec` & `#eae6dc`) |
| Forest Brand | `--brand` / `--brand-hover` | `#1b5e43` / `#144a34` | Primary CTAs, active nav/tabs, focus rings |
| Brand Foreground | `--brand-fg` | `#fcfbf7` / `#ffffff` | High-contrast ink on primary brand fills |
| Brand Tint | `--brand-soft` / `--brand-border` | `rgba(27, 94, 67, 0.10)` / `0.30` | Active selection highlight & 2FA callouts |
| Verdigris TOTP | `--totp` / `--totp-soft` | `#0f766e` / `rgba(15, 118, 110, 0.10)` | Live 3+3 dynamic codes and countdown rings |
| Ochre Warn / Star | `--warn` / `--fav` | `#b57414` | Favorites star, medium password strength |
| Burgundy Danger | `--err` / `--err-soft` | `#a62639` / `rgba(166, 38, 57, 0.09)` | Destructive actions, errors, weak passwords |

### Equal-Precision Twin — Deep Moss Dark (`[data-theme="dark"]`)

| Role | Token | Value | Usage |
| :--- | :--- | :--- | :--- |
| App Ground | `--bg` | `#111512` | Root background, Android status bar |
| Navigation Rail | `--sidebar` | `#151a16` | Sidebar rail, topbars, Android nav bar |
| Index List Ground | `--list-bg` | `#141915` (Web/Desktop) / `#171d18` (Popup) | Credential list pane |
| Archival Card | `--panel` / `--panel-elevated` | `#1a211c` / `#202822` | Cards, auth card (`--surface-glass: #1a211c`) |
| Primary Ink | `--text` / `--text-secondary` | `#eceee9` / `#adb5aa` | Bone ink text hierarchy |
| Muted Ink | `--muted` | `#7c8579` (`#87968c` Popup) | Hints, counts, placeholders |
| Sage Action | `--brand` / `--brand-fg` | `#34b37e` / `#0d1410` | Active states & high-contrast dark-ink CTAs |
| Verdigris Dark TOTP | `--totp` | `#2dd4bf` | Tabular TOTP codes & countdowns |
| Semantic Signals | `--warn` / `--err` | `#e5a43b` / `#e5536b` | Favorites/warnings & destructive states |

---

## 3. Four-Scope Taxonomy & Archival Avatars

- **Four-Scope Pills**:
  - **三端通用 (`universal`)**: Forest Green (`#1b5e43` on light / `#6ee7b7` on dark)
  - **网页端 (`web`)**: Slate Ink (`#334155` on light / `#cbd5e1` on dark)
  - **电脑端 (`desktop`)**: Verdigris Teal (`#0f766e` on light / `#5eead4` on dark)
  - **手机端 (`mobile`)**: Ochre Amber (`#9a5b0c` on light / `#f3c46b` on dark)
- **Muted Mineral / Botanical Avatars (`AVATAR_GRADIENTS`)**: Solid non-neon swatches (`#1b5e43`, `#0f766e`, `#334155`, `#8a5a18`, `#6b4f3a`, `#3f6212`, `#7f1d2d`, `#2c5282`) paired with uppercase monogram / CJK first character in crisp `#fcfbf7` ink.

---

## 4. Typography, Hierarchy & Structural Discipline

1. **Font Stack & Scale**:
   - Sans UI: `"Inter", system-ui, -apple-system, "Segoe UI", "PingFang SC", "Microsoft YaHei", sans-serif` (`14px` body base on Web, `13px–13.5px` compact desktop/extension/mobile base; functional controls ≥ `11.5px`–`12px`, body copy ≥ `12px`).
   - Tabular Monospace: `ui-monospace, Consolas, monospace` with `font-variant-numeric: tabular-nums` enforced on **all** credential counts, TOTP 3+3 readouts, countdown seconds, timestamps, and password characters (`.pwd-char-num`, `.pwd-char-sym`) so live ticks never cause layout jitter.
2. **Single-Elevation Rule**:
   - In-workspace panels, cards, and Bento stats declare elevation once via crisp `1px solid var(--line)` archival hairlines (`box-shadow: none`).
   - Only floating layers (`.auth-card`, `.hud-card`, `.dsh-modal-card`, `.toast-bar`) carry soft directional offset shadows without decorative blur/glass haze.
3. **Zero AI Chrome Clichés**:
   - Zero decorative ambient radial glow blobs (`ambient-glow` / `auth-ambient` / `m-ambient` suppressed).
   - Zero colored side borders (`border-left` / `border-right` > 1px banned; active rows use crisp `1px solid var(--brand-border)` + paper lift + subtle inner marker).
   - Zero indigo/purple AI CTA gradients or glowing dots; AI workbench CTAs use restrained forest-tinted callouts (`--ai-cta-bg`, `--ai-cta-border`).
4. **Browser Surfaces**:
   - Custom `::selection` (`--brand-soft`), themed thin scrollbars (`--line-strong` / `--scroll-thumb`), and crisp keyboard `:focus-visible` (`2px solid var(--brand)` with `2px` offset).

---

## 5. Cross-Client Surface Specifications

1. **Web Vault** (`clients/web/src/`): Three-pane archival grid (`238px` linen scope sidebar / `320px` cotton index list / `1fr` detail + DSH AI workbench sheet) + centered auth stack with direct release downloads.
2. **Windows Desktop & Floating HUD** (`clients/desktop/src/`): Synchronized 3-pane workspace + borderless `376×168` floating auto-type HUD (`hud.html` / `hud.css`) reading `pwdsv_desktop_prefs_v2` theme on startup and storage updates.
3. **Chrome / Edge MV3 Extension** (`tools/extension/src/`): `380px` width compact popup (zero overflow inside `390px` viewport) with spaced 5-tab segmented filter bar, hover/focus flush-right `填入` / `复制` micro-buttons, tabular TOTP countdown ring, and guarded `chrome.*` preview fallback; synchronized options page (`options.html` / `options.css`).
4. **Android Mobile** (`clients/mobile/app/src/main/assets/www/` + `MainActivity.kt`): Cotton-rag mobile layout with ≥48px touch targets on primary actions and bottom navigation bar; native status bar & navigation bar synchronized on cold boot and runtime via `PwdsvAndroid.setSystemTheme` (`#F4F2EC`/`#EAE6DC` with `isAppearanceLightStatusBars = true` on Light; `#111512`/`#151A16` with `false` on Dark).
