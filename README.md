# `locomo.keylocker-desktop`

**Standalone `.NET 8 WPF` Zero-Exposure Vault, JSON-Driven `WebView2` UI & Dual Proxy Middleware (API + Upstream MCP)**  
*(Native Windows Companion dalam ekosistem [Locomo Agent OS](https://github.com/LocomoIndonesia/locomo-agent-os) & [`locomo.keylocker`](https://github.com/LocomoIndonesia/locomo.keylocker) — `AD-017` v2)*

[![License](https://img.shields.io/badge/License-Apache_2.0-teal.svg)](./LICENSE)
[![.NET](https://img.shields.io/badge/.NET-8.0_LTS-512BD4.svg)](https://dotnet.microsoft.com/)
[![Platform](https://img.shields.io/badge/Platform-Windows_10%2F11_(WPF_+_WebView2)-0078D6.svg)](#fitur-utama)
[![Crypto](https://img.shields.io/badge/Crypto-AES--256--GCM_%7C_Argon2id_%7C_NSec-0f766e.svg)](#keamanan--kriptografi)
[![MCP Native](https://img.shields.io/badge/MCP-Named_Pipe_%7C_HTTP_%3A8255-22c55e.svg)](#ai-native-ipc--dual-proxy-middleware)
[![Model](https://img.shields.io/badge/Model-Open--Core-f59e0b.svg)](#catatan-open-core)
[![Tests](https://img.shields.io/badge/xUnit_Tests-26%2F26_PASS-brightgreen.svg)](#build-test--publish)

---

## Mengapa `locomo.keylocker-desktop` Dibangun?

Password manager klasik dibuat untuk manusia dan browser — bahkan CLI-nya tetap mengembalikan **plaintext** ke terminal, sehingga berisiko bocor ke *context window* AI coding agent.

**`locomo.keylocker-desktop`** adalah aplikasi Windows **mandiri (*standalone*)** tanpa Docker, tanpa Python, dan tanpa PostgreSQL yang menyatukan:
- **Brankas Lokal Terenkripsi (`.lklvault`)** — 3-tier envelope (`AES-256-GCM` + `Argon2id`), kompatibel byte-for-byte dengan `locomo.keylocker` Python.
- **JSON-Driven Generative UI (`WebView2`)** — antarmuka dark-vault modern offline (*zero-CDN*) yang dirender dari `ui-schemas/*.json` ber-manifest `SHA-256` / `Ed25519`. Fitur/form baru dapat diperbarui cukup dengan mengganti file JSON tanpa install ulang `.exe`.
- **Dual Proxy Middleware (API Proxy + Upstream MCP Proxy)** — *Mandatory Base-URL Pinning* (*fail-closed*), Anti-SSRF (`ConnectCallback` anti-DNS-rebinding), `AllowAutoRedirect = false`, & DLP scrubbing.
- **Always-On-Top Floating HITL Overlay** — konfirmasi 1-klik (`800 ms` click-guard), `WDA_EXCLUDEFROMCAPTURE`, & System Tray resident.

---

## Fitur Utama

- **Aktivasi Gratis `locomo.id` (Sekali Online, Offline Penuh Sesudahnya):** mendukung **Daftar Baru** & **Masuk `locomo.id`**; kredensial `locomo.id` **terpisah mutlak** dari **Local Master Passphrase**.
- **Sidebar Navigasi Persisten & Form Dinamis 11 Kategori (`visible_when`):** `api`, `mcp`, `api_key`, `login`, `ssh_vps`, `ssh_cpanel`, `ftp`, `database`, `smtp`, `secret_file`, dan `custom`.
- **1-Click `[ Register MCP ]` (`McpConfigRegistrar`):** auto-detect agent terpasang (Antigravity/Gemini, Cursor, Claude Code, OpenCode), backup `.bak` otomatis, safe JSON merge ke `lkl-mcp.exe` (*nol token plaintext di config IDE*).
- **Windows Hardening:**
  - `CaptureProtection` (`WDA_EXCLUDEFROMCAPTURE` + fallback `WDA_MONITOR`)
  - `ClipboardGuard` (verifikasi SHA-256 kepemilikan sebelum auto-clear 20 dtk, keluar dari Clipboard History & Cloud Sync)
  - `DpapiTokenStore` (`DataProtectionScope.CurrentUser`, hash-suffix anti-collision)
  - `WindowsHelloService` (`UserConsentVerifier`)
  - **`Panic Lock`** (`VaultSession.Lock()` + `ClipboardGuard.ClearIfOwned()` + `ApprovalManager.RevokeAll()`)

---

## Arsitektur Komponen

```text
locomo.keylocker-desktop/
├── LocomoKeyLockerDesktop.sln
├── src/
│   ├── LocomoKeyLocker.Core/        # net8.0: Crypto, Vault, Proxy, HITL, MCP, UiSchemas, Auth, Bridge
│   ├── LocomoKeyLocker.Windows/     # net8.0-windows: DPAPI, Windows Hello, CaptureProtection, ClipboardGuard
│   ├── LocomoKeyLocker.Desktop/     # net8.0-windows WPF + WebView2 + System Tray + Kestrel :8255 + Named Pipe
│   └── LklMcpShim/                  # lkl-mcp.exe (stdio <-> Named Pipe, auto-launch --tray)
├── scripts/
│   ├── publish-windows.ps1          # Build & publish native Windows (dist/win-x64/)
│   ├── publish-windows.sh           # Build & publish dari WSL2/Git Bash
│   ├── sign-ui-manifest.py          # Regenerasi SHA-256 & signing Ed25519 manifest.json
│   └── sync-to-windows.sh           # Mirroring SSoT WSL2 -> Windows VS 2022
└── tests/
    └── LocomoKeyLocker.Core.Tests/  # 26 xUnit tests (crypto, proxy, SSRF, HITL, MCP, schema, E2E)
```

---

## Keamanan & Kriptografi

- **Envelope 3-Tier:** `Master Passphrase` → `Argon2id (64 MiB, t=3, p=4)` → `Master Key` → wraps `VRK` → wraps `Section Key` → wraps `Item/File DEK` → `AES-256-GCM` (`ct || 16B tag`, domain-separated `AAD`).
- **Base-URL Pinning (*Fail-Closed*):** kredensial API/MCP tanpa `allowed_base_urls` ditolak (`URL_PIN_REQUIRED`). Mendukung exact origin (`scheme`/`host`/`port`), normalized path-prefix, *zero wildcard default*, dan blokir redirect 3xx.
- **Anti-SSRF TOCTOU-Free:** resolusi DNS dilakukan sekali di `SocketsHttpHandler.ConnectCallback`, memvalidasi seluruh IP (`127/8`, `10/8`, `172.16/12`, `192.168/16`, `169.254.169.254`, IPv6 ULA/link-local), lalu koneksi langsung ke IP tervalidasi.
- **AI-Native IPC:** Named Pipe `\\.\pipe\locomo-keylocker` (ACL `CurrentUser`, batas 1 MiB, `PipeOptions.CurrentUserOnly`) & Embedded Kestrel `POST http://127.0.0.1:8255/mcp` (Host guard + Bearer token).
- **WebView2 Zero-CDN:** strict CSP (`connect-src 'none'`), virtual host `https://keylocker.local`, `textContent`-only (zero `innerHTML`/`AddHostObjectToScript`).

---

## Build, Test & Publish

Prasyarat: **Windows 10/11** dengan **.NET 8 Desktop Runtime / SDK** (`8.0+` / `9.0`).

```powershell
# Build & Run Unit Tests
dotnet build LocomoKeyLockerDesktop.sln -c Release
dotnet test  LocomoKeyLockerDesktop.sln -c Release --no-build

# Publish paket siap pakai (LocomoKeyLocker.Desktop.exe + lkl-mcp.exe + WebUi + ui-schemas)
.\scripts\publish-windows.ps1                 # framework-dependent (ringan)
.\scripts\publish-windows.ps1 -SelfContained  # mandiri tanpa runtime .NET
```

> **Dari WSL2 / Git Bash:**
> ```bash
> ./scripts/publish-windows.sh [--self-contained]
> ```

---

## Catatan Open-Core

Repositori publik ini menganut model **Open-Core**: kerangka arsitektur, kontrak, *Dual Proxy Middleware*, *UI Schema Renderer*, wrapper Windows, dan spesifikasi test dipublikasikan terbuka. **5 file engine inti privat** sengaja dikecualikan melalui [`.gitignore`](./.gitignore) dan dikelola terpisah pada distribusi resmi `LocomoIndonesia`.

---

## Lisensi

Dirilis di bawah lisensi **[Apache-2.0](./LICENSE)** — lihat file `LICENSE` untuk detail lengkap.  
Bagian dari ekosistem **[LocomoIndonesia](https://github.com/LocomoIndonesia)** · [`locomo.id`](https://locomo.id).
