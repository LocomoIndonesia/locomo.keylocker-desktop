# Locomo KeyLocker Desktop — Project Rules (`AGENTS.md`)

- **Project Code:** `locomo-keylocker-desktop` (parent: `locomo-factory`)
- **Single Source of Truth (WSL2):** `/home/dev360_03/locomo-factory/locomo.keylocker-desktop`
- **Mandatory Windows Host Mirror:** `C:\Users\dev360_03\Documents\Visual Studio 2022\Projects\LocomoKeylocker-Desktop`

## Aturan Baku Mirroring (WAJIB)
Setiap kali selesai membuat atau mengubah source code di WSL2, agen AI / developer **WAJIB** menjalankan:

```bash
./scripts/sync-to-windows.sh
```

Agar source code di WSL2 **selalu identik** dengan folder proyek Visual Studio 2022 di host Windows (build artifact `bin/`, `obj/`, `.vs/`, dan `.git/` dikecualikan agar tidak merusak cache VS / Git worktree).

## Build & Test (Windows Host)
```powershell
cd "C:\Users\dev360_03\Documents\Visual Studio 2022\Projects\LocomoKeylocker-Desktop"
dotnet build LocomoKeyLockerDesktop.sln -c Release
dotnet test  LocomoKeyLockerDesktop.sln -c Release --no-build
```

## Security Guardrails
- Dilarang menulis passphrase, API key, private key, atau file `.lklvault` nyata ke dalam source code, test vector, changelog, maupun git.
- Selalu panggil `CryptographicOperations.ZeroMemory()` pada buffer kunci (`MK`, `VRK`, `SectionKey`, `DEK`).
- Pertahankan paritas kriptografi byte-for-byte dengan `locomo.keylocker/backend/app/core/crypto.py` (`Argon2id 64 MiB t=3 p=4`, `AES-256-GCM`, `AAD`).

<!-- locomo-agent-os:bootstrap:start version=12.5.0 -->
# Locomo Agent OS Auto-Boot & Continuity Rules (v12.5.0)

Setiap kali sesi obrolan baru dimulai di dalam workspace ini, Agen AI apa pun (AntiGravity, Claude Code, Gemini CLI, Codex, Cursor, OpenCode, Aider, OpenClaw) **WAJIB** secara proaktif menjalankan protokol **Zero-Touch & Zero-Amnesia** sebelum menjawab user:

## 1. Zero-Touch Auto-Boot Sequence (Auto-Init / Auto-Resync)
- **Langkah 1: Auto-Load & Version Sync**
  - Panggil `POST http://127.0.0.1:8000/project/ensure` (atau MCP tool `ensure_project_context` / CLI `locomo ensure`).
  - Jika project belum terdaftar -> otomatis diinisiasi (`INITIALIZED`); jika sudah ada -> resync (`RESYNCED`).
  - Jika versi `.locomo` / `AGENTS.md` tertinggal dari Gateway -> otomatis diperbarui tanpa menimpa aturan kustom Anda.
- **Langkah 2: Pelaporan Continuity di Awal Chat**
  - **Locomo OS Mode**: `[OS_MODE: COGNITIVE v12.5.0]`
  - **Active Project**: `Locomo KeyLocker Desktop (Standalone WPF .NET 8)` (`locomo-keylocker-desktop`)
  - **Current Phase / Last Work Done / Active Task**: (dari cortex & changelog)

## 2. Smart Environment Awareness (WSL2 SSoT + Windows Mirror)
- **WSL/Linux Root:** `/home/dev360_03/locomo-factory/locomo.keylocker-desktop`
- **Windows Root:** `C:\Users\dev360_03\Documents\Visual Studio 2022\Projects\LocomoKeylocker-Desktop`
*Instruksi:*
- Seluruh state proyek (`cortex.json`, `changelog.md`, `error-traces.log`, vector) **WAJIB** dibaca/ditulis melalui Gateway API (`http://127.0.0.1:8000`) atau MCP.
- Jika WSL2 dan Windows sama-sama tersedia, WSL2 `~/.locomo.agent` adalah **Single Source of Truth (SSoT)**.
- **DILARANG** menulis `cortex.json`, `changelog.md`, atau kredensial ke `C:\Users\<user>\.locomo.agent\docs\`. Jika tool Windows butuh akses file langsung, wajib gunakan UNC path WSL2 dari `mirror-bridge.json` (`\\wsl.localhost\<distro>\home\<user>\.locomo.agent\docs`).

## 3. Zero-Amnesia Reporting (Mandatory `X-Agent-Name`)
Setiap selesai task atau menemukan error krusial, laporkan ke Gateway dengan header **`X-Agent-Name: <nama_agen>`**:
- `POST http://127.0.0.1:8000/memory/changelog` (body: `{"project_code": "locomo-keylocker-desktop", "message": "..."}`)
- `POST http://127.0.0.1:8000/memory/error` (body: `{"project_code": "locomo-keylocker-desktop", "message": "..."}`)
- `POST http://127.0.0.1:8000/memory/cortex/transition`
- `POST http://127.0.0.1:8000/memory/store` untuk menyimpan keputusan/pengetahuan penting ke `locomo_memory` (`qwen3-embedding:0.6b`, 1024-dim, `AD-015`).

## 4. Security Guardrail (`AD-017`)
Dilarang menulis API key, password, SSH key, atau `.env` produksi plaintext ke chat, `changelog.md`, atau `cognitive_memories`.
<!-- locomo-agent-os:bootstrap:end -->
