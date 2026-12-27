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
