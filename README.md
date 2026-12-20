# RUIN — Official Releases

Official prebuilt releases and Windows bootstrapper for **RUIN**, a read-only desktop forensic scanner for Minecraft: Java Edition (Windows 10/11 x64).

This repository only distributes compiled releases and the installer script. No source code is published here.

**Maintainers / Collaborators:** earlystream · str4nge · kilawhy

---

## Quick Run (Windows PowerShell)

```powershell
$env:MCSCAN_MANIFEST_URL = "https://github.com/kilawhy/ruin-releases/releases/latest/download/release-manifest.json"
irm "https://raw.githubusercontent.com/kilawhy/ruin-releases/main/install-and-run.ps1" | iex
```

What the bootstrapper does:
- Verifies OS, architecture (x64), and free disk space
- Downloads the latest release ZIP and checks its SHA-256 against `release-manifest.json`
- Automatically downloads and installs Microsoft Visual C++ 2015–2022 Redistributable (x64) if missing (signature-verified)
- Installs into `%LOCALAPPDATA%\MCScan` (no system Python required)
- Runs a startup self-test and launches RUIN

---

## Requirements

- Windows 10 or Windows 11 (64-bit / x64)
- Windows PowerShell 5.1 or PowerShell 7+
- Internet connection for first-time download

> Running as **Administrator** is optional, but unlocks deeper Windows forensic sources (USN Journal, Security Event Logs, and full process memory inspection).

---

## Output & Privacy

- Scans are **read-only** — RUIN does not modify or delete game files.
- Reports are saved locally as standalone offline HTML files under:
  `%LOCALAPPDATA%\MCScan\Reports\`
- Raw JSON history is saved locally under:
  `%LOCALAPPDATA%\MCScan\scans\`

---

## Disclaimer & Liability

**earlystream**, **str4nge**, and **kilawhy** are **not responsible** for any damage, data loss, bans, crashes, false flags, or other issues resulting from downloading, running, or using RUIN (including any actions taken based on its scan results). Use this tool at your own risk and only on systems you own or have explicit permission to inspect.

---

## Restrictions & Terms of Use

- **No reverse engineering:** Decompiling, disassembling, unpacking, or attempting to extract/analyze the internals of RUIN is strictly prohibited.
- **No redistribution or reuse:** You may **not** re-upload, modify, repackage, resell, or reuse RUIN (or any part of it) in your own tools, servers, or services without explicit prior permission from **earlystream**, **str4nge**, or **kilawhy**.

---

## Releases

All official builds are published on the [Releases](https://github.com/kilawhy/ruin-releases/releases) page alongside `release-manifest.json` and `SHA256SUMS.txt`.

Always verify hashes before running downloaded binaries.
