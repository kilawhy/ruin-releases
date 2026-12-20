# MCScan — Minecraft Security & Forensics Scanner

**MCScan** is a read-only, defensive Windows security and forensic investigation suite built specifically for Minecraft environments. It replaces ad-hoc third-party script downloaders with a cohesive, modular, audited codebase.

## Safety Guarantees

MCScan is strictly **read-only**:
- Never disables Windows Defender or adds Defender exclusions.
- Never downloads or executes remote scripts or binaries.
- Never deletes, quarantines, or modifies Minecraft installations, files, registry keys, or running processes.
- Automatically redacts Minecraft access tokens, JWTs, Microsoft OAuth refresh tokens, Discord tokens, and webhook secrets at the data-model boundary before anything is stored, logged, or exported.
- Tracks `(size, mtime_ns)` of every file read and reports a post-scan host integrity summary (`report.integrity`).

## Architecture (15 Independent Detection Modules)

| # | Module ID | Wave | Purpose |
|---|-----------|------|---------|
| 1 | `process` | 1 | Running processes, ancestry, standalone `java -jar` executions, topmost click-through ESP overlays, external cheat/injector/spoofer binaries |
| 2 | `memory` | 2 | Read-only Java memory scan: manual-mapped PEs, erased-PE headers, unbacked thread starts, `wglSwapBuffers`/`JNI` inline hooks, live JVM Metaspace Doomsday/self-destructed cheats, YARA |
| 3 | `minecraft_dirs` | 1 | Discovers 14 Minecraft launchers/clients, inspects `launcher_profiles.json` and logs |
| 4 | `jars` | 2 | Deep static JAR/Mod analysis: SHA-256/SHA-512 mod provenance, ZIP timestamp-splice & piggyback detection, `0xCAFEBABE` constant-pool & fullwidth/Base64/bastore deobfuscation, stealth combat Mixin hooks, Doomsday bytecode, session stealers |
| 5 | `dlls` | 2 | Loaded Java DLLs & Minecraft natives (offline `WinVerifyTrust` + `pefile` imports/JNI/entropy) |
| 6 | `persistence` | 1 | Registry `Run`/`RunOnce`, Startup folders, Scheduled Tasks, Windows Services |
| 7 | `registry` | 1 | IFEO Debugger hijacks, `AppInit_DLLs`, BAM execution history |
| 8 | `network` | 1 | Active sockets against C2 IP IOCs + Windows `hosts` file Mojang auth redirection check |
| 9 | `java_runtime` | 2 | Running JVM flags (`-javaagent`, `-agentlib:jdwp`, `-Xbootclasspath`), HotSpot `hsperfdata` v2 inspection, global `JAVA_TOOL_OPTIONS`, unusual classpaths |
| 10 | `account_security` | 1 | Discord `discord_desktop_core/index.js` integrity + Fractureiser Stage 2 drop locations |
| 11 | `history` | 1 | Windows Prefetch (MAM decompression + deleted-after-execution JAR detection), `$Recycle.Bin` (`$I`/`$R` deleted cheat recovery), `.lnk` shortcuts, Explorer `RecentDocs`, Shimcache (`10ts`), UserAssist, PCA, browser downloads |
| 12 | `evasion` | 1 | Disabled forensic services, cleared Security/System event logs, clock tampering, NTFS USN Journal deletions |
| 13 | `signatures` | 2 | Versioned SHA-256 hash matching + compiled YARA ruleset |
| 14 | `behavior` | 3 | Multi-stage behavioral chain detection + cross-artifact correlation |
| 15 | `timeline` | 3 | Unified chronological forensic timeline + recent mod modification / future-timestamp checks |

## Supported Minecraft Environments

Official Launcher / Vanilla (`.minecraft`), Fabric, Forge, NeoForge, Quilt, Lunar Client, Badlion Client, Feather Client, LabyMod, Prism Launcher, MultiMC, Modrinth App, CurseForge, plus custom user-specified paths.

## Quick Start

### Launch Windows GUI
```powershell
.venv\Scripts\mcscan-gui.exe
# or via compiled standalone executable:
dist\MCScan\MCScan.exe
```

### Run CLI Scan
```powershell
# Full read-only scan with JSON, CSV, and HTML exports
.venv\Scripts\mcscan.exe scan --json-out report.json --csv-out findings.csv --html-out report.html

# Run specific modules independently
.venv\Scripts\mcscan.exe scan --modules minecraft_dirs jars signatures

# List all 15 modules
.venv\Scripts\mcscan.exe list-modules

# Compare two historical scans
.venv\Scripts\mcscan.exe compare baseline.json current.json
```

## Development & Building

```powershell
# Install dependencies in isolated venv
uv venv --python 3.12 .venv
uv pip install --python .venv\Scripts\python.exe -e ".[gui,dev]"

# Quality gates
ruff check src tests
ruff format --check src tests
mypy src
.venv\Scripts\python.exe -m pytest -v

# Dependency vulnerability audit
.venv\Scripts\pip-audit.exe

# Build Windows standalone executable
.venv\Scripts\pyinstaller.exe --noconfirm mcscan.spec
```

## Documentation
- [Tool Review & Migration Rationale](docs/TOOL_REVIEW.md)
- [Known Limitations & Privilege Requirements](docs/LIMITATIONS.md)
- Example scan reports: `docs/examples/sample_scan.{json,csv,html}`
