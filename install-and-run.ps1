[CmdletBinding()]
param(
    [string]$InstallDir = (Join-Path $env:LOCALAPPDATA "MCScan"),
    [string]$ManifestUrl = "",
    [string]$ReleaseUrl = "",
    [string]$ReleaseSha256 = "",
    [string]$SourceUrl = "",
    [string]$SourceSha256 = "",
    [string]$LocalSourcePath = "",
    [string]$PythonInstallerUrl = "https://www.python.org/ftp/python/3.12.10/python-3.12.10-amd64.exe",
    [string]$PythonInstallerSha256 = "",
    [int]$MinDiskMB = 1200,
    [switch]$ForceReinstall,
    [switch]$SelfTestOnly,
    [switch]$NoLaunch,
    [string[]]$AppArgs = @()
)

Set-StrictMode -Version Latest
$ErrorActionPreference = "Stop"

try {
    [Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12 -bor [Net.SecurityProtocolType]::Tls13
} catch {
    [Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12
}

$SCRIPT_VERSION = "2.0.0"
$MCSCAN_EXPECTED_VERSION = "2.0.0"
$REQUIRED_PACKAGES = @(
    @{ Name = "psutil";      Version = "7.2.2";     Import = "psutil" },
    @{ Name = "pefile";      Version = "2024.8.26"; Import = "pefile" },
    @{ Name = "yara-python"; Version = "4.5.4";     Import = "yara" },
    @{ Name = "PySide6";     Version = "6.12.1";    Import = "PySide6.QtWidgets" }
)
$REQUIRED_VC_DLLS = @("vcruntime140.dll", "vcruntime140_1.dll", "msvcp140.dll")
$REQUIRED_SYSTEM_DLLS = @("kernel32.dll", "advapi32.dll", "wintrust.dll", "psapi.dll", "user32.dll", "shell32.dll")
$REQUIRED_DATA_FILES = @(
    "intel\manifest.json",
    "intel\hashes.json",
    "intel\cheat_signatures.json",
    "intel\client_families.json",
    "intel\network_iocs.json",
    "intel\verified_mods.json",
    "intel\yara\minecraft_threats.yar",
    "gui\theme.qss"
)

$EXIT_OK                = 0
$EXIT_UNSUPPORTED_OS    = 10
$EXIT_UNSUPPORTED_ARCH  = 11
$EXIT_DISK_OR_DIR       = 12
$EXIT_NO_INTERNET       = 13
$EXIT_DOWNLOAD_FAILED   = 14
$EXIT_INTEGRITY_FAILED  = 15
$EXIT_PYTHON_FAILED     = 16
$EXIT_PACKAGE_FAILED    = 17
$EXIT_NATIVE_DLL_FAILED = 18
$EXIT_ACQUIRE_FAILED    = 19
$EXIT_VALIDATION_FAILED = 20
$EXIT_LAUNCH_FAILED     = 21

$script:LogPath = ""
$script:TempStagingDirs = New-Object System.Collections.ArrayList

function Write-Log {
    param(
        [string]$Message,
        [ValidateSet("INFO", "STAGE", "OK", "WARN", "ERROR")]
        [string]$Level = "INFO"
    )
    $ts = (Get-Date).ToUniversalTime().ToString("yyyy-MM-ddTHH:mm:ssZ")
    $safeMsg = $Message -replace "(?i)(token|password|secret|authorization)[=:]\s*\S+", '$1=[REDACTED]'
    $line = "[$ts] [$Level] $safeMsg"
    if ($script:LogPath) {
        try {
            Add-Content -Path $script:LogPath -Value $line -Encoding UTF8 -ErrorAction SilentlyContinue
        } catch { }
    }
    switch ($Level) {
        "STAGE" { Write-Host "`n==> $safeMsg" -ForegroundColor Cyan }
        "OK"    { Write-Host "  [OK]   $safeMsg" -ForegroundColor Green }
        "WARN"  { Write-Host "  [WARN] $safeMsg" -ForegroundColor Yellow }
        "ERROR" { Write-Host "  [ERR]  $safeMsg" -ForegroundColor Red }
        default { Write-Host "         $safeMsg" -ForegroundColor Gray }
    }
}

function Exit-Bootstrap {
    param([int]$Code, [string]$Reason = "")
    if ($Reason) {
        if ($Code -eq 0) { Write-Log $Reason "OK" } else { Write-Log $Reason "ERROR" }
    }
    foreach ($tmp in $script:TempStagingDirs) {
        if ($tmp -and (Test-Path -LiteralPath $tmp)) {
            try { Remove-Item -LiteralPath $tmp -Recurse -Force -ErrorAction SilentlyContinue } catch { }
        }
    }
    if ($Code -ne 0 -and (-not $SelfTestOnly) -and (-not $NoLaunch) -and [Environment]::UserInteractive -and (-not [Console]::IsInputRedirected)) {
        Write-Host ""
        Read-Host "MCScan bootstrapper exited with code $Code. Press Enter to close" | Out-Null
    }
    exit $Code
}

function Initialize-Layout {
    param([string]$Root)
    if ([string]::IsNullOrWhiteSpace($Root)) {
        Exit-Bootstrap $EXIT_DISK_OR_DIR "InstallDir cannot be empty."
    }
    $subDirs = @("app", "runtime", "python", "native", "data", "logs", "cache", "config")
    try {
        if (-not (Test-Path -LiteralPath $Root)) {
            New-Item -ItemType Directory -Path $Root -Force | Out-Null
        }
        foreach ($d in $subDirs) {
            $p = Join-Path $Root $d
            if (-not (Test-Path -LiteralPath $p)) {
                New-Item -ItemType Directory -Path $p -Force | Out-Null
            }
        }
        $probe = Join-Path $Root "cache\.write_probe"
        Set-Content -Path $probe -Value "ok" -Encoding ASCII -Force
        Remove-Item -LiteralPath $probe -Force
    } catch {
        Exit-Bootstrap $EXIT_DISK_OR_DIR "Installation directory '$Root' is not writable: $($_.Exception.Message)"
    }
    $script:LogPath = Join-Path $Root "logs\bootstrap.log"
    Write-Log "MCScan Bootstrapper v$SCRIPT_VERSION initialized at '$Root'" "INFO"
}

function Test-IsAdmin {
    try {
        $id = [Security.Principal.WindowsIdentity]::GetCurrent()
        $p = New-Object Security.Principal.WindowsPrincipal($id)
        return $p.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
    } catch {
        return $false
    }
}

function Test-InternetConnectivity {
    try {
        $req = [Net.WebRequest]::Create("https://www.python.org/")
        $req.Method = "HEAD"
        $req.Timeout = 5000
        $resp = $req.GetResponse()
        $resp.Close()
        return $true
    } catch {
        return $false
    }
}

function Get-PEArchitecture {
    param([string]$FilePath)
    if (-not (Test-Path -LiteralPath $FilePath)) { return "MISSING" }
    try {
        $fs = [IO.File]::OpenRead($FilePath)
        try {
            $br = New-Object IO.BinaryReader($fs)
            if ($fs.Length -lt 64) { return "INVALID" }
            $mz = $br.ReadUInt16()
            if ($mz -ne 0x5A4D) { return "NOT_PE" }
            $fs.Seek(0x3C, [IO.SeekOrigin]::Begin) | Out-Null
            $peOff = $br.ReadInt32()
            if ($peOff -lt 0 -or ($peOff + 6) -gt $fs.Length) { return "INVALID" }
            $fs.Seek($peOff, [IO.SeekOrigin]::Begin) | Out-Null
            $sig = $br.ReadUInt32()
            if ($sig -ne 0x00004550) { return "INVALID" }
            $machine = $br.ReadUInt16()
            switch ($machine) {
                0x8664 { return "AMD64" }
                0x014C { return "X86" }
                0xAA64 { return "ARM64" }
                default { return ("0x{0:X4}" -f $machine) }
            }
        } finally {
            $fs.Close()
        }
    } catch {
        return "ERROR"
    }
}

function Inspect-System {
    param([string]$Root, [int]$RequiredDiskMB)
    Write-Log "Stage 1: System Inspection" "STAGE"

    $os = [Environment]::OSVersion.Version
    $arch = $env:PROCESSOR_ARCHITECTURE
    if ($env:PROCESSOR_ARCHITEW6432) { $arch = $env:PROCESSOR_ARCHITEW6432 }
    $psVer = $PSVersionTable.PSVersion.ToString()
    $isAdmin = Test-IsAdmin

    $driveLetter = (Split-Path -Qualifier $Root).TrimEnd(":")
    $freeMB = 0
    try {
        $drv = Get-PSDrive -Name $driveLetter -ErrorAction Stop
        $freeMB = [math]::Round($drv.Free / 1MB, 0)
    } catch {
        $freeMB = 0
    }

    $ramMB = 0
    try {
        $cs = Get-CimInstance -ClassName Win32_ComputerSystem -ErrorAction Stop
        $ramMB = [math]::Round($cs.TotalPhysicalMemory / 1MB, 0)
    } catch {
        $ramMB = 0
    }

    $online = Test-InternetConnectivity

    Write-Log "OS: Windows $($os.Major).$($os.Minor) Build $($os.Build) | Arch: $arch | PS: $psVer | Admin: $isAdmin" "INFO"
    Write-Log "Disk free on ${driveLetter}: ${freeMB} MB | RAM: ${ramMB} MB | Internet: $online" "INFO"

    if ($os.Major -lt 10) {
        Exit-Bootstrap $EXIT_UNSUPPORTED_OS "Unsupported Windows version ($($os.Major).$($os.Minor)). Windows 10/11 x64 is required."
    }
    if ($arch -ne "AMD64") {
        Exit-Bootstrap $EXIT_UNSUPPORTED_ARCH "Unsupported CPU architecture '$arch'. MCScan requires Windows x64 (AMD64)."
    }
    if ($freeMB -gt 0 -and $freeMB -lt $RequiredDiskMB) {
        Exit-Bootstrap $EXIT_DISK_OR_DIR "Insufficient disk space on ${driveLetter}: (${freeMB} MB free, need at least ${RequiredDiskMB} MB)."
    }

    Write-Log "System inspection passed." "OK"
    return @{
        OsVersion = "$($os.Major).$($os.Minor).$($os.Build)"
        Arch      = $arch
        PsVersion = $psVer
        IsAdmin   = $isAdmin
        FreeMB    = $freeMB
        RamMB     = $ramMB
        Online    = $online
    }
}

function Invoke-VerifiedDownload {
    param(
        [string]$Url,
        [string]$DestinationPath,
        [string]$ExpectedSha256 = "",
        [string]$ExpectedSignerSubject = "",
        [int]$MaxRetries = 3
    )
    if (-not $Url.StartsWith("https://", [StringComparison]::OrdinalIgnoreCase)) {
        Exit-Bootstrap $EXIT_INTEGRITY_FAILED "Refusing non-HTTPS download URL: '$Url'"
    }
    if ([string]::IsNullOrWhiteSpace($ExpectedSha256) -and [string]::IsNullOrWhiteSpace($ExpectedSignerSubject)) {
        Exit-Bootstrap $EXIT_INTEGRITY_FAILED "Refusing unverified download '$Url': either SHA-256 or Authenticode signer subject is required."
    }

    $tmpFile = "$DestinationPath.part"
    $downloaded = $false
    for ($attempt = 1; $attempt -le $MaxRetries; $attempt++) {
        try {
            Write-Log "Downloading '$Url' (attempt $attempt/$MaxRetries)..." "INFO"
            if (Test-Path -LiteralPath $tmpFile) { Remove-Item -LiteralPath $tmpFile -Force -ErrorAction SilentlyContinue }
            $wc = New-Object Net.WebClient
            $wc.DownloadFile($Url, $tmpFile)
            $downloaded = $true
            break
        } catch {
            Write-Log "Download attempt $attempt failed: $($_.Exception.Message)" "WARN"
            if ($attempt -lt $MaxRetries) { Start-Sleep -Seconds (2 * $attempt) }
        }
    }
    if (-not $downloaded -or -not (Test-Path -LiteralPath $tmpFile)) {
        Exit-Bootstrap $EXIT_DOWNLOAD_FAILED "Failed to download '$Url' after $MaxRetries attempts."
    }

    $actualHash = (Get-FileHash -LiteralPath $tmpFile -Algorithm SHA256).Hash.ToLowerInvariant()
    if (-not [string]::IsNullOrWhiteSpace($ExpectedSha256)) {
        $exp = $ExpectedSha256.Trim().ToLowerInvariant()
        if ($actualHash -ne $exp) {
            Remove-Item -LiteralPath $tmpFile -Force -ErrorAction SilentlyContinue
            Exit-Bootstrap $EXIT_INTEGRITY_FAILED "SHA-256 mismatch for '$Url'! Expected $exp, got $actualHash."
        }
        Write-Log "SHA-256 verified ($($actualHash.Substring(0,16))...)." "OK"
    }

    if (-not [string]::IsNullOrWhiteSpace($ExpectedSignerSubject)) {
        $sig = Get-AuthenticodeSignature -LiteralPath $tmpFile
        if ($sig.Status -ne "Valid" -or -not $sig.SignerCertificate -or ($sig.SignerCertificate.Subject -notlike "*$ExpectedSignerSubject*")) {
            Remove-Item -LiteralPath $tmpFile -Force -ErrorAction SilentlyContinue
            Exit-Bootstrap $EXIT_INTEGRITY_FAILED "Authenticode verification failed for '$Url' (Status=$($sig.Status))."
        }
        Write-Log "Authenticode signature verified ($($sig.SignerCertificate.Subject))." "OK"
    }

    Move-Item -LiteralPath $tmpFile -Destination $DestinationPath -Force
    return $actualHash
}

function Test-CompatiblePython {
    param([string]$PythonExe)
    if (-not $PythonExe -or -not (Test-Path -LiteralPath $PythonExe)) { return $null }
    try {
        $out = & $PythonExe -c "import sys, platform; print(f'{sys.version_info.major}.{sys.version_info.minor}.{sys.version_info.micro}|{platform.machine()}')" 2>$null
        if ($LASTEXITCODE -ne 0 -or -not $out) { return $null }
        $parts = $out.Trim().Split("|")
        if ($parts.Length -lt 2) { return $null }
        $ver = [Version]$parts[0]
        $mach = $parts[1].ToUpperInvariant()
        if ($ver.Major -eq 3 -and $ver.Minor -eq 12 -and $mach -eq "AMD64") {
            return @{ Exe = $PythonExe; Version = $parts[0]; Arch = $mach }
        }
    } catch { }
    return $null
}

function Find-ExistingPython312 {
    param([string]$Root)
    $candidates = New-Object System.Collections.ArrayList
    $candidates.Add((Join-Path $Root "python\python.exe")) | Out-Null
    $candidates.Add((Join-Path $env:LOCALAPPDATA "Programs\Python\Python312\python.exe")) | Out-Null
    $candidates.Add("C:\Program Files\Python312\python.exe") | Out-Null

    $uvRoot = Join-Path $env:APPDATA "uv\python"
    if (Test-Path -LiteralPath $uvRoot) {
        Get-ChildItem -LiteralPath $uvRoot -Directory -Filter "cpython-3.12*x86_64*" -ErrorAction SilentlyContinue | ForEach-Object {
            $candidates.Add((Join-Path $_.FullName "python.exe")) | Out-Null
        }
    }

    $cmd = Get-Command python.exe -ErrorAction SilentlyContinue
    if ($cmd) { $candidates.Add($cmd.Source) | Out-Null }

    foreach ($c in $candidates) {
        $info = Test-CompatiblePython $c
        if ($info) { return $info }
    }
    return $null
}

function Ensure-Python312 {
    param([string]$Root, [hashtable]$SysInfo)
    Write-Log "Stage 2: Python 3.12 x64 Runtime Preparation" "STAGE"
    $existing = Find-ExistingPython312 $Root
    if ($existing) {
        Write-Log "Reusing compatible Python $($existing.Version) ($($existing.Arch)) at '$($existing.Exe)'." "OK"
        return $existing
    }

    if (-not $SysInfo.Online) {
        Exit-Bootstrap $EXIT_NO_INTERNET "No compatible Python 3.12 x64 found and no internet connection is available to download it."
    }

    $installerPath = Join-Path $Root "cache\python-3.12-amd64.exe"
    Invoke-VerifiedDownload -Url $PythonInstallerUrl -DestinationPath $installerPath `
        -ExpectedSha256 $PythonInstallerSha256 -ExpectedSignerSubject "Python Software Foundation" | Out-Null

    $pyTarget = Join-Path $Root "python"
    Write-Log "Installing isolated Python 3.12 x64 into '$pyTarget' (no system PATH changes)..." "INFO"
    $proc = Start-Process -FilePath $installerPath -ArgumentList @(
        "/quiet",
        "InstallAllUsers=0",
        "PrependPath=0",
        "Include_launcher=0",
        "Include_test=0",
        "Include_doc=0",
        "TargetDir=`"$pyTarget`""
    ) -Wait -PassThru
    if ($proc.ExitCode -ne 0) {
        Exit-Bootstrap $EXIT_PYTHON_FAILED "Official Python installer exited with code $($proc.ExitCode)."
    }

    $pyExe = Join-Path $pyTarget "python.exe"
    $verified = Test-CompatiblePython $pyExe
    if (-not $verified) {
        Exit-Bootstrap $EXIT_PYTHON_FAILED "Isolated Python installation at '$pyExe' failed verification."
    }
    Write-Log "Installed isolated Python $($verified.Version) x64." "OK"
    return $verified
}

function Validate-NativeDependencies {
    param([string]$AppDir)
    Write-Log "Stage 4: Native DLL & Architecture Validation" "STAGE"
    $sys32 = Join-Path $env:WINDIR "System32"

    foreach ($dll in $REQUIRED_SYSTEM_DLLS) {
        $p = Join-Path $sys32 $dll
        $arch = Get-PEArchitecture $p
        if ($arch -ne "AMD64") {
            Exit-Bootstrap $EXIT_NATIVE_DLL_FAILED "Required Windows system DLL '$dll' is missing or wrong architecture ($arch)."
        }
    }

    $missingVc = @()
    foreach ($dll in $REQUIRED_VC_DLLS) {
        $candidates = @(
            (Join-Path $AppDir "_internal\$dll"),
            (Join-Path $AppDir $dll),
            (Join-Path $sys32 $dll)
        )
        $found = $false
        foreach ($c in $candidates) {
            if ((Get-PEArchitecture $c) -eq "AMD64") {
                $found = $true
                break
            }
        }
        if (-not $found) { $missingVc += $dll }
    }

    if ($missingVc.Count -gt 0) {
        if (-not (Test-InternetConnectivity)) {
            Exit-Bootstrap $EXIT_NATIVE_DLL_FAILED (
                "Missing x64 Microsoft Visual C++ 2015-2022 Redistributable DLL(s): $($missingVc -join ', '). " +
                "Connect to the internet or install https://aka.ms/vs/17/release/vc_redist.x64.exe manually."
            )
        }
        Write-Log "Missing VC++ runtime DLL(s) ($($missingVc -join ', ')). Downloading official Microsoft VC++ x64 Redistributable..." "WARN"
        $vcUrl = "https://aka.ms/vs/17/release/vc_redist.x64.exe"
        $vcPath = Join-Path (Split-Path -Parent $AppDir) "cache\vc_redist.x64.exe"
        New-Item -ItemType Directory -Path (Split-Path -Parent $vcPath) -Force | Out-Null
        Invoke-WebRequest -Uri $vcUrl -OutFile $vcPath -UseBasicParsing -ErrorAction Stop
        $sig = Get-AuthenticodeSignature -FilePath $vcPath
        if ($sig.Status -ne "Valid" -or -not ($sig.SignerCertificate.Subject -match "Microsoft")) {
            Remove-Item -LiteralPath $vcPath -Force -ErrorAction SilentlyContinue
            Exit-Bootstrap $EXIT_NATIVE_DLL_FAILED "Downloaded vc_redist.x64.exe failed Microsoft Authenticode signature verification."
        }
        Write-Log "Verified Microsoft signature on vc_redist.x64.exe. Installing silently..." "INFO"
        $vcProc = Start-Process -FilePath $vcPath -ArgumentList @("/install", "/quiet", "/norestart") -Wait -PassThru
        if ($vcProc.ExitCode -notin @(0, 1638, 3010)) {
            Exit-Bootstrap $EXIT_NATIVE_DLL_FAILED "vc_redist.x64.exe exited with code $($vcProc.ExitCode)."
        }
        $stillMissing = @()
        foreach ($dll in $missingVc) {
            if (-not (Test-Path -LiteralPath (Join-Path $sys32 $dll))) { $stillMissing += $dll }
        }
        if ($stillMissing.Count -gt 0) {
            Exit-Bootstrap $EXIT_NATIVE_DLL_FAILED "VC++ runtime DLL(s) still missing after install: $($stillMissing -join ', '). A reboot may be required."
        }
        Write-Log "Installed and verified Microsoft Visual C++ 2015-2022 Redistributable (x64)." "OK"
    }
    Write-Log "All required Windows x64 system and VC++ runtime DLLs verified (AMD64)." "OK"
}

function Read-InstallManifest {
    param([string]$Root)
    $mpath = Join-Path $Root "install-manifest.json"
    if (-not (Test-Path -LiteralPath $mpath)) { return $null }
    try {
        return (Get-Content -LiteralPath $mpath -Raw -Encoding UTF8 | ConvertFrom-Json)
    } catch {
        return $null
    }
}

function Write-InstallManifest {
    param(
        [string]$Root,
        [string]$InstallMode,
        [string]$EntryPoint,
        [string]$PythonVersion,
        [string]$SourceRef,
        [hashtable]$Hashes
    )
    $manifest = [ordered]@{
        schema             = "mcscan.install_manifest/1"
        mcscan_version     = $MCSCAN_EXPECTED_VERSION
        install_mode       = $InstallMode
        entry_point        = $EntryPoint
        python_version     = $PythonVersion
        source_reference   = $SourceRef
        install_path       = $Root
        installed_at_utc   = (Get-Date).ToUniversalTime().ToString("yyyy-MM-ddTHH:mm:ssZ")
        packages           = $REQUIRED_PACKAGES
        hashes             = $Hashes
    }
    $mpath = Join-Path $Root "install-manifest.json"
    ($manifest | ConvertTo-Json -Depth 6) | Set-Content -LiteralPath $mpath -Encoding UTF8
    Write-Log "Installation manifest updated at '$mpath'." "OK"
}

function Test-ExistingInstallValid {
    param([string]$Root, [object]$Manifest)
    if ($null -eq $Manifest) { return $false }
    if ($Manifest.mcscan_version -ne $MCSCAN_EXPECTED_VERSION) { return $false }
    if (-not $Manifest.entry_point -or -not (Test-Path -LiteralPath $Manifest.entry_point)) { return $false }
    if ($Manifest.hashes -and $Manifest.hashes.entry_sha256) {
        $curHash = (Get-FileHash -LiteralPath $Manifest.entry_point -Algorithm SHA256).Hash.ToLowerInvariant()
        if ($curHash -ne $Manifest.hashes.entry_sha256.ToLowerInvariant()) {
            Write-Log "Existing entry point hash changed; refresh required." "WARN"
            return $false
        }
    }
    return $true
}

function Install-FromPrebuiltDir {
    param([string]$SourceDistDir, [string]$Root)
    $appDir = Join-Path $Root "app"
    $stageDir = Join-Path $Root ("cache\stage_" + [Guid]::NewGuid().ToString("N").Substring(0, 8))
    $script:TempStagingDirs.Add($stageDir) | Out-Null

    Copy-Item -LiteralPath $SourceDistDir -Destination $stageDir -Recurse -Force
    $exeCandidate = Join-Path $stageDir "MCScan.exe"
    if (-not (Test-Path -LiteralPath $exeCandidate)) {
        Exit-Bootstrap $EXIT_ACQUIRE_FAILED "Prebuilt bundle at '$SourceDistDir' does not contain MCScan.exe."
    }
    if ((Get-PEArchitecture $exeCandidate) -ne "AMD64") {
        Exit-Bootstrap $EXIT_NATIVE_DLL_FAILED "MCScan.exe is not a valid AMD64 executable."
    }

    if (Test-Path -LiteralPath $appDir) {
        Remove-Item -LiteralPath $appDir -Recurse -Force
    }
    Move-Item -LiteralPath $stageDir -Destination $appDir -Force
    return (Join-Path $appDir "MCScan.exe")
}

function Install-FromSourceDir {
    param([string]$RepoDir, [string]$Root, [hashtable]$PyInfo, [hashtable]$SysInfo)
    $appDir = Join-Path $Root "app"
    $venvDir = Join-Path $Root "runtime\.venv"
    $venvPy = Join-Path $venvDir "Scripts\python.exe"

    if (-not (Test-Path -LiteralPath (Join-Path $RepoDir "pyproject.toml"))) {
        Exit-Bootstrap $EXIT_ACQUIRE_FAILED "Source directory '$RepoDir' is missing pyproject.toml."
    }

    if (Test-Path -LiteralPath $appDir) {
        Remove-Item -LiteralPath $appDir -Recurse -Force
    }
    New-Item -ItemType Directory -Path $appDir -Force | Out-Null
    foreach ($item in @("pyproject.toml", "requirements.lock", "dependencies.manifest.json", "mcscan.spec", "src")) {
        $srcItem = Join-Path $RepoDir $item
        if (Test-Path -LiteralPath $srcItem) {
            Copy-Item -LiteralPath $srcItem -Destination (Join-Path $appDir $item) -Recurse -Force
        }
    }

    if (-not (Test-Path -LiteralPath $venvPy)) {
        Write-Log "Creating isolated virtual environment in '$venvDir'..." "INFO"
        & $PyInfo.Exe -m venv $venvDir
        if ($LASTEXITCODE -ne 0 -or -not (Test-Path -LiteralPath $venvPy)) {
            Exit-Bootstrap $EXIT_PYTHON_FAILED "Failed to create isolated Python virtual environment."
        }
    }

    if (-not $SysInfo.Online) {
        Write-Log "Offline mode: checking whether packages are already installed in '$venvDir'..." "WARN"
    } else {
        Write-Log "Installing pinned MCScan dependencies into isolated environment..." "INFO"
        $lockFile = Join-Path $appDir "requirements.lock"
        if (Test-Path -LiteralPath $lockFile) {
            & $venvPy -m pip install --disable-pip-version-check --no-input -r $lockFile
            if ($LASTEXITCODE -ne 0) {
                Exit-Bootstrap $EXIT_PACKAGE_FAILED "Failed installing pinned packages from requirements.lock."
            }
        }
        & $venvPy -m pip install --disable-pip-version-check --no-input --no-deps $appDir
        if ($LASTEXITCODE -ne 0) {
            Exit-Bootstrap $EXIT_PACKAGE_FAILED "Failed installing MCScan package from source."
        }
    }

    return $venvPy
}

function Invoke-PreLaunchValidation {
    param([string]$Root, [string]$InstallMode, [string]$EntryPoint)
    Write-Log "Stage 5: Pre-Launch Validation & Self-Test" "STAGE"

    if (-not (Test-Path -LiteralPath $EntryPoint)) {
        Exit-Bootstrap $EXIT_VALIDATION_FAILED "Entry point missing: '$EntryPoint'"
    }

    if ($InstallMode -eq "prebuilt") {
        $appDir = Split-Path -Parent $EntryPoint
        foreach ($df in $REQUIRED_DATA_FILES) {
            $full = Join-Path $appDir ("_internal\mcscan\" + $df)
            if (-not (Test-Path -LiteralPath $full)) {
                Exit-Bootstrap $EXIT_VALIDATION_FAILED "Required MCScan data file missing: '$full'"
            }
        }
        $prevQt = $env:QT_QPA_PLATFORM
        try {
            $env:QT_QPA_PLATFORM = "offscreen"
            $p = Start-Process -FilePath $EntryPoint -WorkingDirectory $appDir -PassThru
            Start-Sleep -Seconds 2
            if ($p.HasExited -and $p.ExitCode -ne 0) {
                Exit-Bootstrap $EXIT_VALIDATION_FAILED "MCScan.exe self-test exited prematurely with code $($p.ExitCode)."
            }
            if (-not $p.HasExited) {
                Stop-Process -Id $p.Id -Force -ErrorAction SilentlyContinue
            }
        } finally {
            $env:QT_QPA_PLATFORM = $prevQt
        }
        Write-Log "Prebuilt MCScan.exe data integrity and offscreen startup self-test passed." "OK"
    } else {
        $testCode = @"
import psutil, pefile, yara
import PySide6.QtWidgets
import mcscan
from mcscan.intel.db import IntelDB
from mcscan.modules import build_default_modules
db = IntelDB()
mods = build_default_modules()
assert len(mods) >= 17, f'Expected >=17 modules, got {len(mods)}'
print(f'SELFTEST_OK|v={mcscan.__version__}|intel={db.version}|modules={len(mods)}')
"@
        $out = & $EntryPoint -c $testCode 2>&1
        if ($LASTEXITCODE -ne 0 -or ($out -notmatch "SELFTEST_OK")) {
            Exit-Bootstrap $EXIT_VALIDATION_FAILED "Source environment self-test failed: $out"
        }
        Write-Log "Isolated Python environment self-test passed: $($out | Select-Object -Last 1)" "OK"
    }
}

try {
    Initialize-Layout -Root $InstallDir
    $sysInfo = Inspect-System -Root $InstallDir -RequiredDiskMB $MinDiskMB

    $manifest = Read-InstallManifest -Root $InstallDir
    $reuseExisting = (-not $ForceReinstall) -and (Test-ExistingInstallValid -Root $InstallDir -Manifest $manifest)

    $installMode = ""
    $entryPoint = ""

    if ($reuseExisting) {
        Write-Log "Stage 2-3: Reusing Existing Verified Installation (v$($manifest.mcscan_version))" "STAGE"
        $installMode = [string]$manifest.install_mode
        $entryPoint = [string]$manifest.entry_point
        Write-Log "Manifest verified; skipping unnecessary re-download/reinstall." "OK"
    } else {
        Write-Log "Stage 3: MCScan Acquisition & Installation" "STAGE"

        $effectiveManifest = $ManifestUrl
        if ([string]::IsNullOrWhiteSpace($effectiveManifest) -and $env:MCSCAN_MANIFEST_URL) {
            $effectiveManifest = $env:MCSCAN_MANIFEST_URL
        }
        if ([string]::IsNullOrWhiteSpace($ReleaseUrl) -and -not [string]::IsNullOrWhiteSpace($effectiveManifest)) {
            if (-not $sysInfo.Online) {
                Exit-Bootstrap $EXIT_NO_INTERNET "Internet connection required to fetch manifest '$effectiveManifest'."
            }
            Write-Log "Fetching release manifest from '$effectiveManifest'..." "INFO"
            $mResp = Invoke-RestMethod -Uri $effectiveManifest -UseBasicParsing -ErrorAction Stop
            if (-not $mResp.archive_sha256) {
                Exit-Bootstrap $EXIT_ACQUIRE_FAILED "Manifest at '$effectiveManifest' is missing archive_sha256."
            }
            $ReleaseSha256 = [string]$mResp.archive_sha256
            if ($mResp.archive_url) {
                $ReleaseUrl = [string]$mResp.archive_url
            } elseif ($mResp.archive_filename) {
                $baseUri = $effectiveManifest.Substring(0, $effectiveManifest.LastIndexOf("/") + 1)
                $ReleaseUrl = $baseUri + [string]$mResp.archive_filename
            } else {
                Exit-Bootstrap $EXIT_ACQUIRE_FAILED "Manifest at '$effectiveManifest' is missing archive_url / archive_filename."
            }
            Write-Log "Resolved release v$($mResp.version) -> $ReleaseUrl" "OK"
        }

        if ([string]::IsNullOrWhiteSpace($ReleaseUrl) -and [string]::IsNullOrWhiteSpace($SourceUrl) -and [string]::IsNullOrWhiteSpace($LocalSourcePath)) {
            $hereRoot = if ($PSScriptRoot) { $PSScriptRoot } else { "" }
            $herePrebuilt = if ($hereRoot) { Join-Path $hereRoot "dist\MCScan\MCScan.exe" } else { "" }
            $herePyproj = if ($hereRoot) { Join-Path $hereRoot "pyproject.toml" } else { "" }
            if ($herePrebuilt -and (Test-Path -LiteralPath $herePrebuilt)) {
                $LocalSourcePath = Join-Path $hereRoot "dist\MCScan"
                Write-Log "Detected local prebuilt release at '$LocalSourcePath'." "INFO"
            } elseif ($herePyproj -and (Test-Path -LiteralPath $herePyproj)) {
                $LocalSourcePath = $hereRoot
                Write-Log "Detected local MCScan source repository at '$LocalSourcePath'." "INFO"
            } else {
                Exit-Bootstrap $EXIT_ACQUIRE_FAILED (
                    "No MCScan release or source location configured. Pass -ManifestUrl <url>, " +
                    "-ReleaseUrl + -ReleaseSha256, -SourceUrl + -SourceSha256, or -LocalSourcePath."
                )
            }
        }

        if (-not [string]::IsNullOrWhiteSpace($ReleaseUrl)) {
            if (-not $sysInfo.Online) {
                Exit-Bootstrap $EXIT_NO_INTERNET "Internet connection required to download release '$ReleaseUrl'."
            }
            $zipPath = Join-Path $InstallDir "cache\mcscan-release.zip"
            $zipHash = Invoke-VerifiedDownload -Url $ReleaseUrl -DestinationPath $zipPath -ExpectedSha256 $ReleaseSha256
            $extDir = Join-Path $InstallDir ("cache\ext_" + [Guid]::NewGuid().ToString("N").Substring(0, 8))
            $script:TempStagingDirs.Add($extDir) | Out-Null
            Expand-Archive -LiteralPath $zipPath -DestinationPath $extDir -Force
            $exeFound = Get-ChildItem -LiteralPath $extDir -Recurse -Filter "MCScan.exe" | Select-Object -First 1
            if (-not $exeFound) {
                Exit-Bootstrap $EXIT_ACQUIRE_FAILED "Downloaded release archive does not contain MCScan.exe."
            }
            $entryPoint = Install-FromPrebuiltDir -SourceDistDir $exeFound.DirectoryName -Root $InstallDir
            $installMode = "prebuilt"
            $entryHash = (Get-FileHash -LiteralPath $entryPoint -Algorithm SHA256).Hash.ToLowerInvariant()
            Write-InstallManifest -Root $InstallDir -InstallMode $installMode -EntryPoint $entryPoint `
                -PythonVersion "bundled" -SourceRef $ReleaseUrl -Hashes @{ release_zip_sha256 = $zipHash; entry_sha256 = $entryHash }
        }
        elseif (-not [string]::IsNullOrWhiteSpace($SourceUrl)) {
            if (-not $sysInfo.Online) {
                Exit-Bootstrap $EXIT_NO_INTERNET "Internet connection required to download source archive '$SourceUrl'."
            }
            $pyInfo = Ensure-Python312 -Root $InstallDir -SysInfo $sysInfo
            $zipPath = Join-Path $InstallDir "cache\mcscan-source.zip"
            $zipHash = Invoke-VerifiedDownload -Url $SourceUrl -DestinationPath $zipPath -ExpectedSha256 $SourceSha256
            $extDir = Join-Path $InstallDir ("cache\src_" + [Guid]::NewGuid().ToString("N").Substring(0, 8))
            $script:TempStagingDirs.Add($extDir) | Out-Null
            Expand-Archive -LiteralPath $zipPath -DestinationPath $extDir -Force
            $projFile = Get-ChildItem -LiteralPath $extDir -Recurse -Filter "pyproject.toml" | Select-Object -First 1
            if (-not $projFile) {
                Exit-Bootstrap $EXIT_ACQUIRE_FAILED "Downloaded source archive does not contain pyproject.toml."
            }
            $entryPoint = Install-FromSourceDir -RepoDir $projFile.DirectoryName -Root $InstallDir -PyInfo $pyInfo -SysInfo $sysInfo
            $installMode = "source_venv"
            $entryHash = (Get-FileHash -LiteralPath $entryPoint -Algorithm SHA256).Hash.ToLowerInvariant()
            Write-InstallManifest -Root $InstallDir -InstallMode $installMode -EntryPoint $entryPoint `
                -PythonVersion $pyInfo.Version -SourceRef $SourceUrl -Hashes @{ source_zip_sha256 = $zipHash; entry_sha256 = $entryHash }
        }
        elseif (Test-Path -LiteralPath (Join-Path $LocalSourcePath "MCScan.exe")) {
            $entryPoint = Install-FromPrebuiltDir -SourceDistDir $LocalSourcePath -Root $InstallDir
            $installMode = "prebuilt"
            $entryHash = (Get-FileHash -LiteralPath $entryPoint -Algorithm SHA256).Hash.ToLowerInvariant()
            Write-InstallManifest -Root $InstallDir -InstallMode $installMode -EntryPoint $entryPoint `
                -PythonVersion "bundled" -SourceRef $LocalSourcePath -Hashes @{ entry_sha256 = $entryHash }
        }
        else {
            $pyInfo = Ensure-Python312 -Root $InstallDir -SysInfo $sysInfo
            $entryPoint = Install-FromSourceDir -RepoDir $LocalSourcePath -Root $InstallDir -PyInfo $pyInfo -SysInfo $sysInfo
            $installMode = "source_venv"
            $entryHash = (Get-FileHash -LiteralPath $entryPoint -Algorithm SHA256).Hash.ToLowerInvariant()
            Write-InstallManifest -Root $InstallDir -InstallMode $installMode -EntryPoint $entryPoint `
                -PythonVersion $pyInfo.Version -SourceRef $LocalSourcePath -Hashes @{ entry_sha256 = $entryHash }
        }
    }

    Validate-NativeDependencies -AppDir (Join-Path $InstallDir "app")
    Invoke-PreLaunchValidation -Root $InstallDir -InstallMode $installMode -EntryPoint $entryPoint

    if ($SelfTestOnly -or $NoLaunch) {
        Exit-Bootstrap $EXIT_OK "Bootstrap and pre-launch validation completed successfully."
    }

    Write-Log "Stage 6: Launching MCScan" "STAGE"
    $env:MCSCAN_HOME = $InstallDir
    if ($installMode -eq "prebuilt") {
        $appDir = Split-Path -Parent $entryPoint
        if ($AppArgs.Count -gt 0) {
            Start-Process -FilePath $entryPoint -ArgumentList $AppArgs -WorkingDirectory $appDir | Out-Null
        } else {
            Start-Process -FilePath $entryPoint -WorkingDirectory $appDir | Out-Null
        }
    } else {
        $pyw = Join-Path (Split-Path -Parent $entryPoint) "pythonw.exe"
        $launcher = if (Test-Path -LiteralPath $pyw) { $pyw } else { $entryPoint }
        $launchArgs = @("-m", "mcscan.gui.app") + $AppArgs
        Start-Process -FilePath $launcher -ArgumentList $launchArgs -WorkingDirectory (Join-Path $InstallDir "app") | Out-Null
    }
    Exit-Bootstrap $EXIT_OK "MCScan launched successfully."
}
catch {
    Exit-Bootstrap $EXIT_LAUNCH_FAILED "Unhandled bootstrapper error: $($_.Exception.Message)"
}
