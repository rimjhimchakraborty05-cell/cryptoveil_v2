<#
.SYNOPSIS
    Reproducible clean-staging release & Windows installer builder for CryptoVeil v2 (Zero-TCP).
.PARAMETER BuildInstaller
    Compile build\release\CryptoVeilSetup.exe using Inno Setup 6 (fails if no compatible compiler is present).
.PARAMETER InnoSetupPath
    Optional explicit path to ISCC.exe (also checked via INNO_SETUP_COMPILER, PATH, registry, and default dirs).
.PARAMETER WebView2OfflineInstallerPath
    Optional path to MicrosoftEdgeWebView2RuntimeInstallerX64.exe (validated Microsoft signature; standalone only).
#>
param(
    [switch]$BuildInstaller,
    [string]$InnoSetupPath = "",
    [string]$WebView2OfflineInstallerPath = ""
)

$ErrorActionPreference = "Stop"
$ProgressPreference = "SilentlyContinue"

function Resolve-InnoSetupCompiler {
    param([string]$ExplicitPath)
    if ($ExplicitPath) {
        if (-not (Test-Path -LiteralPath $ExplicitPath -PathType Leaf)) {
            throw "Explicit -InnoSetupPath override does not exist: $ExplicitPath"
        }
        $ver = (Get-Item -LiteralPath $ExplicitPath).VersionInfo.ProductVersion
        $banner = ""
        try {
            $banner = (& $ExplicitPath 2>&1 | Select-Object -First 3) -join " "
        } catch {
            $banner = ""
        }
        $isV6Banner = ($banner -match "Inno Setup\s+6\b")
        $isV6Ver = ($ver -and $ver.StartsWith("6."))
        if (-not ($isV6Ver -or $isV6Banner)) {
            throw "Explicit -InnoSetupPath override is not a compatible Inno Setup 6 compiler: $ExplicitPath"
        }
        $resolvedVer = if ($isV6Ver) { $ver } elseif ($banner -match "Inno Setup\s+([0-9]+(?:\.[0-9]+)*)") { $matches[1] } else { "6.x" }
        return [PSCustomObject]@{ Path = (Resolve-Path -LiteralPath $ExplicitPath).Path; Version = $resolvedVer }
    }

    $candidates = New-Object System.Collections.Generic.List[string]
    if ($env:INNO_SETUP_COMPILER) { $candidates.Add($env:INNO_SETUP_COMPILER) }

    $cmd = Get-Command "ISCC.exe" -ErrorAction SilentlyContinue
    if (-not $cmd) { $cmd = Get-Command "iscc" -ErrorAction SilentlyContinue }
    if ($cmd) { $candidates.Add($cmd.Source) }

    foreach ($regPath in @(
        "HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\*",
        "HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall\*",
        "HKCU:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\*",
        "HKCU:\Software\Inno Setup*",
        "HKLM:\SOFTWARE\Inno Setup*"
    )) {
        try {
            $items = Get-ItemProperty $regPath -ErrorAction SilentlyContinue
            foreach ($it in $items) {
                if ($it.DisplayName -like "*Inno Setup*" -or $it.InstallLocation -like "*Inno Setup*") {
                    if ($it.InstallLocation) { $candidates.Add((Join-Path $it.InstallLocation "ISCC.exe")) }
                }
            }
        } catch {}
    }

    $candidates.Add((Join-Path $env:LOCALAPPDATA "Programs\Inno Setup 6\ISCC.exe"))
    if (${env:ProgramFiles(x86)}) { $candidates.Add((Join-Path ${env:ProgramFiles(x86)} "Inno Setup 6\ISCC.exe")) }
    if ($env:ProgramFiles) { $candidates.Add((Join-Path $env:ProgramFiles "Inno Setup 6\ISCC.exe")) }

    foreach ($cand in ($candidates | Where-Object { $_ } | Select-Object -Unique)) {
        if (Test-Path -LiteralPath $cand -PathType Leaf) {
            $ver = (Get-Item -LiteralPath $cand).VersionInfo.ProductVersion
            $banner = ""
            try {
                $banner = (& $cand 2>&1 | Select-Object -First 3) -join " "
            } catch {
                $banner = ""
            }
            $isV6Banner = ($banner -match "Inno Setup\s+6\b")
            $isV6Ver = ($ver -and $ver.StartsWith("6."))
            if ($isV6Ver -or $isV6Banner -or (-not $ver) -or ($ver -eq "0.0.0.0" -and $cand -like "*Inno Setup 6*")) {
                $resolvedVer = if ($isV6Ver) { $ver } elseif ($banner -match "Inno Setup\s+([0-9]+(?:\.[0-9]+)*)") { $matches[1] } elseif ($ver -and $ver -ne "0.0.0.0") { $ver } else { "6.x" }
                return [PSCustomObject]@{ Path = (Resolve-Path -LiteralPath $cand).Path; Version = $resolvedVer }
            }
        }
    }
    return $null
}

$Root = (Resolve-Path (Join-Path $PSScriptRoot "..")).Path
$BuildDir = Join-Path $Root "build"
$Staging = Join-Path $BuildDir "staging\CryptoVeil"
$ReleaseDir = Join-Path $BuildDir "release"
$PyiDist = Join-Path $BuildDir "pyi_dist"
$PyiWork = Join-Path $BuildDir "pyi_work"
$IssPath = Join-Path $Root "packaging\CryptoVeilSetup.iss"

Write-Host "== Checking host prerequisites (.NET 4.8 / WebView2 / Inno Setup) =="
$dnRelease = (Get-ItemProperty "HKLM:\SOFTWARE\Microsoft\NET Framework Setup\NDP\v4\Full" -ErrorAction SilentlyContinue).Release
$hasDotNet48 = ($null -ne $dnRelease -and [int]$dnRelease -ge 528040)
Write-Host (".NET Framework 4.8+ host check: {0} (Release={1})" -f $hasDotNet48, $dnRelease)

$wv2Pv = $null
foreach ($wvKey in @(
    "HKLM:\SOFTWARE\WOW6432Node\Microsoft\EdgeUpdate\Clients\{F3017226-FE2A-4295-8BDF-00C3A9A7E4C5}",
    "HKLM:\SOFTWARE\Microsoft\EdgeUpdate\Clients\{F3017226-FE2A-4295-8BDF-00C3A9A7E4C5}",
    "HKCU:\Software\Microsoft\EdgeUpdate\Clients\{F3017226-FE2A-4295-8BDF-00C3A9A7E4C5}"
)) {
    $val = (Get-ItemProperty $wvKey -ErrorAction SilentlyContinue).pv
    if ($val -and $val -ne "0.0.0.0") { $wv2Pv = $val; break }
}
Write-Host ("WebView2 Runtime host check: {0}" -f $(if ($wv2Pv) { $wv2Pv } else { "Not detected" }))

$innoInfo = Resolve-InnoSetupCompiler -ExplicitPath $InnoSetupPath
if ($innoInfo) {
    Write-Host ("Inno Setup compiler found: {0} (v{1})" -f $innoInfo.Path, $innoInfo.Version)
} else {
    Write-Host "Inno Setup compiler: NOT FOUND on host."
    if ($BuildInstaller) {
        Write-Error ("Inno Setup 6 (ISCC.exe) is required when -BuildInstaller is specified.`n" +
            "Install interactively on Windows with:`n  winget install --id JRSoftware.InnoSetup -e -s winget -i`n" +
            "Then re-run from project root:`n  .\packaging\build_release.ps1 -BuildInstaller")
        exit 2
    }
}

$SetupPrev = Join-Path $ReleaseDir "CryptoVeilSetup.exe"
$RollbackDir = Join-Path $BuildDir "rollback"
if (Test-Path -LiteralPath $SetupPrev -PathType Leaf) {
    $prevHash = (Get-FileHash -LiteralPath $SetupPrev -Algorithm SHA256).Hash.Substring(0, 8)
    New-Item -ItemType Directory -Path $RollbackDir -Force | Out-Null
    $rollbackTarget = Join-Path $RollbackDir ("CryptoVeilSetup_prev_" + $prevHash + ".exe")
    if (-not (Test-Path -LiteralPath $rollbackTarget -PathType Leaf)) {
        Copy-Item -LiteralPath $SetupPrev -Destination $rollbackTarget -Force
        Write-Host ("Preserved rollback installer copy: {0}" -f $rollbackTarget)
    }
}

Write-Host "== Cleaning staging and release directories =="
if (Test-Path -LiteralPath $Staging) { Remove-Item -LiteralPath $Staging -Recurse -Force }
if (Test-Path -LiteralPath $ReleaseDir) { Remove-Item -LiteralPath $ReleaseDir -Recurse -Force }
New-Item -ItemType Directory -Path $Staging -Force | Out-Null
New-Item -ItemType Directory -Path $ReleaseDir -Force | Out-Null

# 1. Locate .NET Framework csc.exe & rebuild native C# executables cleanly
$CscCandidates = @(
    "C:\Windows\Microsoft.NET\Framework64\v4.0.30319\csc.exe",
    "C:\Windows\Microsoft.NET\Framework\v4.0.30319\csc.exe"
)
$Csc = $CscCandidates | Where-Object { Test-Path -LiteralPath $_ } | Select-Object -First 1
if (-not $Csc) { throw "Cannot find .NET Framework v4.0 csc.exe" }

$NativeBin = Join-Path $Root "native_hosts\bin"
$CoreDll = Join-Path $NativeBin "Microsoft.Web.WebView2.Core.dll"
$WinFormsDll = Join-Path $NativeBin "Microsoft.Web.WebView2.WinForms.dll"
$LoaderDll = Join-Path $NativeBin "WebView2Loader.dll"
if (-not (Test-Path -LiteralPath $CoreDll) -or -not (Test-Path -LiteralPath $WinFormsDll) -or -not (Test-Path -LiteralPath $LoaderDll)) {
    throw "Missing WebView2 assemblies in $NativeBin"
}

Write-Host "== Compiling CryptoVeilBrowserHost.exe =="
& $Csc /nologo /target:exe /optimize+ /platform:x64 `
    "/out:$Staging\CryptoVeilBrowserHost.exe" `
    (Join-Path $Root "native_hosts\CryptoVeilBrowserHost\Program.cs")
if ($LASTEXITCODE -ne 0) { throw "Failed compiling CryptoVeilBrowserHost.exe (exit $LASTEXITCODE)" }

Write-Host "== Compiling CryptoVeilDesktop.exe =="
& $Csc /nologo /target:winexe /optimize+ /platform:x64 `
    "/win32icon:$Root\cryptoveil.ico" `
    "/reference:$CoreDll" `
    "/reference:$WinFormsDll" `
    "/reference:System.Drawing.dll" `
    "/reference:System.Windows.Forms.dll" `
    "/out:$Staging\CryptoVeilDesktop.exe" `
    (Join-Path $Root "native_hosts\CryptoVeilDesktop\Program.cs")
if ($LASTEXITCODE -ne 0) { throw "Failed compiling CryptoVeilDesktop.exe (exit $LASTEXITCODE)" }

Copy-Item -LiteralPath $CoreDll -Destination $Staging -Force
Copy-Item -LiteralPath $WinFormsDll -Destination $Staging -Force
Copy-Item -LiteralPath $LoaderDll -Destination $Staging -Force

# 2. Validate Python syntax and bundle frozen service runtime (CryptoVeilAgent.exe) via PyInstaller
Write-Host "== Checking Python bytecode compilation & building CryptoVeilAgent.exe =="
python -m compileall -q (Join-Path $Root "agent")
if ($LASTEXITCODE -ne 0) { throw "Python compileall failed (exit $LASTEXITCODE)" }
python -m PyInstaller --clean --noconfirm --distpath $PyiDist --workpath $PyiWork (Join-Path $Root "packaging\CryptoVeilAgent.spec")
if ($LASTEXITCODE -ne 0) { throw "PyInstaller build failed (exit $LASTEXITCODE)" }

$AgentSrc = Join-Path $PyiDist "CryptoVeilAgent"
$AgentDst = Join-Path $Staging "agent"
Copy-Item -LiteralPath $AgentSrc -Destination $AgentDst -Recurse -Force

# 3. Copy clean read-only UI, extension bundle, manifests, rules, icon
Write-Host "== Staging read-only UI, extension, and manifests =="
Copy-Item -LiteralPath (Join-Path $Root "dashboard") -Destination (Join-Path $Staging "ui") -Recurse -Force
Copy-Item -LiteralPath (Join-Path $Root "extension") -Destination (Join-Path $Staging "extension") -Recurse -Force
Copy-Item -LiteralPath (Join-Path $Root "packaging\manifests") -Destination (Join-Path $Staging "manifests") -Recurse -Force
Copy-Item -LiteralPath (Join-Path $Root "process_rules.json") -Destination $Staging -Force
Copy-Item -LiteralPath (Join-Path $Root "cryptoveil.ico") -Destination $Staging -Force
Copy-Item -LiteralPath (Join-Path $Root "packaging\verify_installation.ps1") -Destination $Staging -Force

# 3b. Optional offline WebView2 Evergreen Standalone Installer bundling (publisher & size validated; bootstrapper rejected)
$Wv2Candidates = @(
    $WebView2OfflineInstallerPath,
    (Join-Path $Root "packaging\prereqs\MicrosoftEdgeWebView2RuntimeInstallerX64.exe")
) | Where-Object { $_ }
$Wv2OfflineFound = $null
foreach ($wc in $Wv2Candidates) {
    if (Test-Path -LiteralPath $wc -PathType Leaf) {
        $fInfo = Get-Item -LiteralPath $wc
        if ($fInfo.Name -ieq "MicrosoftEdgeWebView2Setup.exe" -or $fInfo.Length -lt 50MB) {
            throw "Rejected WebView2 installer '$($fInfo.FullName)': online bootstrapper is not an offline standalone bundle."
        }
        $sig = Get-AuthenticodeSignature -LiteralPath $fInfo.FullName
        if ($sig.Status -ne "Valid" -or $sig.SignerCertificate.Subject -notlike "*Microsoft Corporation*") {
            throw "Rejected WebView2 installer '$($fInfo.FullName)': signature invalid or not signed by Microsoft Corporation ($($sig.Status))."
        }
        $prereqDst = Join-Path $Staging "prereqs"
        New-Item -ItemType Directory -Path $prereqDst -Force | Out-Null
        Copy-Item -LiteralPath $fInfo.FullName -Destination (Join-Path $prereqDst "MicrosoftEdgeWebView2RuntimeInstallerX64.exe") -Force
        Copy-Item -LiteralPath $fInfo.FullName -Destination (Join-Path $ReleaseDir "MicrosoftEdgeWebView2RuntimeInstallerX64.exe") -Force
        $Wv2OfflineFound = $fInfo.FullName
        Write-Host ("Bundled verified Microsoft WebView2 Standalone x64 installer ({0:N1} MB)" -f ($fInfo.Length / 1MB))
        break
    }
}
if (-not $Wv2OfflineFound) {
    Write-Host "[NOTE] Offline MicrosoftEdgeWebView2RuntimeInstallerX64.exe not bundled in packaging\prereqs\. Target systems missing WebView2 will require WebView2 Standalone x64 offline install."
}

# 4. Strict Hygiene Gate: Verify ZERO legacy servers, secrets, data/, .git, keys, recordings, or stale ZIPs exist in staging!
$ForbiddenPatterns = @(
    "*.pem", "*.key", "bridge_token.json", "users.json", "sessions.json",
    "audit_log.jsonl", "checkpoints.jsonl", "cryptoveil.db", "*.zip"
)
foreach ($pat in $ForbiddenPatterns) {
    $bad = Get-ChildItem -LiteralPath $Staging -Recurse -Filter $pat -ErrorAction SilentlyContinue |
        Where-Object { $_.FullName -notlike "*\agent\_internal\base_library.zip" }
    if ($bad) {
        throw "Hygiene check failed: forbidden artifact in staging: $($bad.FullName -join ', ')"
    }
}
foreach ($sub in @("data", ".git", "offhost_evidence", "reports", "daily_seals", "__pycache__")) {
    $hit = Get-ChildItem -LiteralPath $Staging -Recurse -Directory -Filter $sub -ErrorAction SilentlyContinue
    if ($hit) {
        throw "Hygiene check failed: forbidden directory '$sub' in staging"
    }
}

$ClientFiles = Get-ChildItem -LiteralPath (Join-Path $Staging "ui"), (Join-Path $Staging "extension") -Recurse -File -Include *.js,*.html,*.json
foreach ($cf in $ClientFiles) {
    if ($cf.Name -eq "d3.min.js") { continue }
    $txt = Get-Content -LiteralPath $cf.FullName -Raw
    if ($txt -match "127\.0\.0\.1:8765" -or $txt -match "\bWebSocket\b") {
        throw "Release gate failed: legacy localhost/WebSocket reference in staged client $($cf.FullName)"
    }
}

# 4b. Write release_manifest.json inside staging for installed verify_installation.ps1 parity checks
$ManifestTarget = Join-Path $Staging "release_manifest.json"
$ManifestRels = @(
    "CryptoVeilDesktop.exe",
    "CryptoVeilBrowserHost.exe",
    "agent\CryptoVeilAgent.exe",
    "ui\index.html",
    "ui\js\dashboard.js",
    "ui\js\nativeBridge.js",
    "ui\js\bridgeScope.js",
    "ui\js\merklePath.js",
    "extension\background.js",
    "extension\manifest.json",
    "extension\popup.js",
    "manifests\com.cryptoveil.agent.chrome.json",
    "manifests\com.cryptoveil.agent.edge.json"
)
$ManifestHashes = @{}
foreach ($mr in $ManifestRels) {
    $mp = Join-Path $Staging $mr
    if (-not (Test-Path -LiteralPath $mp -PathType Leaf)) {
        throw "Staging verification failed: missing manifest target $mr"
    }
    $ManifestHashes[$mr] = (Get-FileHash -LiteralPath $mp -Algorithm SHA256).Hash
}
$ManifestObj = [ordered]@{
    version = "2.0.2"
    ui_bundle = "UI-v2-Pipe-Build-2.0.2"
    files = $ManifestHashes
}
($ManifestObj | ConvertTo-Json -Depth 4) | Set-Content -LiteralPath $ManifestTarget -Encoding UTF8

# 5. Package clean unpacked extension release ZIP (zero tokens or secrets)
$ExtZip = Join-Path $ReleaseDir "cryptoveil_extension_v2.0.0.zip"
python -c "import shutil; shutil.make_archive(r'$($ExtZip -replace '\.zip$','')', 'zip', r'$(Join-Path $Staging 'extension')')"
if ($LASTEXITCODE -ne 0 -or -not (Test-Path -LiteralPath $ExtZip)) {
    throw "Failed creating extension archive"
}

# 6. Build Inno Setup installer when requested or compiler present
$SetupExe = Join-Path $ReleaseDir "CryptoVeilSetup.exe"
if ($innoInfo) {
    Write-Host "== Building CryptoVeilSetup.exe via Inno Setup =="
    if (Test-Path -LiteralPath $SetupExe) { Remove-Item -LiteralPath $SetupExe -Force }
    & $innoInfo.Path $IssPath
    if ($LASTEXITCODE -ne 0) { throw "Inno Setup compilation failed with exit code $LASTEXITCODE" }
    if (-not (Test-Path -LiteralPath $SetupExe -PathType Leaf) -or (Get-Item -LiteralPath $SetupExe).Length -le 0) {
        throw "Inno Setup reported success but build\release\CryptoVeilSetup.exe is missing or empty."
    }
    Write-Host ("Built installer: {0} ({1:N2} MB)" -f $SetupExe, ((Get-Item -LiteralPath $SetupExe).Length / 1MB))
} elseif (-not $BuildInstaller) {
    Write-Host "[NOTE] CryptoVeilSetup.exe NOT built (ISCC.exe missing). To install Inno Setup 6 and build:"
    Write-Host "  winget install --id JRSoftware.InnoSetup -e -s winget -i"
    Write-Host "  .\packaging\build_release.ps1 -BuildInstaller"
}

# 7. Authenticode code-signing inspection & fresh SHA256SUMS.txt
$ChecksumTargets = @(
    (Join-Path $Staging "CryptoVeilDesktop.exe"),
    (Join-Path $Staging "CryptoVeilBrowserHost.exe"),
    (Join-Path $Staging "agent\CryptoVeilAgent.exe"),
    $ExtZip
)
if (Test-Path -LiteralPath $SetupExe -PathType Leaf) { $ChecksumTargets += $SetupExe }

$ChecksumLines = foreach ($t in $ChecksumTargets) {
    $h = (Get-FileHash -LiteralPath $t -Algorithm SHA256).Hash
    $rel = $t.Substring($Root.Length + 1)
    "$h  $rel"
}
$ChecksumLines | Out-File -LiteralPath (Join-Path $ReleaseDir "SHA256SUMS.txt") -Encoding utf8

Write-Host "== Windows Authenticode Code-Signing Status =="
foreach ($exe in $ChecksumTargets | Where-Object { $_ -like "*.exe" }) {
    $s = Get-AuthenticodeSignature -LiteralPath $exe
    $rel = $exe.Substring($Root.Length + 1)
    Write-Host ("{0}: {1}" -f $rel, $s.Status)
}

Write-Host "== Release packaging & SHA256SUMS.txt complete =="
Get-Content -LiteralPath (Join-Path $ReleaseDir "SHA256SUMS.txt")
