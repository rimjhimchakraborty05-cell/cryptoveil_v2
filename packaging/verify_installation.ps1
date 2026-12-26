<#
.SYNOPSIS
    Read-only clean Windows installation verification script for CryptoVeil v2.
    Safe to run as standard user or administrator; makes NO modifications to system state, firewall, or data.
#>
param(
    [string]$InstallDir = "${env:ProgramFiles}\CryptoVeil",
    [string]$ProgramDataDir = "${env:ProgramData}\CryptoVeil",
    [string]$ExpectedExtensionId = "dhcgmnnjbcoienkjdgfijfdlpipfolco",
    [string]$ReferenceDir = ""
)

$ErrorActionPreference = "Continue"
$failures = 0

function Check-Pass {
    param([string]$Name, [string]$Detail)
    Write-Host "[PASS] $Name -- $Detail" -ForegroundColor Green
}
function Check-Fail {
    param([string]$Name, [string]$Detail)
    Write-Host "[FAIL] $Name -- $Detail" -ForegroundColor Red
    $script:failures++
}
function Check-Warn {
    param([string]$Name, [string]$Detail)
    Write-Host "[INFO] $Name -- $Detail" -ForegroundColor Yellow
}

Write-Host "=== CryptoVeil Installed Verification (Read-Only) ==="
Write-Host ("Windows OS: {0} ({1})" -f [System.Environment]::OSVersion.VersionString, $env:PROCESSOR_ARCHITECTURE)

# 0. Prerequisites (.NET 4.8+ and WebView2 Runtime)
$dnRelease = (Get-ItemProperty "HKLM:\SOFTWARE\Microsoft\NET Framework Setup\NDP\v4\Full" -ErrorAction SilentlyContinue).Release
if ($null -ne $dnRelease -and [int]$dnRelease -ge 528040) {
    Check-Pass ".NET Framework 4.8+" ("Release=$dnRelease")
} else {
    Check-Fail ".NET Framework 4.8+" ("Missing or outdated (Release=$dnRelease)")
}

$wv2Pv = $null
foreach ($wvKey in @(
    "HKLM:\SOFTWARE\WOW6432Node\Microsoft\EdgeUpdate\Clients\{F3017226-FE2A-4295-8BDF-00C3A9A7E4C5}",
    "HKLM:\SOFTWARE\Microsoft\EdgeUpdate\Clients\{F3017226-FE2A-4295-8BDF-00C3A9A7E4C5}",
    "HKCU:\Software\Microsoft\EdgeUpdate\Clients\{F3017226-FE2A-4295-8BDF-00C3A9A7E4C5}"
)) {
    $val = (Get-ItemProperty $wvKey -ErrorAction SilentlyContinue).pv
    if ($val -and $val -ne "0.0.0.0") { $wv2Pv = $val; break }
}
if ($wv2Pv) {
    Check-Pass "WebView2 Runtime" "Version=$wv2Pv"
} else {
    Check-Fail "WebView2 Runtime" "Not detected in registry"
}

# 1. Installed files, SHA-256 inventory & clean isolation check
$reqFiles = @(
    (Join-Path $InstallDir "CryptoVeilDesktop.exe"),
    (Join-Path $InstallDir "CryptoVeilBrowserHost.exe"),
    (Join-Path $InstallDir "agent\CryptoVeilAgent.exe"),
    (Join-Path $InstallDir "ui\index.html"),
    (Join-Path $InstallDir "ui\css\style.css"),
    (Join-Path $InstallDir "ui\js\dashboard.js"),
    (Join-Path $InstallDir "ui\js\nativeBridge.js"),
    (Join-Path $InstallDir "extension\manifest.json"),
    (Join-Path $InstallDir "manifests\com.cryptoveil.agent.chrome.json"),
    (Join-Path $InstallDir "manifests\com.cryptoveil.agent.edge.json")
)
$missingFiles = $reqFiles | Where-Object { -not (Test-Path -LiteralPath $_ -PathType Leaf) }
if ($missingFiles.Count -eq 0) {
    $dHash = (Get-FileHash (Join-Path $InstallDir "CryptoVeilDesktop.exe") -Algorithm SHA256).Hash.Substring(0, 12)
    $aHash = (Get-FileHash (Join-Path $InstallDir "agent\CryptoVeilAgent.exe") -Algorithm SHA256).Hash.Substring(0, 12)
    $idxHash = (Get-FileHash (Join-Path $InstallDir "ui\index.html") -Algorithm SHA256).Hash.Substring(0, 12)
    Check-Pass "Installed Files" "$InstallDir (Desktop=$dHash Agent=$aHash index=$idxHash)"

    $relManifestPath = Join-Path $InstallDir "release_manifest.json"
    if (Test-Path -LiteralPath $relManifestPath -PathType Leaf) {
        try {
            $rm = Get-Content -LiteralPath $relManifestPath -Raw | ConvertFrom-Json
            $mismatches = @()
            foreach ($prop in $rm.files.PSObject.Properties) {
                $targetP = Join-Path $InstallDir $prop.Name
                if (-not (Test-Path -LiteralPath $targetP -PathType Leaf)) {
                    $mismatches += "$($prop.Name) (missing)"
                } else {
                    $actualH = (Get-FileHash -LiteralPath $targetP -Algorithm SHA256).Hash
                    if ($actualH -ine $prop.Value) {
                        $mismatches += "$($prop.Name) (installed=$($actualH.Substring(0,12)) expected=$($prop.Value.Substring(0,12)))"
                    }
                }
            }
            if ($mismatches.Count -eq 0) {
                Check-Pass "Release Parity ($($rm.version) / $($rm.ui_bundle))" "All $($rm.files.PSObject.Properties.Count) installed files match embedded release_manifest.json"
            } else {
                Check-Fail "Release Parity ($($rm.version))" ("Mismatches: " + ($mismatches -join "; "))
            }
        } catch {
            Check-Fail "Release Manifest" ("Could not parse release_manifest.json: $($_.Exception.Message)")
        }
    } else {
        Check-Fail "Release Manifest" "release_manifest.json missing from $InstallDir (stale or pre-v2.0.2 installation)."
    }

    if ($ReferenceDir -and (Test-Path -LiteralPath $ReferenceDir -PathType Container)) {
        $refMismatches = @()
        foreach ($relRef in @("CryptoVeilDesktop.exe", "agent\CryptoVeilAgent.exe", "CryptoVeilBrowserHost.exe", "ui\index.html", "ui\js\dashboard.js", "extension\background.js")) {
            $ip = Join-Path $InstallDir $relRef
            $rp = Join-Path $ReferenceDir $relRef
            if (-not (Test-Path -LiteralPath $ip) -or -not (Test-Path -LiteralPath $rp)) {
                $refMismatches += "$relRef (missing)"
            } else {
                $ih = (Get-FileHash -LiteralPath $ip -Algorithm SHA256).Hash
                $rh = (Get-FileHash -LiteralPath $rp -Algorithm SHA256).Hash
                if ($ih -ine $rh) { $refMismatches += "$relRef (installed=$($ih.Substring(0,12)) ref=$($rh.Substring(0,12)))" }
            }
        }
        if ($refMismatches.Count -eq 0) {
            Check-Pass "Reference Staging Parity" "Installed binaries/UI/extension match $ReferenceDir"
        } else {
            Check-Fail "Reference Staging Parity" ("Differs from reference: " + ($refMismatches -join "; "))
        }
    }
} else {
    Check-Fail "Installed Files" ("Missing: " + ($missingFiles -join ", "))
}

# 1b. Start Menu shortcut & Tray Companion autorun check (never localhost or script path)
$startShortcut = Join-Path ${env:ProgramData} "Microsoft\Windows\Start Menu\Programs\CryptoVeil\CryptoVeil.lnk"
try {
    if (Test-Path -LiteralPath $startShortcut -PathType Leaf) {
        $wsh = New-Object -ComObject WScript.Shell
        $sc = $wsh.CreateShortcut($startShortcut)
        if ($sc.TargetPath -ieq (Join-Path $InstallDir "CryptoVeilDesktop.exe")) {
            Check-Pass "Start Menu Shortcut" "$startShortcut -> $($sc.TargetPath)"
        } else {
            Check-Fail "Start Menu Shortcut" "Unexpected target: $($sc.TargetPath)"
        }
    } else {
        Check-Warn "Start Menu Shortcut" "Not found at $startShortcut"
    }
} catch {
    Check-Warn "Start Menu Shortcut" "Restricted access checking $startShortcut ($($_.Exception.Message))"
}

$trayReg = (Get-ItemProperty "HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Run" -ErrorAction SilentlyContinue).CryptoVeilCompanion
if ($trayReg) {
    Check-Pass "Tray Autostart Registry" $trayReg
} else {
    Check-Warn "Tray Autostart Registry" "CryptoVeilCompanion HKLM Run entry not present"
}

# 2. Windows SCM Service Check (CIM with sc.exe fallback, distinguishing sandbox denial from missing service)
$svc = $null
$cimDenied = $false
try {
    $svc = Get-CimInstance Win32_Service -Filter "Name='CryptoVeilAgent'" -ErrorAction Stop
} catch {
    if ($_.Exception.Message -match "Access|denied|CIM") { $cimDenied = $true }
}
if ($svc) {
    Check-Pass "SCM Service" ("State=$($svc.State), StartMode=$($svc.StartMode), Account=$($svc.StartName), Path=$($svc.PathName)")
    if ($svc.StartMode -ne "Auto") { Check-Fail "Service StartMode" "Expected Auto, got $($svc.StartMode)" }
    if ($svc.State -ne "Running") { Check-Fail "Service State" "Expected Running, got $($svc.State)" }
} else {
    $scOut = & sc.exe qc CryptoVeilAgent 2>&1 | Out-String
    $scQ = & sc.exe query CryptoVeilAgent 2>&1 | Out-String
    if ($LASTEXITCODE -eq 0 -and $scOut -match "BINARY_PATH_NAME") {
        Check-Pass "SCM Service (sc.exe)" (($scOut + $scQ) -replace "\r?\n", " | ")
    } elseif ($cimDenied -or ($scOut + $scQ) -match "Access is denied|FAILED 5") {
        Check-Warn "SCM Service" "Access denied under current token (sandboxed/restricted session cannot query SCM; re-run in standard interactive PowerShell)."
    } else {
        Check-Fail "SCM Service" "CryptoVeilAgent service is not registered in Windows SCM."
    }
}

# 3. Native Messaging Registry & Manifest Parity (Chrome + Edge)
foreach ($browserKey in @(
    @{ Name = "Chrome (64-bit)"; Path = "HKLM:\SOFTWARE\Google\Chrome\NativeMessagingHosts\com.cryptoveil.agent" },
    @{ Name = "Edge (64-bit)";   Path = "HKLM:\SOFTWARE\Microsoft\Edge\NativeMessagingHosts\com.cryptoveil.agent" },
    @{ Name = "Chrome (WOW64)";  Path = "HKLM:\SOFTWARE\WOW6432Node\Google\Chrome\NativeMessagingHosts\com.cryptoveil.agent" },
    @{ Name = "Edge (WOW64)";    Path = "HKLM:\SOFTWARE\WOW6432Node\Microsoft\Edge\NativeMessagingHosts\com.cryptoveil.agent" }
)) {
    $regVal = (Get-ItemProperty -LiteralPath $browserKey.Path -ErrorAction SilentlyContinue).'(default)'
    if (-not $regVal) {
        Check-Fail $browserKey.Name "Registry key missing: $($browserKey.Path)"
        continue
    }
    if (-not (Test-Path -LiteralPath $regVal -PathType Leaf)) {
        Check-Fail $browserKey.Name "Manifest file missing at $regVal"
        continue
    }
    $mJson = Get-Content -LiteralPath $regVal -Raw | ConvertFrom-Json
    $hostExists = Test-Path -LiteralPath $mJson.path -PathType Leaf
    $originOk = ($mJson.allowed_origins -contains "chrome-extension://$ExpectedExtensionId/") -and ($mJson.allowed_origins -notcontains "*")
    if ($hostExists -and $originOk) {
        Check-Pass $browserKey.Name "Manifest -> $($mJson.path) | Origin pinned to $ExpectedExtensionId"
    } else {
        Check-Fail $browserKey.Name "HostExists=$hostExists OriginPinned=$originOk Path=$($mJson.path)"
    }
}

# 4. Zero Listening TCP Ports Check (IPv4 + IPv6)
$cvProcs = Get-Process -ErrorAction SilentlyContinue | Where-Object { $_.ProcessName -in @("CryptoVeilAgent", "CryptoVeilDesktop", "CryptoVeilBrowserHost") }
$cvPids = @($cvProcs | ForEach-Object { $_.Id })
if ($cvPids.Count -gt 0) {
    foreach ($p in $cvProcs) {
        Check-Warn "Running Process" "$($p.ProcessName) PID=$($p.Id) Path=$($p.Path)"
    }
    try {
        $listeners = Get-NetTCPConnection -State Listen -ErrorAction Stop | Where-Object { $cvPids -contains $_.OwningProcess }
        if ($listeners) {
            Check-Fail "Zero TCP Listener Check" ("Found listening sockets: " + ($listeners | ForEach-Object { "$($_.LocalAddress):$($_.LocalPort) (PID $($_.OwningProcess))" } | Join-String -Separator "; "))
        } else {
            Check-Pass "Zero TCP Listener Check" ("0 IPv4/IPv6 listeners across PIDs: " + ($cvPids -join ", "))
        }
    } catch {
        Check-Warn "Zero TCP Listener Check" ("Could not enumerate NetTCPConnection: $($_.Exception.Message)")
    }
} else {
    Check-Warn "Zero TCP Listener Check" "No CryptoVeil processes visible in current session."
}

# 5. ProgramData & Per-User LocalAppData Separation Check
if (Test-Path -LiteralPath $ProgramDataDir) {
    Check-Pass "ProgramData Store" $ProgramDataDir
} else {
    Check-Fail "ProgramData Store" "Missing $ProgramDataDir"
}
$userProfileWv = Join-Path $env:LOCALAPPDATA "CryptoVeil\WebView2Profile"
Check-Warn "User WebView2 Profile" ("Expected per-user path: $userProfileWv (exists=" + (Test-Path -LiteralPath $userProfileWv) + ")")

Write-Host ""
Write-Host ("Summary: {0} check failure(s)." -f $failures)
exit $failures
