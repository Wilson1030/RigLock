#!/usr/bin/env pwsh
<#
.SYNOPSIS
  RigLock installer for Windows (PowerShell 5.1+ / PowerShell 7+).
  Works both inside an extracted Release archive and as a one-line remote installer.
#>
$ErrorActionPreference = "Stop"

$RigLockVersion = if ($env:RIGLOCK_VERSION) { $env:RIGLOCK_VERSION } else { "v0.1.0" }
$RigLockRepo = if ($env:RIGLOCK_REPO) { $env:RIGLOCK_REPO } else { "https://github.com/riglock/riglock" }
$InstallDir = if ($env:RIGLOCK_INSTALL_DIR) { $env:RIGLOCK_INSTALL_DIR } else { Join-Path $HOME ".riglock\app" }

function Find-Python {
    foreach ($cand in @("python", "python3", "py")) {
        $cmd = Get-Command $cand -ErrorAction SilentlyContinue
        if ($null -eq $cmd) { continue }
        $pyArgs = if ($cand -eq "py") { @("-3", "-c", "import sys; sys.exit(0 if sys.version_info >= (3, 10) else 1)") } else { @("-c", "import sys; sys.exit(0 if sys.version_info >= (3, 10) else 1)") }
        & $cand @pyArgs 2>$null
        if ($LASTEXITCODE -eq 0) {
            return $cand
        }
    }
    return $null
}

function Invoke-RigLockInit {
    param(
        [Parameter(Mandatory = $true)][string]$AppDir,
        [string[]]$ExtraArgs
    )
    $binJs = Join-Path $AppDir "bin\riglock.js"
    $distDir = Join-Path $AppDir "dist"
    $nodeMods = Join-Path $AppDir "node_modules"
    if ((Get-Command node -ErrorAction SilentlyContinue) -and (Test-Path $binJs) -and (Test-Path $distDir) -and (Test-Path $nodeMods)) {
        & node $binJs init @ExtraArgs
        exit $LASTEXITCODE
    }
    $py = Find-Python
    if (-not $py) {
        Write-Error "Python 3.10+ is required. Install Python 3.10+ and re-run."
        exit 1
    }
    $initPy = Join-Path $AppDir "init.py"
    if ($py -eq "py") {
        & py -3 $initPy @ExtraArgs
    } else {
        & $py $initPy @ExtraArgs
    }
    exit $LASTEXITCODE
}

$ScriptDir = if ($PSScriptRoot) { $PSScriptRoot } else { (Get-Location).Path }
if ((Test-Path (Join-Path $ScriptDir "init.py")) -and (Test-Path (Join-Path $ScriptDir "riglock"))) {
    Invoke-RigLockInit -AppDir $ScriptDir -ExtraArgs $args
}

Write-Host "Downloading RigLock ($RigLockVersion) to $InstallDir..."
New-Item -ItemType Directory -Force -Path $InstallDir | Out-Null
$ZipUrl = "$RigLockRepo/releases/download/$RigLockVersion/riglock-$RigLockVersion.zip"
$TmpZip = Join-Path ([System.IO.Path]::GetTempPath()) "riglock-$RigLockVersion.zip"

try {
    Invoke-WebRequest -Uri $ZipUrl -OutFile $TmpZip -UseBasicParsing
    $ExtractTmp = Join-Path ([System.IO.Path]::GetTempPath()) ("riglock-extract-" + [Guid]::NewGuid().ToString("N"))
    Expand-Archive -Path $TmpZip -DestinationPath $ExtractTmp -Force
    $Inner = Get-ChildItem -Path $ExtractTmp -Directory | Select-Object -First 1
    $SourceRoot = if ($Inner -and (Test-Path (Join-Path $Inner.FullName "init.py"))) { $Inner.FullName } else { $ExtractTmp }
    Copy-Item -Path (Join-Path $SourceRoot "*") -Destination $InstallDir -Recurse -Force
    Remove-Item -Path $TmpZip, $ExtractTmp -Recurse -Force -ErrorAction SilentlyContinue
    Invoke-RigLockInit -AppDir $InstallDir -ExtraArgs $args
} catch {
    if (Get-Command git -ErrorAction SilentlyContinue) {
        if (Test-Path $InstallDir) { Remove-Item -Path $InstallDir -Recurse -Force }
        & git clone --depth 1 $RigLockRepo $InstallDir
        Invoke-RigLockInit -AppDir $InstallDir -ExtraArgs $args
    }
    Write-Error "Could not download RigLock release archive or clone repository: $_"
    exit 1
}
