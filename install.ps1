# RigLock installer for Windows (PowerShell 5.1+ / PowerShell 7+).
# Works both inside an extracted Release archive and as a one-line remote installer.
$ErrorActionPreference = "Stop"
try {
    [Net.ServicePointManager]::SecurityProtocol = [Net.ServicePointManager]::SecurityProtocol -bor [Net.SecurityProtocolType]::Tls12
} catch {
}

$RigLockVersion = if ($env:RIGLOCK_VERSION) { $env:RIGLOCK_VERSION } else { "v0.1.0" }
$RigLockRepo = if ($env:RIGLOCK_REPO) { $env:RIGLOCK_REPO } else { "https://github.com/Wilson1030/RigLock" }
$InstallDir = if ($env:RIGLOCK_INSTALL_DIR) { $env:RIGLOCK_INSTALL_DIR } else { Join-Path $HOME ".riglock\app" }

function Find-Python {
    foreach ($cand in @("python", "python3", "py")) {
        $cmd = Get-Command $cand -ErrorAction SilentlyContinue
        if ($null -eq $cmd) { continue }
        $pyArgs = if ($cand -eq "py") { @("-3", "-B", "-c", "import sys; sys.exit(0 if sys.version_info >= (3, 10) else 1)") } else { @("-B", "-c", "import sys; sys.exit(0 if sys.version_info >= (3, 10) else 1)") }
        & $cand @pyArgs 2>$null
        if ($LASTEXITCODE -eq 0) {
            return $cand
        }
    }
    return $null
}

function Test-RigLockPayload {
    param([Parameter(Mandatory = $true)][string]$Dir)
    return (Test-Path -LiteralPath (Join-Path $Dir "init.py") -PathType Leaf) -and
        (Test-Path -LiteralPath (Join-Path $Dir "riglock") -PathType Container) # CHANGED
}

function Install-StagedRigLock {
    param(
        [Parameter(Mandatory = $true)][string]$SourceRoot,
        [Parameter(Mandatory = $true)][string]$Destination,
        [Parameter(Mandatory = $true)][string]$StageRoot
    )
    if (-not (Test-RigLockPayload -Dir $SourceRoot)) {
        throw "Staged RigLock payload is incomplete (missing init.py or riglock/): $SourceRoot"
    }
    $markerName = ".riglock-managed-install" # CHANGED
    [System.IO.File]::WriteAllText((Join-Path $SourceRoot $markerName), "riglock-installer-v1")

    if (Test-Path $Destination) {
        if (-not (Test-Path $Destination -PathType Container)) {
            throw "Destination exists and is not a directory: $Destination"
        }
        $existingItems = @(Get-ChildItem -Force -Path $Destination)
        if ($existingItems.Count -gt 0) {
            $marker = Get-Item -LiteralPath (Join-Path $Destination $markerName) -Force -ErrorAction SilentlyContinue # CHANGED
            $isOwned = $marker -and -not $marker.PSIsContainer -and
                -not ($marker.Attributes -band [System.IO.FileAttributes]::ReparsePoint) -and
                ([System.Text.Encoding]::ASCII.GetString([System.IO.File]::ReadAllBytes($marker.FullName)) -ceq "riglock-installer-v1")
            if (-not $isOwned) {
                throw "Refusing to overwrite non-RigLock directory: $Destination"
            }
            $backupDir = Join-Path $StageRoot "backup-prev"
            Move-Item -Path $Destination -Destination $backupDir
            try {
                New-Item -ItemType Directory -Force -Path $Destination | Out-Null
                Copy-Item -Path (Join-Path $SourceRoot "*") -Destination $Destination -Recurse -Force
            } catch {
                if (Test-Path $Destination) { Remove-Item -Path $Destination -Recurse -Force -ErrorAction SilentlyContinue }
                if (Test-Path $backupDir) { Move-Item -Path $backupDir -Destination $Destination }
                throw
            }
        } else {
            Copy-Item -Path (Join-Path $SourceRoot "*") -Destination $Destination -Recurse -Force
        }
    } else {
        $parent = Split-Path -Parent $Destination
        if ($parent -and -not (Test-Path $parent)) {
            New-Item -ItemType Directory -Force -Path $parent | Out-Null
        }
        New-Item -ItemType Directory -Force -Path $Destination | Out-Null
        Copy-Item -Path (Join-Path $SourceRoot "*") -Destination $Destination -Recurse -Force
    }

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
        & py -3 -B $initPy @ExtraArgs
    } else {
        & $py -B $initPy @ExtraArgs
    }
    exit $LASTEXITCODE
}

$ScriptDir = if ($PSScriptRoot) { $PSScriptRoot } else { (Get-Location).Path }
if (Test-RigLockPayload -Dir $ScriptDir) {
    Invoke-RigLockInit -AppDir $ScriptDir -ExtraArgs $args
}

Write-Host "Downloading RigLock ($RigLockVersion) to $InstallDir..."
$StageRoot = Join-Path ([System.IO.Path]::GetTempPath()) ("riglock-stage-" + [Guid]::NewGuid().ToString("N"))
New-Item -ItemType Directory -Path $StageRoot | Out-Null

$ZipUrl = "$RigLockRepo/releases/download/$RigLockVersion/riglock-$RigLockVersion.zip"
$TmpZip = Join-Path $StageRoot "riglock-$RigLockVersion.zip"
$InstalledOk = $false

try {
    $StagedSource = $null
    try {
        Invoke-WebRequest -Uri $ZipUrl -OutFile $TmpZip -UseBasicParsing
        $ExtractTmp = Join-Path $StageRoot ("extract-" + [Guid]::NewGuid().ToString("N"))
        Add-Type -AssemblyName System.IO.Compression.FileSystem
        [System.IO.Compression.ZipFile]::ExtractToDirectory($TmpZip, $ExtractTmp)
        $Inner = Get-ChildItem -Path $ExtractTmp -Directory | Select-Object -First 1
        $Candidate = if ($Inner -and (Test-RigLockPayload -Dir $Inner.FullName)) { $Inner.FullName } else { $ExtractTmp }
        if (Test-RigLockPayload -Dir $Candidate) {
            $StagedSource = $Candidate
        }
    } catch {
        $StagedSource = $null
    }

    if (-not $StagedSource) {
        if (Get-Command git -ErrorAction SilentlyContinue) {
            $CloneDir = Join-Path $StageRoot "clone"
            & git clone --depth 1 $RigLockRepo $CloneDir
            if ($LASTEXITCODE -eq 0 -and (Test-RigLockPayload -Dir $CloneDir)) {
                $StagedSource = $CloneDir
            }
        }
    }

    if (-not $StagedSource) {
        throw "Could not download RigLock release archive or clone repository."
    }

    Install-StagedRigLock -SourceRoot $StagedSource -Destination $InstallDir -StageRoot $StageRoot
    $InstalledOk = $true
} finally {
    Remove-Item -Path $StageRoot -Recurse -Force -ErrorAction SilentlyContinue
}

if ($InstalledOk) {
    Invoke-RigLockInit -AppDir $InstallDir -ExtraArgs $args
}
