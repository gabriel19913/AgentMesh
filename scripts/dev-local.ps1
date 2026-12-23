# One-command local launcher for AgentMesh (Blind Relay + Local Daemon) on Windows
param(
    [string]$DataDir = ".agentmesh-local",
    [string]$NodeName = "LocalNode",
    [string]$RelayBind = "127.0.0.1:8443",
    [string]$DaemonBind = "127.0.0.1:7420",
    [switch]$NoPull
)

$ErrorActionPreference = "Stop"

# Auto-sync main branch when working tree is clean (skip with -NoPull)
if (-not $NoPull -and (Get-Command git -ErrorAction SilentlyContinue)) {
    $branch = (git rev-parse --abbrev-ref HEAD 2>$null)
    $dirty = (git status --porcelain 2>$null)
    if ($branch -eq "main" -and -not $dirty) {
        Write-Host "[AgentMesh] Syncing latest main from origin..." -ForegroundColor DarkCyan
        git pull --ff-only origin main
    }
}

# Ensure GNU Rust toolchain + WinLibs MinGW linker are on PATH if installed
$gnuBin = Join-Path $env:USERPROFILE ".rustup\toolchains\stable-x86_64-pc-windows-gnu\bin"
$mingw = (Get-ChildItem "$env:LOCALAPPDATA\Microsoft\WinGet\Packages\BrechtSanders.WinLibs*" -Recurse -Filter "dlltool.exe" -ErrorAction SilentlyContinue | Select-Object -First 1).DirectoryName
if (Test-Path $gnuBin) { $env:PATH = "$gnuBin;$env:PATH" }
if ($mingw) { $env:PATH = "$mingw;$env:PATH" }

if (-not (Test-Path $DataDir)) {
    New-Item -ItemType Directory -Path $DataDir | Out-Null
}

$relayExe = "target\release\agentmesh-relay.exe"
$daemonExe = "target\release\agentmesh.exe"
$shaFile = Join-Path $DataDir ".last-build-sha"
$headSha = if (Get-Command git -ErrorAction SilentlyContinue) { (git rev-parse HEAD 2>$null) } else { "" }
$lastSha = if (Test-Path $shaFile) { (Get-Content $shaFile -Raw).Trim() } else { "" }

if (-not (Test-Path $relayExe) -or -not (Test-Path $daemonExe) -or ($headSha -and $headSha -ne $lastSha)) {
    Write-Host "[AgentMesh] Building release binaries for commit $($headSha.Substring(0, [Math]::Min(7, $headSha.Length)))..." -ForegroundColor Cyan
    cargo build --release --bin agentmesh --bin agentmesh-relay
    if ($headSha) { $headSha | Out-File -Encoding ascii -NoNewline $shaFile }
}

$passFile = Join-Path $DataDir "local.pass"
if (-not (Test-Path $passFile)) {
    "local-dev-passphrase" | Out-File -Encoding ascii -NoNewline $passFile
}

$dbFile = Join-Path $DataDir "agentmesh.db"
if (-not (Test-Path $dbFile)) {
    Write-Host "[AgentMesh] Initializing local hybrid PQ identity in $DataDir..." -ForegroundColor Cyan
    & $daemonExe --headless --data-dir $DataDir --passphrase-file $passFile init --name $NodeName --relay "ws://$RelayBind/ws"
}

Write-Host "[AgentMesh] Starting Blind Relay on http://$RelayBind (healthz: http://$RelayBind/healthz)..." -ForegroundColor Green
$relayProc = Start-Process -FilePath $relayExe -ArgumentList "--bind", $RelayBind -PassThru -NoNewWindow

try {
    Start-Sleep -Seconds 1
    Write-Host "[AgentMesh] Starting Daemon & Dashboard on http://$DaemonBind (Press Ctrl+C to stop both)..." -ForegroundColor Green
    & $daemonExe --headless --data-dir $DataDir --passphrase-file $passFile daemon --bind $DaemonBind
}
finally {
    if ($relayProc -and -not $relayProc.HasExited) {
        Write-Host "`n[AgentMesh] Stopping Blind Relay..." -ForegroundColor Yellow
        Stop-Process -Id $relayProc.Id -Force -ErrorAction SilentlyContinue
    }
}
