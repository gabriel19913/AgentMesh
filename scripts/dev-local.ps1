# One-command local launcher for AgentMesh (Blind Relay + Local Daemon) on Windows
param(
    [string]$DataDir = ".agentmesh-local",
    [string]$NodeName = "LocalNode",
    [string]$RelayBind = "127.0.0.1:8443",
    [string]$DaemonBind = "127.0.0.1:7420"
)

$ErrorActionPreference = "Stop"

# Ensure GNU Rust toolchain + WinLibs MinGW linker are on PATH if installed
$gnuBin = Join-Path $env:USERPROFILE ".rustup\toolchains\stable-x86_64-pc-windows-gnu\bin"
$mingw = (Get-ChildItem "$env:LOCALAPPDATA\Microsoft\WinGet\Packages\BrechtSanders.WinLibs*" -Recurse -Filter "dlltool.exe" -ErrorAction SilentlyContinue | Select-Object -First 1).DirectoryName
if (Test-Path $gnuBin) { $env:PATH = "$gnuBin;$env:PATH" }
if ($mingw) { $env:PATH = "$mingw;$env:PATH" }

$relayExe = "target\release\agentmesh-relay.exe"
$daemonExe = "target\release\agentmesh.exe"

if (-not (Test-Path $relayExe) -or -not (Test-Path $daemonExe)) {
    Write-Host "[AgentMesh] Building release binaries (first run)..." -ForegroundColor Cyan
    cargo build --release --bin agentmesh --bin agentmesh-relay
}

if (-not (Test-Path $DataDir)) {
    New-Item -ItemType Directory -Path $DataDir | Out-Null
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
    Write-Host "[AgentMesh] Starting Daemon on http://$DaemonBind (Press Ctrl+C to stop both)..." -ForegroundColor Green
    & $daemonExe --headless --data-dir $DataDir --passphrase-file $passFile daemon --bind $DaemonBind
}
finally {
    if ($relayProc -and -not $relayProc.HasExited) {
        Write-Host "`n[AgentMesh] Stopping Blind Relay..." -ForegroundColor Yellow
        Stop-Process -Id $relayProc.Id -Force -ErrorAction SilentlyContinue
    }
}
