<#
.SYNOPSIS
    Construit la release complète LucidWall (core-daemon + app Tauri + installeur NSIS).
#>
$ErrorActionPreference = "Stop"

$Root = Split-Path -Parent (Split-Path -Parent $MyInvocation.MyCommand.Path)
$Cargo = if (Get-Command cargo -ErrorAction SilentlyContinue) {
    "cargo"
} else {
    Join-Path $env:USERPROFILE ".cargo\bin\cargo.exe"
}

Write-Host "[1/3] Compilation de core-daemon (release)..." -ForegroundColor Cyan
& $Cargo build --release -p core-daemon

$BinDir = Join-Path $Root "ui-tauri\src-tauri\binaries"
New-Item -ItemType Directory -Force -Path $BinDir | Out-Null
Copy-Item `
    (Join-Path $Root "target\release\core-daemon.exe") `
    (Join-Path $BinDir "core-daemon-x86_64-pc-windows-msvc.exe") `
    -Force

Write-Host "[2/3] Compilation de l'interface React/Vite + Tauri + Installeur NSIS..." -ForegroundColor Cyan
$env:PATH = "$env:USERPROFILE\.cargo\bin;$env:PATH"
Push-Location (Join-Path $Root "ui-tauri")
try {
    npm run tauri build
}
finally {
    Pop-Location
}

Write-Host "[3/3] Terminé ! Installeur disponible dans :" -ForegroundColor Green
Write-Host "  ui-tauri\src-tauri\target\release\bundle\nsis\" -ForegroundColor Yellow
