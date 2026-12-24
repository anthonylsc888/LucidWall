@echo off
title LucidWall Dev Launcher
cd /d "%~dp0.."

echo [LucidWall] Lancement du daemon en mode AUDIT (sans filtre WFP actif)...
start "LucidWall Daemon (AUDIT)" cmd /k "if exist ""%USERPROFILE%\.cargo\bin\cargo.exe"" (""%USERPROFILE%\.cargo\bin\cargo.exe"" run -p core-daemon -- --mode audit) else (cargo run -p core-daemon -- --mode audit)"

timeout /t 3 /nobreak >nul

echo [LucidWall] Ouverture du terminal de requetes IPC...
start "LucidWall IPC Monitor" powershell -NoExit -ExecutionPolicy Bypass -Command "while ($true) { Clear-Host; Write-Host '=== LucidWall STATUS ===' -ForegroundColor Cyan; .\scripts\query-ipc.ps1 -Command status; Write-Host '`n=== FLUX RECENTS ===' -ForegroundColor Cyan; .\scripts\query-ipc.ps1 -Command flows -Limit 8; Start-Sleep -Seconds 3 }"
