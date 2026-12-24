@echo off
title LucidWall Desktop Launcher
cd /d "%~dp0.."

echo [LucidWall] Lancement du daemon en mode AUDIT (sans filtre WFP actif)...
start "LucidWall Daemon (AUDIT)" cmd /k "if exist ""%USERPROFILE%\.cargo\bin\cargo.exe"" (""%USERPROFILE%\.cargo\bin\cargo.exe"" run -p core-daemon -- --mode audit) else (cargo run -p core-daemon -- --mode audit)"

timeout /t 2 /nobreak >nul

echo [LucidWall] Lancement de l'interface desktop Tauri...
cd /d "%~dp0..\ui-tauri"
if exist "src-tauri\target\release\lucidwall-tauri.exe" (
    start "" "src-tauri\target\release\lucidwall-tauri.exe"
) else (
    if not exist "%USERPROFILE%\.cargo\bin\cargo.exe" (
        npm run tauri dev
    ) else (
        set "PATH=%USERPROFILE%\.cargo\bin;%PATH%"
        npm run tauri dev
    )
)
