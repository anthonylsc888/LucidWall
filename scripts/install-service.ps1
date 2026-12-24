<#
.SYNOPSIS
    Installe ou désinstalle core-daemon en Service Windows (LocalSystem) avec récupération auto.
.DESCRIPTION
    À exécuter en tant qu'Administrateur.
    - Installation : sc.exe create LucidWallDaemon (auto-start + redémarrage auto si crash)
    - Désinstallation : .\scripts\install-service.ps1 -Uninstall
#>
param(
    [switch]$Uninstall,
    [string]$BinaryPath = ""
)

$ErrorActionPreference = "Stop"
$ServiceName = "LucidWallDaemon"

if ($Uninstall) {
    Write-Host "[LucidWall] Arrêt et suppression du service $ServiceName..." -ForegroundColor Cyan
    sc.exe stop $ServiceName | Out-Null
    Start-Sleep -Milliseconds 500
    sc.exe delete $ServiceName | Out-Null
    Write-Host "[LucidWall] Service supprimé." -ForegroundColor Green
    exit 0
}

if (-not $BinaryPath) {
    $Root = Split-Path -Parent (Split-Path -Parent $MyInvocation.MyCommand.Path)
    $ReleaseBin = Join-Path $Root "target\release\core-daemon.exe"
    $DebugBin = Join-Path $Root "target\debug\core-daemon.exe"
    if (Test-Path $ReleaseBin) {
        $BinaryPath = $ReleaseBin
    } elseif (Test-Path $DebugBin) {
        $BinaryPath = $DebugBin
    } else {
        throw "core-daemon.exe introuvable. Compilez d'abord avec: cargo build --release -p core-daemon"
    }
}

Write-Host "[LucidWall] Installation de $ServiceName -> $BinaryPath (--wfp)" -ForegroundColor Cyan
sc.exe create $ServiceName binPath= "`"$BinaryPath`" --wfp" start= auto DisplayName= "LucidWall Firewall Daemon" | Out-Null
sc.exe description $ServiceName "Moteur de pare-feu applicatif interactif LucidWall (WFP dynamique)." | Out-Null
sc.exe failure $ServiceName reset= 60 actions= restart/3000/restart/5000/"" | Out-Null
sc.exe start $ServiceName | Out-Null
Write-Host "[LucidWall] Service installé et démarré (LocalSystem + WFP dynamique, récupération auto active)." -ForegroundColor Green
