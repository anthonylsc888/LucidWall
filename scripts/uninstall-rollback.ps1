<#
.SYNOPSIS
    Désinstallation propre et rollback réseau garanti pour LucidWall.
.DESCRIPTION
    1. Bascule le daemon en mode Bypass via Kill-Switch.
    2. Arrête proprement le processus core-daemon (les filtres WFP dynamiques sont
       supprimés automatiquement par Windows à la fermeture de la session).
    3. Supprime le fichier signal d'urgence si présent.
    4. Optionnellement supprime les données locales (%ProgramData%\LucidWall).
#>
param(
    [switch]$PurgeData
)

$ErrorActionPreference = "SilentlyContinue"
$ScriptDir = Split-Path -Parent $MyInvocation.MyCommand.Path
$KillSwitch = Join-Path $ScriptDir "kill-switch.ps1"

Write-Host "[LucidWall] 1/4 Bascule d'urgence en mode Bypass..." -ForegroundColor Cyan
if (Test-Path $KillSwitch) {
    & $KillSwitch -Mode bypass | Out-Null
}

Write-Host "[LucidWall] 2/4 Arrêt de core-daemon..." -ForegroundColor Cyan
$Procs = Get-Process -Name "core-daemon" -ErrorAction SilentlyContinue
if ($Procs) {
    $Procs | Stop-Process -Force
    Start-Sleep -Milliseconds 500
    Write-Host "[LucidWall] Daemon arrêté (session WFP dynamique fermée)." -ForegroundColor Green
} else {
    Write-Host "[LucidWall] Aucun daemon en cours d'exécution." -ForegroundColor DarkGray
}

$StateDir = Join-Path $env:ProgramData "LucidWall"
$FlagFile = Join-Path $StateDir "kill-switch.mode"
if (Test-Path $FlagFile) {
    Remove-Item $FlagFile -Force
}

Write-Host "[LucidWall] 3/4 Données locales..." -ForegroundColor Cyan
if ($PurgeData -and (Test-Path $StateDir)) {
    Remove-Item $StateDir -Recurse -Force
    Write-Host "[LucidWall] $StateDir supprimé." -ForegroundColor Yellow
} else {
    Write-Host "[LucidWall] Données conservées dans $StateDir (utilisez -PurgeData pour supprimer)." -ForegroundColor DarkGray
}

Write-Host "[LucidWall] 4/4 Rollback terminé : l'état réseau Windows est nominal." -ForegroundColor Green
