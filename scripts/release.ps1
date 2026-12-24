<#
.SYNOPSIS
    Publie une nouvelle mise à jour LucidWall (bump version + commit + tag + push GitHub Actions).
#>
$ErrorActionPreference = "Stop"
$Root = Split-Path -Parent (Split-Path -Parent $MyInvocation.MyCommand.Path)
Set-Location $Root

$TauriConf = Join-Path $Root "ui-tauri\src-tauri\tauri.conf.json"
$PkgJson   = Join-Path $Root "ui-tauri\package.json"
$CargoToml = Join-Path $Root "ui-tauri\src-tauri\Cargo.toml"

$CurrentVersion = (Get-Content $TauriConf -Raw | ConvertFrom-Json).version
Write-Host ""
Write-Host "=== LucidWall — Publication d'une mise a jour ===" -ForegroundColor Cyan
Write-Host "Version actuelle : $CurrentVersion" -ForegroundColor DarkGray
Write-Host ""

$NewVersion = Read-Host "Nouvelle version (ex: 0.2.0)"
if ($NewVersion -notmatch '^\d+\.\d+\.\d+$') {
    Write-Host "Erreur : format de version invalide (attendu : X.Y.Z, ex: 0.2.0)." -ForegroundColor Red
    exit 1
}

$Message = Read-Host "Nom / message de la release (Entree = Release v$NewVersion)"
if ([string]::IsNullOrWhiteSpace($Message)) {
    $Message = "Release v$NewVersion"
}

Write-Host ""
Write-Host "Recapitulatif :" -ForegroundColor Yellow
Write-Host "  Version : $CurrentVersion -> $NewVersion"
Write-Host "  Tag     : v$NewVersion"
Write-Host "  Message : $Message"
Write-Host ""
$Confirm = Read-Host "Lancer la publication sur GitHub ? (o/N)"
if ($Confirm -notin @("o", "O", "y", "Y", "oui", "OUI")) {
    Write-Host "Annule." -ForegroundColor DarkGray
    exit 0
}

Write-Host "[1/3] Mise a jour des numeros de version..." -ForegroundColor Cyan
$Utf8NoBom = New-Object System.Text.UTF8Encoding($false)

# 1. tauri.conf.json
$tcText = [System.IO.File]::ReadAllText($TauriConf)
$tcText = [regex]::Replace($tcText, '"version"\s*:\s*"[^"]+"', "`"version`": `"$NewVersion`"", 1)
[System.IO.File]::WriteAllText($TauriConf, $tcText, $Utf8NoBom)

# 2. package.json
$pkText = [System.IO.File]::ReadAllText($PkgJson)
$pkText = [regex]::Replace($pkText, '"version"\s*:\s*"[^"]+"', "`"version`": `"$NewVersion`"", 1)
[System.IO.File]::WriteAllText($PkgJson, $pkText, $Utf8NoBom)

# 3. src-tauri/Cargo.toml
$cgText = [System.IO.File]::ReadAllText($CargoToml)
$cgText = [regex]::Replace($cgText, '(?m)^version\s*=\s*"[^"]+"', "version = `"$NewVersion`"", 1)
[System.IO.File]::WriteAllText($CargoToml, $cgText, $Utf8NoBom)

Write-Host "[2/3] Commit et creation du tag v$NewVersion..." -ForegroundColor Cyan
git add .
git commit -m $Message
git tag "v$NewVersion"

Write-Host "[3/3] Push vers GitHub..." -ForegroundColor Cyan
git push origin main --tags

Write-Host ""
Write-Host "Termine ! GitHub Actions compile et publie la v$NewVersion :" -ForegroundColor Green
Write-Host "  Actions  : https://github.com/anthonylsc888/LucidWall/actions" -ForegroundColor Yellow
Write-Host "  Releases : https://github.com/anthonylsc888/LucidWall/releases" -ForegroundColor Yellow
