<#
.SYNOPSIS
    Kill-Switch d'urgence pour LucidWall.
.DESCRIPTION
    Envoie une commande de bascule immédiate (audit, interactive, bypass) au daemon
    via le Named Pipe sécurisé \\.\pipe\lucidwall-ipc, avec fallback sur un fichier
    de signal d'urgence local si le pipe ne répond pas.
#>
param(
    [Parameter(Mandatory = $true)]
    [ValidateSet("audit", "interactive", "bypass")]
    [string]$Mode,

    [string]$PipeName = "lucidwall-ipc"
)

$ErrorActionPreference = "Stop"
$Payload = (@{
    type = "set_mode"
    mode = $Mode
    reason = "emergency_cli_kill_switch"
    timestamp = (Get-Date).ToUniversalTime().ToString("o")
} | ConvertTo-Json -Compress)

try {
    $Pipe = New-Object System.IO.Pipes.NamedPipeClientStream(".", $PipeName, [System.IO.Pipes.PipeDirection]::Out)
    $Pipe.Connect(1500)
    $Writer = New-Object System.IO.StreamWriter($Pipe)
    $Writer.AutoFlush = $true
    $Writer.WriteLine($Payload)
    $Writer.Dispose()
    $Pipe.Dispose()
    Write-Host "[LucidWall] Kill-Switch envoyé via pipe: mode=$Mode" -ForegroundColor Green
}
catch {
    Write-Warning "[LucidWall] Pipe indisponible ($($_.Exception.Message)). Écriture du signal fallback..."
    $StateDir = Join-Path $env:ProgramData "LucidWall"
    if (-not (Test-Path $StateDir)) {
        New-Item -ItemType Directory -Path $StateDir -Force | Out-Null
    }
    $FlagFile = Join-Path $StateDir "kill-switch.mode"
    Set-Content -Path $FlagFile -Value $Mode -Encoding UTF8
    Write-Host "[LucidWall] Signal fallback écrit dans $FlagFile (mode=$Mode)" -ForegroundColor Yellow
}
