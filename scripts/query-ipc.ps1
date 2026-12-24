<#
.SYNOPSIS
    Client IPC rapide pour interroger le daemon LucidWall en direct.
.EXAMPLE
    .\scripts\query-ipc.ps1 -Command status
    .\scripts\query-ipc.ps1 -Command flows -Limit 20
    .\scripts\query-ipc.ps1 -Command rules
#>
param(
    [ValidateSet("status", "flows", "rules")]
    [string]$Command = "status",

    [int]$Limit = 20,

    [string]$PipeName = "lucidwall-ipc"
)

$ErrorActionPreference = "Stop"

$PayloadObj = switch ($Command) {
    "status" { @{ type = "get_status" } }
    "rules"  { @{ type = "list_rules" } }
    "flows"  { @{ type = "list_flows"; limit = $Limit } }
}
$Payload = $PayloadObj | ConvertTo-Json -Compress
$Utf8NoBom = New-Object System.Text.UTF8Encoding($false)

$Pipe = New-Object System.IO.Pipes.NamedPipeClientStream(".", $PipeName, [System.IO.Pipes.PipeDirection]::InOut)
try {
    $Pipe.Connect(2000)
    $Writer = New-Object System.IO.StreamWriter($Pipe, $Utf8NoBom, 1024, $true)
    $Writer.AutoFlush = $true
    $Reader = New-Object System.IO.StreamReader($Pipe, $Utf8NoBom, $false, 4096, $true)

    $Writer.WriteLine($Payload)
    $Line = $Reader.ReadLine()
    if ($Line) {
        $Line | ConvertFrom-Json | ConvertTo-Json -Depth 6
    } else {
        Write-Warning "Aucune réponse reçue du daemon."
    }
}
finally {
    if ($Writer) { $Writer.Dispose() }
    if ($Reader) { $Reader.Dispose() }
    $Pipe.Dispose()
}
