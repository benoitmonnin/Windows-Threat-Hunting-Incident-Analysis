param([Parameter(Mandatory=$true)][string]$Path)
$ErrorActionPreference = 'Stop'
Get-FileHash -LiteralPath $Path -Algorithm SHA256
$events = @(Get-WinEvent -Path $Path)
"Total events: $($events.Count)"
$events | Group-Object Id | Sort-Object Count -Descending | Select-Object Count,Name
"Critical or Warning: $(@($events | Where-Object Level -in 1,3).Count)"
$events | Where-Object Id -in 4624,4688,1102 | Sort-Object TimeCreated | Select-Object TimeCreated,Id,RecordId
Get-FileHash -LiteralPath $Path -Algorithm SHA256
