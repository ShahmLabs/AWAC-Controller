# Assemble the flat runtime expected by the installed scripts.
[CmdletBinding()]
param([string]$Destination = (Join-Path ([IO.Path]::GetTempPath()) ('AWAC-Controller-' + [guid]::NewGuid())))
$ErrorActionPreference = 'Stop'
$target = New-Item -ItemType Directory -Path $Destination
$folders = @(
    'wud'
    'workers'
    'transport'
    'runtime'
    'scheduling'
    'startup'
    'control'
)
foreach ($folder in $folders) {
    $source = Join-Path $PSScriptRoot $folder
    foreach ($file in Get-ChildItem -LiteralPath $source -File -Force) {
        if ($file.Attributes -band [IO.FileAttributes]::ReparsePoint) { throw "Linked input $file" }
        [IO.File]::Copy($file.FullName, (Join-Path $target.FullName $file.Name))
    }
}

$state = New-Item -ItemType Directory -Path (Join-Path $target.FullName 'state')
Copy-Item -LiteralPath (Join-Path $PSScriptRoot 'state/boot_gate_resilient.py') -Destination (Join-Path $state.FullName 'boot_gate_shared_collector.py')
Copy-Item -LiteralPath (Join-Path $PSScriptRoot '../../../controller/host/workload_production_hlv.py') -Destination $state.FullName
$target.FullName
