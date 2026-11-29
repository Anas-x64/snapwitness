<#
.SYNOPSIS
    Collects live-response evidence from a Windows host.

.DESCRIPTION
    snapwitness collects the volatile state of the host first (processes,
    network, sessions), then persistence, accounts and logs. It never
    modifies the host outside of its own output folder.

    Every output file is hashed with SHA-256 and listed in manifest.json,
    together with the exact command that produced it. The manifest format is
    defined in schema/manifest.schema.json and is shared with the Linux
    collector.

.PARAMETER OutputPath
    Folder in which the collection folder is created. Defaults to the
    current directory. Ideally an external drive, so that the collection
    writes as little as possible to the disk under investigation.

.EXAMPLE
    powershell.exe -ExecutionPolicy Bypass -File .\Invoke-SnapWitness.ps1 -OutputPath E:\cases
#>
[CmdletBinding()]
param(
    [string]$OutputPath = (Get-Location).Path
)

# Catch typos and uninitialised variables early: a silent bug in an
# evidence collector means silently missing evidence.
Set-StrictMode -Version Latest

$ToolVersion = '0.1.0'

#region Helpers

function Get-UtcTimestamp {
    # ISO 8601 in UTC with the 'Z' suffix, as required by the manifest schema.
    # 'o' would give 7 fractional digits; seconds are enough for a timeline.
    return [DateTime]::UtcNow.ToString('yyyy-MM-ddTHH:mm:ssZ')
}

function Test-IsAdministrator {
    $identity = [Security.Principal.WindowsIdentity]::GetCurrent()
    $principal = New-Object Security.Principal.WindowsPrincipal($identity)
    return $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
}

function Write-CollectionLog {
    param(
        [Parameter(Mandatory)][string]$Message,
        [ValidateSet('INFO', 'WARN', 'ERROR')][string]$Level = 'INFO'
    )
    $line = '{0} [{1}] {2}' -f (Get-UtcTimestamp), $Level, $Message
    # Add-Content defaults to the ANSI code page on Windows PowerShell 5.1:
    # force UTF-8 so non-ASCII paths and user names are kept intact.
    Add-Content -LiteralPath $script:LogFile -Value $line -Encoding UTF8
    Write-Verbose $line
}

#endregion

#region Setup

$isAdmin = Test-IsAdministrator
$mode = if ($isAdmin) { 'full' } else { 'degraded' }

# One folder per run, named after the host and the UTC start time, so that
# several collections never overwrite each other.
# Read the clock once so the folder name and the manifest agree.
$startTime = [DateTime]::UtcNow
$startedUtc = $startTime.ToString('yyyy-MM-ddTHH:mm:ssZ')
$folderName = '{0}_{1}' -f $env:COMPUTERNAME, $startTime.ToString('yyyyMMddTHHmmssZ')
$CollectionRoot = Join-Path -Path $OutputPath -ChildPath $folderName

if (Test-Path -LiteralPath $CollectionRoot) {
    throw "Output folder already exists: $CollectionRoot"
}
New-Item -ItemType Directory -Path $CollectionRoot | Out-Null

$script:LogFile = Join-Path -Path $CollectionRoot -ChildPath 'collection.log'

Write-CollectionLog "snapwitness $ToolVersion started on $env:COMPUTERNAME"
Write-CollectionLog "Operator: $env:USERDOMAIN\$env:USERNAME, mode: $mode"
if (-not $isAdmin) {
    Write-CollectionLog 'Not running as Administrator: some artifacts will be missing.' -Level WARN
}

#endregion

Write-CollectionLog 'Collection finished'
Write-Output $CollectionRoot
