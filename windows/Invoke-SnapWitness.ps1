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
    # One entry per line, so the log stays easy to parse with grep or
    # Select-String. Some Windows error messages contain line breaks.
    $singleLine = $Message -replace '\s*[\r\n]+\s*', ' '
    $line = '{0} [{1}] {2}' -f (Get-UtcTimestamp), $Level, $singleLine
    # Add-Content defaults to the ANSI code page on Windows PowerShell 5.1:
    # force UTF-8 so non-ASCII paths and user names are kept intact.
    Add-Content -LiteralPath $script:LogFile -Value $line -Encoding UTF8
    Write-Verbose $line
}

function Write-Utf8File {
    param(
        [Parameter(Mandatory)][string]$Path,
        [Parameter(Mandatory)][AllowEmptyString()][string]$Content
    )
    # Out-File and Set-Content on Windows PowerShell 5.1 write UTF-16 or ANSI
    # depending on the cmdlet. Write UTF-8 without BOM explicitly so that the
    # output reads the same on any tool and any platform.
    $utf8NoBom = New-Object System.Text.UTF8Encoding($false)
    [System.IO.File]::WriteAllText($Path, $Content, $utf8NoBom)
}

function Get-Sha256 {
    param([Parameter(Mandatory)][string]$Path)
    # The schema expects lowercase hex, like sha256sum on Linux.
    return (Get-FileHash -LiteralPath $Path -Algorithm SHA256).Hash.ToLowerInvariant()
}

function Save-Artifact {
    <#
        Runs one collection step and records it in the manifest, whatever
        happens. A failed step is logged with its error and the collection
        moves on: 90% of the evidence is better than none.
    #>
    param(
        [Parameter(Mandatory)][string]$Id,
        [Parameter(Mandatory)]
        [ValidateSet('context', 'volatile', 'persistence', 'accounts', 'history', 'logs', 'files')]
        [string]$Category,
        # Human-readable description of what runs, stored in the manifest so
        # that the collection can be reproduced and challenged.
        [Parameter(Mandatory)][string]$Command,
        [Parameter(Mandatory)][scriptblock]$Collect
    )

    $entry = [ordered]@{
        id           = $Id
        category     = $Category
        command      = $Command
        output_path  = $null
        sha256       = $null
        size_bytes   = $null
        started_utc  = Get-UtcTimestamp
        finished_utc = $null
        status       = $null
        exit_code    = $null
        error        = $null
    }

    try {
        # Turn non-terminating errors (e.g. "access denied" on one item)
        # into exceptions, so they are caught and reported below.
        $ErrorActionPreference = 'Stop'

        $records = & $Collect

        # Every JSON artifact is an array of records, even with zero or one
        # record, so that an analyst can always parse it the same way.
        $json = ConvertTo-Json -InputObject @($records) -Depth 4

        $relativePath = '{0}/{1}.json' -f $Category, $Id
        $fullPath = Join-Path -Path $script:CollectionRoot -ChildPath $relativePath
        $folder = Split-Path -Path $fullPath -Parent
        if (-not (Test-Path -LiteralPath $folder)) {
            New-Item -ItemType Directory -Path $folder | Out-Null
        }
        Write-Utf8File -Path $fullPath -Content $json

        $entry.output_path = $relativePath
        $entry.sha256 = Get-Sha256 -Path $fullPath
        $entry.size_bytes = (Get-Item -LiteralPath $fullPath).Length
        $entry.status = 'ok'
        Write-CollectionLog "Collected $Id"
    }
    catch {
        $entry.status = 'error'
        $entry.error = $_.Exception.Message
        Write-CollectionLog "Failed to collect ${Id}: $($_.Exception.Message)" -Level ERROR
    }

    $entry.finished_utc = Get-UtcTimestamp
    $script:Artifacts.Add([pscustomobject]$entry)
}

function Get-HostInfo {
    $info = [ordered]@{
        hostname      = $env:COMPUTERNAME
        os_family     = 'windows'
        # Fallback if CIM is unavailable; replaced below when it works.
        os_version    = [Environment]::OSVersion.VersionString
        timezone      = [TimeZoneInfo]::Local.Id
        boot_time_utc = $null
    }
    try {
        $os = Get-CimInstance -ClassName Win32_OperatingSystem -ErrorAction Stop
        $info.os_version = '{0} {1}' -f $os.Caption, $os.Version
        $info.boot_time_utc = $os.LastBootUpTime.ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ssZ')
    }
    catch {
        Write-CollectionLog "Could not query Win32_OperatingSystem: $($_.Exception.Message)" -Level WARN
    }
    # The schema allows boot_time_utc to be missing, not to be null.
    if ($null -eq $info.boot_time_utc) { $info.Remove('boot_time_utc') }
    return $info
}

function Write-Manifest {
    param([Parameter(Mandatory)][string]$FinishedUtc)

    $manifest = [ordered]@{
        schema_version = '1.0'
        tool           = [ordered]@{ name = 'snapwitness'; version = $ToolVersion; platform = 'windows' }
        collection     = [ordered]@{
            id           = [guid]::NewGuid().ToString()
            started_utc  = $startedUtc
            finished_utc = $FinishedUtc
            operator     = "$env:USERDOMAIN\$env:USERNAME"
            privileged   = $isAdmin
            mode         = $mode
        }
        host           = Get-HostInfo
        artifacts      = $script:Artifacts.ToArray()
    }

    $manifestPath = Join-Path -Path $script:CollectionRoot -ChildPath 'manifest.json'
    Write-Utf8File -Path $manifestPath -Content (ConvertTo-Json -InputObject $manifest -Depth 6)

    # A file cannot contain its own hash, so the manifest hash goes into a
    # separate file, in the format of sha256sum so that `sha256sum -c`
    # can check it on Linux.
    $hashLine = '{0}  manifest.json' -f (Get-Sha256 -Path $manifestPath)
    Write-Utf8File -Path (Join-Path -Path $script:CollectionRoot -ChildPath 'manifest.sha256') -Content "$hashLine`n"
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

$script:CollectionRoot = $CollectionRoot
$script:LogFile = Join-Path -Path $CollectionRoot -ChildPath 'collection.log'
$script:Artifacts = New-Object System.Collections.Generic.List[object]

Write-CollectionLog "snapwitness $ToolVersion started on $env:COMPUTERNAME"
Write-CollectionLog "Operator: $env:USERDOMAIN\$env:USERNAME, mode: $mode"
if (-not $isAdmin) {
    Write-CollectionLog 'Not running as Administrator: some artifacts will be missing.' -Level WARN
}

#endregion

#region Collection
# Ordered by volatility: what disappears first is collected first.
# See docs/ARTIFACTS.md for the reason behind each artifact.

Save-Artifact -Id 'system_time' -Category 'context' -Command 'Get-Date; [TimeZoneInfo]::Local' -Collect {
    # Lets the analyst check the host clock against a reference clock and
    # convert local timestamps found in other artifacts to UTC.
    $now = Get-Date
    $timeZone = [TimeZoneInfo]::Local
    # Dates are formatted as strings here: ConvertTo-Json on Windows
    # PowerShell 5.1 would turn a DateTime into "\/Date(...)\/".
    [pscustomobject][ordered]@{
        local_time       = $now.ToString('yyyy-MM-ddTHH:mm:ss.fffzzz')
        utc_time         = $now.ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ss.fffZ')
        timezone_id      = $timeZone.Id
        utc_offset       = $timeZone.GetUtcOffset($now).ToString()
        daylight_saving  = $timeZone.IsDaylightSavingTime($now)
    }
}

#endregion

Write-CollectionLog 'Collection finished'
Write-Manifest -FinishedUtc (Get-UtcTimestamp)
Write-Output $CollectionRoot
