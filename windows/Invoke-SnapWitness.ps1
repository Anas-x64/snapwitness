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

Set-StrictMode -Version Latest

$script:ToolVersion = '0.1.0'

#region Helpers

function Get-UtcTimestamp {
    param([Nullable[DateTime]]$Date = [DateTime]::UtcNow)
    # ISO 8601 in UTC, as required by the manifest schema. Many sources have
    # no date for some items (e.g. the System process): keep those null.
    if ($null -eq $Date) { return $null }
    return $Date.ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ssZ')
}

function ConvertTo-Text {
    param($Value)
    # Enums would otherwise be written to JSON as numbers.
    if ($null -eq $Value) { return $null }
    return $Value.ToString()
}

function Get-PropertyValue {
    param($InputObject, [Parameter(Mandatory)][string]$Name)
    # StrictMode turns a missing property into an error, and some objects
    # only have some properties (e.g. scheduled task actions).
    if ($null -eq $InputObject) { return $null }
    $property = $InputObject.PSObject.Properties[$Name]
    if ($property) { return $property.Value }
    return $null
}

function Add-ArtifactWarning {
    param([Parameter(Mandatory)][string]$Message)
    # For items that cannot be read inside an artifact that otherwise works,
    # e.g. another user's file without admin rights.
    $script:ArtifactWarnings.Add($Message)
    Write-CollectionLog $Message -Level WARN
}

function Test-ReadablePath {
    param([Parameter(Mandatory)][string]$Path)
    # With $ErrorActionPreference set to Stop, Test-Path throws on "access
    # denied" instead of returning $false. Report it: a folder we cannot
    # open is not the same as a folder that does not exist.
    try {
        # Assign before returning: Test-Path may output a value and then
        # throw, and that value would otherwise leak into the result.
        $exists = Test-Path -LiteralPath $Path
        return $exists
    }
    catch {
        Add-ArtifactWarning "Could not access ${Path}: $($_.Exception.Message)"
        return $false
    }
}

function Get-RegistryValueList {
    param([Parameter(Mandatory)][string]$Path)
    if (-not (Test-Path -LiteralPath $Path)) { return }
    $key = Get-Item -LiteralPath $Path
    foreach ($name in $key.GetValueNames()) {
        # Keep %VARIABLES% as stored: expanding them would show the
        # collector's environment, not what the system will run.
        $value = $key.GetValue($name, $null, 'DoNotExpandEnvironmentNames')
        [pscustomobject][ordered]@{
            location = $Path
            name     = if ($name) { $name } else { '(default)' }
            value    = ($value -join ' ')
        }
    }
}

function Get-UserProfilePath {
    # All local profiles, not only C:\Users\*: profiles can live elsewhere.
    Get-CimInstance -ClassName Win32_UserProfile -Filter 'Special = False' |
        ForEach-Object { $_.LocalPath }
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
    # Some Windows error messages contain line breaks: keep one entry per line.
    $singleLine = $Message -replace '\s*[\r\n]+\s*', ' '
    $line = '{0} [{1}] {2}' -f (Get-UtcTimestamp), $Level, $singleLine
    # Add-Content defaults to ANSI on PowerShell 5.1.
    Add-Content -LiteralPath $script:LogFile -Value $line -Encoding UTF8
    Write-Verbose $line
}

function Write-Utf8File {
    param(
        [Parameter(Mandatory)][string]$Path,
        [Parameter(Mandatory)][AllowEmptyString()][string]$Content
    )
    # Out-File writes UTF-16 and Set-Content writes ANSI on PowerShell 5.1,
    # so write UTF-8 without BOM ourselves.
    $utf8NoBom = New-Object System.Text.UTF8Encoding($false)
    [System.IO.File]::WriteAllText($Path, $Content, $utf8NoBom)
}

function Get-Sha256 {
    param([Parameter(Mandatory)][string]$Path)
    # Lowercase hex, like sha256sum on Linux. Get-FileHash comes from a module
    # and ignores the caller's $ErrorActionPreference: without -ErrorAction
    # Stop, an unreadable file prints an error and returns nothing.
    return (Get-FileHash -LiteralPath $Path -Algorithm SHA256 -ErrorAction Stop).Hash.ToLowerInvariant()
}

function Invoke-NativeCommand {
    param(
        [Parameter(Mandatory)][string]$FilePath,
        [string[]]$ArgumentList,
        # Code page the program writes its messages in. Windows tools differ:
        # wevtutil uses the ANSI code page (1252 on French Windows).
        [System.Text.Encoding]$OutputEncoding
    )
    # On PowerShell 5.1, with $ErrorActionPreference set to Stop, the first
    # line a native program writes to stderr aborts the call before its exit
    # code is known. Rely on the exit code instead.
    $ErrorActionPreference = 'Continue'

    $previousEncoding = [Console]::OutputEncoding
    if ($OutputEncoding) {
        try { [Console]::OutputEncoding = $OutputEncoding }
        catch { Write-CollectionLog "Could not set the console encoding: $($_.Exception.Message)" -Level WARN }
    }
    try {
        $output = & $FilePath @ArgumentList 2>&1 | ForEach-Object { "$_" }
    }
    finally {
        [Console]::OutputEncoding = $previousEncoding
    }
    $script:ArtifactExitCode = $LASTEXITCODE
    if ($LASTEXITCODE -ne 0) {
        throw ('{0} exited with code {1}: {2}' -f $FilePath, $LASTEXITCODE, ($output -join ' '))
    }
}

# Runs one collection step and records it in the manifest. A failing step
# is logged and the collection carries on.
#
# By default the Collect block returns records, saved as a JSON array. With
# -Extension, the block receives the output file path and writes the file
# itself (e.g. an exported event log).
function Save-Artifact {
    param(
        [Parameter(Mandatory)][string]$Id,
        [Parameter(Mandatory)]
        [ValidateSet('context', 'volatile', 'persistence', 'accounts', 'history', 'logs', 'files')]
        [string]$Category,
        # What runs, written to the manifest so the collection can be reproduced.
        [Parameter(Mandatory)][string]$Command,
        [Parameter(Mandatory)][scriptblock]$Collect,
        [string]$Extension = 'json'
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
    $script:ArtifactWarnings = New-Object System.Collections.Generic.List[string]
    $script:ArtifactExitCode = $null

    try {
        # Turn non-terminating errors (e.g. "access denied" on one item)
        # into exceptions, so the catch block below reports them.
        $ErrorActionPreference = 'Stop'

        $relativePath = '{0}/{1}.{2}' -f $Category, $Id, $Extension
        $fullPath = Join-Path -Path $script:CollectionRoot -ChildPath $relativePath
        $folder = Split-Path -Path $fullPath -Parent
        if (-not (Test-Path -LiteralPath $folder)) {
            New-Item -ItemType Directory -Path $folder | Out-Null
        }

        if ($Extension -eq 'json') {
            $records = & $Collect
            # Always an array, even with zero or one record.
            $json = ConvertTo-Json -InputObject @($records) -Depth 4
            Write-Utf8File -Path $fullPath -Content $json
        }
        else {
            & $Collect $fullPath
            if (-not (Test-Path -LiteralPath $fullPath)) {
                throw 'The collection step did not write its output file.'
            }
        }

        $entry.output_path = $relativePath
        $entry.sha256 = Get-Sha256 -Path $fullPath
        $entry.size_bytes = (Get-Item -LiteralPath $fullPath).Length
        $entry.status = 'ok'
        if ($script:ArtifactWarnings.Count -gt 0) {
            $entry.error = 'Partial: {0} item(s) could not be read, see collection.log' -f $script:ArtifactWarnings.Count
        }
        Write-CollectionLog "Collected $Id"
    }
    catch {
        $message = $_.Exception.Message
        $entry.status = 'error'
        $entry.error = $message
        Write-CollectionLog "Failed to collect ${Id}: $message" -Level ERROR
    }

    $entry.exit_code = $script:ArtifactExitCode
    $entry.finished_utc = Get-UtcTimestamp
    $script:Artifacts.Add([pscustomobject]$entry)
}

# Records an artifact that was not attempted, e.g. Sysmon logs on a host
# without Sysmon. Different from an error: nothing failed.
function Add-SkippedArtifact {
    param(
        [Parameter(Mandatory)][string]$Id,
        [Parameter(Mandatory)][string]$Category,
        [Parameter(Mandatory)][string]$Command,
        [Parameter(Mandatory)][string]$Reason
    )
    $now = Get-UtcTimestamp
    $script:Artifacts.Add([pscustomobject][ordered]@{
            id           = $Id
            category     = $Category
            command      = $Command
            output_path  = $null
            sha256       = $null
            size_bytes   = $null
            started_utc  = $now
            finished_utc = $now
            status       = 'skipped'
            exit_code    = $null
            error        = $Reason
        })
    Write-CollectionLog "Skipped ${Id}: $Reason"
}

function Get-HostInfo {
    $info = [ordered]@{
        hostname      = $env:COMPUTERNAME
        os_family     = 'windows'
        os_version    = [Environment]::OSVersion.VersionString
        timezone      = [TimeZoneInfo]::Local.Id
        boot_time_utc = $null
    }
    try {
        $os = Get-CimInstance -ClassName Win32_OperatingSystem -ErrorAction Stop
        $info.os_version = '{0} {1}' -f $os.Caption, $os.Version
        $info.boot_time_utc = Get-UtcTimestamp -Date $os.LastBootUpTime
    }
    catch {
        Write-CollectionLog "Could not query Win32_OperatingSystem: $($_.Exception.Message)" -Level WARN
    }
    # The schema allows boot_time_utc to be missing, not to be null.
    if ($null -eq $info.boot_time_utc) { $info.Remove('boot_time_utc') }
    return $info
}

function Write-Manifest {
    param(
        [Parameter(Mandatory)][string]$StartedUtc,
        [Parameter(Mandatory)][string]$FinishedUtc,
        [Parameter(Mandatory)][bool]$Privileged,
        [Parameter(Mandatory)][string]$Mode
    )

    $manifest = [ordered]@{
        schema_version = '1.0'
        tool           = [ordered]@{ name = 'snapwitness'; version = $script:ToolVersion; platform = 'windows' }
        collection     = [ordered]@{
            id           = [guid]::NewGuid().ToString()
            started_utc  = $StartedUtc
            finished_utc = $FinishedUtc
            operator     = "$env:USERDOMAIN\$env:USERNAME"
            privileged   = $Privileged
            mode         = $Mode
        }
        host           = Get-HostInfo
        artifacts      = $script:Artifacts.ToArray()
    }

    $manifestPath = Join-Path -Path $script:CollectionRoot -ChildPath 'manifest.json'
    Write-Utf8File -Path $manifestPath -Content (ConvertTo-Json -InputObject $manifest -Depth 6)

    # The manifest cannot contain its own hash. sha256sum format, so that
    # `sha256sum -c manifest.sha256` works on Linux.
    $hashLine = '{0}  manifest.json' -f (Get-Sha256 -Path $manifestPath)
    Write-Utf8File -Path (Join-Path -Path $script:CollectionRoot -ChildPath 'manifest.sha256') -Content "$hashLine`n"
}

#endregion

#region Setup

$script:IsAdmin = Test-IsAdministrator
$mode = if ($script:IsAdmin) { 'full' } else { 'degraded' }

# Read the clock once, so the folder name and the manifest agree.
$startTime = [DateTime]::UtcNow
$startedUtc = Get-UtcTimestamp -Date $startTime
$folderName = '{0}_{1}' -f $env:COMPUTERNAME, $startTime.ToString('yyyyMMddTHHmmssZ')

$script:CollectionRoot = Join-Path -Path $OutputPath -ChildPath $folderName
if (Test-Path -LiteralPath $script:CollectionRoot) {
    throw "Output folder already exists: $script:CollectionRoot"
}
New-Item -ItemType Directory -Path $script:CollectionRoot | Out-Null

$script:LogFile = Join-Path -Path $script:CollectionRoot -ChildPath 'collection.log'
$script:Artifacts = New-Object System.Collections.Generic.List[object]
$script:ArtifactWarnings = New-Object System.Collections.Generic.List[string]

Write-CollectionLog "snapwitness $script:ToolVersion started on $env:COMPUTERNAME"
Write-CollectionLog "Operator: $env:USERDOMAIN\$env:USERNAME, mode: $mode"
if (-not $script:IsAdmin) {
    Write-CollectionLog 'Not running as Administrator: some artifacts will be missing.' -Level WARN
}

#endregion

#region Collection
# Ordered by volatility: what disappears first is collected first.

Save-Artifact -Id 'system_time' -Category 'context' -Command 'Get-Date; [TimeZoneInfo]::Local' -Collect {
    $now = Get-Date
    $timeZone = [TimeZoneInfo]::Local
    # Format dates ourselves: ConvertTo-Json on PowerShell 5.1 would write
    # a DateTime as "\/Date(...)\/".
    [pscustomobject][ordered]@{
        local_time      = $now.ToString('yyyy-MM-ddTHH:mm:ss.fffzzz')
        utc_time        = $now.ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ss.fffZ')
        timezone_id     = $timeZone.Id
        utc_offset      = $now.ToString('zzz')
        daylight_saving = $timeZone.IsDaylightSavingTime($now)
    }
}

Save-Artifact -Id 'process_list' -Category 'volatile' -Command 'Get-CimInstance Win32_Process; Get-Process -IncludeUserName (admin only)' -Collect {
    # Calling GetOwner on each process takes about 30 s on a normal host,
    # too slow for the most volatile artifact. Get-Process -IncludeUserName
    # gets all owners at once but needs admin rights; without them owners
    # stay null.
    $owners = @{}
    if ($script:IsAdmin) {
        foreach ($p in Get-Process -IncludeUserName) { $owners[$p.Id] = $p.UserName }
    }

    foreach ($process in Get-CimInstance -ClassName Win32_Process) {
        $owner = $owners[[int]$process.ProcessId]
        [pscustomobject][ordered]@{
            pid             = $process.ProcessId
            ppid            = $process.ParentProcessId
            name            = $process.Name
            executable_path = $process.ExecutablePath
            command_line    = $process.CommandLine
            created_utc     = Get-UtcTimestamp -Date $process.CreationDate
            session_id      = $process.SessionId
            owner           = $owner
        }
    }
}

Save-Artifact -Id 'process_executables' -Category 'volatile' -Command 'Get-FileHash -Algorithm SHA256; Get-AuthenticodeSignature (each running executable)' -Collect {
    $processesByPath = Get-CimInstance -ClassName Win32_Process |
        Where-Object { $_.ExecutablePath } |
        Group-Object -Property ExecutablePath

    foreach ($group in $processesByPath) {
        $path = $group.Name
        try {
            $file = Get-Item -LiteralPath $path
            $signature = Get-AuthenticodeSignature -LiteralPath $path
            [pscustomobject][ordered]@{
                path             = $path
                pids             = @($group.Group | ForEach-Object { $_.ProcessId })
                sha256           = Get-Sha256 -Path $path
                size_bytes       = $file.Length
                modified_utc     = Get-UtcTimestamp -Date $file.LastWriteTimeUtc
                signature_status = ConvertTo-Text $signature.Status
                signer           = Get-PropertyValue $signature.SignerCertificate 'Subject'
            }
        }
        catch {
            Add-ArtifactWarning "Could not read executable ${path}: $($_.Exception.Message)"
        }
    }
}

Save-Artifact -Id 'network_connections' -Category 'volatile' -Command 'Get-NetTCPConnection; Get-NetUDPEndpoint' -Collect {
    $processNames = @{}
    foreach ($p in Get-Process) { $processNames[$p.Id] = $p.ProcessName }

    foreach ($connection in Get-NetTCPConnection) {
        [pscustomobject][ordered]@{
            protocol       = 'tcp'
            local_address  = $connection.LocalAddress
            local_port     = $connection.LocalPort
            remote_address = $connection.RemoteAddress
            remote_port    = $connection.RemotePort
            state          = ConvertTo-Text $connection.State
            pid            = $connection.OwningProcess
            process_name   = $processNames[[int]$connection.OwningProcess]
            created_utc    = Get-UtcTimestamp -Date (Get-PropertyValue $connection 'CreationTime')
        }
    }
    # UDP has no connection state and no remote end.
    foreach ($endpoint in Get-NetUDPEndpoint) {
        [pscustomobject][ordered]@{
            protocol       = 'udp'
            local_address  = $endpoint.LocalAddress
            local_port     = $endpoint.LocalPort
            remote_address = $null
            remote_port    = $null
            state          = $null
            pid            = $endpoint.OwningProcess
            process_name   = $processNames[[int]$endpoint.OwningProcess]
            created_utc    = Get-UtcTimestamp -Date (Get-PropertyValue $endpoint 'CreationTime')
        }
    }
}

Save-Artifact -Id 'network_addresses' -Category 'volatile' -Command 'Get-NetIPAddress; Get-NetAdapter' -Collect {
    $macByIndex = @{}
    foreach ($adapter in Get-NetAdapter -IncludeHidden) { $macByIndex[[int]$adapter.ifIndex] = $adapter.MacAddress }

    foreach ($address in Get-NetIPAddress) {
        [pscustomobject][ordered]@{
            interface_alias = $address.InterfaceAlias
            interface_index = $address.InterfaceIndex
            mac_address     = $macByIndex[[int]$address.InterfaceIndex]
            address_family  = ConvertTo-Text $address.AddressFamily
            ip_address      = $address.IPAddress
            prefix_length   = $address.PrefixLength
            origin          = ConvertTo-Text $address.PrefixOrigin
        }
    }
}

Save-Artifact -Id 'network_routes' -Category 'volatile' -Command 'Get-NetRoute' -Collect {
    foreach ($route in Get-NetRoute) {
        [pscustomobject][ordered]@{
            destination     = $route.DestinationPrefix
            next_hop        = $route.NextHop
            interface_alias = $route.InterfaceAlias
            metric          = $route.RouteMetric
            address_family  = ConvertTo-Text $route.AddressFamily
        }
    }
}

Save-Artifact -Id 'network_neighbors' -Category 'volatile' -Command 'Get-NetNeighbor' -Collect {
    # The ARP / NDP cache: hosts this machine talked to recently on the LAN.
    foreach ($neighbor in Get-NetNeighbor) {
        [pscustomobject][ordered]@{
            ip_address      = $neighbor.IPAddress
            mac_address     = $neighbor.LinkLayerAddress
            state           = ConvertTo-Text $neighbor.State
            interface_alias = $neighbor.InterfaceAlias
        }
    }
}

Save-Artifact -Id 'dns_cache' -Category 'volatile' -Command 'Get-DnsClientCache' -Collect {
    $cache = @(Get-DnsClientCache)
    # Recent Windows builds need admin rights to read the cache, and
    # Get-DnsClientCache then returns nothing instead of failing. An empty
    # result would wrongly suggest no recent DNS activity.
    if ($cache.Count -eq 0 -and -not $script:IsAdmin) {
        throw 'DNS cache returned no entries without admin rights; it may require elevation on this Windows build.'
    }

    $recordTypes = @{ 1 = 'A'; 2 = 'NS'; 5 = 'CNAME'; 6 = 'SOA'; 12 = 'PTR'; 15 = 'MX'; 16 = 'TXT'; 28 = 'AAAA'; 33 = 'SRV' }
    foreach ($record in $cache) {
        $type = [int]$record.Type
        [pscustomobject][ordered]@{
            entry       = $record.Entry
            name        = $record.Name
            # Keep the number for types missing from the table above.
            record_type = if ($recordTypes.ContainsKey($type)) { $recordTypes[$type] } else { "$type" }
            data        = $record.Data
            ttl_seconds = $record.TimeToLive
            status      = $record.Status
        }
    }
}

Save-Artifact -Id 'logged_on_sessions' -Category 'volatile' -Command 'Get-CimInstance Win32_LogonSession; Get-CimAssociatedInstance Win32_Account' -Collect {
    $logonTypes = @{
        0 = 'System'; 2 = 'Interactive'; 3 = 'Network'; 4 = 'Batch'; 5 = 'Service'
        7 = 'Unlock'; 8 = 'NetworkCleartext'; 9 = 'NewCredentials'
        10 = 'RemoteInteractive'; 11 = 'CachedInteractive'
    }
    foreach ($session in Get-CimInstance -ClassName Win32_LogonSession) {
        $user = $null
        try {
            $account = Get-CimAssociatedInstance -InputObject $session -ResultClassName Win32_Account |
                Select-Object -First 1
            if ($account) { $user = '{0}\{1}' -f $account.Domain, $account.Name }
        }
        catch {
            Add-ArtifactWarning "Could not resolve the user of logon session $($session.LogonId): $($_.Exception.Message)"
        }
        $type = [int]$session.LogonType
        [pscustomobject][ordered]@{
            logon_id               = $session.LogonId
            logon_type             = if ($logonTypes.ContainsKey($type)) { $logonTypes[$type] } else { "$type" }
            user                   = $user
            authentication_package = $session.AuthenticationPackage
            started_utc            = Get-UtcTimestamp -Date $session.StartTime
        }
    }
}

Save-Artifact -Id 'services' -Category 'persistence' -Command 'Get-CimInstance Win32_Service; ServiceDll registry values' -Collect {
    foreach ($service in Get-CimInstance -ClassName Win32_Service) {
        # Services hosted by svchost.exe all share the same binary path: the
        # code that actually runs is the DLL named in the registry.
        $serviceDll = $null
        $parametersKey = "HKLM:\SYSTEM\CurrentControlSet\Services\$($service.Name)\Parameters"
        try {
            if (Test-Path -LiteralPath $parametersKey) {
                $serviceDll = (Get-Item -LiteralPath $parametersKey).GetValue('ServiceDll', $null, 'DoNotExpandEnvironmentNames')
            }
        }
        catch {
            Add-ArtifactWarning "Could not read ServiceDll of $($service.Name): $($_.Exception.Message)"
        }
        [pscustomobject][ordered]@{
            name         = $service.Name
            display_name = $service.DisplayName
            state        = $service.State
            start_mode   = $service.StartMode
            binary_path  = $service.PathName
            service_dll  = $serviceDll
            account      = $service.StartName
            pid          = $service.ProcessId
        }
    }
}

Save-Artifact -Id 'scheduled_tasks' -Category 'persistence' -Command 'Get-ScheduledTask' -Collect {
    foreach ($task in Get-ScheduledTask) {
        $actions = foreach ($action in $task.Actions) {
            $execute = Get-PropertyValue $action 'Execute'
            if ($execute) {
                ('{0} {1}' -f $execute, (Get-PropertyValue $action 'Arguments')).Trim()
            }
            else {
                # COM handler actions run a registered COM class, not a program.
                'COM handler {0}' -f (Get-PropertyValue $action 'ClassId')
            }
        }
        # e.g. MSFT_TaskLogonTrigger -> Logon
        $triggers = foreach ($trigger in $task.Triggers) {
            $trigger.CimClass.CimClassName -replace '^MSFT_Task|Trigger$', ''
        }
        [pscustomobject][ordered]@{
            path      = $task.TaskPath
            name      = $task.TaskName
            state     = ConvertTo-Text $task.State
            author    = $task.Author
            run_as    = Get-PropertyValue $task.Principal 'UserId'
            run_level = ConvertTo-Text (Get-PropertyValue $task.Principal 'RunLevel')
            actions   = @($actions)
            triggers  = @($triggers)
        }
    }
}

Save-Artifact -Id 'autostart_entries' -Category 'persistence' -Command 'Run/RunOnce registry keys, Winlogon Shell/Userinit, Startup folders' -Collect {
    $runKeys = @(
        'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Run'
        'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\RunOnce'
        'HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Run'
        'HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\RunOnce'
        # Only the operator's own user hive is loaded: other users' Run keys
        # are not covered.
        'HKCU:\SOFTWARE\Microsoft\Windows\CurrentVersion\Run'
        'HKCU:\SOFTWARE\Microsoft\Windows\CurrentVersion\RunOnce'
    )
    foreach ($key in $runKeys) {
        Get-RegistryValueList -Path $key
    }

    # Shell and Userinit are run at every logon; attackers append to them.
    Get-RegistryValueList -Path 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon' |
        Where-Object { $_.name -in 'Shell', 'Userinit' }

    foreach ($folder in [Environment]::GetFolderPath('CommonStartup'), [Environment]::GetFolderPath('Startup')) {
        if (-not (Test-Path -LiteralPath $folder)) { continue }
        foreach ($file in Get-ChildItem -LiteralPath $folder -File -Force) {
            [pscustomobject][ordered]@{
                location = $folder
                name     = $file.Name
                value    = $file.FullName
            }
        }
    }
}

Save-Artifact -Id 'preload_hooks' -Category 'persistence' -Command 'AppInit_DLLs registry values' -Collect {
    # DLLs listed in AppInit_DLLs are loaded into every process that loads
    # user32.dll, if LoadAppInit_DLLs is 1.
    $keys = @(
        'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Windows'
        'HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows NT\CurrentVersion\Windows'
    )
    foreach ($key in $keys) {
        Get-RegistryValueList -Path $key |
            Where-Object { $_.name -in 'AppInit_DLLs', 'LoadAppInit_DLLs' }
    }
}

Save-Artifact -Id 'local_users' -Category 'accounts' -Command 'Get-LocalUser' -Collect {
    foreach ($user in Get-LocalUser) {
        [pscustomobject][ordered]@{
            name                  = $user.Name
            sid                   = ConvertTo-Text $user.SID
            enabled               = $user.Enabled
            description           = $user.Description
            last_logon_utc        = Get-UtcTimestamp -Date $user.LastLogon
            password_last_set_utc = Get-UtcTimestamp -Date $user.PasswordLastSet
            source                = ConvertTo-Text $user.PrincipalSource
        }
    }
}

Save-Artifact -Id 'privileged_members' -Category 'accounts' -Command 'Get-LocalGroupMember (Administrators, Remote Desktop Users, Remote Management Users)' -Collect {
    # Built-in group SIDs: group names are translated on non-English Windows
    # ("Administrateurs" in French), SIDs are not.
    $groupSids = @(
        'S-1-5-32-544'  # Administrators
        'S-1-5-32-555'  # Remote Desktop Users
        'S-1-5-32-580'  # Remote Management Users
    )
    foreach ($sid in $groupSids) {
        try {
            $group = Get-LocalGroup -SID $sid
            foreach ($member in Get-LocalGroupMember -Group $group) {
                [pscustomobject][ordered]@{
                    group       = $group.Name
                    group_sid   = $sid
                    member      = $member.Name
                    member_sid  = ConvertTo-Text $member.SID
                    member_type = $member.ObjectClass
                    source      = ConvertTo-Text $member.PrincipalSource
                }
            }
        }
        catch {
            # Get-LocalGroupMember fails on the whole group when one member
            # is a deleted account (orphaned SID).
            Add-ArtifactWarning "Could not list members of ${sid}: $($_.Exception.Message)"
        }
    }
}

Save-Artifact -Id 'ssh_authorized_keys' -Category 'accounts' -Command 'Get-Content <profile>\.ssh\authorized_keys; administrators_authorized_keys' -Collect {
    $files = @(Get-UserProfilePath | ForEach-Object { Join-Path -Path $_ -ChildPath '.ssh\authorized_keys' })
    # OpenSSH for Windows reads this file instead for members of Administrators.
    $files += Join-Path -Path $env:ProgramData -ChildPath 'ssh\administrators_authorized_keys'

    foreach ($path in $files) {
        if (-not (Test-ReadablePath -Path $path)) { continue }
        try {
            $lineNumber = 0
            foreach ($line in Get-Content -LiteralPath $path -Encoding UTF8) {
                $lineNumber++
                if (-not $line.Trim() -or $line.TrimStart().StartsWith('#')) { continue }
                [pscustomobject][ordered]@{
                    path        = $path
                    line_number = $lineNumber
                    key         = $line
                }
            }
        }
        catch {
            Add-ArtifactWarning "Could not read ${path}: $($_.Exception.Message)"
        }
    }
}

Save-Artifact -Id 'shell_history' -Category 'history' -Command 'Get-Content <profile>\AppData\Roaming\Microsoft\Windows\PowerShell\PSReadLine\*_history.txt' -Collect {
    foreach ($profilePath in Get-UserProfilePath) {
        $folder = Join-Path -Path $profilePath -ChildPath 'AppData\Roaming\Microsoft\Windows\PowerShell\PSReadLine'
        if (-not (Test-ReadablePath -Path $folder)) { continue }
        try {
            # One file per PowerShell host, e.g. ConsoleHost_history.txt and
            # "Visual Studio Code Host_history.txt".
            foreach ($file in Get-ChildItem -LiteralPath $folder -Filter '*_history.txt' -File) {
                $lineNumber = 0
                foreach ($line in Get-Content -LiteralPath $file.FullName -Encoding UTF8) {
                    $lineNumber++
                    [pscustomobject][ordered]@{
                        path        = $file.FullName
                        line_number = $lineNumber
                        command     = $line
                    }
                }
            }
        }
        catch {
            Add-ArtifactWarning "Could not read PowerShell history in ${folder}: $($_.Exception.Message)"
        }
    }
}

$eventLogs = [ordered]@{
    auth_logs       = 'Security'
    system_logs     = 'System'
    sysmon_logs     = 'Microsoft-Windows-Sysmon/Operational'
    powershell_logs = 'Microsoft-Windows-PowerShell/Operational'
}
# Listing channel names works without admin rights, unlike reading them.
$existingChannels = [System.Diagnostics.Eventing.Reader.EventLogSession]::GlobalSession.GetLogNames()

foreach ($id in $eventLogs.Keys) {
    $channel = $eventLogs[$id]
    $command = 'wevtutil.exe epl "{0}" <output file>' -f $channel
    if ($existingChannels -notcontains $channel) {
        # Sysmon is not installed by default.
        Add-SkippedArtifact -Id $id -Category 'logs' -Command $command -Reason "Event log not found on this host: $channel"
        continue
    }
    # Export the raw .evtx rather than parsing it: analysts open it in their
    # own tools, and the export keeps every field of every event.
    Save-Artifact -Id $id -Category 'logs' -Command $command -Extension 'evtx' -Collect {
        param($OutputFile)
        $ansi = [System.Text.Encoding]::GetEncoding([Globalization.CultureInfo]::CurrentCulture.TextInfo.ANSICodePage)
        Invoke-NativeCommand -FilePath 'wevtutil.exe' -ArgumentList 'epl', $channel, $OutputFile -OutputEncoding $ansi
    }
}

Save-Artifact -Id 'staging_dirs_listing' -Category 'files' -Command 'Get-ChildItem -Recurse -Depth 2 -File -Force (user Temp folders, Windows\Temp, Users\Public)' -Collect {
    $folders = @(Get-UserProfilePath | ForEach-Object { Join-Path -Path $_ -ChildPath 'AppData\Local\Temp' })
    $folders += Join-Path -Path $env:SystemRoot -ChildPath 'Temp'
    $folders += Join-Path -Path $env:SystemDrive -ChildPath 'Users\Public'

    # Hashing every temporary file would be slow; hash what can be run.
    $runnable = '.exe', '.dll', '.sys', '.scr', '.msi', '.ps1', '.bat', '.cmd', '.vbs', '.js', '.hta', '.lnk'
    $maxHashSize = 50MB

    foreach ($folder in $folders) {
        if (-not (Test-ReadablePath -Path $folder)) { continue }

        # Depth 2 keeps the listing short on hosts with huge Temp folders,
        # and still sees tools unpacked into a subfolder.
        $listErrors = $null
        $files = Get-ChildItem -LiteralPath $folder -Recurse -Depth 2 -File -Force -ErrorAction SilentlyContinue -ErrorVariable listErrors
        foreach ($listError in $listErrors) {
            Add-ArtifactWarning "Could not list $($listError.TargetObject): $($listError.Exception.Message)"
        }

        foreach ($file in $files) {
            # The collection folder itself may be under a Temp folder.
            if ($file.FullName.StartsWith($script:CollectionRoot, [StringComparison]::OrdinalIgnoreCase)) { continue }

            $sha256 = $null
            if ($runnable -contains $file.Extension.ToLowerInvariant() -and $file.Length -le $maxHashSize) {
                try { $sha256 = Get-Sha256 -Path $file.FullName }
                catch { Add-ArtifactWarning "Could not hash $($file.FullName): $($_.Exception.Message)" }
            }
            [pscustomobject][ordered]@{
                folder       = $folder
                path         = $file.FullName
                size_bytes   = $file.Length
                created_utc  = Get-UtcTimestamp -Date $file.CreationTimeUtc
                modified_utc = Get-UtcTimestamp -Date $file.LastWriteTimeUtc
                sha256       = $sha256
            }
        }
    }
}

#endregion

Write-CollectionLog 'Collection finished'
Write-Manifest -StartedUtc $startedUtc -FinishedUtc (Get-UtcTimestamp) -Privileged $script:IsAdmin -Mode $mode
Write-Output $script:CollectionRoot
