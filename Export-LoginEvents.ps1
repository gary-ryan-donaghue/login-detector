<#
.SYNOPSIS
Exports Windows login events (4624 and 4625) to a CSV file for detector.py.

.DESCRIPTION
Run this on a LAB machine only. It reads the Security log and writes one CSV
file. It does not change the log, any account or any setting.

Reading the live Security log needs an administrator PowerShell window and the
-LabMachine switch, so that it can't happen by accident.

.EXAMPLE
.\Export-LoginEvents.ps1 -LabMachine -Hours 24
Exports the last 24 hours from this machine.

.EXAMPLE
.\Export-LoginEvents.ps1 -LogFile .\lab.evtx
Exports a log file that was saved from a lab machine with Event Viewer.
#>
[CmdletBinding()]
param(
    [switch]$LabMachine,
    [string]$LogFile,
    [ValidateRange(1, 8760)][int]$Hours = 24,
    [string]$OutputFile = 'lab_logins.csv',
    [switch]$Force
)

# Logins made by people: 2 = at the keyboard, 3 = network, 7 = unlock,
# 10 = Remote Desktop, 11 = saved credentials
$HumanLogonTypes = '2', '3', '7', '10', '11'

# Built-in Windows accounts: SYSTEM, services, anonymous and desktop helpers
$BuiltInSids = '^S-1-5-(7|18|19|20|90-.*|96-.*)$'

function ConvertTo-LoginRow {
    # Turns one event into a CSV row, or returns nothing if it should be skipped
    param([datetime]$TimeCreated, [string]$EventXml)

    $xml = [xml]$EventXml
    $eventId = $xml.GetElementsByTagName('EventID')[0].InnerText
    $data = @{}
    foreach ($item in $xml.GetElementsByTagName('Data')) {
        $data[$item.GetAttribute('Name')] = $item.InnerText
    }

    # Windows logs many successful logins by itself. Keep every failure, though.
    if ($eventId -eq '4624') {
        if ($HumanLogonTypes -notcontains $data['LogonType']) { return }
        if ($data['TargetUserSid'] -match $BuiltInSids) { return }
        if ($data['TargetUserName'] -like '*$') { return }
    }

    # ALICE, LAB\alice and alice@lab.local should all count as one account
    $username = "$($data['TargetUserName'])" -replace '^.*\\', '' -replace '@.*$', ''
    $username = $username.Trim().ToLowerInvariant()
    if ($username -eq '' -or $username -eq '-') { $username = '(unknown)' }

    # "-" and this machine's own address mean there is no network source
    $ip = "$($data['IpAddress'])".Trim() -replace '^::ffff:', ''
    if ($ip -eq '-' -or $ip -eq '::1' -or $ip -like '127.*') { $ip = '' }

    [pscustomobject][ordered]@{
        time      = $TimeCreated.ToString('yyyy-MM-dd HH:mm:ss', [cultureinfo]::InvariantCulture)
        username  = $username
        source_ip = $ip
        country   = ''    # these events don't include a location
        event_id  = $eventId
    }
}

function Export-LoginEvents {
    param(
        [switch]$LabMachine,
        [string]$LogFile,
        [int]$Hours,
        [string]$OutputFile,
        [switch]$Force
    )

    $filter = @{ Id = 4624, 4625 }
    if ($LogFile) {
        $filter.Path = (Resolve-Path -LiteralPath $LogFile -ErrorAction Stop).ProviderPath
    }
    else {
        if (-not $LabMachine) {
            throw 'Nothing was read. To read the live Security log, add -LabMachine to confirm that this is a lab machine.'
        }
        $filter.LogName = 'Security'
        $filter.StartTime = (Get-Date).AddHours(-$Hours)
    }

    $output = $ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($OutputFile)
    if ((Test-Path -LiteralPath $output) -and -not $Force) {
        throw "$OutputFile already exists. Choose another -OutputFile, or add -Force to replace it."
    }

    try {
        $events = @(Get-WinEvent -FilterHashtable $filter -ErrorAction Stop)
    }
    catch {
        if ($_.FullyQualifiedErrorId -like 'NoMatchingEventsFound*') { $events = @() }
        elseif ($_.Exception -is [UnauthorizedAccessException]) {
            throw 'Access denied. Open PowerShell as administrator on the lab machine and try again.'
        }
        else { throw }
    }

    $rows = @($events | Sort-Object TimeCreated | ForEach-Object {
        ConvertTo-LoginRow -TimeCreated $_.TimeCreated -EventXml $_.ToXml()
    })

    # Windows PowerShell's own UTF-8 option adds a hidden mark that would break
    # the first column name in Python, so write the file without it
    $lines = @('time,username,source_ip,country,event_id')
    if ($rows.Count) { $lines += $rows | ConvertTo-Csv -NoTypeInformation | Select-Object -Skip 1 }
    [IO.File]::WriteAllLines($output, [string[]]$lines, (New-Object Text.UTF8Encoding $false))

    $failed = @($rows | Where-Object event_id -eq '4625').Count
    "Saved $($rows.Count) events to $OutputFile ($failed failed, $($rows.Count - $failed) successful)."
    "Skipped $($events.Count - $rows.Count) automatic Windows logins."
    "Next: python detector.py --file `"$OutputFile`""
}

# Do nothing when the tests load this file with a dot
if ($MyInvocation.InvocationName -ne '.') {
    Export-LoginEvents -LabMachine:$LabMachine -LogFile $LogFile -Hours $Hours -OutputFile $OutputFile -Force:$Force
}
