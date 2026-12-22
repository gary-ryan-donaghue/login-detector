# Tests Export-LoginEvents.ps1 with made-up events. It never reads a real log.
# Run with: .\Test-ExportLoginEvents.ps1

$ErrorActionPreference = 'Stop'

# Stand-in that replaces the real Get-WinEvent command during these tests
function Get-WinEvent {
    param($FilterHashtable, $ErrorAction)
    $script:LastFilter = $FilterHashtable
    $script:FakeEvents
}

. (Join-Path $PSScriptRoot 'Export-LoginEvents.ps1')

$script:Failures = 0
function Assert-Equal($Actual, $Expected, $Name) {
    if ("$Actual" -ceq "$Expected") { "ok    $Name" }
    else { $script:Failures++; "FAIL  $Name (expected '$Expected', got '$Actual')" }
}

function New-FakeEvent($Seconds, $Id, $User, $Ip, $Type = '3', $Sid = 'S-1-5-21-1-2-3-1001') {
    $user = [Security.SecurityElement]::Escape($User)
    $xml = "<Event xmlns='http://schemas.microsoft.com/win/2004/08/events/event'><System><EventID>$Id</EventID></System>" +
        "<EventData><Data Name='TargetUserSid'>$Sid</Data><Data Name='TargetUserName'>$user</Data>" +
        "<Data Name='LogonType'>$Type</Data><Data Name='IpAddress'>$Ip</Data></EventData></Event>"
    $fake = [pscustomobject]@{ TimeCreated = ([datetime]'2026-01-05 09:00:00').AddSeconds($Seconds); Xml = $xml }
    $fake | Add-Member ScriptMethod ToXml { $this.Xml } -PassThru
}

function Get-Row($Event) { ConvertTo-LoginRow -TimeCreated $Event.TimeCreated -EventXml $Event.ToXml() }

# --- Converting single events ---
$row = Get-Row (New-FakeEvent 5 4625 'LAB\Alice' '::ffff:192.0.2.10')
Assert-Equal $row.time '2026-01-05 09:00:05' 'time format'
Assert-Equal $row.username 'alice' 'domain and capitals removed'
Assert-Equal $row.source_ip '192.0.2.10' 'IPv4 address tidied'
Assert-Equal $row.event_id '4625' 'event ID'
Assert-Equal (Get-Row (New-FakeEvent 0 4625 'alice@lab.local' '-')).username 'alice' 'email-style name'
Assert-Equal (Get-Row (New-FakeEvent 0 4625 'alice' '-')).source_ip '' 'missing IP is blank'
Assert-Equal (Get-Row (New-FakeEvent 0 4625 'alice' '127.0.0.1')).source_ip '' 'own address is blank'
Assert-Equal (Get-Row (New-FakeEvent 0 4625 '' '192.0.2.10')).username '(unknown)' 'missing username'
Assert-Equal @(Get-Row (New-FakeEvent 0 4624 'SYSTEM' '-' '5' 'S-1-5-18')).Count 0 'service login skipped'
Assert-Equal @(Get-Row (New-FakeEvent 0 4624 'DWM-1' '-' '2' 'S-1-5-90-0-1')).Count 0 'desktop helper skipped'
Assert-Equal @(Get-Row (New-FakeEvent 0 4624 'PC01$' '192.0.2.10')).Count 0 'computer account skipped'
Assert-Equal @(Get-Row (New-FakeEvent 0 4625 'PC01$' '192.0.2.10')).Count 1 'failures are never skipped'

# --- Safety checks ---
$script:LastFilter = $null
$message = ''
try { Export-LoginEvents -Hours 24 -OutputFile 'unused.csv' } catch { $message = "$_" }
Assert-Equal ($message -like '*-LabMachine*') $true 'refuses without -LabMachine'
Assert-Equal ($null -eq $script:LastFilter) $true 'read nothing when refusing'

# --- Whole export, then the Python detector ---
$file = Join-Path $PSScriptRoot 'test_export.csv'
if (Test-Path -LiteralPath $file) { throw "$file already exists. Move it first, so this test can't overwrite it." }
try {
    # Newest first, like the real command, with one name containing a comma and quotes
    $script:FakeEvents = @(
        New-FakeEvent 60 4624 'alice' '192.0.2.10'
        New-FakeEvent 55 4624 'SYSTEM' '-' '5' 'S-1-5-18'
        New-FakeEvent 50 4625 'odd, "name"' '192.0.2.99'
        40, 30, 20, 10, 0 | ForEach-Object { New-FakeEvent $_ 4625 'Alice' '192.0.2.10' }
    )
    $null = Export-LoginEvents -LabMachine -Hours 24 -OutputFile $file
    Assert-Equal $script:LastFilter.LogName 'Security' 'asks for the Security log'
    Assert-Equal ([IO.File]::ReadAllBytes($file)[0]) ([byte][char]'t') 'no hidden mark at the start of the file'

    $saved = @(Import-Csv -LiteralPath $file)
    Assert-Equal $saved.Count 7 'saved the right number of events'
    Assert-Equal $saved[0].time '2026-01-05 09:00:00' 'oldest event first'
    Assert-Equal $saved[5].username 'odd, "name"' 'unusual username kept intact'

    $message = ''
    try { Export-LoginEvents -LabMachine -Hours 24 -OutputFile $file } catch { $message = "$_" }
    Assert-Equal ($message -like '*already exists*') $true 'refuses to overwrite a file'

    $report = (python (Join-Path $PSScriptRoot 'detector.py') --file $file) -join "`n"
    Assert-Equal ($report -like '*CRITICAL - LIKELY BREAK-IN: alice logged in from 192.0.2.10*') $true 'detector finds the break-in'

    $script:FakeEvents = @()
    $null = Export-LoginEvents -LabMachine -Hours 24 -OutputFile $file -Force
    $report = (python (Join-Path $PSScriptRoot 'detector.py') --file $file) -join "`n"
    Assert-Equal ($report -like '*Events: 0*') $true 'an empty log works'
}
finally {
    if (Test-Path -LiteralPath $file) { Remove-Item -LiteralPath $file }
}

''
if ($script:Failures) { "$($script:Failures) test(s) FAILED"; exit 1 }
'All tests passed'
