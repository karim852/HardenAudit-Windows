#Requires -Version 5.1
<#
.SYNOPSIS
    Integration test of HardenAudit on a REAL Windows host (no mocks).

.DESCRIPTION
    1. Optionally seeds known weaknesses (-SeedWeaknesses, disposable machines only):
         local admin with non-expiring password, account without required password,
         SMB share writable by Everyone, user-writable folder in the machine PATH,
         service with an unquoted path in a user-writable folder, fake vulnerable WinRAR
         entry, TCP listeners on 21 (FTP) and 5900 (VNC), Process Creation auditing
         disabled, Winlogbeat configuration containing a plain-text test password.
    2. Runs the tool in a separate process with the same PowerShell edition
       (powershell.exe 5.1 or pwsh 7), with the event sampling and the SIEM canary.
    3. Checks that every collector worked on this Windows version, that each seeded
       weakness is detected with the expected severity, that secrets never reach the
       outputs, and that pseudonymization removes the host and account names.
    4. Removes every seeded change (finally block), even when an assertion fails.

    Writes summary.md (and the GitHub job summary when run in GitHub Actions).
    Exit code = number of failed assertions.

    SECURITY: -SeedWeaknesses deliberately weakens the machine. It refuses to run without
    -ConfirmDisposableMachine. Use only on CI runners, Windows Sandbox or VMs restored
    from a checkpoint afterwards. Never on a client or production host.

.EXAMPLE
    # On a disposable VM, elevated prompt
    .\tests\Invoke-HAIntegration.ps1 -SeedWeaknesses -ConfirmDisposableMachine -OutputPath C:\HardenAudit\results

.EXAMPLE
    # Read-only check on any lab host (nothing is changed except one canary event)
    .\tests\Invoke-HAIntegration.ps1 -OutputPath C:\HardenAudit\results
#>
[CmdletBinding()]
Param (
    [string] $OutputPath = (Join-Path -Path ([System.IO.Path]::GetTempPath()) -ChildPath 'hardenaudit_integration'),
    [string] $HardeningKittyPath,
    [switch] $SeedWeaknesses,
    [switch] $ConfirmDisposableMachine,
    [ValidateRange(1, 240)] [int] $MaxMinutes = 30
)

$ErrorActionPreference = 'Stop'
$env:HA_NO_OPEN = '1'    # test runs never open a browser
$Script:Pass = 0; $Script:Fail = 0; $Script:Warn = 0
$Script:Lines = New-Object System.Collections.Generic.List[string]
$Script:Cleanup = New-Object System.Collections.Generic.List[object]

Function Write-Result {
    Param ([string] $Status, [string] $Message)
    $color = @{ PASS = 'Green'; FAIL = 'Red'; WARN = 'Yellow'; INFO = 'Gray' }[$Status]
    Write-Host ("[{0}] {1}" -f $Status, $Message) -ForegroundColor $color
    $Script:Lines.Add("| $Status | $($Message -replace '\|', '/') |")
}
Function Assert-True {
    Param ([bool] $Condition, [string] $Message)
    If ($Condition) { $Script:Pass++; Write-Result 'PASS' $Message }
    Else {
        $Script:Fail++; Write-Result 'FAIL' $Message
        If ($env:GITHUB_ACTIONS -eq 'true') { Write-Host ('::error title=Integration failure::' + ($Message -replace '[\r\n]+', ' ')) }
    }
}
Function Write-Warn { Param ([string] $Message) $Script:Warn++; Write-Result 'WARN' $Message }
$SevRank = @{ Passed = 0; Info = 0; Low = 1; Medium = 2; High = 3; Critical = 4 }

Function Read-JsonFile {
    # Windows PowerShell 5.1 ConvertFrom-Json is limited to 2 MB: use JavaScriptSerializer there.
    Param ([string] $Path)
    $text = [System.IO.File]::ReadAllText($Path)
    If ($PSVersionTable.PSVersion.Major -ge 6) { return ($text | ConvertFrom-Json) }
    Add-Type -AssemblyName System.Web.Extensions
    $ser = New-Object System.Web.Script.Serialization.JavaScriptSerializer
    $ser.MaxJsonLength = [int]::MaxValue
    $ser.RecursionLimit = 200
    return $ser.DeserializeObject($text)
}
Function Get-F { Param ($Data, [string] $Id) return @($Data.findings | Where-Object { $_.ID -eq $Id }) | Select-Object -First 1 }
Function Assert-Finding {
    Param ($Data, [string] $Id, [string] $MinSeverity, [string] $Contains, [string] $Label)
    $f = Get-F $Data $Id
    If ($null -eq $f) { Assert-True $false "$Label - $Id present"; return }
    $okSev = $SevRank[[string]$f.Severity] -ge $SevRank[$MinSeverity]
    $okTxt = (-not $Contains) -or ([string]$f.Result -like "*$Contains*")
    Assert-True ($okSev -and $okTxt) "$Label - $Id is $($f.Severity) (expected >= $MinSeverity)$(If ($Contains) { ", result mentions '$Contains'" })"
}
Function Invoke-Tool {
    # Runs the tool in a child process of the same edition (5.1 -> powershell.exe, 7 -> pwsh).
    Param ([string[]] $ToolArgs)
    $exe = (Get-Process -Id $PID).Path
    $sw = [System.Diagnostics.Stopwatch]::StartNew()
    $log = Join-Path -Path $OutputPath -ChildPath ("tool_run_{0}.log" -f [guid]::NewGuid().ToString('N').Substring(0, 6))
    & $exe -NoProfile -ExecutionPolicy Bypass -File $Script:Tool @ToolArgs *> $log
    $code = $LASTEXITCODE
    $sw.Stop()
    return [pscustomobject]@{ ExitCode = $code; Seconds = [Math]::Round($sw.Elapsed.TotalSeconds); Log = $log }
}
Function Register-Cleanup { Param ([string] $Name, [scriptblock] $Action) $Script:Cleanup.Add([pscustomobject]@{ Name = $Name; Action = $Action }) }
Function New-RandomSecret {
    $bytes = New-Object byte[] 24
    [System.Security.Cryptography.RandomNumberGenerator]::Create().GetBytes($bytes)
    return ([Convert]::ToBase64String($bytes) -replace '[^A-Za-z0-9]', '') + 'aA1!'
}

# ---------------------------------------------------------------------------
# Pre-flight
# ---------------------------------------------------------------------------
If ([Environment]::OSVersion.Platform -ne 'Win32NT') { Write-Host 'This integration test requires Windows. Use tests\Invoke-HATests.ps1 (mocks) on other platforms.' -ForegroundColor Yellow; exit 1 }
$isAdmin = (New-Object System.Security.Principal.WindowsPrincipal([System.Security.Principal.WindowsIdentity]::GetCurrent())).IsInRole([System.Security.Principal.WindowsBuiltInRole]::Administrator)
If (-not $isAdmin) { Write-Host 'Run this test from an elevated prompt.' -ForegroundColor Yellow; exit 1 }
If ($SeedWeaknesses -and -not $ConfirmDisposableMachine) { throw '-SeedWeaknesses weakens this machine on purpose. Add -ConfirmDisposableMachine only on a CI runner, Windows Sandbox or a VM restored afterwards.' }

$Script:Tool = Join-Path -Path (Split-Path -Path $PSScriptRoot -Parent) -ChildPath 'Invoke-HardenAudit.ps1'
New-Item -Path $OutputPath -ItemType Directory -Force | Out-Null
$os = Get-CimInstance -ClassName Win32_OperatingSystem
$cs = Get-CimInstance -ClassName Win32_ComputerSystem
$envLine = "{0} (build {1}) - {2} {3} - PowerShell {4} {5} - domain role {6}" -f $os.Caption, $os.BuildNumber, $os.OSArchitecture, $os.OSLanguage, $PSVersionTable.PSVersion, $PSVersionTable.PSEdition, $cs.DomainRole
Write-Host "HardenAudit integration test`n$envLine`n" -ForegroundColor White
$isDC = ($cs.DomainRole -ge 4)

$seed = @{
    Admin = 'hardenaudit_it_admin'; NoPwd = 'hardenaudit_it_nopwd'; Share = 'HA_IT_Everyone'; Root = Join-Path -Path $env:SystemDrive -ChildPath 'HATest'
    Service = 'HATestSvc'; UninstallKey = 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\HA_IT_WinRAR'
    WinlogbeatDir = Join-Path -Path $env:ProgramFiles -ChildPath 'Winlogbeat'; FakeSecret = 'hardenaudit-it-' + (New-RandomSecret)
}
$seeded = @{}
$listeners = @()

try {
    # -----------------------------------------------------------------------
    # Seeding (disposable machines only)
    # -----------------------------------------------------------------------
    If ($SeedWeaknesses) {
        Write-Host 'Seeding known weaknesses...' -ForegroundColor Cyan
        $everyone = (New-Object System.Security.Principal.SecurityIdentifier('S-1-1-0')).Translate([System.Security.Principal.NTAccount]).Value
        New-Item -Path $seed.Root -ItemType Directory -Force | Out-Null
        Register-Cleanup 'test folder' { Remove-Item -LiteralPath $seed.Root -Recurse -Force }

        If (-not $isDC) {
            try {
                $pw = ConvertTo-SecureString -String (New-RandomSecret) -AsPlainText -Force
                New-LocalUser -Name $seed.Admin -Password $pw -PasswordNeverExpires -Description 'HardenAudit integration test' | Out-Null
                Register-Cleanup 'local admin' { Remove-LocalUser -Name $seed.Admin }
                Add-LocalGroupMember -SID 'S-1-5-32-544' -Member $seed.Admin
                $seeded.Admin = $true
            } catch { Write-Warn "seed local admin: $($_.Exception.Message)" }
            try {
                New-LocalUser -Name $seed.NoPwd -NoPassword -Description 'HardenAudit integration test' | Out-Null
                Register-Cleanup 'no-password user' { Remove-LocalUser -Name $seed.NoPwd }
                $seeded.NoPwd = $true
            } catch { Write-Warn "seed no-password user: $($_.Exception.Message)" }
        }
        try {
            $shareDir = Join-Path -Path $seed.Root -ChildPath 'share'
            New-Item -Path $shareDir -ItemType Directory -Force | Out-Null
            & icacls.exe $shareDir /grant '*S-1-5-11:(OI)(CI)M' | Out-Null
            New-SmbShare -Name $seed.Share -Path $shareDir -FullAccess $everyone | Out-Null
            Register-Cleanup 'SMB share' { Remove-SmbShare -Name $seed.Share -Force }
            $seeded.Share = $true
        } catch { Write-Warn "seed share: $($_.Exception.Message)" }
        try {
            $binDir = Join-Path -Path $seed.Root -ChildPath 'bin'
            New-Item -Path $binDir -ItemType Directory -Force | Out-Null
            & icacls.exe $binDir /grant '*S-1-5-32-545:(OI)(CI)M' | Out-Null
            $origPath = [Environment]::GetEnvironmentVariable('Path', 'Machine')
            [Environment]::SetEnvironmentVariable('Path', $origPath.TrimEnd(';') + ';' + $binDir, 'Machine')
            Register-Cleanup 'machine PATH' ([scriptblock]::Create("[Environment]::SetEnvironmentVariable('Path', '$($origPath -replace "'", "''")', 'Machine')"))
            $seeded.Path = $binDir
        } catch { Write-Warn "seed PATH: $($_.Exception.Message)" }
        try {
            $svcDir = Join-Path -Path $seed.Root -ChildPath 'svc dir'
            New-Item -Path $svcDir -ItemType Directory -Force | Out-Null
            Copy-Item -LiteralPath (Join-Path -Path $env:SystemRoot -ChildPath 'System32\cmd.exe') -Destination (Join-Path -Path $svcDir -ChildPath 'dummy.exe')
            & icacls.exe $svcDir /grant '*S-1-5-32-545:(OI)(CI)M' | Out-Null
            New-Service -Name $seed.Service -BinaryPathName (Join-Path -Path $svcDir -ChildPath 'dummy.exe') -StartupType Manual -DisplayName 'HardenAudit integration test service' | Out-Null
            Register-Cleanup 'service' { & sc.exe delete $seed.Service | Out-Null }
            $seeded.Service = $svcDir
        } catch { Write-Warn "seed service: $($_.Exception.Message)" }
        try {
            New-Item -Path $seed.UninstallKey -Force | Out-Null
            Register-Cleanup 'uninstall key' { Remove-Item -Path $seed.UninstallKey -Recurse -Force }
            New-ItemProperty -Path $seed.UninstallKey -Name DisplayName -Value 'WinRAR 6.24 (64-bit)' | Out-Null
            New-ItemProperty -Path $seed.UninstallKey -Name DisplayVersion -Value '6.24.0' | Out-Null
            New-ItemProperty -Path $seed.UninstallKey -Name Publisher -Value 'HardenAudit integration test' | Out-Null
            $seeded.Software = $true
        } catch { Write-Warn "seed software: $($_.Exception.Message)" }
        foreach ($port in 21, 5900) {
            try {
                $l = New-Object System.Net.Sockets.TcpListener([System.Net.IPAddress]::Any, $port)
                $l.Start(); $listeners += $l; $seeded["Port$port"] = $true
            } catch { Write-Warn "port $port already in use, listener not seeded" }
        }
        try {
            $bak = Join-Path -Path $seed.Root -ChildPath 'audit_backup.csv'
            & auditpol.exe /backup "/file:$bak" | Out-Null
            Register-Cleanup 'audit policy' ([scriptblock]::Create("& auditpol.exe /restore '/file:$bak' | Out-Null"))
            & auditpol.exe /set '/subcategory:{0CCE922B-69AE-11D9-BED3-505054503030}' /success:disable /failure:disable | Out-Null
            $seeded.Audit = $true
        } catch { Write-Warn "seed audit policy: $($_.Exception.Message)" }
        If (-not (Test-Path -LiteralPath $seed.WinlogbeatDir)) {
            try {
                New-Item -Path $seed.WinlogbeatDir -ItemType Directory -Force | Out-Null
                Register-Cleanup 'winlogbeat config' { Remove-Item -LiteralPath $seed.WinlogbeatDir -Recurse -Force }
                $yml = "winlogbeat.event_logs:`r`n  - name: Application`r`n  - name: Security`r`noutput.elasticsearch:`r`n  hosts: ['siem.invalid:9200']`r`n  username: 'beats'`r`n  password: '$($seed.FakeSecret)'`r`n"
                [System.IO.File]::WriteAllText((Join-Path -Path $seed.WinlogbeatDir -ChildPath 'winlogbeat.yml'), $yml)
                $seeded.Winlogbeat = $true
            } catch { Write-Warn "seed winlogbeat: $($_.Exception.Message)" }
        } Else { Write-Warn 'Winlogbeat already installed: secret detection not seeded' }
    }

    # -----------------------------------------------------------------------
    # Run 1: full assessment
    # -----------------------------------------------------------------------
    Write-Host "`nRun 1: full assessment" -ForegroundColor Cyan
    $out1 = Join-Path -Path $OutputPath -ChildPath 'run1_full'
    $args1 = @('-OutputPath', $out1, '-EmitCanaryEvent', '-UseCisList')
    If ($HardeningKittyPath) { $args1 += @('-RunHardeningKitty', '-HardeningKittyPath', $HardeningKittyPath) }
    $run1 = Invoke-Tool -ToolArgs $args1
    Assert-True ($run1.ExitCode -eq 0) "tool exit code 0 (got $($run1.ExitCode), log: $($run1.Log))"
    Assert-True ($run1.Seconds -le $MaxMinutes * 60) "run time $($run1.Seconds) s <= $MaxMinutes min"
    $json1 = @(Get-ChildItem -LiteralPath $out1 -Filter '*_data.json' -ErrorAction SilentlyContinue) | Select-Object -Last 1
    Assert-True ($null -ne $json1) 'JSON data file produced'
    If ($null -eq $json1) { throw 'No output to check' }
    $d = Read-JsonFile $json1.FullName
    $html1 = [System.IO.File]::ReadAllText(($json1.FullName -replace '_data\.json$', '.html'))
    $csv1 = @(Import-Csv -LiteralPath ($json1.FullName -replace '_data\.json$', '_findings.csv'))

    # ---- Structure and collectors on this Windows version ----
    Assert-True ([bool]$d.meta.isAdmin) 'tool ran with administrator rights'
    Assert-True ($html1 -match "font-family: 'DM Sans'") 'HTML report with embedded DM Sans'
    Assert-True ($csv1.Count -eq @($d.findings).Count) "CSV rows = findings ($($csv1.Count))"
    foreach ($id in @('HA-2000', 'HA-3000', 'HA-4000', 'HA-5000')) { Assert-True ($null -eq (Get-F $d $id)) "collector OK (no $id 'not collected')" }
    If (-not $isDC) {
        Assert-True ($null -eq (Get-F $d 'HA-1000')) 'accounts collector OK (no HA-1000)'
        Assert-True (@($d.inventory.accounts).Count -gt 0) "local accounts inventoried ($(@($d.inventory.accounts).Count))"
        Assert-True (@($d.inventory.admins).Count -gt 0) "Administrators members inventoried ($(@($d.inventory.admins).Count))"
    } Else { Assert-True ($null -ne (Get-F $d 'HA-1000')) 'domain controller: local accounts skipped' }
    Assert-True (@($d.inventory.ports).Count -gt 0) "listeners inventoried ($(@($d.inventory.ports).Count))"
    Assert-True (@($d.inventory.ports | Where-Object { $_.ProcessName }).Count -gt 0) 'listeners mapped to processes'
    Assert-True (@($d.inventory.software).Count -gt 0) "software inventoried ($(@($d.inventory.software).Count))"
    Assert-True (@($d.inventory.ntfs).Count -gt 0) "NTFS ACLs collected ($(@($d.inventory.ntfs).Count) entries)"
    $L = $d.inventory.logging
    $sec = @($L.eventLogs | Where-Object { $_.LogName -eq 'Security' }) | Select-Object -First 1
    Assert-True ($null -ne $sec -and [int64]$sec.MaxSizeKB -gt 0) 'Security log readable'
    Assert-True ([bool]$L.auditAvailable -and @($L.audit).Count -eq 68) 'exhaustive audit policy read (9 basic + 59 advanced)'
    Assert-True ([bool]$L.basicAvailable) 'basic audit categories read with secedit'
    If ($cs.PartOfDomain) { Assert-True ($null -ne $L.auditSources) 'GPO sources read with gpresult' }
    Assert-True ([bool]$L.agentsCollected) 'services enumerated for agent detection'
    $secSample = @($L.eventSampling | Where-Object { $_.LogName -eq 'Security' }) | Select-Object -First 1
    Assert-True ($null -ne $secSample -and -not $secSample.Error) "Security log sampled with EventLogReader ($($secSample.Scanned) events)"
    Assert-True (@($L.eventTypes).Count -gt 0) "event types observed ($(@($L.eventTypes).Count))"
    Assert-True (@($L.coverage).Count -ge 35) "key event coverage evaluated ($(@($L.coverage).Count) events)"
    $c4624 = @($L.coverage | Where-Object { $_.EventId -eq 4624 }) | Select-Object -First 1
    If ($c4624 -and $c4624.Status -ne 'Collected') { Write-Warn "4624 status is '$($c4624.Status)' (no logon in the window?)" }
    $ov = @($d.inventory.system.overview)
    Assert-True ($ov.Count -ge 20 -and [string](@($ov | Where-Object { $_.Item -eq 'Computer Name' })[0].Value) -eq $env:COMPUTERNAME) "system overview collected ($($ov.Count) items)"
    Assert-True (@($d.inventory.system.os | Where-Object { $_.Item -eq 'Update Build Revision (patch level)' -and $_.Value -match '^\d+\.\d+$' }).Count -eq 1) 'OS patch level (build.UBR) read'
    Assert-True (@($d.inventory.time.settings).Count -gt 0 -and [bool]$d.inventory.time.source) "time settings and source read ($($d.inventory.time.source))"
    Assert-True ([bool]$d.inventory.updates.historyAvailable) "Windows Update history read ($(@($d.inventory.updates.history).Count) entries)"
    Assert-True ([bool]$d.inventory.updates.hotfixesCollected) "installed hotfixes read ($(@($d.inventory.updates.hotfixes).Count))"
    Assert-True ([bool]$d.inventory.firewall.collected -and @($d.inventory.firewall.rules).Count -gt 0) "firewall profiles and $(@($d.inventory.firewall.rules).Count) inbound rules read"
    Assert-True (@($d.inventory.ports | Where-Object { $_.Exposure -ne 'Loopback' -and -not $_.Firewall }).Count -eq 0) 'every network listener has a firewall verdict'
    Assert-True ($null -ne (Get-F $d 'HA-6006')) "lifecycle evaluated: $((Get-F $d 'HA-6006').Result)"
    $cv = $d.inventory.cis
    Assert-True ($null -ne $cv -and [bool]$cv.recommendedAvailable) "CIS list for this OS found: $($cv.recommendedMachine)"
    Assert-True (@($cv.detected.userRights).Count -eq 45 -and @($cv.detected.userRights | Where-Object { $_.AssignedTo -ne 'No one' }).Count -ge 10) 'CIS 2.2: user rights read from the security policy'
    Assert-True (@($cv.detected.accountPolicies | Where-Object { $_.Key -eq 'MinimumPasswordLength' }).Count -eq 1) 'CIS 1: account policy read'
    Assert-True (@($cv.detected.securityOptions).Count -ge 20) "CIS 2.3: $(@($cv.detected.securityOptions).Count) security option values read"
    Assert-True (@($cv.detected.services).Count -ge 50) "CIS 5: $(@($cv.detected.services).Count) services listed"
    Assert-True (@($cv.detected.policiesMachine | Where-Object { $_.Cis }).Count -ge 1 -or @($cv.detected.policiesMachine).Count -eq 0) 'CIS 18: policy values labelled when present'
    If ($cs.PartOfDomain) {
        $dh = $d.inventory.domainHost
        Assert-True ($null -ne $dh -and [bool]$dh.profilesCollected) "domain-joined: user profiles read ($(@($dh.profiles).Count))"
        Assert-True ([bool]$dh.logonsCollected) "domain-joined: logon events read ($($dh.logonEventsRead) events, $(@($dh.logons).Count) groups)"
        Assert-True ($null -ne (Get-F $d 'HA-1009') -and $null -ne (Get-F $d 'HA-1010')) 'domain-joined: cached logons and machine password evaluated'
    } Else {
        Assert-True ($null -eq $d.inventory.domainHost -and $null -eq (Get-F $d 'HA-1009')) 'workgroup host: no domain-related section'
    }
    If ($SeedWeaknesses -and $seeded.Port21) {
        $p21 = @($d.inventory.ports | Where-Object { $_.LocalPort -eq 21 -and $_.Protocol -eq 'TCP' })[0]
        Assert-True ($null -ne $p21 -and [string]$p21.Firewall -like 'Not reachable*') "seeded port 21 has no inbound allow rule -> not reachable ($($p21.Firewall))"
    }
    If ($HardeningKittyPath) { Assert-True ([bool]$d.hk.available -and @($d.hk.rows).Count -gt 50) "HardeningKitty results merged ($(@($d.hk.rows).Count) checks)" }
    foreach ($e in @($d.errors)) { Write-Result 'INFO' "collection note: $($e.Collector) - $($e.Message)" }

    # ---- Canary reached the local log ----
    If ($d.canary) {
        $tok = [string]$d.canary.token
        $found = @(Get-WinEvent -FilterHashtable @{ LogName = 'Application'; Id = 999; StartTime = (Get-Date).AddHours(-1) } -ErrorAction SilentlyContinue | Where-Object { $_.Message -like "*$tok*" })
        Assert-True ($found.Count -eq 1) "canary event $tok written in the Application log"
    } Else { Assert-True $false 'canary token present in report' }

    # ---- Seeded weaknesses must be detected ----
    If ($SeedWeaknesses) {
        If ($seeded.Admin) {
            Assert-Finding $d 'HA-1002' 'Medium' $seed.Admin 'seeded local admin'
            Assert-Finding $d 'HA-1004' 'High' $seed.Admin 'seeded non-expiring admin password'
        }
        If ($seeded.NoPwd) {
            $f = Get-F $d 'HA-1005'
            If ($f -and [string]$f.Result -like "*$($seed.NoPwd)*") { Assert-True ($f.Severity -eq 'High') 'seeded password-not-required account - HA-1005 High' }
            Else { Write-Warn "HA-1005: New-LocalUser -NoPassword did not clear PasswordRequired on this build (result: $($f.Result))" }
        }
        If ($seeded.Share)    { Assert-Finding $d 'HA-4001' 'High' $seed.Share 'seeded share writable by everyone' }
        If ($seeded.Path) {
            # The finding text lists 12 folders at most ("+N more"): check the full NTFS inventory too.
            $f4102 = Get-F $d 'HA-4102'
            $inInv = @($d.inventory.ntfs | Where-Object { [string]$_.Path -eq $seeded.Path -and $_.BroadWrite -and [string]$_.Context -eq 'System PATH entry' }).Count -gt 0
            Assert-True ($null -ne $f4102 -and [string]$f4102.Severity -eq 'High' -and ([string]$f4102.Result -like "*$($seeded.Path)*" -or $inInv)) "seeded writable PATH folder - HA-4102 High and the folder is reported (finding or NTFS inventory)"
        }
        If ($seeded.Service)  {
            Assert-Finding $d 'HA-4101' 'High' $seeded.Service 'seeded writable service folder'
            Assert-Finding $d 'HA-4104' 'Medium' $seed.Service 'seeded unquoted service path'
        }
        If ($seeded.Software) { Assert-Finding $d 'HA-3108' 'High' 'WinRAR 6.24' 'seeded vulnerable WinRAR' }
        If ($seeded.Port21)   { Assert-Finding $d 'HA-2101' 'High' ':21 ' 'seeded FTP listener' }
        If ($seeded.Port5900) { Assert-Finding $d 'HA-2104' 'High' ':5900' 'seeded VNC listener' }
        If ($seeded.Audit) {
            Assert-Finding $d 'HA-5134' 'Medium' '' 'seeded Process Creation auditing disabled'
            $c4688 = @($L.coverage | Where-Object { $_.EventId -eq 4688 }) | Select-Object -First 1
            Assert-True ($null -ne $c4688 -and $c4688.Status -eq 'Not enabled') "4688 coverage 'Not enabled' (got '$($c4688.Status)')"
            Assert-Finding $d 'HA-5011' 'High' '4688' 'key event 4688 reported as not generated'
        }
        If ($seeded.Winlogbeat) {
            Assert-Finding $d 'HA-5013' 'High' 'winlogbeat.yml' 'seeded plain-text secret in forwarder config'
            $all = $html1 + [System.IO.File]::ReadAllText($json1.FullName) + ($csv1 | ConvertTo-Csv -NoTypeInformation | Out-String)
            Assert-True ($all -notmatch [regex]::Escape($seed.FakeSecret)) 'secret value absent from HTML, JSON and CSV'
            $fw = @($L.forwarders | Where-Object { $_.Agent -eq 'Elastic Winlogbeat' }) | Select-Object -First 1
            Assert-True ($null -ne $fw -and (@($fw.Channels) -join ',') -eq 'Application,Security') 'Winlogbeat channels parsed'
        }
    }

    # -----------------------------------------------------------------------
    # Run 2: pseudonymized, no event sampling
    # -----------------------------------------------------------------------
    Write-Host "`nRun 2: -Pseudonymize -SkipEventSampling" -ForegroundColor Cyan
    $out2 = Join-Path -Path $OutputPath -ChildPath 'run2_pseudo'
    $args2 = @('-OutputPath', $out2, '-Pseudonymize', '-SkipEventSampling')
    If ($HardeningKittyPath) { $args2 += @('-RunHardeningKitty', '-HardeningKittyPath', $HardeningKittyPath) }
    $run2 = Invoke-Tool -ToolArgs $args2
    Assert-True ($run2.ExitCode -eq 0) "pseudonymized run exit code 0 ($($run2.Seconds) s)"
    $files2 = @(Get-ChildItem -LiteralPath $out2 -File | Where-Object { $_.Extension -in '.html', '.json', '.csv' })
    Assert-True ($files2.Count -eq 3) 'pseudonymized outputs produced'
    $text2 = ($files2 | ForEach-Object { [System.IO.File]::ReadAllText($_.FullName) }) -join "`n"
    Assert-True ($text2 -notmatch [regex]::Escape($env:COMPUTERNAME)) "host name '$env:COMPUTERNAME' absent from pseudonymized outputs"
    If ($seeded.Admin) { Assert-True ($text2 -notmatch $seed.Admin) "account '$($seed.Admin)' absent from pseudonymized outputs" }
    If ($cs.PartOfDomain) { Assert-True ($text2 -notmatch [regex]::Escape($cs.Domain)) 'domain name absent from pseudonymized outputs' }
    Assert-True (Test-Path -LiteralPath (Join-Path -Path $out2 -ChildPath '_mapping_KEEP_ON_SITE')) 'mapping kept in a separate folder'
    Assert-True (@(Get-ChildItem -LiteralPath $out2 -File -Filter 'hardeningkitty_*').Count -eq 0) 'no raw HardeningKitty file next to the pseudonymized report'
    If ($HardeningKittyPath) { Assert-True (@(Get-ChildItem -LiteralPath (Join-Path -Path $out2 -ChildPath '_mapping_KEEP_ON_SITE') -File -Filter 'hardeningkitty_*').Count -eq 2) 'raw HardeningKitty report and log kept with the mapping' }
    Assert-True ($run2.Seconds -le $run1.Seconds + 30) "-SkipEventSampling is not slower ($($run2.Seconds) s vs $($run1.Seconds) s)"
}
catch { $Script:Fail++; Write-Result 'FAIL' "unexpected error: $($_.Exception.Message)" }
finally {
    foreach ($l in $listeners) { try { $l.Stop() } catch { Write-Warn "listener stop: $($_.Exception.Message)" } }
    If ($Script:Cleanup.Count) { Write-Host "`nRemoving seeded changes..." -ForegroundColor Cyan }
    for ($i = $Script:Cleanup.Count - 1; $i -ge 0; $i--) {
        $c = $Script:Cleanup[$i]
        try { & $c.Action; Write-Result 'INFO' "cleanup: $($c.Name) removed" } catch { $Script:Fail++; Write-Result 'FAIL' "cleanup: $($c.Name) - $($_.Exception.Message)" }
    }
}

# ---------------------------------------------------------------------------
# Summary
# ---------------------------------------------------------------------------
$verdict = If ($Script:Fail -eq 0) { 'PASSED' } Else { 'FAILED' }
$md = @("## HardenAudit integration - $verdict", '', "**Environment:** $envLine", '',
        "Assertions: $($Script:Pass) passed, $($Script:Fail) failed, $($Script:Warn) warnings", '', '| Status | Check |', '|---|---|') + $Script:Lines
$mdText = $md -join "`n"
[System.IO.File]::WriteAllText((Join-Path -Path $OutputPath -ChildPath 'summary.md'), $mdText)
If ($env:GITHUB_STEP_SUMMARY) { Add-Content -LiteralPath $env:GITHUB_STEP_SUMMARY -Value $mdText }
Write-Host "`n$verdict - $($Script:Pass) passed, $($Script:Fail) failed, $($Script:Warn) warnings. Results: $OutputPath" -ForegroundColor $(If ($Script:Fail) { 'Red' } Else { 'Green' })
exit $Script:Fail
