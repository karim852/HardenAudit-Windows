#Requires -Version 5.1
<#
.SYNOPSIS
    Offline test suite for HardenAudit.

.DESCRIPTION
    Loads Invoke-HardenAudit.ps1 without running it (dot-sourcing), replaces every
    Windows-specific cmdlet with a mock (functions take precedence over cmdlets), and runs the
    complete assessment on fictional hosts:

      S1  weak workstation        expected failures in every category
      S2  hardened workstation    expected passes
      S3  every collector fails   the run must complete and report "not collected"
      S4  domain controller       local accounts skipped, Kerberos key events evaluated
      S5  non-administrator       Security log / audit policy unreadable -> Info, no false pass
      S6  pseudonymization        names replaced in data, audit texts untouched
      S8-S14                      HardeningKitty call, workgroup, LAPS sources, failing check, ADSI, region, launcher
    plus unit tests of the helpers, the forwarder parsers and the HTML/JSON output.

    No real system data is read and nothing is written outside a temporary folder.
    Runs on Windows PowerShell 5.1 and PowerShell 7 (Windows, Linux, macOS).

.EXAMPLE
    .\tests\Invoke-HATests.ps1
    .\tests\Invoke-HATests.ps1 -KeepOutput      # keep the generated reports for review
#>
[CmdletBinding()]
Param (
    [string] $ScriptPath,
    [switch] $KeepOutput
)
# Windows PowerShell 5.1 leaves $PSScriptRoot empty in param() defaults when run with -File:
# resolve the default here, in the script body.
If (-not $ScriptPath) {
    $here = $PSScriptRoot
    If (-not $here) { $here = Split-Path -Path $MyInvocation.MyCommand.Path -Parent }
    $ScriptPath = Join-Path -Path (Split-Path -Path $here -Parent) -ChildPath 'Invoke-HardenAudit.ps1'
}

$Script:Pass = 0
$Script:Fail = 0
$Script:FailList = New-Object System.Collections.Generic.List[string]
$Script:Scenario = ''

Function Assert-True {
    Param ([bool] $Condition, [string] $Message)
    If ($Condition) { $Script:Pass++ }
    Else {
        $Script:Fail++; $Script:FailList.Add("[$($Script:Scenario)] $Message"); Write-Host "    FAIL: $Message" -ForegroundColor Red
        # On GitHub Actions, also raise an annotation so the failure is visible on the run page
        If ($env:GITHUB_ACTIONS -eq 'true') { Write-Host ("::error title=Test failure::[{0}] {1}" -f $Script:Scenario, ($Message -replace '[\r\n]+', ' ')) }
    }
}
Function Assert-Equal {
    Param ($Expected, $Actual, [string] $Message)
    Assert-True -Condition ("$Expected" -eq "$Actual") -Message "$Message (expected '$Expected', got '$Actual')"
}
Function Get-TF { Param ([string] $Id) return @($Script:Findings | Where-Object { $_.ID -eq $Id }) | Select-Object -First 1 }
Function Assert-Sev {
    Param ([string] $Id, [string] $Severity)
    $f = Get-TF $Id
    If ($null -eq $f) { Assert-True $false "$Id exists"; return }
    Assert-Equal $Severity $f.Severity "$Id severity"
}
Function Start-Scenario { Param ([string] $Name) $Script:Scenario = $Name; Write-Host "  - $Name" -ForegroundColor Cyan }

# ---------------------------------------------------------------------------
# Environment: temporary folders and fake Windows environment variables
# ---------------------------------------------------------------------------
$OutRoot = Join-Path -Path ([System.IO.Path]::GetTempPath()) -ChildPath ('hardenaudit_tests_' + [guid]::NewGuid().ToString('N'))
New-Item -Path $OutRoot -ItemType Directory -Force | Out-Null
$TmpDir = Join-Path -Path $OutRoot -ChildPath 'tmp'
New-Item -Path $TmpDir -ItemType Directory -Force | Out-Null
$PackageDir = Split-Path -Path $ScriptPath -Parent

$savedEnv = @{}
$fakeEnv = @{
    SystemRoot = 'C:\Windows'; ProgramFiles = 'C:\Program Files'; 'ProgramFiles(x86)' = 'C:\Program Files (x86)'
    ProgramData = 'C:\ProgramData'; SystemDrive = 'C:'; COMPUTERNAME = 'WKS-TEST-01'; USERDOMAIN = 'CORPTEST'
    USERNAME = 'auditor1'; TEMP = $TmpDir
}
foreach ($k in $fakeEnv.Keys) { $savedEnv[$k] = [Environment]::GetEnvironmentVariable($k); [Environment]::SetEnvironmentVariable($k, $fakeEnv[$k]) }

$env:HA_NO_OPEN = '1'    # the scenarios must never open a browser
Write-Host "HardenAudit test suite - PowerShell $($PSVersionTable.PSVersion)" -ForegroundColor White
Write-Host "Output folder: $OutRoot"

# Load the functions without running the assessment.
. $ScriptPath -OutputPath $OutRoot
$ErrorActionPreference = 'Continue'

# ---------------------------------------------------------------------------
# Mocks (functions take precedence over cmdlets of the same name)
# ---------------------------------------------------------------------------
$Script:M = @{}
$Script:RealPrefixes = @($OutRoot, $PackageDir, [System.IO.Path]::GetTempPath())

Function Test-IsRealPath { Param ([string] $P) foreach ($r in $Script:RealPrefixes) { If ($P -and $P.StartsWith($r, [StringComparison]::OrdinalIgnoreCase)) { return $true } }; return $false }
Function Test-MockFail { Param ([string] $Name) return ($Script:M.FailAll -or ($Script:M.ContainsKey('Fail') -and $Script:M.Fail -contains $Name)) }

Function Test-Path {
    Param ([string] $Path, [string] $LiteralPath, [string] $PathType)
    $p = $LiteralPath; If (-not $p) { $p = $Path }
    If (Test-IsRealPath $p) {
        If ($PathType) { return (Microsoft.PowerShell.Management\Test-Path -LiteralPath $p -PathType $PathType) }
        return (Microsoft.PowerShell.Management\Test-Path -LiteralPath $p)
    }
    If ($Script:M.FailAll) { return $false }
    foreach ($e in @($Script:M.Paths)) { If ($e -ieq $p) { return $true } }
    return $false
}
Function Test-HAIsWindows { return $true }
Function Test-HAIsAdmin { return [bool]$Script:M.IsAdmin }
Function Get-HAMachinePath { return $Script:M.MachinePath }
Function Resolve-HASid { Param ([string] $Sid) If ($Script:M.SidNames.ContainsKey($Sid)) { return $Script:M.SidNames[$Sid] }; return $Sid }
Function Resolve-HAAccountSid { Param ([string] $Account) foreach ($k in $Script:M.SidNames.Keys) { If ($Script:M.SidNames[$k] -ieq $Account) { return $k } }; return '' }

Function Get-CimInstance {
    Param ([string] $ClassName, [string] $Namespace)
    If (Test-MockFail 'Cim') { throw 'mock: CIM unavailable' }
    Switch ($ClassName) {
        'Win32_OperatingSystem' { return $Script:M.Os }
        'Win32_ComputerSystem'  { return [pscustomobject]@{ Name = 'WKS-TEST-01'; Domain = $Script:M.Domain; PartOfDomain = $Script:M.PartOfDomain; DomainRole = $Script:M.DomainRole
                                                           Manufacturer = 'VMware, Inc.'; Model = 'VMware Virtual Platform'; NumberOfProcessors = 1; NumberOfLogicalProcessors = 4
                                                           TotalPhysicalMemory = 12884901888; UserName = 'CORPTEST\jdoe' } }
        'Win32_Process'         { return $Script:M.Processes }
        { $_ -in @('Win32_BIOS', 'Win32_SystemEnclosure', 'Win32_Processor', 'Win32_VideoController', 'Win32_LogicalDisk', 'Win32_QuickFixEngineering', 'Win32_UserProfile') } {
            If ($Script:M.Cim.ContainsKey($ClassName)) { return $Script:M.Cim[$ClassName] }; return @() }
        'Win32_Service'         { return $Script:M.Services }
        'AntiVirusProduct'      { return @($Script:M.AV | ForEach-Object { [pscustomobject]@{ displayName = $_ } }) }
    }
}
Function Get-LocalUser { If (Test-MockFail 'LocalUser') { throw 'mock: Get-LocalUser failed' }; return $Script:M.Users }
Function Get-LocalGroupMember { Param ([string] $SID) If (Test-MockFail 'LocalGroupMember') { throw 'mock: Failed to compare two elements in the array' }; return $Script:M.Admins }
Function Get-LocalGroup { Param ([string] $SID) If (Test-MockFail 'LocalGroup') { throw 'mock: Get-LocalGroup failed' }; return [pscustomobject]@{ Name = 'Administrators' } }
Function Get-NetTCPConnection { Param ([string] $State) If (Test-MockFail 'Net') { throw 'mock: NetTCPIP module unavailable' }; return $Script:M.Tcp }
Function Get-NetUDPEndpoint { If (Test-MockFail 'Net') { throw 'mock: NetTCPIP module unavailable' }; return $Script:M.Udp }
Function Get-SmbShare { If (Test-MockFail 'Smb') { throw 'mock: SMB unavailable' }; return $Script:M.Shares }
Function Get-SmbShareAccess { Param ([string] $Name) return @($Script:M.ShareAccess | Where-Object { $_.Name -eq $Name }) }
Function Get-MpComputerStatus { If ($null -eq $Script:M.Mp -or (Test-MockFail 'Mp')) { throw 'mock: Defender not available' }; return $Script:M.Mp }

Function Get-ItemProperty {
    Param ([string] $Path, [string] $Name)
    If ($Script:M.FailAll) { return $null }
    If ($Path -like '*\Uninstall\*') { If ($Script:M.Uninstall.ContainsKey($Path)) { return $Script:M.Uninstall[$Path] }; return }
    If (-not $Name) { If ($Script:M.RegKeys.ContainsKey($Path)) { return $Script:M.RegKeys[$Path] }; throw "mock: key not found $Path" }
    $key = "$Path|$Name"
    If ($Script:M.Reg.ContainsKey($key)) { return [pscustomobject]@{ $Name = $Script:M.Reg[$key] } }
    throw "mock: registry value not found $key"
}
Function Get-Service {
    Param ([string] $Name)
    If ((Test-MockFail 'Svc') -or -not $Script:M.Svc.ContainsKey($Name)) { throw "mock: service $Name not found" }
    return $Script:M.Svc[$Name]
}
Function Invoke-HAW32tm {
    Param ([string[]] $Arguments)
    $k = $Arguments -join ' '
    If ((Test-MockFail 'W32tm') -or -not $Script:M.W32tm.ContainsKey($k)) { throw 'mock: w32tm failed' }
    return $Script:M.W32tm[$k]
}
Function Get-HAUpdateHistory {
    Param ([int] $Max)
    If ((Test-MockFail 'WUA') -or $null -eq $Script:M.History) { throw 'mock: Windows Update Agent unavailable' }
    return @($Script:M.History | ForEach-Object {
        [pscustomobject][ordered]@{ Date = (Format-HADate (Get-Date).AddDays(-$_.Ago)); Title = $_.Title; KB = ''; Kind = (Get-HAUpdateKind $_.Title); Operation = 'Installation'; Result = $_.Result; HResult = '0x00000000' } })
}
Function Read-HALogonEvents {
    Param ([int] $Days, [int] $Max)
    If ((Test-MockFail 'LogonEvents') -or $null -eq $Script:M.Logons) { throw 'mock: Security log not readable' }
    $out = @()
    foreach ($l in $Script:M.Logons) { for ($i = 0; $i -lt $l.N; $i++) {
        $out += [pscustomobject]@{ Id = $l.Id; Time = (Get-Date).AddHours(-($l.H + $i)); UserSid = $l.Sid; User = $l.User; Domain = $l.Dom; LogonType = $l.Type; Workstation = $l.Ws; Ip = $l.Ip; SubStatus = '' } } }
    return $out
}
Function Confirm-SecureBootUEFI { If ($null -eq $Script:M.SecureBoot) { throw 'mock: Cmdlet not supported on this platform' }; return $Script:M.SecureBoot }
Function Get-NetFirewallProfile { If (Test-MockFail 'Fw') { throw 'mock: firewall unavailable' }; return $Script:M.FwProfiles }
Function Get-NetConnectionProfile { return @($Script:M.NetCategories | ForEach-Object { [pscustomobject]@{ NetworkCategory = $_ } }) }
Function Get-NetFirewallRule { If (Test-MockFail 'Fw') { throw 'mock: firewall unavailable' }
    return @($Script:M.FwRules | ForEach-Object { [pscustomobject]@{ Name = $_.Id; InstanceID = $_.Id; DisplayName = $_.Name; Action = $_.Action; Profile = $_.Profile; DisplayGroup = ''; PolicyStoreSourceType = $_.Source } }) }
Function Get-NetFirewallPortFilter { return @($Script:M.FwRules | ForEach-Object { [pscustomobject]@{ InstanceID = $_.Id; Protocol = $_.Protocol; LocalPort = $_.LocalPort } }) }
Function Get-NetFirewallApplicationFilter { return @($Script:M.FwRules | ForEach-Object { [pscustomobject]@{ InstanceID = $_.Id; Program = $_.Program } }) }
Function Get-NetFirewallServiceFilter { return @($Script:M.FwRules | ForEach-Object { [pscustomobject]@{ InstanceID = $_.Id; Service = $_.Service } }) }
Function Get-NetFirewallAddressFilter { return @($Script:M.FwRules | ForEach-Object { [pscustomobject]@{ InstanceID = $_.Id; RemoteAddress = $_.RemoteAddress } }) }
Function Get-Item {
    Param ([string] $Path)
    If ($Path -like '*EventForwarding\SubscriptionManager' -and @($Script:M.Wef).Count -gt 0) {
        $o = [pscustomobject]@{ Values = @($Script:M.Wef) }
        $o | Add-Member -MemberType ScriptMethod -Name GetValueNames -Value { @(for ($i = 1; $i -le $this.Values.Count; $i++) { "$i" }) }
        $o | Add-Member -MemberType ScriptMethod -Name GetValue -Value { Param ($n) $this.Values[[int]$n - 1] }
        return $o
    }
    throw "mock: key not found $Path"
}
Function Get-ChildItem {
    Param ([string] $Path, [string] $LiteralPath, [switch] $Directory, [switch] $Force)
    If ($Script:M.FailAll) { throw 'mock: Get-ChildItem failed' }
    If ($Path -eq 'Registry::HKEY_USERS') { return @($Script:M.UserHives | ForEach-Object { [pscustomobject]@{ PSChildName = $_ } }) }
    If ($LiteralPath -like '*\Users') { return @($Script:M.Profiles | ForEach-Object { [pscustomobject]@{ Name = $_ } }) }
    return @()
}
Function Get-Acl {
    Param ([string] $LiteralPath)
    If (-not $Script:M.Acls.ContainsKey($LiteralPath)) { throw "mock: access denied on $LiteralPath" }
    $o = [pscustomobject]@{ Rules = $Script:M.Acls[$LiteralPath] }
    $o | Add-Member -MemberType ScriptMethod -Name GetAccessRules -Value { Param ($a, $b, $c) return $this.Rules }
    return $o
}
Function Get-WinEvent {
    Param ([string] $ListLog, [string] $LogName, [int] $MaxEvents, [hashtable] $FilterHashtable)
    If ($ListLog) {
        If (-not $Script:M.Logs.ContainsKey($ListLog) -or (Test-MockFail "Log:$ListLog")) { throw "mock: no event log $ListLog" }
        $l = $Script:M.Logs[$ListLog]
        return [pscustomobject]@{ IsEnabled = $l.Enabled; MaximumSizeInBytes = [int64]$l.KB * 1024; LogMode = 'Circular'; RecordCount = $l.Records }
    }
    If ($FilterHashtable) {
        $hits = @($Script:M.Cleared | Where-Object { $_.Log -eq $FilterHashtable.LogName -and $_.Id -eq $FilterHashtable.Id })
        If ($hits.Count -eq 0) { throw 'mock: No events were found that match the specified selection criteria.' }
        return @($hits | ForEach-Object {
            $e = [pscustomobject]@{ TimeCreated = (Get-Date).AddDays(-$_.DaysAgo); User = $_.User }
            $e | Add-Member -MemberType ScriptMethod -Name ToXml -Value { "<Event><UserData><LogFileCleared><SubjectUserName>$($this.User)</SubjectUserName></LogFileCleared></UserData></Event>" }
            $e
        })
    }
    If ($LogName) {
        If (-not $Script:M.Logs.ContainsKey($LogName) -or $null -eq $Script:M.Logs[$LogName].LastH -or (Test-MockFail "Log:$LogName")) { throw 'mock: no events' }
        return [pscustomobject]@{ TimeCreated = (Get-Date).AddHours(-$Script:M.Logs[$LogName].LastH) }
    }
}
Function Read-HAEventIds {
    Param ([string] $LogName, [int] $Days, [int] $Max)
    If (Test-MockFail "Read:$LogName") { throw 'mock: EventLogReader failed' }
    $stats = @{}; $n = 0
    If ($Script:M.EventStats.ContainsKey($LogName)) {
        foreach ($id in $Script:M.EventStats[$LogName].Keys) {
            $v = $Script:M.EventStats[$LogName][$id]
            $stats[[int]$id] = @{ Hits = $v[0]; Newest = (Get-Date).AddHours(-$v[1]); Oldest = (Get-Date).AddDays(-$v[2]) }
            $n += $v[0]
        }
    }
    return @{ Scanned = [Math]::Min($n, $Max); Truncated = ($n -ge $Max); Stats = $stats }
}
Function Invoke-HAAuditpolBackup {
    Param ([string] $File)
    If (Test-MockFail 'Auditpol') { throw 'mock: auditpol requires elevation' }
    $lines = @('Machine Name,Policy Target,Subcategory,Subcategory GUID,Inclusion Setting,Exclusion Setting,Setting Value')
    foreach ($g in $Script:M.Audit.Keys) { $lines += "WKS-TEST-01,System,Sub,$g,x,,$($Script:M.Audit[$g])" }
    $lines += 'WKS-TEST-01,,Option:CrashOnAuditFail,,Disabled,,0'
    [System.IO.File]::WriteAllLines($File, $lines)
}
Function Invoke-HASeceditExport {
    Param ([string] $File, [string[]] $Areas = @('SECURITYPOLICY'))
    If (Test-MockFail 'Secedit') { throw 'mock: secedit requires elevation' }
    $lines = @('[Unicode]', 'Unicode=yes', '[System Access]', 'MinimumPasswordLength = 14', '[Event Audit]')
    foreach ($k in @('AuditSystemEvents', 'AuditLogonEvents', 'AuditObjectAccess', 'AuditPrivilegeUse', 'AuditPolicyChange', 'AuditAccountManage', 'AuditProcessTracking', 'AuditDSAccess', 'AuditAccountLogon')) {
        $v = 0; If ($Script:M.Basic.ContainsKey($k)) { $v = $Script:M.Basic[$k] }
        $lines += "$k = $v"
    }
    If ($Script:M.SecPol) {
        $sa = @(); foreach ($k in $Script:M.SecPol.SystemAccess.Keys) { $sa += "$k = $($Script:M.SecPol.SystemAccess[$k])" }
        $lines = @($lines[0], $lines[1], '[System Access]') + $sa + @($lines | Select-Object -Skip 4)
        If ($Areas -contains 'USER_RIGHTS') { $lines += '[Privilege Rights]'; foreach ($k in $Script:M.SecPol.Rights.Keys) { $lines += "$k = $($Script:M.SecPol.Rights[$k])" } }
        $lines += '[Registry Values]'; $lines += $Script:M.SecPol.RegistryValues
    } Else { $lines += @('[Registry Values]', 'MACHINE\System\x=4,1') }
    [System.IO.File]::WriteAllText($File, ($lines -join "`r`n"), [System.Text.Encoding]::Unicode)   # secedit writes UTF-16
}
Function Invoke-HAGpresult {
    Param ([string] $File)
    If ((Test-MockFail 'Gpresult') -or -not $Script:M.GpXml) { throw 'mock: gpresult failed' }
    [System.IO.File]::WriteAllText($File, $Script:M.GpXml, [System.Text.Encoding]::Unicode)
}
Function Get-HARegistryTree { Param ([string] $Path, [string] $Scope, [int] $Max) If ($Script:M.Tree.ContainsKey($Path)) { return @($Script:M.Tree[$Path] | ForEach-Object { [pscustomobject]@{ Scope = $Scope; Key = $_[0]; Name = $_[1]; Value = $_[2] } }) }; return @() }
Function Get-MpPreference { If ($null -eq $Script:M.Asr) { throw 'mock: Defender not available' }; return [pscustomobject]@{ AttackSurfaceReductionRules_Ids = @($Script:M.Asr.Keys); AttackSurfaceReductionRules_Actions = @($Script:M.Asr.Values) } }
Function Get-HAFileText { Param ([string] $Path) If ($Script:M.Files.ContainsKey($Path)) { return $Script:M.Files[$Path] }; return $null }
Function Find-HAFiles { Param ([string] $Root, [string] $Filter) $k = "$Root|$Filter"; If ($Script:M.Find.ContainsKey($k)) { return @($Script:M.Find[$k]) }; return @() }

# ---------------------------------------------------------------------------
# Fictional host builders
# ---------------------------------------------------------------------------
$FSR = [System.Security.AccessControl.FileSystemRights]
Function New-Ace {
    Param ([string] $Sid, $Rights, [string] $Type = 'Allow', [string] $Prop = 'None')
    return [pscustomobject]@{
        IdentityReference = [pscustomobject]@{ Value = $Sid }
        FileSystemRights  = [Enum]::ToObject([System.Security.AccessControl.FileSystemRights], [int]$Rights)   # allows generic bits like real ACLs
        AccessControlType = [System.Security.AccessControl.AccessControlType]$Type
        IsInherited       = $false
        PropagationFlags  = [System.Security.AccessControl.PropagationFlags]$Prop
    }
}
$RW  = [int]($FSR::Modify -bor $FSR::Synchronize)            # 1245631
$RX  = [int]($FSR::ReadAndExecute -bor $FSR::Synchronize)    # 1179817
$FC  = [int]$FSR::FullControl
$DOM = 'S-1-5-21-1000-2000-3000'
$LOC = 'S-1-5-21-4000-5000-6000'
Function New-User {
    Param ($Name, $Rid, $Enabled, $LastDays, $PwdDays, $Never, $Req = $true)
    $o = [pscustomobject]@{
        Name = $Name; SID = [pscustomobject]@{ Value = "$LOC-$Rid" }; Enabled = $Enabled
        LastLogon = $(If ($null -ne $LastDays) { (Get-Date).AddDays(-$LastDays) } Else { $null })
        PasswordLastSet = (Get-Date).AddDays(-$PwdDays)
        PasswordExpires = $(If ($Never) { $null } Else { (Get-Date).AddDays(30) })
        PasswordRequired = $Req
    }
    return $o
}
Function New-Member { Param ($Name, $Class, $Source, $Sid) return [pscustomobject]@{ Name = $Name; ObjectClass = $Class; PrincipalSource = $Source; SID = [pscustomobject]@{ Value = $Sid } } }
Function New-Svc { Param ($Name, $Display, $State, $ProcId, $PathName) return [pscustomobject]@{ Name = $Name; DisplayName = $Display; State = $State; StartMode = 'Auto'; ProcessId = $ProcId; PathName = $PathName; StartName = 'LocalSystem' } }
Function New-Proc { Param ($ProcId, $Name, $Path) return [pscustomobject]@{ ProcessId = $ProcId; Name = $Name; ExecutablePath = $Path } }
Function New-Ep { Param ($Addr, $Port, $ProcId) return [pscustomobject]@{ LocalAddress = $Addr; LocalPort = $Port; OwningProcess = $ProcId } }
Function New-Sw { Param ([hashtable] $P) return (New-Object -TypeName PSObject -Property $P) }

$GuidLogon = '{0CCE9215-69AE-11D9-BED3-505054503030}'
$AllAudit = @{}
foreach ($e in $Script:AuditSubcategories) { If ($e.Cis -gt 0) { $AllAudit[$e.Guid] = $e.Cis } }   # exact CIS L1 values (all roles)

Function New-GpXml {
    # Builds a gpresult /x document (structure of the Rsop schema, namespaces as produced by Windows).
    Param ([hashtable[]] $Gpos, [hashtable[]] $Advanced = @(), [hashtable[]] $Basic = @())
    $sb = New-Object System.Text.StringBuilder
    [void]$sb.Append('<?xml version="1.0" encoding="utf-16"?><Rsop xmlns:xsd="http://www.w3.org/2001/XMLSchema" xmlns:xsi="http://www.w3.org/2001/XMLSchema-instance" xmlns="http://www.microsoft.com/GroupPolicy/Rsop"><ComputerResults>')
    foreach ($g in $Gpos) { [void]$sb.Append("<GPO><Name>$($g.Name)</Name><Path><Identifier xmlns=`"http://www.microsoft.com/GroupPolicy/Types`">$($g.Id)</Identifier><Domain xmlns=`"http://www.microsoft.com/GroupPolicy/Types`">corptest.local</Domain></Path></GPO>") }
    [void]$sb.Append('<ExtensionData><Extension xmlns:q1="http://www.microsoft.com/GroupPolicy/Settings/Auditing" xsi:type="q1:AuditSettings" xmlns="http://www.microsoft.com/GroupPolicy/Settings">')
    foreach ($a in $Advanced) { [void]$sb.Append("<q1:AuditSetting><GPO><Identifier xmlns=`"http://www.microsoft.com/GroupPolicy/Types`">$($a.Gpo)</Identifier></GPO><Precedence>$($a.Prec)</Precedence><q1:PolicyTarget>System</q1:PolicyTarget><q1:SubcategoryName>x</q1:SubcategoryName><q1:SubcategoryGuid>$($a.Guid.ToLower())</q1:SubcategoryGuid><q1:SettingValue>$($a.Value)</q1:SettingValue></q1:AuditSetting>") }
    [void]$sb.Append('</Extension><Name>Advanced Audit Configuration</Name></ExtensionData>')
    [void]$sb.Append('<ExtensionData><Extension xmlns:q2="http://www.microsoft.com/GroupPolicy/Settings/Security" xsi:type="q2:SecuritySettings" xmlns="http://www.microsoft.com/GroupPolicy/Settings">')
    foreach ($b in $Basic) { [void]$sb.Append("<q2:Audit><GPO><Identifier xmlns=`"http://www.microsoft.com/GroupPolicy/Types`">$($b.Gpo)</Identifier></GPO><Precedence>$($b.Prec)</Precedence><q2:Name>$($b.Name)</q2:Name><q2:SuccessAttempts>$($b.S)</q2:SuccessAttempts><q2:FailureAttempts>$($b.F)</q2:FailureAttempts></q2:Audit>") }
    [void]$sb.Append('</Extension><Name>Security</Name></ExtensionData></ComputerResults></Rsop>')
    return $sb.ToString()
}
$GpoAudit = '{11111111-AAAA-BBBB-CCCC-000000000001}'; $GpoOld = '{11111111-AAAA-BBBB-CCCC-000000000002}'; $GpoCis = '{11111111-AAAA-BBBB-CCCC-000000000003}'
foreach ($k in $Script:KeyEvents) { If ($k.ContainsKey('Guid') -and $k.Guid) { $AllAudit[$k.Guid] = 3 } }

$UninstallX64 = 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\*'
$UninstallUser = "Registry::HKEY_USERS\$LOC-1001\Software\Microsoft\Windows\CurrentVersion\Uninstall\*"
$Xss = '<script>alert(1)</script></script><img src=x onerror=alert(2)>'

Function New-FwRule { Param ($Id, $Name, $Action, $FwProfile, $Protocol, $LocalPort, $Program, $Service, $Remote, $Source = 'Local')
    return @{ Id = $Id; Name = $Name; Action = $Action; Profile = $FwProfile; Protocol = $Protocol; LocalPort = $LocalPort; Program = $Program; Service = $Service; RemoteAddress = $Remote; Source = $Source } }
Function New-FwProfile { Param ($Name, $Enabled) return [pscustomobject]@{ Name = $Name; Enabled = $Enabled; DefaultInboundAction = 'Block'; DefaultOutboundAction = 'Allow'; LogAllowed = 'False'; LogBlocked = 'True' } }
$NmapFile = Join-Path -Path $OutRoot -ChildPath 'scan.xml'
[System.IO.File]::WriteAllText($NmapFile, ('<?xml version="1.0"?><!DOCTYPE nmaprun><nmaprun scanner="nmap" args="nmap -p- -sS -sV -oX scan.xml 10.0.0.5">' +
    '<host><address addr="10.0.0.5" addrtype="ipv4"/><ports>' +
    '<port protocol="tcp" portid="21"><state state="open"/><service name="ftp" product="Microsoft ftpd"/></port>' +
    '<port protocol="tcp" portid="3389"><state state="open"/><service name="ms-wbt-server"/></port>' +
    '<port protocol="tcp" portid="8080"><state state="open"/><service name="http-proxy"/></port>' +
    '<port protocol="tcp" portid="7070"><state state="filtered"/></port></ports></host></nmaprun>'))

Function New-Lg { Param ($Id, $User, $Dom, $Type, $N, $Sid, $Ip = '-', $Ws = '-', $H = 1) return @{ Id = $Id; User = $User; Dom = $Dom; Type = $Type; N = $N; Sid = $Sid; Ip = $Ip; Ws = $Ws; H = $H } }
Function New-Prof { Param ($Sid, $Path, $Days, $Loaded = $false) return [pscustomobject]@{ SID = $Sid; LocalPath = $Path; LastUseTime = (Get-Date).AddDays(-$Days); Loaded = $Loaded; Special = $false } }

$CisCsv = Join-Path -Path $OutRoot -ChildPath 'hk_cis_2016.csv'
$cisSrc = Join-Path -Path (Join-Path -Path (Join-Path -Path $PackageDir -ChildPath 'HardeningKitty') -ChildPath 'lists') -ChildPath 'finding_list_cis_microsoft_windows_server_2016_1607_3.0.0_machine.csv'
$i = 0
@(Import-Csv -LiteralPath $cisSrc | ForEach-Object {
    $i++; $rowOk = ($i % 3 -ne 0)
    [pscustomobject][ordered]@{ ID = $_.ID; Category = $_.Category; Name = $_.Name; Severity = $(If ($rowOk) { 'Passed' } Else { $_.Severity }); Result = 'x'; Recommended = $_.RecommendedValue
                                TestResult = $(If ($rowOk) { 'Passed' } Else { 'Failed' }); SeverityFinding = $_.Severity; DefaultValue = ''; Filter = '' }
}) | Export-Csv -LiteralPath $CisCsv -NoTypeInformation

Function New-BaseState {
    return @{
        FailAll = $false; Fail = @(); IsAdmin = $true; Domain = 'corptest.local'; PartOfDomain = $true; DomainRole = 1
        Paths = @(); Acls = @{}; Reg = @{}; Uninstall = @{}; UserHives = @(); Profiles = @('Public', 'Default', 'auditor1')
        Users = @(); Admins = @(); Processes = @(); Services = @(); Tcp = @(); Udp = @(); Shares = @(); ShareAccess = @()
        Logs = @{}; Cleared = @(); EventStats = @{}; Audit = @{}; Wef = @(); Mp = $null; AV = @(); Files = @{}; Find = @{}; Basic = @{}; GpXml = $null
        MachinePath = 'C:\Windows\system32;C:\Windows'
        Os = [pscustomobject]@{ Caption = 'Microsoft Windows 11 Enterprise'; Version = '10.0.26100'; BuildNumber = '26100'; ProductType = 1; OSArchitecture = '64-bit'
                                LastBootUpTime = (Get-Date).AddDays(-3); InstallDate = (Get-Date).AddDays(-400); RegisteredUser = 'Windows User'; Organization = ''
                                SerialNumber = '00329-00000-00003-AA111'; OSLanguage = 1033; Locale = '040c'; WindowsDirectory = 'C:\Windows'; SystemDirectory = 'C:\Windows\system32'
                                ServicePackMajorVersion = 0; ServicePackMinorVersion = 0; Description = '' }
        Cim = @{}; RegKeys = @{}; Svc = @{}; W32tm = @{}; History = $null; SecureBoot = $null; FwProfiles = @(); FwRules = @(); NetCategories = @(); Logons = $null; SecPol = $null; Tree = @{}; Asr = $null
        SidNames = @{ 'S-1-1-0' = 'Everyone'; 'S-1-5-11' = 'NT AUTHORITY\Authenticated Users'; 'S-1-5-32-545' = 'BUILTIN\Users'
                      'S-1-5-32-544' = 'BUILTIN\Administrators'; 'S-1-5-32-546' = 'BUILTIN\Guests'; 'S-1-5-18' = 'NT AUTHORITY\SYSTEM'
                      'S-1-3-0' = 'CREATOR OWNER'; "$DOM-1305" = 'CORPTEST\GG-Finance-RW' }
    }
}

Function New-WeakState {
    $m = New-BaseState
    $m.Users = @(
        (New-User 'Administrator' 500 $true 200 500 $true)
        (New-User 'Guest' 501 $false $null 900 $true $false)
        (New-User 'jdoe' 1001 $true 1 400 $true)
        (New-User 'service' 1002 $true $null 900 $true)
        (New-User 'tempuser' 1003 $true 100 100 $false $false)
    )
    $m.Admins = @(
        (New-Member 'WKS-TEST-01\Administrator' 'User' 'Local' "$LOC-500")
        (New-Member 'CORPTEST\Domain Admins' 'Group' 'ActiveDirectory' "$DOM-512")
        (New-Member 'CORPTEST\GG-Helpdesk' 'Group' 'ActiveDirectory' "$DOM-1210")
        (New-Member 'WKS-TEST-01\jdoe' 'User' 'Local' "$LOC-1001")
        (New-Member 'WKS-TEST-01\service' 'User' 'Local' "$LOC-1002")
        (New-Member "$DOM-1107" 'User' 'Unknown' "$DOM-1107")
    )
    $m.Processes = @(
        (New-Proc 4 'System' $null); (New-Proc 900 'inetinfo.exe' 'C:\Windows\system32\inetsrv\inetinfo.exe')
        (New-Proc 1240 'svchost.exe' 'C:\Windows\system32\svchost.exe'); (New-Proc 4410 'TeamViewer_Service.exe' 'C:\Program Files\TeamViewer\TeamViewer_Service.exe')
        (New-Proc 7720 'AnyDesk.exe' 'C:\Users\jdoe\Downloads\AnyDesk.exe'); (New-Proc 1730 'svchost.exe' 'C:\Windows\system32\svchost.exe')
        (New-Proc 2210 'snmp.exe' 'C:\Windows\System32\snmp.exe')
    )
    $m.Services = @(
        (New-Svc 'FTPSVC' 'Microsoft FTP Service' 'Running' 900 'C:\Windows\system32\inetsrv\inetinfo.exe')
        (New-Svc 'TermService' 'Remote Desktop Services' 'Running' 1240 'C:\Windows\System32\svchost.exe -k NetworkService')
        (New-Svc 'Dnscache' 'DNS Client' 'Running' 1730 'C:\Windows\system32\svchost.exe -k NetworkService -p')
        (New-Svc 'SNMP' 'SNMP Service' 'Running' 2210 'C:\Windows\System32\snmp.exe')
        (New-Svc 'TeamViewer' 'TeamViewer' 'Running' 4410 '"C:\Program Files\TeamViewer\TeamViewer_Service.exe"')
        (New-Svc 'VendorXSvc' 'VendorX Backup Agent' 'Running' 3100 'C:\Program Files\VendorX Agent\bin\vx agent.exe -service')
        (New-Svc 'Sense' 'Windows Defender Advanced Threat Protection Service' 'Stopped' 0 '"C:\Program Files\Windows Defender Advanced Threat Protection\MsSense.exe"')
        (New-Svc 'WinDefend' 'Microsoft Defender Antivirus Service' 'Running' 3300 '"C:\ProgramData\Microsoft\Windows Defender\Platform\4.18\MsMpEng.exe"')
        (New-Svc 'SplunkForwarder' 'SplunkForwarder Service' 'Running' 3400 '"C:\Program Files\SplunkUniversalForwarder\bin\splunkd.exe" service')
        (New-Svc 'winlogbeat' 'winlogbeat' 'Stopped' 0 '"C:\Program Files\Winlogbeat\winlogbeat.exe" --path.home "C:\Program Files\Winlogbeat"')
    )
    $m.Tcp = @((New-Ep '0.0.0.0' 21 900), (New-Ep '0.0.0.0' 3389 1240), (New-Ep '127.0.0.1' 5939 4410), (New-Ep '0.0.0.0' 7070 7720), (New-Ep '::' 445 4))
    $m.Udp = @((New-Ep '0.0.0.0' 5355 1730), (New-Ep '0.0.0.0' 161 2210), (New-Ep '0.0.0.0' 3389 1240))
    $m.UserHives = @("$LOC-1001")
    $m.Uninstall = @{
        $UninstallX64 = @(
            (New-Sw @{ DisplayName = 'WinRAR 6.24 (64-bit)'; DisplayVersion = '6.24.0'; Publisher = 'win.rar GmbH'; InstallDate = '20231005' })
            (New-Sw @{ DisplayName = '7-Zip 24.09 (x64)'; DisplayVersion = '24.09'; Publisher = 'Igor Pavlov' })
            (New-Sw @{ DisplayName = 'PuTTY release 0.81 (64-bit)'; DisplayVersion = '0.81.0.0'; Publisher = 'Simon Tatham' })
            (New-Sw @{ DisplayName = 'Python 2.7.18'; DisplayVersion = '2.7.18150' })
            (New-Sw @{ DisplayName = 'Microsoft Visual C++ 2015-2022 Redistributable'; DisplayVersion = '14.40'; SystemComponent = 1 })
            (New-Sw @{ DisplayName = 'Security Update for Something'; ParentKeyName = 'Office16.PROPLUS' })
            (New-Sw @{ Publisher = 'entry without DisplayName' })
            (New-Sw @{ DisplayName = $Xss; DisplayVersion = '1.0'; Publisher = $Xss })
        )
        $UninstallUser = @( (New-Sw @{ DisplayName = 'AnyDesk'; DisplayVersion = 'ad 9.0.4'; Publisher = 'AnyDesk Software GmbH' }) )
    }
    $m.Shares = @(
        [pscustomobject]@{ Name = 'ADMIN$'; Path = 'C:\Windows'; Description = 'Remote Admin'; Special = $true; ShareType = 'FileSystemDirectory' }
        [pscustomobject]@{ Name = 'IPC$'; Path = ''; Description = 'Remote IPC'; Special = $true; ShareType = 'IPC' }
        [pscustomobject]@{ Name = 'Finance'; Path = 'D:\Shares\Finance'; Description = ''; Special = $false; ShareType = 'FileSystemDirectory' }
        [pscustomobject]@{ Name = 'Scans'; Path = 'D:\Scans'; Description = ''; Special = $false; ShareType = 'FileSystemDirectory' }
        [pscustomobject]@{ Name = 'Public'; Path = 'D:\Public'; Description = ''; Special = $false; ShareType = 'FileSystemDirectory' }
    )
    $m.ShareAccess = @(
        [pscustomobject]@{ Name = 'ADMIN$'; AccountName = 'BUILTIN\Administrators'; AccessControlType = 'Allow'; AccessRight = 'Full' }
        [pscustomobject]@{ Name = 'Finance'; AccountName = 'Everyone'; AccessControlType = 'Allow'; AccessRight = 'Full' }
        [pscustomobject]@{ Name = 'Scans'; AccountName = 'Everyone'; AccessControlType = 'Allow'; AccessRight = 'Change' }
        [pscustomobject]@{ Name = 'Public'; AccountName = 'Everyone'; AccessControlType = 'Allow'; AccessRight = 'Read' }
        [pscustomobject]@{ Name = 'Public'; AccountName = 'BUILTIN\Guests'; AccessControlType = 'Allow'; AccessRight = 'Read' }
    )
    $m.Paths = @('D:\Shares\Finance', 'D:\Scans', 'D:\Public', 'C:\Program Files\VendorX Agent\bin', 'C:\Program Files\TeamViewer',
                 'C:\Windows\system32', 'C:\Windows', 'C:\Tools', 'C:\Program Files', 'C:\Program Files (x86)', 'D:\Generic', 'C:\Users')
    $m.MachinePath = 'C:\Windows\system32;%SystemRoot%;C:\Tools;C:\Missing'
    $m.Acls = @{
        'D:\Shares\Finance' = @((New-Ace 'S-1-5-18' $FC), (New-Ace 'S-1-5-11' $RW), (New-Ace "$DOM-1305" $RW))
        'D:\Scans'          = @((New-Ace 'S-1-5-32-545' $RX))
        'D:\Public'         = @((New-Ace 'S-1-5-32-545' $RX))
        'C:\Program Files\VendorX Agent\bin' = @((New-Ace 'S-1-5-32-544' $FC), (New-Ace 'S-1-5-32-545' $RW))
        'C:\Program Files\TeamViewer' = @((New-Ace 'S-1-5-32-545' $RX), (New-Ace 'S-1-3-0' 0x10000000 'Allow' 'InheritOnly'))
        'C:\Windows\system32' = @((New-Ace 'S-1-5-32-545' $RX))
        'C:\Windows'          = @((New-Ace 'S-1-5-32-545' $RX))
        'C:\Tools'            = @((New-Ace 'S-1-5-11' $RW))
        'C:\Program Files'    = @((New-Ace 'S-1-5-32-545' $RX))
        'C:\Program Files (x86)' = @((New-Ace 'S-1-5-32-545' $RX))
        'D:\Generic'          = @((New-Ace 'S-1-5-32-545' 0x40000000), (New-Ace 'S-1-1-0' ([int]-2147483648)))
    }
    $m.Logs = @{
        'Security' = @{ Enabled = $true; KB = 20480; Records = 1000; LastH = 1 }
        'System' = @{ Enabled = $true; KB = 20480; Records = 500; LastH = 1 }
        'Application' = @{ Enabled = $true; KB = 20480; Records = 100; LastH = 2 }
        'Windows PowerShell' = @{ Enabled = $true; KB = 15360; Records = 50; LastH = 3 }
        'Microsoft-Windows-PowerShell/Operational' = @{ Enabled = $true; KB = 15360; Records = 50; LastH = 3 }
        'Microsoft-Windows-Windows Defender/Operational' = @{ Enabled = $true; KB = 16384; Records = 20; LastH = 5 }
        'Microsoft-Windows-TaskScheduler/Operational' = @{ Enabled = $false; KB = 10240; Records = 0; LastH = $null }
    }
    $m.Audit = @{ $GuidLogon = 3; '{0CCE9235-69AE-11D9-BED3-505054503030}' = 1; '{0CCE9237-69AE-11D9-BED3-505054503030}' = 1; '{0CCE922B-69AE-11D9-BED3-505054503030}' = 0 }
    $m.Basic = @{ AuditObjectAccess = 3 }   # [Simple Audit] mixed with advanced audit, override not set
    $m.GpXml = New-GpXml -Gpos @(@{ Name = 'Audit_Avancé'; Id = $GpoAudit }, @{ Name = 'Old-Audit'; Id = $GpoOld }) `
        -Advanced @(@{ Guid = $GuidLogon; Value = 3; Gpo = $GpoAudit; Prec = 1 }, @{ Guid = $GuidLogon; Value = 1; Gpo = $GpoOld; Prec = 2 },
                    @{ Guid = '{0CCE9235-69AE-11D9-BED3-505054503030}'; Value = 1; Gpo = $GpoOld; Prec = 1 }) `
        -Basic @(@{ Name = 'AuditObjectAccess'; S = 'true'; F = 'true'; Gpo = $GpoAudit; Prec = 1 })
    $m.Mp = [pscustomobject]@{ RealTimeProtectionEnabled = $true; AMRunningMode = 'Normal'; AntivirusSignatureAge = 10; IsTamperProtected = $true }
    $m.AV = @('Microsoft Defender Antivirus')
    $m.Cleared = @(@{ Log = 'Security'; Id = 1102; DaysAgo = 3; User = 'jdoe' })
    $m.EventStats = @{ 'Security' = @{ 4624 = @(500, 1, 7); 4625 = @(3, 20, 5) }; 'System' = @{ 7045 = @(1, 30, 2); 7036 = @(300, 1, 7) } }
    # System / updates / time / firewall (weak): Windows Server 2016, unpatched, CMOS clock, firewall off on the active profile
    $m.DomainRole = 3
    $m.Os = [pscustomobject]@{ Caption = 'Microsoft Windows Server 2016 Standard'; Version = '10.0.14393'; BuildNumber = '14393'; ProductType = 3; OSArchitecture = '64-bit'
                               LastBootUpTime = (Get-Date).AddDays(-26); InstallDate = (Get-Date).AddDays(-1800); RegisteredUser = 'Jean Dupont'; Organization = 'CorpTest'
                               SerialNumber = '00377-60000-00000-AA934'; OSLanguage = 1033; Locale = '040c'; WindowsDirectory = 'C:\Windows'; SystemDirectory = 'C:\Windows\system32'
                               ServicePackMajorVersion = 0; ServicePackMinorVersion = 0; Description = '' }
    $m.RegKeys = @{ 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion' = [pscustomobject]@{ EditionID = 'ServerStandard'; CurrentBuildNumber = '14393'; UBR = 4651; ReleaseId = '1607' }
                    'HKLM:\SYSTEM\CurrentControlSet\Services\Netlogon\Parameters' = [pscustomobject]@{ DynamicSiteName = 'TN-TU01-Site' }
                    'HKLM:\SYSTEM\CurrentControlSet\Services\W32Time\Parameters' = [pscustomobject]@{ NtpServer = 'time.windows.com,0x8'; Type = 'NTP'; ServiceDll = 'C:\Windows\system32\w32time.dll' }
                    'HKLM:\SYSTEM\CurrentControlSet\Services\W32Time\Config' = [pscustomobject]@{ AnnounceFlags = 10; MaxPosPhaseCorrection = 172800 }
                    'HKLM:\SOFTWARE\Policies\Microsoft\Windows\WindowsUpdate' = [pscustomobject]@{ WUServer = 'http://wsus.corptest.local:8530'; WUStatusServer = 'http://wsus.corptest.local:8530' }
                    'HKLM:\SOFTWARE\Policies\Microsoft\Windows\WindowsUpdate\AU' = [pscustomobject]@{ UseWUServer = 1; NoAutoUpdate = 1 } }
    $m.Cim = @{
        'Win32_BIOS' = @([pscustomobject]@{ SerialNumber = 'VMware-42 1a 96'; Manufacturer = 'INTEL'; SMBIOSBIOSVersion = '6040000'; ReleaseDate = (Get-Date).AddYears(-5) })
        'Win32_SystemEnclosure' = @([pscustomobject]@{ SMBIOSAssetTag = 'No Asset Tag' })
        'Win32_Processor' = @([pscustomobject]@{ Name = 'Intel(R) Xeon(R) Silver 4110 CPU @ 2.10GHz' })
        'Win32_VideoController' = @([pscustomobject]@{ CurrentHorizontalResolution = 1524; CurrentVerticalResolution = 692; CurrentBitsPerPixel = 32 })
        'Win32_LogicalDisk' = @([pscustomobject]@{ DeviceID = 'C:'; DriveType = 3; Size = 236223201280; FreeSpace = 37580963840 })
        'Win32_QuickFixEngineering' = @([pscustomobject]@{ HotFixID = 'KB5034767'; Description = 'Security Update'; InstalledOn = (Get-Date).AddDays(-120).ToString('M/d/yyyy', [System.Globalization.CultureInfo]::InvariantCulture); InstalledBy = 'CORPTEST\jdoe' })
    }
    $m.Svc = @{ 'W32Time' = [pscustomobject]@{ Status = 'Running'; StartType = 'Manual' }; 'wuauserv' = [pscustomobject]@{ Status = 'Stopped'; StartType = 'Manual' } }
    $m.W32tm = @{ '/query /source' = @('Local CMOS Clock'); '/query /status' = @('Leap Indicator: 3(not synchronized)', 'Source: Local CMOS Clock') }
    $m.History = @(@{ Ago = 10; Title = '2026-11 Cumulative Update for Windows Server 2016 for x64-based Systems (KB5068864)'; Result = 'Failed' }
                   @{ Ago = 120; Title = '2026-07 Cumulative Update for Windows Server 2016 for x64-based Systems (KB5062560)'; Result = 'Succeeded' }
                   @{ Ago = 1; Title = 'Security Intelligence Update for Microsoft Defender Antivirus - KB2267602 (Version 1.441.0.0)'; Result = 'Succeeded' })
    $m.Paths += @('HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Component Based Servicing\RebootPending')
    # CIS view data (security policy export, policy registry, ASR)
    $m.Services += @((New-Svc 'Spooler' 'Print Spooler' 'Running' 1500 'C:\Windows\System32\spoolsv.exe'))
    $m.SecPol = @{
        SystemAccess = [ordered]@{ MinimumPasswordLength = 8; PasswordComplexity = 1; LockoutBadCount = 0; EnableGuestAccount = 0; NewAdministratorName = '"Administrator"' }
        Rights = [ordered]@{ SeNetworkLogonRight = '*S-1-1-0,*S-1-5-32-544,*S-1-5-32-545'; SeRemoteInteractiveLogonRight = "*S-1-5-32-544,*$DOM-1305"; SeDebugPrivilege = '*S-1-5-32-544' }
        RegistryValues = @('MACHINE\System\CurrentControlSet\Control\Lsa\LimitBlankPasswordUse=4,1', 'MACHINE\System\CurrentControlSet\Control\Lsa\LmCompatibilityLevel=4,3',
                           'MACHINE\Software\Microsoft\Windows NT\CurrentVersion\Winlogon\LegalNoticeCaption=1,"Warning"', 'MACHINE\Software\Vendor\Custom\Flag=4,1')
    }
    $m.Tree = @{
        'HKLM:\SOFTWARE\Policies' = @(@('HKLM\SOFTWARE\Policies\Microsoft\Windows\EventLog\Security', 'MaxSize', '20480'),
                                      @('HKLM\SOFTWARE\Policies\Microsoft\WindowsFirewall\PublicProfile', 'EnableFirewall', '0'),
                                      @('HKLM\SOFTWARE\Policies\CorpTest\App', 'Mode', 'x'))
        "Registry::HKEY_USERS\$LOC-1001\Software\Policies" = @(@("HKU\$LOC-1001\Software\Policies\Microsoft\Windows\CurrentVersion\PushNotifications", 'NoToastApplicationNotificationOnLockScreen', '0'))
    }
    $m.Asr = @{ '56a863a9-875e-4185-98a7-b882c64b5ce5' = 2 }
    # Domain-joined host data (profiles, logons, cached logons, machine account password)
    $m.SidNames["$DOM-2001"] = 'CORPTEST\mdupont'; $m.SidNames["$DOM-2002"] = 'CORPTEST\svc-intranet'; $m.SidNames["$LOC-500"] = 'WKS-TEST-01\Administrator'
    $m.Cim['Win32_UserProfile'] = @((New-Prof "$DOM-2001" 'C:\Users\mdupont' 2 $true), (New-Prof "$LOC-500" 'C:\Users\Administrator' 200),
                                    [pscustomobject]@{ SID = 'S-1-5-18'; LocalPath = 'C:\Windows\system32\config\systemprofile'; LastUseTime = (Get-Date); Loaded = $true; Special = $true })
    $m.Logons = @(
        (New-Lg 4624 'mdupont' 'CORPTEST' 2 3 "$DOM-2001")
        (New-Lg 4624 'svc-intranet' 'CORPTEST' 8 5 "$DOM-2002" '10.0.0.80' 'SRV-WEB-02')
        (New-Lg 4624 'Administrator' 'WKS-TEST-01' 3 2 "$LOC-500" '10.0.0.9' 'PC-COMPTA-07')
        (New-Lg 4625 'svc-backup' 'CORPTEST' 3 25 'S-1-0-0' '10.0.0.15' 'SRV-BCK-01')
        (New-Lg 4624 'SYSTEM' 'NT AUTHORITY' 5 50 'S-1-5-18')
        (New-Lg 4624 'WKS-TEST-01$' 'CORPTEST' 3 10 "$DOM-3000")
        (New-Lg 4624 'DWM-1' 'Window Manager' 2 2 'S-1-5-90-0-1'))
    $m.RegKeys['HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon'] = [pscustomobject]@{ CachedLogonsCount = '10' }
    $m.RegKeys['HKLM:\SYSTEM\CurrentControlSet\Services\Netlogon\Parameters'] = [pscustomobject]@{ DynamicSiteName = 'TN-TU01-Site'; DisablePasswordChange = 1; MaximumPasswordAge = 30 }
    $m.FwProfiles = @((New-FwProfile 'Domain' 'True'), (New-FwProfile 'Private' 'True'), (New-FwProfile 'Public' 'False'))
    $m.NetCategories = @('Public')
    $m.FwRules = @((New-FwRule 'r1' 'Allow all inbound' 'Allow' 'Any' 'Any' 'Any' 'Any' 'Any' 'Any'),
                   (New-FwRule 'r2' 'Remote Desktop - User Mode (TCP-In)' 'Allow' 'Domain, Private' 'TCP' '3389' '%SystemRoot%\system32\svchost.exe' 'termservice' 'Any'))
    # Splunk: TA default disables Security and enables System; TA local re-enables Security; system\local disables System.
    $sp = 'C:\Program Files\SplunkUniversalForwarder\etc'
    $m.Find = @{
        "$sp|inputs.conf" = @("$sp\apps\Splunk_TA_windows\default\inputs.conf", "$sp\apps\Splunk_TA_windows\local\inputs.conf", "$sp\system\local\inputs.conf")
        "$sp|outputs.conf" = @("$sp\system\local\outputs.conf")
    }
    $m.Files = @{
        "$sp\apps\Splunk_TA_windows\default\inputs.conf" = "[WinEventLog://Security]`r`ndisabled = 1`r`n[WinEventLog://System]`r`ndisabled = 0`r`n[monitor://C:\x]`r`ndisabled = 0"
        "$sp\apps\Splunk_TA_windows\local\inputs.conf"   = "[WinEventLog://Security]`r`ndisabled = false`r`nindex = wineventlog"
        "$sp\system\local\inputs.conf"                   = "[WinEventLog://System]`r`ndisabled = true"
        "$sp\system\local\outputs.conf"                  = "[tcpout]`r`nsslPassword = `$7`$K2s9encrypted=="
        'C:\Program Files\Winlogbeat\winlogbeat.yml'     = "winlogbeat.event_logs:`n  - name: Application`n  - name: 'Security'   # comment`n  - name: System`noutput.elasticsearch:`n  hosts: ['siem:9200']`n  username: 'beats'`n  password: 'Sup3rS3cret!'`n"
    }
    return $m
}

Function New-HardenedState {
    $m = New-BaseState
    $m.Users = @( (New-User 'Administrator' 500 $true 3 10 $false), (New-User 'Guest' 501 $false $null 900 $true $false) )
    $m.Admins = @( (New-Member 'WKS-TEST-01\Administrator' 'User' 'Local' "$LOC-500"), (New-Member 'CORPTEST\GG-WKS-Admins' 'Group' 'ActiveDirectory' "$DOM-1500") )
    $m.Processes = @( (New-Proc 4 'System' $null), (New-Proc 1012 'svchost.exe' 'C:\Windows\system32\svchost.exe'), (New-Proc 988 'lsass.exe' 'C:\Windows\system32\lsass.exe') )
    $m.Services = @(
        (New-Svc 'RpcSs' 'Remote Procedure Call (RPC)' 'Running' 1012 'C:\Windows\system32\svchost.exe -k rpcss -p')
        (New-Svc 'CSFalconService' 'CrowdStrike Falcon Sensor Service' 'Running' 2000 '"C:\Program Files\CrowdStrike\CSFalconService.exe"')
        (New-Svc 'SplunkForwarder' 'SplunkForwarder Service' 'Running' 3400 '"C:\Program Files\SplunkUniversalForwarder\bin\splunkd.exe" service')
        (New-Svc 'Sysmon64' 'Sysmon64' 'Running' 2500 'C:\Windows\Sysmon64.exe')
    )
    $m.Tcp = @( (New-Ep '0.0.0.0' 135 1012), (New-Ep '::' 445 4), (New-Ep '0.0.0.0' 49664 988) )
    $m.Udp = @()
    $m.Uninstall = @{ $UninstallX64 = @( (New-Sw @{ DisplayName = '7-Zip 25.01 (x64)'; DisplayVersion = '25.01'; Publisher = 'Igor Pavlov' }), (New-Sw @{ DisplayName = 'Google Chrome'; DisplayVersion = '142.0'; Publisher = 'Google LLC' }) ) }
    $m.Shares = @( [pscustomobject]@{ Name = 'ADMIN$'; Path = 'C:\Windows'; Description = ''; Special = $true; ShareType = 'FileSystemDirectory' } )
    $m.Paths = @('C:\Program Files\CrowdStrike', 'C:\Program Files\SplunkUniversalForwarder\bin', 'C:\Windows\system32', 'C:\Windows', 'C:\Program Files', 'C:\Program Files (x86)', 'C:\Users')
    $m.Acls = @{
        'C:\Program Files\CrowdStrike' = @((New-Ace 'S-1-5-32-545' $RX)); 'C:\Program Files\SplunkUniversalForwarder\bin' = @((New-Ace 'S-1-5-32-545' $RX))
        'C:\Windows\system32' = @((New-Ace 'S-1-5-32-545' $RX)); 'C:\Windows' = @((New-Ace 'S-1-5-32-545' $RX))
        'C:\Program Files' = @((New-Ace 'S-1-5-32-545' $RX)); 'C:\Program Files (x86)' = @((New-Ace 'S-1-5-32-545' $RX))
    }
    $m.Logs = @{}
    foreach ($l in $Script:SampledLogs) { $m.Logs[$l] = @{ Enabled = $true; KB = 32768; Records = 1000; LastH = 1 } }
    $m.Logs['Security'] = @{ Enabled = $true; KB = 1048576; Records = 90000; LastH = 0.1 }
    $m.Audit = $AllAudit
    $m.Os = [pscustomobject]@{ Caption = 'Microsoft Windows Server 2022 Standard'; Version = '10.0.20348'; BuildNumber = '20348'; ProductType = 3; OSArchitecture = '64-bit'
                               LastBootUpTime = (Get-Date).AddDays(-5); InstallDate = (Get-Date).AddDays(-500); RegisteredUser = 'Windows User'; Organization = ''
                               SerialNumber = '00454-00000-00000-AA111'; OSLanguage = 1036; Locale = '040c'; WindowsDirectory = 'C:\Windows'; SystemDirectory = 'C:\Windows\system32'
                               ServicePackMajorVersion = 0; ServicePackMinorVersion = 0; Description = 'Hardened server' }
    $m.RegKeys = @{ 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion' = [pscustomobject]@{ EditionID = 'ServerStandard'; CurrentBuildNumber = '20348'; UBR = 4405 }
                    'HKLM:\SYSTEM\CurrentControlSet\Services\W32Time\Parameters' = [pscustomobject]@{ NtpServer = 'time.windows.com,0x8'; Type = 'NT5DS' }
                    'HKLM:\SOFTWARE\Policies\Microsoft\Windows\WindowsUpdate' = [pscustomobject]@{ WUServer = 'https://wsus.corptest.local:8531' }
                    'HKLM:\SOFTWARE\Policies\Microsoft\Windows\WindowsUpdate\AU' = [pscustomobject]@{ UseWUServer = 1; NoAutoUpdate = 0; AUOptions = 4 } }
    $m.Cim = @{ 'Win32_QuickFixEngineering' = @([pscustomobject]@{ HotFixID = 'KB5070000'; Description = 'Security Update'; InstalledOn = (Get-Date).AddDays(-10).ToString('M/d/yyyy', [System.Globalization.CultureInfo]::InvariantCulture); InstalledBy = 'NT AUTHORITY\SYSTEM' }) }
    $m.Svc = @{ 'W32Time' = [pscustomobject]@{ Status = 'Running'; StartType = 'Automatic' }; 'wuauserv' = [pscustomobject]@{ Status = 'Running'; StartType = 'Manual' } }
    $m.W32tm = @{ '/query /source' = @('DC01.corptest.local'); '/query /status' = @('Leap Indicator: 0(no warning)', 'Source: DC01.corptest.local') }
    $m.History = @(@{ Ago = 10; Title = '2026-11 Cumulative Update for Microsoft server operating system version 21H2 for x64-based Systems (KB5070000)'; Result = 'Succeeded' })
    $m.SecureBoot = $true
    $m.Cim['Win32_UserProfile'] = @((New-Prof "$DOM-2100" 'C:\Users\adm-tier1' 5))
    $m.Logons = @((New-Lg 4624 'adm-tier1' 'CORPTEST' 10 2 "$DOM-2100" '10.0.0.4' 'PAW-01'), (New-Lg 4625 'adm-tier1' 'CORPTEST' 10 1 'S-1-0-0' '10.0.0.4' 'PAW-01'))
    $m.RegKeys['HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon'] = [pscustomobject]@{ CachedLogonsCount = '2' }
    $m.RegKeys['HKLM:\SYSTEM\CurrentControlSet\Services\Netlogon\Parameters'] = [pscustomobject]@{ DisablePasswordChange = 0; MaximumPasswordAge = 30 }
    $m.RegKeys['HKLM:\SYSTEM\CurrentControlSet\Control\Lsa'] = [pscustomobject]@{ NoLMHash = 1; LimitBlankPasswordUse = 1; LmCompatibilityLevel = 5 }
    $m.RegKeys['HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\LAPS'] = [pscustomobject]@{ BackupDirectory = 2 }
    $m.FwProfiles = @((New-FwProfile 'Domain' 'True'), (New-FwProfile 'Private' 'True'), (New-FwProfile 'Public' 'True'))
    $m.NetCategories = @('DomainAuthenticated')
    $m.FwRules = @((New-FwRule 'h1' 'RPC Endpoint Mapper' 'Allow' 'Domain' 'TCP' 'RPCEPMap' '%SystemRoot%\system32\svchost.exe' 'rpcss' 'LocalSubnet'),
                   (New-FwRule 'h2' 'File and Printer Sharing (SMB-In)' 'Allow' 'Domain' 'TCP' '445' 'System' 'Any' 'LocalSubnet' 'GroupPolicy'),
                   (New-FwRule 'h3' 'Admin range' 'Allow' 'Domain' 'TCP' @('5000-5020') 'Any' 'Any' '10.0.0.0/255.0.0.0'),
                   (New-FwRule 'h4' 'Block NetBIOS' 'Block' 'Any' 'UDP' '137' 'Any' 'Any' 'Any' 'GroupPolicy'))
    $m.GpXml = New-GpXml -Gpos @(@{ Name = 'CIS-Audit-Baseline'; Id = $GpoCis }) -Advanced @($AllAudit.Keys | ForEach-Object { @{ Guid = $_; Value = $AllAudit[$_]; Gpo = $GpoCis; Prec = 1 } })
    $m.Reg = @{
        'HKLM:\SYSTEM\CurrentControlSet\Control\Lsa|SCENoApplyLegacyAuditPolicy' = 1
        'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System\Audit|ProcessCreationIncludeCmdLine_Enabled' = 1
        'HKLM:\SOFTWARE\Policies\Microsoft\Windows\PowerShell\ScriptBlockLogging|EnableScriptBlockLogging' = 1
        'HKLM:\SOFTWARE\Policies\Microsoft\Windows\PowerShell\ModuleLogging|EnableModuleLogging' = 1
    }
    $m.Mp = [pscustomobject]@{ RealTimeProtectionEnabled = $false; AMRunningMode = 'Passive Mode'; AntivirusSignatureAge = 0; IsTamperProtected = $true }
    $m.EventStats = @{ 'Security' = @{ 4624 = @(900, 1, 7); 4688 = @(20000, 0.1, 7) }; 'Microsoft-Windows-Sysmon/Operational' = @{ 1 = @(5000, 0.1, 7); 3 = @(9000, 0.1, 7) } }
    $sp = 'C:\Program Files\SplunkUniversalForwarder\etc'
    $m.Find = @{ "$sp|inputs.conf" = @("$sp\apps\org_all_windows\local\inputs.conf"); "$sp|outputs.conf" = @("$sp\system\local\outputs.conf") }
    $m.Files = @{
        "$sp\apps\org_all_windows\local\inputs.conf" = ("[WinEventLog://Security]`n[WinEventLog://System]`n[WinEventLog://Microsoft-Windows-PowerShell/Operational]`n" +
                                                        "[WinEventLog://Microsoft-Windows-Sysmon/Operational]`nrenderXml = true`n[WinEventLog://Microsoft-Windows-Windows Defender/Operational]`n")
        "$sp\system\local\outputs.conf" = "[tcpout]`nsslPassword = `$7`$K2s9encrypted=="
    }
    return $m
}

Function Invoke-Scenario {
    Param ([hashtable] $State, [string] $Name, [switch] $Pseudo, [string[]] $Ntfs = @(), [string] $Nmap = '', [string] $HkCsv = '')
    $Script:M = $State
    $Script:OutputPath = Join-Path -Path $OutRoot -ChildPath $Name
    $Script:Pseudonymize = [switch]$Pseudo
    $Script:Demo = [switch]$false
    $Script:NtfsPaths = $Ntfs
    $Script:NmapXml = $Nmap
    $Script:HardeningKittyReport = $HkCsv; $Script:FileFindingList = ''; $Script:UseCisList = [switch]$false
    $Script:RunHardeningKitty = [switch]$false
    $res = $null
    try { $res = Invoke-HAMain 6>$null 3>$null } catch { Assert-True $false "Invoke-HAMain completed without exception: $($_.Exception.Message)" }
    return $res
}

Function Test-Outputs {
    Param ($Result)
    Assert-True ($null -ne $Result) 'Invoke-HAMain returned a result'
    If ($null -eq $Result) { return $null }
    Assert-True (Microsoft.PowerShell.Management\Test-Path -LiteralPath $Result.Html) 'HTML report written'
    Assert-True (Microsoft.PowerShell.Management\Test-Path -LiteralPath $Result.Csv) 'CSV written'
    Assert-True (Microsoft.PowerShell.Management\Test-Path -LiteralPath $Result.Json) 'JSON written'
    $html = [System.IO.File]::ReadAllText($Result.Html)
    Assert-True ($html -notmatch '/\*__REPORT_DATA__\*/') 'Data placeholder replaced'
    Assert-True ($html -notmatch '/\*__FONT_FACE__\*/') 'Font placeholder replaced'
    Assert-True ($html -match "font-family: 'DM Sans'") 'DM Sans embedded'
    Assert-True ($html -notmatch 'https?://(fonts\.googleapis|cdn)') 'No external resource in the report'
    $start = $html.IndexOf('<script id="report-data" type="application/json">')
    $end = $html.IndexOf('</script>', $start)
    $payload = $html.Substring($start, $end - $start)
    Assert-True ($payload -notmatch '<(?!script id="report-data")') 'No raw "<" inside the JSON data block (script injection impossible)'
    $jsonText = $payload.Substring($payload.IndexOf('>') + 1)
    $data = $null
    try { $data = $jsonText | ConvertFrom-Json } catch { }
    Assert-True ($null -ne $data) 'Embedded JSON is valid'
    If ($data) {
        Assert-Equal $Script:Findings.Count @($data.findings).Count 'Findings count in report'
        Assert-True (@($data.findings | Where-Object { $_ -is [string] }).Count -eq 0) 'Findings are objects'
    }
    $csv = @(Import-Csv -LiteralPath $Result.Csv)
    Assert-Equal $Script:Findings.Count $csv.Count 'Findings count in CSV'
    # Score formula (HardeningKitty): Passed 4, Low 2, Medium 1, High/Critical 0, Info excluded
    $scored = @($Script:Findings | Where-Object { $_.Severity -ne 'Info' })
    $pts = 0; foreach ($f in $scored) { $pts += @{ Passed = 4; Low = 2; Medium = 1; High = 0; Critical = 0 }[$f.Severity] }
    If ($scored.Count) { Assert-Equal ([Math]::Round($pts / ($scored.Count * 4) * 5 + 1, 2)) $Result.Score 'Score formula' }
    # Every failed finding must carry the audit format fields
    foreach ($f in @($Script:Findings | Where-Object { $_.Severity -notin @('Passed', 'Info') })) {
        Assert-True ([bool]$f.Risk -and [bool]$f.Recommendation -and [bool]$f.Reference -and [bool]$f.Evidence) "$($f.ID) has risk, recommendation, reference and evidence"
    }
    $ids = @($Script:Findings | ForEach-Object { $_.ID })
    Assert-Equal $ids.Count @($ids | Select-Object -Unique).Count 'Finding IDs are unique'
    return $data
}

Function Read-ReportData { Param ($Result) If (-not $Result) { return $null }; return ([System.IO.File]::ReadAllText($Result.Json) | ConvertFrom-Json) }

# ===========================================================================
Write-Host "`nUnit tests" -ForegroundColor White
# ===========================================================================
Start-Scenario 'Unit'
Assert-Equal 0  (Compare-HAVersion '7.13.0' '7.13') 'version 7.13.0 = 7.13'
Assert-Equal -1 (Compare-HAVersion '6.24.0' '7.13') 'version 6.24 < 7.13'
Assert-Equal 1  (Compare-HAVersion '25.01' '24.09') 'version 25.01 > 24.09'
Assert-Equal 0  (Compare-HAVersion '0.81.0.0' '0.81') 'version 0.81.0.0 = 0.81'
Assert-Equal 'C:\Program Files\A B\x.exe' (Get-HAServiceImagePath '"C:\Program Files\A B\x.exe" -k') 'quoted service path'
Assert-Equal 'C:\Program Files\V X\vx agent.exe' (Get-HAServiceImagePath 'C:\Program Files\V X\vx agent.exe -service') 'unquoted service path'
Assert-Equal 'C:\Program Files\V X' (Get-HAParentPath 'C:\Program Files\V X\vx.exe') 'parent path'
Assert-Equal 'C:\' (Get-HAParentPath 'C:\tool.exe') 'parent path of a root file'
Assert-Equal 2147483648 (ConvertTo-HAUInt32 ([int]-2147483648)) 'GENERIC_READ as unsigned'
Assert-Equal 'FullControl' (Format-HARights -Mask 2032127 -Text 'FullControl') 'rights FullControl'
Assert-Equal 'GenericRead, GenericExecute' (Format-HARights -Mask ([uint32]2684354560) -Text '-1610612736') 'generic rights decoded'
Assert-True (Test-HABroadSid 'S-1-5-11') 'Authenticated Users is broad'
Assert-True (Test-HABroadSid "$DOM-513") 'Domain Users is broad'
Assert-True (-not (Test-HABroadSid 'S-1-5-32-544')) 'Administrators is not broad'
Assert-True (Test-HAAnonymousSid "$LOC-501") 'Guest account is anonymous-like'
Assert-Equal 'a; b (+1 more)' (Join-HAList @('a', 'b', 'c') 2) 'Join-HAList truncation'
$map = @{ 'WKS01' = 'HOST-01'; 'corp.client.tn' = 'CLIENT-A'; 'CORP' = 'CLIENT-A'; 'jdoe' = 'USER-01' }
Assert-Equal '{"a":"CLIENT-A\\USER-01","h":"HOST-01.CLIENT-A","x":"jdoe2"}' (Invoke-HAPseudonymize -Text '{"a":"CORP\\jdoe","h":"wks01.corp.client.tn","x":"jdoe2"}' -Map $map) 'pseudonymize boundaries and longest-first'
$obj = [ordered]@{ list = @([pscustomobject]@{ Name = 'jdoe'; N = 5 }); s = 'C:\Users\jdoe' }
$p = Protect-HAValue -Value $obj -Map $map
Assert-Equal 'USER-01' $p.list[0].Name 'Protect-HAValue in nested object'
Assert-Equal 5 $p.list[0].N 'Protect-HAValue keeps numbers'
Assert-Equal 'C:\Users\USER-01' $p.s 'Protect-HAValue in string'
$sec = @(Find-HASecrets -Path 'f.yml' -Text "password: 'abc123'`napi_key: `${ES_KEY}`n" -Pattern '^\s*(password|api_key)\s*:\s*(?!["'']?\$\{)["'']?[^\s"''#]+')
Assert-Equal 1 $sec.Count 'only the plain-text secret is reported (keystore reference ignored)'
Assert-True (($sec | ConvertTo-Json) -notmatch 'abc123') 'secret value is never returned'
$sp = @(
    [pscustomobject]@{ Path = 'X\apps\TA\default\inputs.conf'; Text = "[WinEventLog://Security]`ndisabled=1`n[WinEventLog://System]" }
    [pscustomobject]@{ Path = 'X\apps\TA\local\inputs.conf'; Text = "[WinEventLog://Security]`ndisabled = 0" }
    [pscustomobject]@{ Path = 'X\system\local\inputs.conf'; Text = "[WinEventLog://System]`ndisabled = true" }
)
Assert-Equal 'Security' ((ConvertFrom-HASplunkInputs -Files $sp) -join ',') 'Splunk inputs precedence (local overrides default)'

# Basic audit categories from secedit export, gpresult parsing
$sec = ConvertFrom-HASeceditAudit -Text "[Unicode]`r`nUnicode=yes`r`n[Event Audit]`r`nAuditSystemEvents = 3`r`nAuditLogonEvents = 1`r`n[Registry Values]`r`nX = 1"
Assert-Equal 3 $sec['AuditSystemEvents'] 'secedit [Event Audit] parsed'
Assert-Equal 2 $sec.Count 'only the [Event Audit] section is read'
$gx = ConvertFrom-HAGpresultAudit -XmlText (New-GpXml -Gpos @(@{ Name = 'Audit_Avancé'; Id = $GpoAudit }, @{ Name = 'Old-Audit'; Id = $GpoOld }) `
    -Advanced @(@{ Guid = $GuidLogon; Value = 1; Gpo = $GpoOld; Prec = 2 }, @{ Guid = $GuidLogon; Value = 3; Gpo = $GpoAudit; Prec = 1 }) `
    -Basic @(@{ Name = 'AuditLogonEvents'; S = 'true'; F = 'false'; Gpo = $GpoOld; Prec = 1 }))
Assert-Equal 'Audit_Avancé' $gx.Advanced[$GuidLogon.ToUpper()].Gpo 'gpresult: winning GPO kept whatever the order'
Assert-Equal 3 $gx.Advanced[$GuidLogon.ToUpper()].Value 'gpresult: winning value kept'
Assert-Equal 1 $gx.Basic['AuditLogonEvents'].Value 'gpresult: basic category Success only = 1'
Assert-Equal 'Old-Audit' $gx.Basic['AuditLogonEvents'].Gpo 'gpresult: basic category GPO name'
$dtd = '<?xml version="1.0"?><!DOCTYPE r [<!ENTITY x SYSTEM "file:///etc/passwd">]><Rsop>&x;</Rsop>'
$blocked = $false; try { $null = ConvertFrom-HAGpresultAudit -XmlText $dtd } catch { $blocked = $true }
Assert-True $blocked 'gpresult parser refuses DTD / external entities'
Assert-Equal 59 $Script:AuditSubcategories.Count 'audit catalogue has 59 subcategories'
Assert-Equal 59 @($Script:AuditSubcategories | ForEach-Object { $_.Guid } | Select-Object -Unique).Count 'audit GUIDs are unique'

# Lifecycle catalogue, InstalledOn parsing, firewall rule matching, nmap XML safety
Function LcEnd($pt, $b, $ed) { $l = Get-HALifecycle -ProductType $pt -Build $b -EditionId $ed; If ($l.End) { return $l.End.ToString('yyyy-MM-dd') }; return 'none' }
Assert-Equal '2027-01-12' (LcEnd 3 '14393' 'ServerStandard') 'lifecycle: Server 2016'
Assert-Equal '2031-10-14' (LcEnd 3 '20348' 'ServerDatacenter') 'lifecycle: Server 2022'
Assert-Equal '2026-10-13' (LcEnd 1 '26100' 'Professional') 'lifecycle: Windows 11 24H2 Pro'
Assert-Equal '2027-10-12' (LcEnd 1 '26100' 'Enterprise') 'lifecycle: Windows 11 24H2 Enterprise'
Assert-Equal '2027-01-12' (LcEnd 1 '19044' 'EnterpriseS') 'lifecycle: Windows 10 LTSC 2021'
Assert-Equal '2025-10-14' (LcEnd 1 '19045' 'Professional') 'lifecycle: Windows 10 22H2'
Assert-Equal '2026-10-13' (LcEnd 1 '14393' 'EnterpriseS') 'lifecycle: Windows 10 LTSB 2016'
Assert-Equal 'none' (LcEnd 1 '99999' 'Enterprise') 'lifecycle: unknown build has no invented date'
Assert-Equal 'none' (LcEnd 1 '18999' 'Enterprise') 'lifecycle: unknown Windows 10 build has no invented date'
Assert-Equal '2024-08-09' (ConvertFrom-HAInstalledOn '8/9/2024').ToString('yyyy-MM-dd') 'InstalledOn M/d/yyyy'
Assert-Equal '2024-08-09' (ConvertFrom-HAInstalledOn ([DateTime]::new(2024, 8, 9, 12, 0, 0).ToFileTime().ToString('x'))).ToString('yyyy-MM-dd') 'InstalledOn hexadecimal FILETIME'
Assert-True ($null -eq (ConvertFrom-HAInstalledOn '')) 'InstalledOn empty'
$lst = [pscustomobject]@{ Protocol = 'TCP'; LocalPort = 5010; PID = 900; ProcessPath = 'C:\x\a.exe'; Services = 'Svc1, Svc2' }
$rul = { Param ($p, $port, $prog, $svc) [pscustomobject]@{ Profile = $p; Protocol = 'TCP'; LocalPort = $port; Program = $prog; Service = $svc } }
Assert-True (Test-HAFirewallRuleMatch (& $rul 'Domain' '5000-5020' 'Any' 'Any') $lst @('Domain')) 'firewall: port range'
Assert-True (-not (Test-HAFirewallRuleMatch (& $rul 'Public' 'Any' 'Any' 'Any') $lst @('Domain'))) 'firewall: inactive profile ignored'
Assert-True (-not (Test-HAFirewallRuleMatch (& $rul 'Any' 'Any' 'C:\other.exe' 'Any') $lst @('Domain'))) 'firewall: other program ignored'
Assert-True (Test-HAFirewallRuleMatch (& $rul 'Any' '5010' 'C:\X\A.EXE' 'svc2') $lst @('Domain')) 'firewall: program and service match case-insensitively'
$xxe = '<?xml version="1.0"?><!DOCTYPE r [<!ENTITY x SYSTEM "file:///etc/hostname">]><nmaprun><host><ports><port protocol="tcp" portid="1"><state state="&x;"/></port></ports></host></nmaprun>'
$leak = $false; try { $nx = ConvertFrom-HANmapXml -XmlText $xxe; If (@($nx.ports)[0].State) { $leak = $true } } catch { $leak = $false }
Assert-True (-not $leak) 'nmap parser does not resolve external entities'

# Regressions of 1.1.0: lifecycle tables, update kinds, dates, scoped block rules, origin of admins
foreach ($c in @(
        @(1, '26100', 'IoTEnterpriseS', '2034-10-10'), @(1, '26100', 'EnterpriseS', '2029-10-09'), @(1, '26200', 'Enterprise', '2028-10-10'), @(1, '26200', 'Professional', '2027-10-12'),
        @(1, '26300', 'Professional', '2028-10-10'), @(1, '26300', 'Education', '2029-10-09'), @(1, '28000', 'Core', '2028-03-14'), @(1, '28000', 'Enterprise', '2029-03-13'),
        @(1, '22000', 'Professional', '2023-10-10'), @(1, '22000', 'Enterprise', '2024-10-08'), @(1, '19044', 'Professional', '2023-06-13'), @(1, '19042', 'Education', '2023-05-09'), @(1, '17763', 'Core', '2020-11-10'),
        @(1, '26200', 'ProfessionalEducation', '2027-10-12'), @(1, '26100', 'IoTEnterpriseSK', '2034-10-10'), @(3, '26200', 'ServerRdsh', '2028-10-10'),
        @(3, '17763', 'ServerStandard', '2029-01-09'), @(3, '17763', 'ServerDatacenterACor', '2020-11-10'), @(3, '19042', 'ServerStandardACor', '2022-08-09'),
        @(3, '26100', 'ServerStandard', '2034-11-14'), @(3, '25398', 'ServerDatacenterACor', '2026-05-12'))) {
    Assert-Equal $c[3] (LcEnd $c[0] $c[1] $c[2]) "lifecycle: build $($c[1]) $($c[2])"
}
foreach ($c in @(
        @('PHP', '8.5.1', '2029-12-31'), @('Python', '3.14.2', '2030-10-31'), @('Node.js', '26.1.0', '2029-04-30'), @('Node.js', '25.2.0', '2026-06-01'), @('PostgreSQL', '18.1', '2030-11-14'),
        @('MySQL', '9.6.0', '2026-04-21'), @('MySQL', '9.7.1', '2034-04-30'), @('MariaDB', '11.8.3', '2028-06-04'), @('MariaDB', '10.10.7', '2023-11-17'), @('Apache Tomcat', '9.0.100', '2027-03-31'),
        @('PHP', '5.3.29', '2014-08-14'), @('PHP', '5.6.40', '2018-12-31'), @('Python', '3.4.10', '2019-03-18'), @('Python', '3.10.11', '2026-10-01'), @('Node.js', '8.17.0', '2019-12-31'),
        @('PostgreSQL', '9.4.26', '2020-02-13'), @('PostgreSQL', '9.6.24', '2021-11-11'), @('MySQL', '26.7.1', '2026-10-20'), @('MariaDB', '5.5.68', '2020-04-11'), @('Apache Tomcat', '10.1.40', 'not announced'),
        @('Apache httpd', '2.4.66', 'not announced'), @('.NET Framework', '4.6.2', '2027-01-12'), @('.NET Framework', '4.8', 'follows the OS lifecycle'), @('PHP', '99999999999.1', ''),
        @('SQL Server', '17.0.1000', '2036-01-06'), @('.NET', '11.0.0', '2028-11-14'))) {
    Assert-Equal $c[2] (New-HAEolRow -Component $c[0] -Version $c[1] -Source 't').EndOfLife "end of life: $($c[0]) $($c[1])"
}
foreach ($d in $Script:EolDates.Values) { If ($d -ne 'supported' -and $d -notmatch '^20\d\d-(0[1-9]|1[0-2])-(0[1-9]|[12]\d|3[01])$') { Assert-True $false "end of life table: bad date $d" } }
foreach ($c in @(
        @('9WZDNCRFJ3TJ-4DF9E0F8.Netflix', 'Store app'), @('9NBLGGH4NNS1-Microsoft.DesktopAppInstaller', 'Store app'),
        @('Realtek Semiconductor Corp. driver update for Realtek(R) High Definition Audio', 'Driver'), @('Intel Corporation Driver Update (30.0.101.1191)', 'Driver'), @('Intel - net - 12.19.1.37', 'Driver'),
        @('Realtek - MEDIA - 6.0.9 High Definition Audio', 'Driver'),
        @("Mise à jour de définitions pour Windows Defender - KB915597", 'Defender definitions / platform'),
        @("Mise à jour de la veille de sécurité pour Microsoft Defender Antivirus - KB2267602 (Version 1.403.1.0) - Canal actuel (étendu)", 'Defender definitions / platform'),
        @('Update for Windows Security platform - KB5007651 (Version 10.0.27703.1006)', 'Defender definitions / platform'),
        @('2026-11 Cumulative Update for Windows 11 Version 24H2 for x64-based Systems (KB5068861) (26100.7171)', 'Cumulative update'),
        @('2026-11 Cumulative Update for Microsoft server operating system version 21H2 for x64-based Systems (KB5068787)', 'Cumulative update'),
        @("2026-11 Mise à jour cumulative pour Windows 10 Version 22H2 pour les systèmes x64 (KB5068781)", 'Cumulative update'),
        @('2026-10 Preview Update (KB5067036) (26200.7019)', 'Cumulative update'), @('2026-11 Security Update (KB5068861) (26200.7171)', 'Security update'),
        @('2026-11 Cumulative Update for .NET Framework 3.5 and 4.8.1 for Windows 11 (KB5066131)', '.NET'), @('2026-11 .NET 8.0.22 Security Update for x64 Client (KB5068860)', '.NET'),
        @('Security Update for Microsoft Office 2016 (KB5002700) 64-Bit Edition', 'Application'), @('Security Update for SQL Server 2019 RTM GDR (KB5063757)', 'Application'),
        @('Feature update to Windows 11, version 25H2', 'Feature update'), @('Servicing Stack Update for Windows Server 2016 (KB5066000)', 'Servicing stack'))) {
    Assert-Equal $c[1] (Get-HAUpdateKind $c[0]) "update kind: $($c[0])"
}
$cul = [System.Threading.Thread]::CurrentThread.CurrentCulture
try {
    foreach ($n in 'ar-SA', 'fa-IR', 'th-TH', 'da-DK', 'fi-FI', 'fr-FR') {
        [System.Threading.Thread]::CurrentThread.CurrentCulture = [System.Globalization.CultureInfo]::GetCultureInfo($n)
        $t = Format-HADate ([datetime]::new(2026, 12, 23, 14, 30, 0))
        Assert-Equal '2026-12-23 14:30' $t "dates do not depend on the region ($n)"
        Assert-True ((ConvertFrom-HADate $t) -eq [datetime]::new(2026, 12, 23, 14, 30, 0)) "dates are read back ($n)"
        Assert-Equal '20261223-143000' (Get-HAStamp 'yyyyMMdd-HHmmss' ([datetime]::new(2026, 12, 23, 14, 30, 0))) "file name stamp ($n)"
    }
} finally { [System.Threading.Thread]::CurrentThread.CurrentCulture = $cul }
$fwr = { Param ($n, $act, $rem) [pscustomobject]@{ Name = $n; Action = $act; Profile = 'Any'; Protocol = 'TCP'; LocalPort = '3389'; Program = 'Any'; Service = 'Any'; RemoteAddress = $rem } }
Function FwVerdict([object[]] $Rules) {
    $p = [pscustomobject]@{ Protocol = 'TCP'; LocalAddress = '0.0.0.0'; LocalPort = 3389; Exposure = 'All interfaces'; PID = 900; ProcessPath = 'C:\x\a.exe'; Services = '' }
    $null = Add-HAPortExposure -Ports @($p) -Fw ([pscustomobject]@{ collected = $true; activeProfiles = @('Domain'); profiles = @([pscustomobject]@{ Name = 'Domain'; Enabled = 'True'; DefaultInboundAction = 'Block' }); rules = $Rules })
    return $p
}
$v = FwVerdict @((& $fwr 'Allow RDP' 'Allow' 'Any'), (& $fwr 'Block bad host' 'Block' '203.0.113.5'))
Assert-True ($v.Reachable -and $v.Firewall -like 'Reachable*Allow RDP*except*203.0.113.5*') 'firewall: a block rule for one address does not close the port'
$v = FwVerdict @((& $fwr 'Allow RDP' 'Allow' 'Any'), (& $fwr 'Block all' 'Block' 'Any'), (& $fwr 'Block bad host' 'Block' '203.0.113.5'))
Assert-True (-not $v.Reachable -and $v.Firewall -eq 'Blocked by rule: Block all') 'firewall: a block rule for any address wins'
$v = FwVerdict @(, (& $fwr 'Block bad host' 'Block' '203.0.113.5'))
Assert-True (-not $v.Reachable -and $v.Firewall -like 'Not reachable*') 'firewall: scoped block rule alone, default block applies'
$ms = 'S-1-5-21-1-2-3'
Assert-Equal 'Local' (Get-HAPrincipalSource "$ms-1001" $ms 'PC\a') 'origin: local account'
Assert-Equal 'ActiveDirectory' (Get-HAPrincipalSource 'S-1-5-21-1-2-33-512' $ms 'CORP\Domain Admins') 'origin: domain account (close machine SID)'
Assert-Equal 'AzureAD' (Get-HAPrincipalSource 'S-1-12-1-1-2-3-4' $ms 'S-1-12-1-1-2-3-4') 'origin: Entra ID'
Assert-Equal 'Unknown' (Get-HAPrincipalSource 'S-1-5-21-9-9-9-1107' $ms 'S-1-5-21-9-9-9-1107') 'origin: orphaned SID'
Assert-Equal 'Unknown' (Get-HAPrincipalSource 'S-1-5-21-9-9-9-512' '' 'CORP\x') 'origin: machine SID not known'
$zip = @($Script:SoftwareRules | Where-Object { $_.ID -eq 'HA-3109' })[0]
Assert-Equal '25.00' $zip.FixedVersion '7-Zip minimum version'

# CIS helpers
Assert-Equal (ConvertTo-HARegKey 'HKLM:\SOFTWARE\Policies\Microsoft\X' 'V') (ConvertTo-HARegKey 'MACHINE\Software\Policies\Microsoft\X' 'v') 'registry key normalization (HKLM:\ vs MACHINE\, case)'
Assert-Equal (ConvertTo-HARegKey 'HKCU:\Software\Policies\A' 'B') (ConvertTo-HARegKey 'HKU\S-1-5-21-1-2-3-1001\Software\Policies\A' 'B') 'registry key normalization (HKCU vs HKU\SID)'
Assert-Equal 'finding_list_cis_microsoft_windows_server_2016_1607_3.0.0_machine.csv' (Get-HACisListFile -ProductType 3 -Build '14393').Machine 'CIS list: Server 2016'
Assert-Equal 'finding_list_cis_microsoft_windows_11_enterprise_24h2_user.csv' (Get-HACisListFile -ProductType 1 -Build '26100').User 'CIS list: Windows 11 24H2 user'
Assert-True ((Get-HACisListFile -ProductType 1 -Build '26200').Note -match 'Nearest') 'CIS list: nearest list flagged for newer builds'
Assert-True ($null -eq (Get-HACisListFile -ProductType 1 -Build '7601')) 'CIS list: none for unsupported OS'
foreach ($f in @('finding_list_cis_microsoft_windows_server_2016_1607_3.0.0_machine.csv', 'finding_list_cis_microsoft_windows_server_2022_22h2_4.0.0_machine.csv', 'finding_list_cis_microsoft_windows_server_2025_24h2_1.0.0_machine.csv',
                 'finding_list_cis_microsoft_windows_11_enterprise_24h2_machine.csv', 'finding_list_cis_microsoft_windows_10_enterprise_22h2_3.0.0_user.csv', 'finding_list_cis_microsoft_windows_server_2012_r2_3.0.0_machine.csv', 'finding_list_cis_microsoft_windows_server_2019_1809_3.0.0_machine.csv')) {
    Assert-True ($null -ne (Find-HAListPath $f)) "bundled list present: $f"
}

# Logon summary grouping
$ev = @([pscustomobject]@{ Id = 4624; Time = (Get-Date).AddHours(-3); UserSid = "$DOM-1"; User = 'a'; Domain = 'D'; LogonType = 10; Workstation = 'PC1'; Ip = '10.0.0.1' },
        [pscustomobject]@{ Id = 4624; Time = (Get-Date).AddHours(-1); UserSid = "$DOM-1"; User = 'a'; Domain = 'D'; LogonType = 10; Workstation = 'PC2'; Ip = '10.0.0.2' },
        [pscustomobject]@{ Id = 4625; Time = (Get-Date); UserSid = 'S-1-0-0'; User = 'a'; Domain = 'D'; LogonType = 3; Workstation = '-'; Ip = '-' })
$sm = @(ConvertTo-HALogonSummary -Events $ev -HostName 'H1')
Assert-Equal 2 $sm.Count 'logon summary: grouped by account, type and result'
$rdp = @($sm | Where-Object { $_.LogonTypeId -eq 10 })[0]
Assert-Equal 2 $rdp.Count 'logon summary: count'
Assert-Equal 'RemoteInteractive (RDP)' $rdp.LogonType 'logon summary: type name'
Assert-True ($rdp.Sources -match 'PC1' -and $rdp.Sources -match 'PC2') 'logon summary: sources merged'

# HardeningKitty score: identical to HardeningKitty.psm1 (Passed 4, Low 2, Medium 1, High 0; 1.00 when nothing passed)
Function New-HkRow { Param ($Test, $Sev) [pscustomobject]@{ TestResult = $Test; Severity = $Sev } }
$rows = @((New-HkRow 'Passed' 'Passed'), (New-HkRow 'Passed' 'Passed'), (New-HkRow 'Failed' 'Low'), (New-HkRow 'Failed' 'Medium'), (New-HkRow 'Failed' 'High'))
Assert-Equal 3.75 (Get-HAHardeningKittyScore -Rows $rows).Score 'HK formula: (8+2+1)/20*5+1 = 3.75'
Assert-Equal 1 (Get-HAHardeningKittyScore -Rows @((New-HkRow 'Failed' 'Low'), (New-HkRow 'Failed' 'Medium'))).Score 'HK rule: score forced to 1.00 when no check passed'
Assert-Equal 1 (Get-HAHardeningKittyScore -Rows @((New-HkRow 'Passed' 'Passed'), (New-HkRow 'Failed' 'Unknown'))).Total 'HK total counts only Passed/Low/Medium/High'

# ===========================================================================
Write-Host "`nScenarios" -ForegroundColor White
# ===========================================================================

# ---- S1 weak workstation ---------------------------------------------------
Start-Scenario 'S1 weak workstation'
$r1 = Invoke-Scenario -State (New-WeakState) -Name 's1' -Ntfs @('D:\Generic') -Nmap $NmapFile -HkCsv $CisCsv
$d1 = Test-Outputs $r1
foreach ($e in @(
    @('HA-1001', 'Medium'), @('HA-1002', 'Medium'), @('HA-1003', 'High'), @('HA-1004', 'High'), @('HA-1005', 'High'), @('HA-1006', 'Low'), @('HA-1007', 'Low'), @('HA-1008', 'Info'),
    @('HA-2101', 'High'), @('HA-2102', 'Passed'), @('HA-2104', 'Passed'), @('HA-2105', 'Medium'), @('HA-2106', 'Medium'), @('HA-2108', 'Medium'), @('HA-2109', 'Medium'), @('HA-2001', 'High'),
    @('HA-3103', 'High'), @('HA-3108', 'High'), @('HA-3109', 'Medium'), @('HA-3110', 'Passed'), @('HA-3111', 'Medium'),
    @('HA-4001', 'High'), @('HA-4002', 'Low'), @('HA-4003', 'Medium'), @('HA-4004', 'High'), @('HA-4101', 'High'), @('HA-4102', 'High'), @('HA-4103', 'Medium'), @('HA-4104', 'Medium'),
    @('HA-5001', 'Medium'), @('HA-5003', 'Medium'), @('HA-5004', 'Low'), @('HA-5005', 'Passed'), @('HA-5006', 'Low'), @('HA-5007', 'Medium'), @('HA-5008', 'High'), @('HA-5010', 'Passed'),
    @('HA-5011', 'High'), @('HA-5012', 'Medium'), @('HA-5013', 'High'), @('HA-5106', 'Passed'), @('HA-5134', 'Medium'), @('HA-5146', 'Medium'), @('HA-5180', 'Passed'), @('HA-5181', 'Medium'), @('HA-5182', 'Medium'), @('HA-5183', 'Info'))) { Assert-Sev $e[0] $e[1] }
Assert-True ((Get-TF 'HA-2108').Result -notmatch '5939') 'loopback-only listener (TeamViewer 5939) is not reported'
Assert-True ((Get-TF 'HA-1003').Result -match 'service \(never logged on, ADMIN\)') 'never-logged-on admin account reported as stale'
Assert-Equal '6 product(s) installed (5 machine-wide, 1 per-user, 1 without publisher)' (Get-TF 'HA-3001').Result 'software filters (SystemComponent, updates, no DisplayName)'
Assert-True ((Get-TF 'HA-4103').Result -match 'D:\\Generic') 'GENERIC_WRITE ACE detected as broad write'
Assert-True ((Get-TF 'HA-4101').Result -match 'VendorX Agent') 'writable service folder detected'
Assert-True ((Get-TF 'HA-4101').Result -notmatch 'TeamViewer') 'CREATOR OWNER inherit-only ACE not reported'
Assert-True ((Get-TF 'HA-4102').Result -match 'C:\\Tools') 'writable PATH folder detected'
Assert-True ((Get-TF 'HA-5013').Result -notmatch 'Sup3rS3cret') 'secret value not reproduced in the finding'
Assert-True ([System.IO.File]::ReadAllText($r1.Json) -notmatch 'Sup3rS3cret') 'secret value absent from JSON'
Assert-True ((Get-TF 'HA-5013').Result -match 'winlogbeat.yml -> password') 'secret key and file reported'
Assert-True ((Get-TF 'HA-5012').Result -match '^Not forwarded: System') 'Splunk precedence: System disabled in system\local'
Assert-True ((Get-TF 'HA-5008').Result -match 'by jdoe') 'log clearing user extracted from event XML'
If ($d1) {
    $cov = @($d1.inventory.logging.coverage)
    Function Get-Cov([int] $id, [string] $log = 'Security') { return @($cov | Where-Object { $_.EventId -eq $id -and $_.LogName -eq $log }) | Select-Object -First 1 }
    Assert-Equal 'Collected' (Get-Cov 4624).Status 'coverage 4624 collected'
    Assert-Equal 'Not enabled' (Get-Cov 4688).Status 'coverage 4688 not enabled'
    Assert-Equal 'Enabled - none in window' (Get-Cov 4720).Status 'coverage 4720 enabled, none in window'
    Assert-Equal 'Not enabled' (Get-Cov 106 'Microsoft-Windows-TaskScheduler/Operational').Status 'coverage disabled channel'
    Assert-Equal 'Optional - Sysmon not installed' (Get-Cov 10 'Microsoft-Windows-Sysmon/Operational').Status 'coverage Sysmon optional'
    Assert-Equal 'Yes (Splunk Universal Forwarder)' (Get-Cov 4624).Forwarded 'Security forwarded by Splunk'
    Assert-Equal 'No' (Get-Cov 7045 'System').Forwarded 'System not forwarded'
    Assert-Equal 0 @($cov | Where-Object { $_.EventId -in @(4768, 4769) }).Count 'Kerberos DC events skipped on a workstation'
    $t = @($d1.inventory.logging.eventTypes)
    Assert-Equal 4 $t.Count 'event types inventory'
    Assert-Equal 'Successful logon' (@($t | Where-Object { $_.EventId -eq 4624 })[0].Description) 'event description'
    Assert-Equal 'Service state changed' (@($t | Where-Object { $_.EventId -eq 7036 })[0].Description) 'non-key event description'
    $sw = @($d1.inventory.software | Where-Object { $_.Name -eq $Xss })
    Assert-Equal 1 $sw.Count 'hostile software name kept as data (rendered as text by the template)'
    $aud = @($d1.inventory.logging.audit)
    Assert-Equal 68 $aud.Count 'exhaustive audit table: 9 basic categories + 59 subcategories'
    Function Get-Aud([string] $setting) { return @($aud | Where-Object { $_.Setting -eq $setting }) | Select-Object -First 1 }
    Assert-Equal 'Audit_Avancé' (Get-Aud 'Logon').PolicyName 'winning GPO (precedence 1) reported for Logon'
    Assert-Equal 'Old-Audit' (Get-Aud 'User Account Management').PolicyName 'GPO name resolved from identifier'
    Assert-Equal 'Insufficient' (Get-Aud 'User Account Management').Status 'Success only where CIS requires Success and Failure'
    Assert-Equal 'Applied - overrides subcategories' (Get-Aud 'Audit object access').Status 'basic category applied when the override is not set'
    Assert-Equal 'Audit_Avancé' (Get-Aud 'Audit object access').PolicyName 'GPO of a basic category'
    Assert-Equal 'DC only' (Get-Aud 'Directory Service Changes').Recommended 'DC-only subcategory not required on a workstation'
    Assert-True ((Get-TF 'HA-5134').Result -match 'source: Not configured') 'finding shows the policy source'
    # System / updates / time / firewall / nmap
    foreach ($e in @(@('HA-6001', 'High'), @('HA-6002', 'Low'), @('HA-6003', 'Low'), @('HA-6004', 'Medium'), @('HA-6005', 'Medium'),
                     @('HA-7001', 'Passed'), @('HA-7002', 'Medium'), @('HA-7003', 'Low'), @('HA-2004', 'High'), @('HA-2005', 'Medium'), @('HA-2006', 'Info'))) { Assert-Sev $e[0] $e[1] }
    Assert-True ((Get-TF 'HA-6006').Severity -in @('Medium', 'High') -and (Get-TF 'HA-6006').Result -match 'Windows Server 2016') 'Server 2016 lifecycle flagged (ends 2027-01-12)'
    Assert-True ((Get-TF 'HA-6001').Result -match 'KB5062560|KB5034767' -and (Get-TF 'HA-6001').Result -match '14393\.4651') 'last OS update ignores failed and Defender updates, shows patch level'
    Assert-True ((Get-TF 'HA-6002').Result -match 'KB5068864') 'failed cumulative update listed'
    $ov = @($d1.inventory.system.overview); Function Get-Ov([string] $k) { return [string](@($ov | Where-Object { $_.Item -eq $k })[0].Value) }
    Assert-Equal 'WKS-TEST-01' (Get-Ov 'Computer Name') 'overview: computer name'
    Assert-Equal 'TN-TU01-Site' (Get-Ov 'Site Name') 'overview: AD site'
    Assert-Equal 'Server, Non-Domain Controller Server' (Get-Ov 'Roles') 'overview: roles'
    Assert-Equal '12288 MB' (Get-Ov 'Total Memory') 'overview: memory'
    Assert-Equal '1524 x 692 pixels, true colour' (Get-Ov 'Display') 'overview: display'
    Assert-True ((Get-Ov 'Secure Boot') -match 'Not supported') 'overview: Secure Boot unreadable handled'
    $osi = @($d1.inventory.system.os); Assert-Equal '14393.4651' ([string](@($osi | Where-Object { $_.Item -eq 'Update Build Revision (patch level)' })[0].Value)) 'OS: build.UBR'
    Assert-Equal 'en-US' ([string](@($osi | Where-Object { $_.Item -eq 'Operating System Language' })[0].Value)) 'OS: language from LCID'
    Assert-True (@($d1.inventory.time.settings | Where-Object { $_.Name -eq 'NtpServer' -and $_.Value -eq 'time.windows.com,0x8' }).Count -eq 1) 'NTP settings listed'
    Assert-Equal 3 @($d1.inventory.updates.history).Count 'update history collected'
    $p21 = @($d1.inventory.ports | Where-Object { $_.LocalPort -eq 21 })[0]
    Assert-True ([string]$p21.Firewall -like 'Reachable - firewall disabled (Public)*') 'port 21 reachable because the active profile firewall is off'
    $lo = @($d1.inventory.ports | Where-Object { $_.Exposure -eq 'Loopback' })[0]
    Assert-Equal 'Local only (loopback)' $lo.Firewall 'loopback listener not reachable'
    Assert-True ((Get-TF 'HA-2006').Result -match 'TCP/8080') 'nmap: open port without local listener reported'
    Assert-Equal 4 @($d1.inventory.nmap.ports).Count 'nmap XML (with DOCTYPE) parsed'
    # Domain-joined host data shown in the Accounts section
    foreach ($e in @(@('HA-1009', 'Low'), @('HA-1010', 'Medium'), @('HA-1011', 'Info'), @('HA-1012', 'Medium'), @('HA-1013', 'Info'), @('HA-1014', 'Low'), @('HA-1015', 'Low'))) { Assert-Sev $e[0] $e[1] }
    $lg = @($d1.inventory.domainHost.logons)
    Assert-Equal 4 $lg.Count 'logon summary excludes SYSTEM, computer and window-manager accounts'
    Assert-Equal 25 (@($lg | Where-Object { $_.Account -eq 'CORPTEST\svc-backup' })[0].Count) 'failures counted per account'
    Assert-Equal 'Local account' (@($lg | Where-Object { $_.Account -eq 'WKS-TEST-01\Administrator' })[0].Scope) 'local account recognised'
    Assert-True ((Get-TF 'HA-1012').Result -match 'svc-intranet') 'cleartext logon account reported'
    Assert-Equal 2 @($d1.inventory.domainHost.profiles).Count 'special (system) profiles excluded'
    Assert-Equal 'Domain account' (@($d1.inventory.domainHost.profiles | Where-Object { $_.Account -eq 'CORPTEST\mdupont' })[0].Scope) 'domain profile recognised'
    # CIS Benchmark view
    $cv = $d1.inventory.cis
    Assert-Equal 'finding_list_cis_microsoft_windows_server_2016_1607_3.0.0_machine.csv' $cv.recommendedMachine 'CIS list recommended for Server 2016'
    Assert-True ([bool]$cv.recommendedAvailable) 'recommended list found in the bundled HardeningKitty'
    Assert-Equal 439 (@($cv.sections | ForEach-Object { @($_.Checks).Count }) | Measure-Object -Sum).Sum 'every HardeningKitty row placed in a CIS section'
    $sec22 = @($cv.sections | Where-Object { $_.Id -eq '2.2' })[0]
    $dcRows = @($sec22.Checks | Where-Object { $_.Name -match '\((DC|DC only)\)' })
    Assert-True ($dcRows.Count -gt 0 -and @($dcRows | Where-Object { $_.Status -ne 'Not applicable' }).Count -eq 0) "DC-only recommendations not applicable on a member server ($($dcRows.Count))"
    Assert-Equal $sec22.NotApplicable $dcRows.Count 'N/A counted per section'
    $exp = [Math]::Round(100.0 * $sec22.Passed / ($sec22.Passed + $sec22.Failed), 1)
    Assert-Equal $exp $sec22.Compliance 'section compliance excludes not applicable checks'
    $dt = $cv.detected
    Assert-Equal 45 @($dt.userRights).Count 'all 45 user rights listed'
    $net = @($dt.userRights | Where-Object { $_.Constant -eq 'SeNetworkLogonRight' })[0]
    Assert-Equal 'Everyone; BUILTIN\Administrators; BUILTIN\Users' $net.AssignedTo 'user right principals resolved from SIDs'
    Assert-True ($net.Cis -match '^2\.2\.\d') "user right labelled with its CIS number ($($net.Cis))"
    Assert-Equal 'No one' (@($dt.userRights | Where-Object { $_.Constant -eq 'SeTcbPrivilege' })[0].AssignedTo) 'unassigned right shown as No one'
    $mpl = @($dt.accountPolicies | Where-Object { $_.Key -eq 'MinimumPasswordLength' })[0]
    Assert-True ($mpl.Value -eq '8' -and $mpl.Cis -match '^1\.1\.') "account policy labelled ($($mpl.Cis))"
    $lbp = @($dt.securityOptions | Where-Object { $_.Name -eq 'LimitBlankPasswordUse' })[0]
    Assert-True ($lbp.Cis -match '^2\.3\.') "security option labelled ($($lbp.Cis))"
    Assert-True (@($dt.securityOptions | Where-Object { $_.Name -eq 'Flag' -and -not $_.Cis }).Count -eq 1) 'registry value outside CIS kept (exhaustive)'
    Assert-True (@($dt.securityOptions | Where-Object { $_.Name -match 'EnableGuestAccount' -and $_.Cis -match '^2\.3\.1' }).Count -eq 1) 'guest account status labelled from the local account check'
    Assert-True (@($dt.services | Where-Object { $_.Name -eq 'Spooler' -and $_.Cis -match '^5\.' }).Count -eq 1) 'service labelled (Print Spooler)'
    $evt = @($dt.policiesMachine | Where-Object { $_.Name -eq 'MaxSize' })[0]
    Assert-True ($evt.Section -eq '18' -and $evt.Cis -match '^18\.') "policy value labelled ($($evt.Cis))"
    Assert-Equal '9' (@($dt.policiesMachine | Where-Object { $_.Key -like '*WindowsFirewall*' })[0].Section) 'firewall policy values go to section 9'
    Assert-Equal 1 @($dt.policiesMachine | Where-Object { $_.Key -like '*CorpTest*' -and -not $_.Cis }).Count 'non-CIS policy value kept (exhaustive)'
    Assert-Equal '19' (@($dt.policiesUser)[0].Section) 'user policy values go to section 19'
    Assert-True (@($dt.asr)[0].Cis -match '^18\.' -and @($dt.asr)[0].Action -eq 'Audit') 'ASR rule labelled with its action'
    Assert-True (@($d1.inventory.logging.audit | Where-Object { $_.Setting -eq 'Logon' -and $_.Cis -match '^17\.' }).Count -eq 1) 'audit subcategories labelled with CIS 17.x'
    $fw = @($d1.inventory.logging.forwarders)
    Assert-Equal 2 $fw.Count 'two forwarder configurations found'
    Assert-True (@($fw | Where-Object { $_.Agent -eq 'Elastic Winlogbeat' -and -not $_.AgentRunning }).Count -eq 1) 'stopped winlogbeat detected as not running'
}

# ---- S2 hardened workstation -----------------------------------------------
Start-Scenario 'S2 hardened workstation'
$r2 = Invoke-Scenario -State (New-HardenedState) -Name 's2'
$null = Test-Outputs $r2
foreach ($id in @('HA-1001', 'HA-1002', 'HA-1003', 'HA-1004', 'HA-1005', 'HA-1006', 'HA-1007', 'HA-2001', 'HA-2101', 'HA-2106', 'HA-2109',
                  'HA-3103', 'HA-3108', 'HA-3109', 'HA-4101', 'HA-4102', 'HA-4103', 'HA-4104',
                  'HA-5001', 'HA-5002', 'HA-5003', 'HA-5004', 'HA-5005', 'HA-5006', 'HA-5008', 'HA-5010', 'HA-5011', 'HA-5012', 'HA-5013')) { Assert-Sev $id 'Passed' }
$auditF = @($Script:Findings | Where-Object { $_.ID -match '^HA-51\d\d$' -and $_.ID -ne 'HA-5183' })
Assert-True ($auditF.Count -ge 28) "audit policy findings evaluated ($($auditF.Count))"
Assert-Equal 0 @($auditF | Where-Object { $_.Severity -ne 'Passed' }).Count 'all CIS audit subcategories, override and basic/advanced checks pass on the hardened host'
Assert-True ($null -eq (Get-TF 'HA-5153')) 'DC-only subcategory not evaluated on a workstation'
foreach ($id in @('HA-6001', 'HA-6002', 'HA-6003', 'HA-6004', 'HA-6005', 'HA-6006', 'HA-7001', 'HA-7002', 'HA-7003', 'HA-2004', 'HA-2005', 'HA-1009', 'HA-1010', 'HA-1012', 'HA-1015')) { Assert-Sev $id 'Passed' }
Assert-Sev 'HA-1014' 'Info'
$d2 = Read-ReportData $r2
If ($d2) {
    $pp = @($d2.inventory.ports)
    Assert-True ([string](@($pp | Where-Object { $_.LocalPort -eq 135 })[0].Firewall) -like 'Reachable - allowed by: RPC Endpoint Mapper*') 'RPCEPMap rule matched (program + service)'
    Assert-True ([string](@($pp | Where-Object { $_.LocalPort -eq 445 })[0].Firewall) -like 'Reachable - allowed by: File and Printer Sharing*') 'System program rule matched for PID 4'
    Assert-True ([string](@($pp | Where-Object { $_.LocalPort -eq 49664 })[0].Firewall) -like 'Not reachable*') 'no rule = not reachable (default block)'
    Assert-Equal 'Enabled' ([string](@($d2.inventory.system.overview | Where-Object { $_.Item -eq 'Secure Boot' })[0].Value)) 'Secure Boot read'
}
Assert-True ($null -eq (Get-TF 'HA-5007')) 'Defender in passive mode: signature age not evaluated'
Assert-True ($r2.Score -ge 5.5) "hardened host score >= 5.5 (got $($r2.Score))"
Assert-Equal 0 $Script:Errors.Count 'no collection error on a healthy host'
Assert-Sev 'HA-1104' 'Passed'
Assert-Sev 'HA-1105' 'Passed'
Assert-True ((Get-TF 'HA-1105').Result -match 'Windows LAPS - backup to Active Directory') 'Windows LAPS detected (BackupDirectory = 2)'
Assert-True ($null -ne (Get-TF 'HA-8040')) 'applications inventory finding present'
If ($d2) { Assert-True (@($d2.inventory.passwordPolicy.settings).Count -ge 13) 'password policy table in the report' }

# ---- S3 every collector fails ------------------------------------------------
Start-Scenario 'S3 every collector fails'
$s3 = New-BaseState
$s3.FailAll = $true
$s3.Fail = @('Cim', 'LocalUser', 'LocalGroupMember', 'LocalGroup', 'Net', 'Smb', 'Mp', 'Auditpol', 'Log:Security', 'Svc', 'W32tm', 'WUA', 'Fw')
$r3 = Invoke-Scenario -State $s3 -Name 's3'
$null = Test-Outputs $r3
Assert-True ($Script:Errors.Count -ge 4) "collection errors recorded ($($Script:Errors.Count))"
Assert-Sev 'HA-1000' 'Info'
Assert-Sev 'HA-2000' 'Info'
Assert-Sev 'HA-3000' 'Info'
Assert-Sev 'HA-4000' 'Info'
Assert-True ($null -eq (Get-TF 'HA-2101')) 'no false "Passed" for ports when the collector failed'
Assert-True ($null -eq (Get-TF 'HA-3108')) 'no false "Passed" for software when the collector failed'
Assert-True ($null -eq (Get-TF 'HA-4001')) 'no false "Passed" for shares when the collector failed'
Assert-Sev 'HA-5001' 'Info'
Assert-Sev 'HA-5101' 'Info'
Assert-Sev 'HA-5008' 'Info'
Assert-Sev 'HA-5005' 'Info'
Assert-Sev 'HA-5006' 'Info'
Assert-Sev 'HA-5011' 'Info'
Assert-Sev 'HA-4101' 'Info'
Assert-Sev 'HA-4104' 'Info'
foreach ($id in @('HA-4102', 'HA-4103', 'HA-5002', 'HA-5004')) { Assert-Sev $id 'Info' }
Assert-True (@($Script:Findings | Where-Object { $_.Severity -in @('High', 'Critical') }).Count -eq 0) 'no High/Critical invented from missing data'
Assert-True ($null -eq (Get-TF 'HA-6006')) 'no lifecycle verdict without system information'

# ---- S4 domain controller ----------------------------------------------------
Start-Scenario 'S4 domain controller'
$s4 = New-HardenedState
$s4.DomainRole = 5
$r4 = Invoke-Scenario -State $s4 -Name 's4'
$d4 = Test-Outputs $r4
Assert-Sev 'HA-1000' 'Info'
Assert-True ((Get-TF 'HA-1000').Result -match 'Domain controller') 'DC: local accounts skipped with explanation'
foreach ($id in @('HA-5147', 'HA-5152', 'HA-5153', 'HA-5157', 'HA-5159')) { Assert-Sev $id 'Passed' }
If ($d4) { Assert-Equal 2 @($d4.inventory.logging.coverage | Where-Object { $_.EventId -in @(4768, 4769) }).Count 'DC: Kerberos key events evaluated' }

# ---- S5 non-administrator ----------------------------------------------------
Start-Scenario 'S5 non-administrator'
$s5 = New-HardenedState
$s5.IsAdmin = $false
$s5.Fail = @('Auditpol', 'Log:Security', 'Secedit')
$r5 = Invoke-Scenario -State $s5 -Name 's5'
$d5 = Test-Outputs $r5
Assert-Sev 'HA-5001' 'Info'
Assert-Sev 'HA-5101' 'Info'
Assert-Sev 'HA-5008' 'Info'
Assert-True ($null -eq (Get-TF 'HA-5010')) 'Security activity not rated when unreadable'
If ($d5) {
    Assert-Equal 'Unknown' (@($d5.inventory.logging.coverage | Where-Object { $_.EventId -eq 4688 })[0].Status) 'unreadable audit policy gives Unknown, not Passed'
    Assert-Equal $false $d5.meta.isAdmin 'report shows non-admin run'
}

# ---- S6 pseudonymization -----------------------------------------------------
Start-Scenario 'S6 pseudonymization'
$r6 = Invoke-Scenario -State (New-WeakState) -Name 's6' -Pseudo
$d6 = Test-Outputs $r6
$all = [System.IO.File]::ReadAllText($r6.Html) + [System.IO.File]::ReadAllText($r6.Json) + [System.IO.File]::ReadAllText($r6.Csv)
foreach ($secret in @('WKS-TEST-01', 'jdoe', 'CORPTEST', 'corptest.local', 'GG-Helpdesk', 'GG-Finance-RW', 'tempuser', 'auditor1', 'TN-TU01-Site', 'VMware-42 1a 96', 'Jean Dupont', 'mdupont', 'svc-intranet', 'PC-COMPTA-07', 'SRV-WEB-02')) {
    Assert-True ($all -notmatch [regex]::Escape($secret)) "pseudonymized outputs do not contain '$secret'"
}
Assert-True ($r6.Html -match 'HOST-01') 'file name uses the pseudonym'
Assert-True ((Get-TF 'HA-4101').Risk -match 'service account') 'audit text untouched'
Assert-True ((Get-TF 'HA-4101').Result -match 'Service folder') 'generic word "service" not replaced in results'
If ($d6) {
    Assert-True (@($d6.inventory.accounts | Where-Object { $_.Name -match '^USER-\d\d$' }).Count -ge 2) 'personal account names pseudonymized in the inventory'
    Assert-Equal 'HOST-01' $d6.meta.hostname 'hostname pseudonymized in meta'
}
$mapFiles = @(Microsoft.PowerShell.Management\Get-ChildItem -LiteralPath (Join-Path -Path $OutRoot -ChildPath 's6\_mapping_KEEP_ON_SITE') -Filter '*.csv')
Assert-Equal 1 $mapFiles.Count 'mapping written to the KEEP_ON_SITE folder'

# ---- S8 HardeningKitty integration: HK is invoked unchanged and its own score is used ----
Start-Scenario 'S8 HardeningKitty integration'
$Script:HkCall = $null
Function Invoke-HardeningKitty {
    # Stand-in for the real module: records the parameters and writes a report + log like HardeningKitty does.
    Param ([string] $Mode, [switch] $Report, [string] $ReportFile, [switch] $Log, [string] $LogFile, [switch] $SkipMachineInformation, [string] $FileFindingList)
    $Script:HkCall = @{ Mode = $Mode; Report = [bool]$Report; Log = [bool]$Log; Skip = [bool]$SkipMachineInformation; List = $FileFindingList }
    $csvRows = @(
        [pscustomobject][ordered]@{ ID = '1100'; Category = 'Account Policies'; Name = 'Account lockout threshold'; Severity = 'Medium'; Result = '0'; Recommended = '10'; TestResult = 'Failed'; SeverityFinding = 'Medium'; DefaultValue = ''; Filter = '' }
        [pscustomobject][ordered]@{ ID = '1101'; Category = 'Account Policies'; Name = 'Account lockout duration'; Severity = 'Passed'; Result = '30'; Recommended = '30'; TestResult = 'Passed'; SeverityFinding = 'Medium'; DefaultValue = ''; Filter = '' }
    )
    $csvRows | Export-Csv -Path $ReportFile -Delimiter ',' -NoTypeInformation
    # Deliberately different from the recomputed value (3.75) to prove HardeningKitty's own number is used.
    [System.IO.File]::WriteAllText($LogFile, "[*] 11/25/2026 10:00:00 AM - Your HardeningKitty score is: 4.82. HardeningKitty Statistics: Total checks: 325 - Passed: 213, Low: 33, Medium: 76, High: 3.`r`n")
}
$s8 = New-HardenedState
$s8.Paths += @($OutRoot)
$Script:M = $s8
$Script:OutputPath = Join-Path -Path $OutRoot -ChildPath 's8'
$Script:Demo = [switch]$false; $Script:Pseudonymize = [switch]$false; $Script:NtfsPaths = @()
$Script:RunHardeningKitty = [switch]$true; $Script:HardeningKittyReport = ''; $Script:HardeningKittyPath = ''; $Script:FileFindingList = ''; $Script:UseCisList = [switch]$true
$r8 = $null
try { $r8 = Invoke-HAMain 6>$null 3>$null } catch { Assert-True $false "HK run: $($_.Exception.Message)" }
$d8 = Test-Outputs $r8
Assert-Equal 'Audit' $Script:HkCall.Mode 'HardeningKitty called in Audit mode only'
Assert-True ($Script:HkCall.Report -and $Script:HkCall.Log -and $Script:HkCall.Skip) 'HardeningKitty called with -Report -Log -SkipMachineInformation'
Assert-True ([string]$Script:HkCall.List -like '*finding_list_cis_microsoft_windows_server_2022_22h2_4.0.0_machine.csv') "-UseCisList selects the CIS list of the detected OS ($(Split-Path -Leaf ([string]$Script:HkCall.List)))"
If ($d8) {
    Assert-Equal 4.82 $d8.hk.score 'report shows the score printed by HardeningKitty itself'
    Assert-Equal 'Score printed by HardeningKitty itself' $d8.hk.scoreSource 'score source labelled'
    Assert-Equal 325 $d8.hk.stats.Total 'HardeningKitty statistics taken from its own output'
    Assert-Equal 2 @($d8.hk.rows).Count 'HardeningKitty rows imported unchanged'
    Assert-Equal 'Account lockout threshold' @($d8.hk.rows)[0].Name 'HardeningKitty row content unchanged'
}
# With -Pseudonymize the raw HardeningKitty files (real names) must not stay next to the report.
$Script:OutputPath = Join-Path -Path $OutRoot -ChildPath 's8p'
$Script:Pseudonymize = [switch]$true
$r8p = $null
try { $r8p = Invoke-HAMain 6>$null 3>$null } catch { Assert-True $false "HK pseudonymized run: $($_.Exception.Message)" }
$out8 = Split-Path -Path $r8p.Html -Parent
Assert-Equal 0 @([System.IO.Directory]::GetFiles($out8, 'hardeningkitty_*')).Count 'pseudonymized: no raw HardeningKitty file next to the report'
Assert-Equal 2 @([System.IO.Directory]::GetFiles((Join-Path -Path $out8 -ChildPath '_mapping_KEEP_ON_SITE'), 'hardeningkitty_*')).Count 'pseudonymized: raw HardeningKitty files kept with the mapping'
$Script:Pseudonymize = [switch]$false
$Script:RunHardeningKitty = [switch]$false; $Script:UseCisList = [switch]$false; $Script:FileFindingList = ''
Remove-Item -Path Function:\Invoke-HardeningKitty

# ---- S9 workgroup host: no domain-related data or findings ----
Start-Scenario 'S9 workgroup host'
$s9 = New-HardenedState
$s9.PartOfDomain = $false; $s9.Domain = 'WORKGROUP'; $s9.DomainRole = 2
$r9 = Invoke-Scenario -State $s9 -Name 's9'
$d9 = Test-Outputs $r9
Assert-Equal 0 @($Script:Findings | Where-Object { $_.ID -in @('HA-1009', 'HA-1010', 'HA-1011', 'HA-1012', 'HA-1013', 'HA-1014', 'HA-1015') }).Count 'no domain-host findings on a workgroup machine'
If ($d9) { Assert-True ($null -eq $d9.inventory.domainHost) 'no domain-host data on a workgroup machine' }

# ---- S10 LAPS policy keys: first key with a setting wins, never merged ----
Start-Scenario 'S10 LAPS policy sources'
$csp = 'HKLM:\SOFTWARE\Microsoft\Policies\LAPS'; $gpo = 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\LAPS'; $lcl = 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\LAPS\Config'
$lapsCases = @(
    @{ N = 'Intune only'; Keys = @{ $csp = @{ BackupDirectory = 1 } }; Match = '^Windows LAPS - backup to Microsoft Entra ID$' }
    @{ N = 'Intune before Group Policy'; Keys = @{ $csp = @{ BackupDirectory = 1 }; $gpo = @{ BackupDirectory = 2 } }; Match = 'Entra ID' }
    @{ N = 'Intune without backup hides Group Policy'; Keys = @{ $csp = @{ PasswordLength = 20 }; $gpo = @{ BackupDirectory = 2 } }; Match = 'disabled' }
    @{ N = 'Group Policy'; Keys = @{ $gpo = @{ BackupDirectory = 2 } }; Match = 'Active Directory' }
    @{ N = 'local configuration'; Keys = @{ $lcl = @{ BackupDirectory = 2 } }; Match = 'Active Directory' }
    @{ N = 'key without policy'; Keys = @{ $csp = @{ PSPath = 'x' } }; Match = 'None detected' }
)
$li = 0
foreach ($c in $lapsCases) {
    $li++
    $s10 = New-HardenedState
    foreach ($k in $csp, $gpo, $lcl) { $s10.RegKeys.Remove($k) }
    foreach ($k in $c.Keys.Keys) { $s10.RegKeys[$k] = [pscustomobject]$c.Keys[$k] }
    $null = Invoke-Scenario -State $s10 -Name "s10_$li"
    $f = Get-TF 'HA-1105'
    Assert-True ($null -ne $f -and $f.Result -match $c.Match) "LAPS, $($c.N): $($f.Result)"
}

# ---- S11 a check that fails must not lose the report ----
Start-Scenario 'S11 failing check'
$keepFn = ${function:Test-HATimeSync}
${function:Test-HATimeSync} = { throw 'unexpected value' }
$r11 = Invoke-Scenario -State (New-HardenedState) -Name 's11'
${function:Test-HATimeSync} = $keepFn
$d11 = Test-Outputs $r11
If ($d11) {
    Assert-Equal 1 @($d11.errors | Where-Object { $_.Message -match 'incomplete: unexpected value' }).Count 'failing check reported as a collection error'
    Assert-True (@($d11.findings | Where-Object { $_.ID -like 'HA-6*' }).Count -gt 0 -and @($d11.findings | Where-Object { $_.ID -like 'HA-5*' }).Count -gt 0) 'the other categories are still assessed'
}

# ---- S12 administrators read through ADSI (Get-LocalGroupMember fails on an orphaned SID) ----
Start-Scenario 'S12 ADSI fallback'
$s12 = New-HardenedState
$s12.Fail = @('LocalGroupMember')
$msid = ([string]@($s12.Users)[0].SID.Value) -replace '-\d+$', ''
Function Get-HAAdsiAdministrators { return @(
    [pscustomobject]@{ Path = 'WinNT://CORPTEST/WKS-TEST-01/Administrator'; Class = 'User'; Sid = "$msid-500" }
    [pscustomobject]@{ Path = 'WinNT://CORPTEST/Domain Admins'; Class = 'Group'; Sid = 'S-1-5-21-77-88-99-512' }
    [pscustomobject]@{ Path = 'WinNT://S-1-5-21-77-88-99-1107'; Class = 'User'; Sid = 'S-1-5-21-77-88-99-1107' }) }
$r12 = Invoke-Scenario -State $s12 -Name 's12'
$d12 = Test-Outputs $r12
If ($d12) {
    $adm = @($d12.inventory.admins)
    Assert-Equal 'WKS-TEST-01\Administrator|CORPTEST\Domain Admins|S-1-5-21-77-88-99-1107' (($adm | ForEach-Object { $_.Name }) -join '|') 'ADSI: names'
    Assert-Equal 'Local|ActiveDirectory|Unknown' (($adm | ForEach-Object { $_.PrincipalSource }) -join '|') 'ADSI: origins'
}
$f = Get-TF 'HA-1008'
Assert-True ($null -ne $f -and $f.Result -match 'Domain Admins') "ADSI: domain administrators listed ($($f.Result))"

# ---- S13 region with another calendar and Store apps in the update history ----
Start-Scenario 'S13 Thai region, recent Store apps, old OS update'
$s13 = New-HardenedState
$s13.Cim['Win32_QuickFixEngineering'] = @()
$s13.History = @(
    @{ Ago = 1; Title = '9WZDNCRFJ3TJ-4DF9E0F8.Netflix'; Result = 'Succeeded' }
    @{ Ago = 2; Title = 'Intel Corporation Driver Update (30.0.101.1191)'; Result = 'Succeeded' }
    @{ Ago = 120; Title = '2026-08 Cumulative Update for Windows (KB5060000)'; Result = 'Succeeded' })
try {
    [System.Threading.Thread]::CurrentThread.CurrentCulture = [System.Globalization.CultureInfo]::GetCultureInfo('th-TH')
    $r13 = Invoke-Scenario -State $s13 -Name 's13'
} finally { [System.Threading.Thread]::CurrentThread.CurrentCulture = $cul }
$year = (Get-Date).ToString('yyyy', [System.Globalization.CultureInfo]::InvariantCulture)
Assert-True ((Split-Path -Path $r13.Html -Leaf) -match "_$year\d{4}-\d{6}\.html$") 'Thai region: file name in the Gregorian calendar'
$d13 = Test-Outputs $r13
If ($d13) { Assert-True ([string]$d13.meta.generated -like "$year-*") "Thai region: report date ($($d13.meta.generated))" }
$f = Get-TF 'HA-6001'
Assert-Equal 'High' $f.Severity 'recent Store apps and drivers do not hide a 120 days old OS update'
Assert-True ($f.Result -match 'KB5060000') "last OS update found ($($f.Result))"

# ---- S14 launcher: options with spaces survive the elevation (real Windows only) ----
If ($env:OS -eq 'Windows_NT') {
    Start-Scenario 'S14 launcher'
    # Same launcher in a folder with spaces and '&'; only the UAC prompt, the admin test and the pause are removed.
    $ld = Join-Path -Path $OutRoot -ChildPath 'My audit & co'
    New-Item -Path $ld -ItemType Directory -Force | Out-Null
    $cmdText = [System.IO.File]::ReadAllText((Join-Path -Path $PackageDir -ChildPath 'Run-HardenAudit.cmd'))
    Assert-True ($cmdText.Contains(' -Verb RunAs') -and $cmdText.Contains('net session >nul 2>&1')) 'launcher: asks for elevation'
    $cmdText = $cmdText.Replace(' -Verb RunAs', ' -Wait -WindowStyle Hidden').Replace('net session >nul 2>&1', 'if defined HA_SELF (cmd /c exit 0) else (cmd /c exit 1)').Replace('pause', 'rem')
    [System.IO.File]::WriteAllText((Join-Path -Path $ld -ChildPath 'Run-HardenAudit.cmd'), $cmdText)
    [System.IO.File]::WriteAllText((Join-Path -Path $ld -ChildPath 'Start-HardenAudit.ps1'), 'param([switch]$Pseudonymize,[string]$OutputPath,[string]$NmapXml) [IO.File]::WriteAllText("$PSScriptRoot\out.txt", "$Pseudonymize|$OutputPath|$NmapXml")')
    $res = Join-Path -Path $ld -ChildPath 'out.txt'
    foreach ($c in @(@('', 'False||'), @('-Pseudonymize', 'True||'), @('-Pseudonymize -OutputPath "D:\My audits\HOST 1" -NmapXml "C:\a & b\scan.xml"', 'True|D:\My audits\HOST 1|C:\a & b\scan.xml'))) {
        [System.IO.File]::Delete($res)
        [System.IO.File]::WriteAllText((Join-Path -Path $ld -ChildPath 'call.cmd'), "@echo off`r`ncall `"%~dp0Run-HardenAudit.cmd`" $($c[0])`r`n")
        & (Join-Path -Path $ld -ChildPath 'call.cmd') | Out-Null
        $got = 'not started'; If ([System.IO.File]::Exists($res)) { $got = [System.IO.File]::ReadAllText($res) }
        Assert-Equal $c[1] $got "launcher: options [$($c[0])]"
    }
}

# ---- S7 demo mode ------------------------------------------------------------
Start-Scenario 'S15 odd data and regional settings'
# Names with markup, formulas, unusual characters; missing or impossible values; the result must be the
# same with every regional setting, and one odd value must not stop a category.
Function New-OddState {
    $m = New-WeakState
    $m.Users += @((New-User $Xss 1100 $true 100 500 $true), (New-User '=HYPERLINK("http://x","y")' 1101 $true 100 500 $true), (New-User ([string][char]0x202E + 'nimda') 1102 $true 1 1 $true), (New-User ("a`tb`nc" + [char]0xD83D) 1103 $true 90 90 $true))
    $u = New-User 'epoch' 1104 $true 0 0 $false; $u.LastLogon = [datetime]'0001-01-01'; $u.PasswordLastSet = [datetime]'0001-01-01'; $m.Users += $u
    $m.Admins += @((New-Member $null $null $null 'S-1-5-21-9-9-9-9'))
    $m.Processes += @((New-Proc 0 $null $null)); $m.Tcp += @((New-Ep $null 80 $null), (New-Ep 'fe80::1%12' 1 0))
    $m.Shares += @([pscustomobject]@{ Name = 'NoPath'; Path = $null; Description = $null; Special = $null; ShareType = $null })
    $m.Services += @((New-Svc 'q' 'q' 'Running' 1 '"C:\unterminated quote\x.exe -a'), (New-Svc 'e' $null 'Running' 1 ''))
    $m.Uninstall[$UninstallX64] += @((New-Sw @{ DisplayName = '7-Zip'; DisplayVersion = '99999999999999999999.1' }), (New-Sw @{ DisplayName = 'WINRAR 5.0'; DisplayVersion = '5.0'; InstallDate = '20269999' })
        (New-Sw @{ DisplayName = 'Microsoft Office LTSC Professional Plus 2021 - fr-fr'; DisplayVersion = '16.0.14332.20000' }), (New-Sw @{ DisplayName = 'PostgreSQL 9.6'; DisplayVersion = '9.6.24-1' }))
    $m.GpXml = '<broken><'
    return $m
}
$ref = $null; $cul = [System.Threading.Thread]::CurrentThread.CurrentCulture
try {
    foreach ($n in 'en-US', 'fr-FR', 'tr-TR', 'th-TH', 'ar-SA') {
        [System.Threading.Thread]::CurrentThread.CurrentCulture = [System.Globalization.CultureInfo]::GetCultureInfo($n)
        $r = Invoke-Scenario -State (New-OddState) -Name "s15-$n"; $null = Test-Outputs $r
        Assert-Equal $n ([System.Threading.Thread]::CurrentThread.CurrentCulture.Name) 'regional settings of the user restored'
        Assert-True (@($Script:Errors | Where-Object { $_.Message -match 'incomplete' }).Count -eq 0) "$n`: no category stopped by an odd value"
        $sig = ($Script:Findings | ForEach-Object { "$($_.ID) $($_.Severity) $($_.Result)" }) -join "`n"
        If ($n -eq 'en-US') { $ref = $sig } Else { Assert-True ($sig -ceq $ref) "$n`: same findings as en-US" }
    }
} finally { [System.Threading.Thread]::CurrentThread.CurrentCulture = $cul }
Assert-True ((Get-TF 'HA-1006').Result -notmatch 'epoch') 'a password date of year 1 is not an age'
Assert-Sev 'HA-3105' 'High'
Assert-True ((Get-TF 'HA-3105').Result -match '2021') 'Office 2021 is past its end of support'
Assert-True ((Get-TF 'HA-3108').Result -match 'WINRAR 5\.0') 'software rules ignore the case'
Assert-True ((Get-TF 'HA-3201').Result -match 'PostgreSQL 9\.6\.24-1 \(since 2021-11-11\)') 'end-of-life date of the exact branch'
$m = New-HardenedState; $m.Users += @((New-User '=1+1' 1100 $true 100 500 $true)); $r = Invoke-Scenario -State $m -Name 's15-csv'; $null = Test-Outputs $r
Assert-True (@(Import-Csv -LiteralPath $r.Csv | Where-Object { $_.Result -match '^[=+@-]' }).Count -eq 0) 'no spreadsheet formula in the CSV'
$bad = Join-Path -Path $OutRoot -ChildPath 'not-a-folder'; [System.IO.File]::WriteAllText($bad, 'x'); $msg = ''
$Script:M = New-HardenedState; $Script:OutputPath = Join-Path -Path $bad -ChildPath 'x'; try { $null = Invoke-HAMain 6>$null 3>$null } catch { $msg = $_.Exception.Message }
Assert-True ($msg -match 'Cannot create the output folder') 'clear message when the output folder cannot be created'
# Extended Security Updates that ended no longer protect the host
$Script:Findings.Clear(); Test-HAUpdates -Inv $null -Sys @{ productType = 3; build = '9600'; editionId = 'ServerStandard' } -Esu @('Windows Server 2012 R2, ESU Year 3') -ErrorAction SilentlyContinue
Assert-Sev 'HA-6006' 'High'
Assert-True ((Get-TF 'HA-6006').Result -match 'ended too, on 2026-10-13') 'end of the ESU programme reported'

Start-Scenario 'S7 demo'
$Script:OutputPath = Join-Path -Path $OutRoot -ChildPath 's7'
$Script:Demo = [switch]$true; $Script:Pseudonymize = [switch]$false
$r7 = $null
try { $r7 = Invoke-HAMain 6>$null 3>$null } catch { Assert-True $false "demo run: $($_.Exception.Message)" }
$d7 = Test-Outputs $r7
$Script:Demo = [switch]$false
# Password policy, end-of-life and application sections in the demo report
Assert-Sev 'HA-8013' 'High'
Assert-Sev 'HA-8021' 'High'
Assert-Sev 'HA-8003' 'High'
Assert-Sev 'HA-1106' 'High'
Assert-Sev 'HA-1103' 'Low'
Assert-True ((Get-TF 'HA-3201').Result -match 'Node\.js 20' -and (Get-TF 'HA-3201').Result -notmatch 'Python 2') 'HA-3201 lists Node.js 20 and leaves Python 2 to HA-3103'
Assert-Equal 'Medium' (Get-TF 'HA-3201').Severity 'runtimes only (no server component past end of life except SQL Server 2014, reported by HA-3106)'
If ($d7) {
    Assert-True (@($d7.inventory.apps.containers).Count -eq 3) 'demo containers in the report'
    Assert-True (@($d7.inventory.eol | Where-Object { $_.Status -eq 'End of life' }).Count -ge 5) 'end-of-life table in the report'
    Assert-True (@($d7.meta.eolSoftware).Count -ge 5) 'end-of-life software listed in meta (summary banner)'
    Assert-Equal 'supported' ([string]$d7.meta.osEol.status) 'demo OS (Windows 11 24H2 Enterprise) supported'
    Assert-True (@($d7.inventory.passwordPolicy.accounts | Where-Object { $_.Status -eq 'Password expired' }).Count -eq 1) 'password state per account'
}
Assert-Equal '2' (Get-HAEolBranch -Component 'Python' -Version '2.7.18') 'EOL branch Python 2'
Assert-Equal '20' (Get-HAEolBranch -Component 'Node.js' -Version '20.11.1') 'EOL branch Node.js'
Assert-Equal '4.5.2' (Get-HAEolBranch -Component '.NET Framework' -Version '4.5.2') 'EOL branch .NET Framework 4.5.2'
Assert-Equal 'End of life' (New-HAEolRow -Component 'PostgreSQL' -Version '12.4' -Source 't' -Now ([datetime]'2026-12-09')).Status 'PostgreSQL 12 end of life'
Assert-Equal 'Supported' (New-HAEolRow -Component 'PHP' -Version '8.3.1' -Source 't' -Now ([datetime]'2026-12-09')).Status 'PHP 8.3 supported'

Start-Scenario 'Console output'
$env:HA_PLAIN = '1'; Start-HAUi
Assert-True ($null -eq $Script:Ui) 'HA_PLAIN=1 keeps the plain console'
Remove-Item -Path Env:HA_PLAIN -ErrorAction SilentlyContinue; Stop-HAUi
$uc = Get-HAUiCounts -From 0
Assert-Equal $Script:Findings.Count (($uc.Values | Measure-Object -Sum).Sum) 'console counts cover every finding'
$roles = @('crit', 'high', 'med', 'low', 'ok', 'dim')
$us = Get-HAUiCountSegs $uc
Assert-True ($us.Count -ge 2 -and @($us | Where-Object { $roles -notcontains $_[1] }).Count -eq 0) 'console count segments use known colour roles'
Assert-Equal 'all 3 passed' ((Get-HAUiCountSegs @{ Critical = 0; High = 0; Medium = 0; Low = 0; Passed = 3; Info = 0 })[0][0]) 'category without open finding'
Assert-Equal '1.5s' (Format-HAUiTime 1.5) 'step time format (culture independent)'
Assert-Equal '2m05s' (Format-HAUiTime 125) 'step time format (minutes)'

# ---------------------------------------------------------------------------
foreach ($k in $savedEnv.Keys) { [Environment]::SetEnvironmentVariable($k, $savedEnv[$k]) }
If (-not $KeepOutput) { Microsoft.PowerShell.Management\Remove-Item -LiteralPath $OutRoot -Recurse -Force -ErrorAction SilentlyContinue }
Else { Write-Host "`nReports kept in $OutRoot" }

Write-Host ''
If ($Script:Fail -eq 0) { Write-Host "ALL TESTS PASSED ($($Script:Pass) assertions)" -ForegroundColor Green }
Else {
    Write-Host "$($Script:Fail) FAILED / $($Script:Pass + $Script:Fail) assertions" -ForegroundColor Red
    $Script:FailList | ForEach-Object { Write-Host "  $_" -ForegroundColor Red }
}
exit $Script:Fail
