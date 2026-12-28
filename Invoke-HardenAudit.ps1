#Requires -Version 5.1
<#
.SYNOPSIS
    HardenAudit - extends HardeningKitty with inventory and detection checks
    and produces a self-contained HTML report.

.DESCRIPTION
    HardeningKitty (scip AG, MIT license) audits the Windows configuration against a
    baseline. HardenAudit keeps HardeningKitty untouched (the stable release is
    code-signed and its finding lists are attested by a signed manifest, so we do not
    modify it) and adds five READ-ONLY collectors:

      1. Accounts            local Administrators members, stale accounts,
                             non-expiring passwords, password not required, old passwords
      2. Network listeners   listening TCP ports / UDP endpoints with process and service
      3. Installed software  machine + loaded user hives, heuristic EOL / risky rules
      4. Shares & NTFS       share permissions, NTFS ACLs of share roots, service binary
                             folders, system PATH folders, Program Files and custom paths
      5. Logging & detection event log sizes, effective audit policy, command-line
                             auditing, Sysmon, WEF, SIEM forwarders, EDR/AV, log clearing,
                             event types collected per channel, key detection event
                             coverage and forwarded channels (forwarder configuration)

    Every extended finding follows the audit format: finding (result), risk, severity,
    recommendation, reference (ISO 27002:2022 / CIS Controls v8) and expected evidence.
    Extended IDs use the "HA-" prefix so they never collide with HardeningKitty IDs.

    SECURITY NOTES
    - Nothing on the audited host is modified, except with -EmitCanaryEvent (writes one
      event in the Application log) and -RunHardeningKitty (HardeningKitty in Audit mode,
      which is read-only).
    - The output contains security weaknesses and account names: treat it as
      CONFIDENTIAL. Use -Pseudonymize before taking the report off site.
    - Run only on hosts covered by the engagement letter / rules of engagement.

.PARAMETER OutputPath
    Folder for the HTML report, the findings CSV and the JSON data file.

.PARAMETER RunHardeningKitty
    Also run Invoke-HardeningKitty -Mode Audit and include its results in the report.

.PARAMETER HardeningKittyPath
    Path to HardeningKitty.psm1 if the module is not installed in PSModulePath.

.PARAMETER FileFindingList
    Finding list passed to HardeningKitty (default: HardeningKitty's default list).

.PARAMETER HardeningKittyReport
    Existing HardeningKitty report CSV to include instead of running HardeningKitty.

.PARAMETER StaleDays
    Inactivity threshold for dormant accounts. Default 45 days (CIS Controls v8, 5.3).

.PARAMETER PasswordMaxAgeDays
    Threshold for "password not changed for a long time". Default 365.

.PARAMETER MaxAdminMembers
    Maximum acceptable number of members in the local Administrators group. Default 3.

.PARAMETER NtfsPaths
    Additional folders whose NTFS ACLs must be checked (e.g. D:\Data, D:\Apps).

.PARAMETER Pseudonymize
    Replace host, domain, user, group and profile names with pseudonyms (HOST-01,
    CLIENT-A, USER-01, PRINCIPAL-01...) in the HTML, CSV and JSON outputs. The mapping
    is written to a separate sub-folder that must stay with the client.

.PARAMETER EmitCanaryEvent
    Write one Warning event (source HardenAudit, ID 999, unique token) into the
    Application log so that the auditor can check whether it reaches the SIEM.

.PARAMETER EventWindowDays
    Period over which event types are counted per channel (default 7 days).

.PARAMETER EventSampleMax
    Maximum number of events read per channel for the event type inventory (default 100000,
    newest first). Keeps the run time acceptable on servers with very large logs.

.PARAMETER SkipEventSampling
    Do not count event types (faster; the coverage table then relies on configuration only).

.PARAMETER UseCisList
    Run HardeningKitty with the CIS finding list that matches the detected OS and build
    (latest version shipped with HardeningKitty), unless -FileFindingList is given.

.PARAMETER HardeningKittyUserReport
    HardeningKitty report CSV produced with a CIS *_user list (run as the user, not elevated),
    shown in CIS section 19 (Administrative Templates - User).

.PARAMETER NmapXml
    Optional nmap XML output (nmap -p- -sS -sV -oX scan.xml <host>) run from ANOTHER host inside the
    authorized scope. Its open ports are compared with the local listeners and firewall rules.

.PARAMETER Demo
    Generate a report with fictional data (no collection). Works on any OS with pwsh.

.PARAMETER NoOpen
    Do not open the HTML report in the default browser at the end. The report is opened only in an
    interactive session on Windows; never in CI, with redirected output or with HA_NO_OPEN=1. On
    hosts without a browser (Server Core) the path of the report is printed instead.

.PARAMETER Plain
    Plain console lines (one line per message and per finding, as in HardeningKitty) instead of
    the animated console. Plain output is also used automatically when the output is redirected,
    in CI, outside a real console (ISE, VS Code) and when NO_COLOR or HA_PLAIN=1 is set.

.EXAMPLE
    .\Invoke-HardenAudit.ps1 -RunHardeningKitty -Pseudonymize

.EXAMPLE
    .\Invoke-HardenAudit.ps1 -HardeningKittyReport .\hardeningkitty_report.csv -NtfsPaths D:\Shares,D:\Apps

.EXAMPLE
    .\Invoke-HardenAudit.ps1 -Demo -OutputPath .\demo
#>
[CmdletBinding()]
Param (
    [string]   $OutputPath = (Join-Path -Path (Get-Location).Path -ChildPath 'HardenAudit_output'),
    [switch]   $RunHardeningKitty,
    [string]   $HardeningKittyPath,
    [string]   $FileFindingList,
    [string]   $HardeningKittyReport,
    [ValidateRange(1, 3650)] [int] $StaleDays = 45,
    [ValidateRange(1, 3650)] [int] $PasswordMaxAgeDays = 365,
    [ValidateRange(1, 100)]  [int] $MaxAdminMembers = 3,
    [string[]] $NtfsPaths = @(),
    [switch]   $Pseudonymize,
    [switch]   $EmitCanaryEvent,
    [ValidateRange(1, 90)]           [int] $EventWindowDays = 7,
    [ValidateRange(1000, 2000000)]   [int] $EventSampleMax = 100000,
    [switch]   $SkipEventSampling,
    [string]   $NmapXml,
    [switch]   $UseCisList,
    [string]   $HardeningKittyUserReport,
    [switch]   $Demo,
    [switch]   $Plain,
    [switch]   $NoOpen
)

Set-StrictMode -Version 2.0
$ErrorActionPreference = 'Continue'

$Script:ToolVersion = '1.1.2'
$Script:Findings    = New-Object System.Collections.Generic.List[object]
$Script:Errors      = New-Object System.Collections.Generic.List[object]
$Script:HkRawFiles  = @()      # report and log written by HardeningKitty in this run
$Script:SidCache    = @{}
$Script:CollectorFailed = @{}

# ============================================================================
#  Reference data
# ============================================================================

# Principals considered "broad" (everybody / every user). Matching is done on SIDs,
# never on names, so the checks also work on French or other localized Windows.
$Script:BroadSids = @{
    'S-1-1-0'      = 'Everyone'
    'S-1-5-7'      = 'ANONYMOUS LOGON'
    'S-1-5-11'     = 'Authenticated Users'
    'S-1-5-2'      = 'NETWORK'
    'S-1-5-4'      = 'INTERACTIVE'
    'S-1-5-32-545' = 'BUILTIN\Users'
    'S-1-5-32-546' = 'BUILTIN\Guests'
}

# NTFS rights that allow writing / taking control (bit masks, unsigned).
#   0x00000002 WriteData/CreateFiles   0x00000004 AppendData/CreateDirectories
#   0x00040000 ChangePermissions       0x00080000 TakeOwnership
#   0x10000000 GENERIC_ALL             0x40000000 GENERIC_WRITE
$Script:WriteMask = [uint32]0x000C0006 -bor [uint32]0x50000000
#   0x00000001 ReadData/ListDirectory  0x80000000 GENERIC_READ  0x10000000 GENERIC_ALL
$Script:ReadMask  = [uint32]0x00000001 -bor [uint32]2147483648 -bor [uint32]0x10000000

# Complete advanced audit policy catalogue (59 subcategories, GUIDs are language independent).
# Cis = bits required by the CIS Benchmarks, section 17 "Advanced Audit Policy Configuration",
#       Level 1 (Windows 11 Enterprise / Windows Server 2022): 1 = Success, 2 = Failure, 3 = both.
# DcOnly = requirement applies to domain controllers only. Noisy = bits that generate a high
# volume of events with little detection value when enabled broadly.
# Events = main event IDs produced by the subcategory (Microsoft documentation).
Function New-HAAuditSub { Param ($N, $Guid, $Cat, $Name, $Cis = 0, $DcOnly = $false, $Noisy = 0, $Events = '')
    return @{ Id = ('HA-51{0:00}' -f $N); Guid = "{0CCE$Guid-69AE-11D9-BED3-505054503030}"; Category = $Cat; Name = $Name; Cis = $Cis; DcOnly = $DcOnly; Noisy = $Noisy; Events = $Events } }
$Script:AuditSubcategories = @(
    (New-HAAuditSub  1 '9210' 'System' 'Security State Change' 1 -Events '4608, 4616, 4621')
    (New-HAAuditSub  2 '9211' 'System' 'Security System Extension' 1 -Events '4610, 4611, 4614, 4622, 4697')
    (New-HAAuditSub  3 '9212' 'System' 'System Integrity' 3 -Events '4612, 4615, 4618, 5038, 6281')
    (New-HAAuditSub  4 '9213' 'System' 'IPsec Driver' 3 -Events '4960-4965')
    (New-HAAuditSub  5 '9214' 'System' 'Other System Events' 3 -Events '5024-5037, 5058, 5059')
    (New-HAAuditSub  6 '9215' 'Logon/Logoff' 'Logon' 3 -Events '4624, 4625, 4648, 4675')
    (New-HAAuditSub  7 '9216' 'Logon/Logoff' 'Logoff' 1 -Events '4634, 4647')
    (New-HAAuditSub  8 '9217' 'Logon/Logoff' 'Account Lockout' 2 -Events '4625 (account locked out)')
    (New-HAAuditSub  9 '9218' 'Logon/Logoff' 'IPsec Main Mode')
    (New-HAAuditSub 10 '9219' 'Logon/Logoff' 'IPsec Quick Mode')
    (New-HAAuditSub 11 '921A' 'Logon/Logoff' 'IPsec Extended Mode')
    (New-HAAuditSub 12 '921B' 'Logon/Logoff' 'Special Logon' 1 -Events '4672, 4964')
    (New-HAAuditSub 13 '921C' 'Logon/Logoff' 'Other Logon/Logoff Events' 3 -Events '4649, 4778, 4779, 4800-4803, 5378, 5632, 5633')
    (New-HAAuditSub 14 '9243' 'Logon/Logoff' 'Network Policy Server' -Events '6272-6280 (NPS servers)')
    (New-HAAuditSub 15 '9247' 'Logon/Logoff' 'User / Device Claims' -Events '4626')
    (New-HAAuditSub 16 '9249' 'Logon/Logoff' 'Group Membership' 1 -Events '4627')
    (New-HAAuditSub 17 '921D' 'Object Access' 'File System' -Events '4656, 4658, 4660, 4663, 4670 (requires SACLs)')
    (New-HAAuditSub 18 '921E' 'Object Access' 'Registry' -Events '4656, 4657, 4658, 4660, 4663 (requires SACLs)')
    (New-HAAuditSub 19 '921F' 'Object Access' 'Kernel Object' -Events '4656, 4658, 4660, 4663')
    (New-HAAuditSub 20 '9220' 'Object Access' 'SAM' -Events '4661')
    (New-HAAuditSub 21 '9221' 'Object Access' 'Certification Services' -Events '4868-4898 (AD CS servers)')
    (New-HAAuditSub 22 '9222' 'Object Access' 'Application Generated' -Events '4665-4668')
    (New-HAAuditSub 23 '9223' 'Object Access' 'Handle Manipulation' -Noisy 3 -Events '4658, 4690')
    (New-HAAuditSub 24 '9224' 'Object Access' 'File Share' 3 -Events '5140, 5142, 5143, 5144, 5168')
    (New-HAAuditSub 25 '9225' 'Object Access' 'Filtering Platform Packet Drop' -Noisy 3 -Events '5152, 5153')
    (New-HAAuditSub 26 '9226' 'Object Access' 'Filtering Platform Connection' -Noisy 1 -Events '5031, 5150-5159')
    (New-HAAuditSub 27 '9227' 'Object Access' 'Other Object Access Events' 3 -Events '4691, 4698-4702, 5148, 5149, 5888-5890')
    (New-HAAuditSub 28 '9244' 'Object Access' 'Detailed File Share' 2 -Noisy 1 -Events '5145')
    (New-HAAuditSub 29 '9245' 'Object Access' 'Removable Storage' 3 -Events '4656, 4658, 4663')
    (New-HAAuditSub 30 '9246' 'Object Access' 'Central Policy Staging' -Events '4818')
    (New-HAAuditSub 31 '9228' 'Privilege Use' 'Sensitive Privilege Use' 3 -Events '4673, 4674, 4985')
    (New-HAAuditSub 32 '9229' 'Privilege Use' 'Non Sensitive Privilege Use' -Noisy 3 -Events '4673, 4674, 4985')
    (New-HAAuditSub 33 '922A' 'Privilege Use' 'Other Privilege Use Events' -Events '4985')
    (New-HAAuditSub 34 '922B' 'Detailed Tracking' 'Process Creation' 1 -Events '4688, 4696')
    (New-HAAuditSub 35 '922C' 'Detailed Tracking' 'Process Termination' -Events '4689')
    (New-HAAuditSub 36 '922D' 'Detailed Tracking' 'DPAPI Activity' -Events '4692-4695')
    (New-HAAuditSub 37 '922E' 'Detailed Tracking' 'RPC Events' -Events '5712')
    (New-HAAuditSub 38 '9248' 'Detailed Tracking' 'Plug and Play Events' 1 -Events '6416, 6419-6423')
    (New-HAAuditSub 39 '924A' 'Detailed Tracking' 'Token Right Adjusted Events' -Events '4703')
    (New-HAAuditSub 40 '922F' 'Policy Change' 'Audit Policy Change' 1 -Events '4715, 4719, 4817, 4902, 4904-4908, 4912')
    (New-HAAuditSub 41 '9230' 'Policy Change' 'Authentication Policy Change' 1 -Events '4706, 4707, 4713, 4716-4718, 4739, 4864-4867')
    (New-HAAuditSub 42 '9231' 'Policy Change' 'Authorization Policy Change' 1 -Events '4703-4705, 4670, 4911, 4913')
    (New-HAAuditSub 43 '9232' 'Policy Change' 'MPSSVC Rule-Level Policy Change' 3 -Events '4944-4954, 4956-4958')
    (New-HAAuditSub 44 '9233' 'Policy Change' 'Filtering Platform Policy Change')
    (New-HAAuditSub 45 '9234' 'Policy Change' 'Other Policy Change Events' 2 -Events '4714, 4819, 4826, 4909, 4910, 5063-5070, 6144, 6145')
    (New-HAAuditSub 46 '9235' 'Account Management' 'User Account Management' 3 -Events '4720, 4722-4726, 4738, 4740, 4765-4767, 4780, 4781, 4794, 4798')
    (New-HAAuditSub 47 '9236' 'Account Management' 'Computer Account Management' 1 -DcOnly $true -Events '4741, 4742, 4743')
    (New-HAAuditSub 48 '9237' 'Account Management' 'Security Group Management' 1 -Events '4727-4735, 4737, 4754-4758, 4764, 4799')
    (New-HAAuditSub 49 '9238' 'Account Management' 'Distribution Group Management' 1 -DcOnly $true -Events '4744-4753, 4759-4763')
    (New-HAAuditSub 50 '9239' 'Account Management' 'Application Group Management' 3 -Events '4783-4792')
    (New-HAAuditSub 51 '923A' 'Account Management' 'Other Account Management Events' 1 -DcOnly $true -Events '4782, 4793')
    (New-HAAuditSub 52 '923B' 'DS Access' 'Directory Service Access' 2 -DcOnly $true -Noisy 1 -Events '4661, 4662')
    (New-HAAuditSub 53 '923C' 'DS Access' 'Directory Service Changes' 1 -DcOnly $true -Events '5136-5139, 5141 (requires SACLs on AD objects)')
    (New-HAAuditSub 54 '923D' 'DS Access' 'Directory Service Replication' -Events '4932, 4933')
    (New-HAAuditSub 55 '923E' 'DS Access' 'Detailed Directory Service Replication' -Noisy 3 -Events '4928-4931, 4934-4937')
    (New-HAAuditSub 56 '923F' 'Account Logon' 'Credential Validation' 3 -Events '4774-4777')
    (New-HAAuditSub 57 '9240' 'Account Logon' 'Kerberos Service Ticket Operations' 3 -DcOnly $true -Events '4769, 4770, 4773')
    (New-HAAuditSub 58 '9241' 'Account Logon' 'Other Account Logon Events')
    (New-HAAuditSub 59 '9242' 'Account Logon' 'Kerberos Authentication Service' 3 -DcOnly $true -Events '4768, 4771, 4772')
)
# Basic ("simple") audit policy categories, as exported by secedit [Event Audit].
$Script:BasicAuditCategories = [ordered]@{
    AuditSystemEvents = 'Audit system events'; AuditLogonEvents = 'Audit logon events'; AuditObjectAccess = 'Audit object access'
    AuditPrivilegeUse = 'Audit privilege use'; AuditPolicyChange = 'Audit policy change'; AuditAccountManage = 'Audit account management'
    AuditProcessTracking = 'Audit process tracking'; AuditDSAccess = 'Audit directory service access'; AuditAccountLogon = 'Audit account logon events'
}
$Script:AuditValueText = @{ 0 = 'No Auditing'; 1 = 'Success'; 2 = 'Failure'; 3 = 'Success and Failure' }

# Security agents recognised by service name or display name.
$Script:AgentCatalog = @(
    # ---- EDR / AV ----
    @{ Product = 'Microsoft Defender for Endpoint'; Role = 'EDR / AV'; Name = '^Sense$' }
    @{ Product = 'Microsoft Defender Antivirus';    Role = 'EDR / AV'; Name = '^WinDefend$' }
    @{ Product = 'CrowdStrike Falcon';              Role = 'EDR / AV'; Name = '^CSFalconService$';  Display = 'CrowdStrike' }
    @{ Product = 'SentinelOne';                     Role = 'EDR / AV'; Name = '^SentinelAgent$';    Display = 'SentinelOne' }
    @{ Product = 'Palo Alto Cortex XDR';            Role = 'EDR / AV'; Name = '^cyserver$';         Display = 'Cortex XDR' }
    @{ Product = 'VMware Carbon Black';             Role = 'EDR / AV'; Name = '^CbDefense$';        Display = 'Carbon Black' }
    @{ Product = 'Sophos';                          Role = 'EDR / AV'; Display = '^Sophos (Endpoint Defense|MCS Agent|File Scanner)' }
    @{ Product = 'Trend Micro';                     Role = 'EDR / AV'; Name = '^ds_agent$';         Display = 'Trend Micro|Apex One' }
    @{ Product = 'ESET';                            Role = 'EDR / AV'; Name = '^ekrn$';             Display = '^ESET Service' }
    @{ Product = 'Kaspersky';                       Role = 'EDR / AV'; Name = '^AVP';               Display = 'Kaspersky' }
    @{ Product = 'Bitdefender';                     Role = 'EDR / AV'; Name = '^EPSecurityService$'; Display = 'Bitdefender' }
    @{ Product = 'Symantec / Broadcom SEP';         Role = 'EDR / AV'; Name = '^SepMasterService$'; Display = 'Symantec Endpoint' }
    @{ Product = 'Trellix / McAfee';                Role = 'EDR / AV'; Name = '^(masvc|mfemms)$';   Display = 'Trellix|McAfee' }
    @{ Product = 'Cylance';                         Role = 'EDR / AV'; Display = 'Cylance' }
    @{ Product = 'Fortinet FortiEDR';               Role = 'EDR / AV'; Display = 'FortiEDR' }
    @{ Product = 'Cybereason';                      Role = 'EDR / AV'; Display = 'Cybereason' }
    @{ Product = 'Elastic Defend';                  Role = 'EDR / AV'; Display = 'Elastic Endpoint' }
    @{ Product = 'WithSecure / F-Secure';           Role = 'EDR / AV'; Display = 'WithSecure|F-Secure' }
    @{ Product = 'Check Point Harmony Endpoint';    Role = 'EDR / AV'; Display = 'Check Point Endpoint' }
    # ---- Log forwarders / SIEM agents ----
    @{ Product = 'Splunk Universal Forwarder';      Role = 'Log forwarder / SIEM'; Name = '^SplunkForwarder$' }
    @{ Product = 'Wazuh agent';                     Role = 'Log forwarder / SIEM'; Name = '^(WazuhSvc|Wazuh)$'; Display = 'Wazuh' }
    @{ Product = 'OSSEC agent';                     Role = 'Log forwarder / SIEM'; Name = '^OssecSvc$' }
    @{ Product = 'NXLog';                           Role = 'Log forwarder / SIEM'; Name = '^nxlog$' }
    @{ Product = 'Elastic Winlogbeat';              Role = 'Log forwarder / SIEM'; Name = '^winlogbeat$' }
    @{ Product = 'Elastic Agent';                   Role = 'Log forwarder / SIEM'; Display = '^Elastic Agent$' }
    @{ Product = 'IBM QRadar WinCollect';           Role = 'Log forwarder / SIEM'; Display = 'WinCollect' }
    @{ Product = 'Snare agent';                     Role = 'Log forwarder / SIEM'; Display = '^Snare' }
    @{ Product = 'Azure Monitor Agent';             Role = 'Log forwarder / SIEM'; Name = '^AzureMonitorAgent$' }
    @{ Product = 'Microsoft Monitoring Agent';      Role = 'Log forwarder / SIEM'; Name = '^HealthService$' }
    @{ Product = 'Rapid7 Insight Agent';            Role = 'Log forwarder / SIEM'; Name = '^ir_agent$' }
    @{ Product = 'LogRhythm System Monitor';        Role = 'Log forwarder / SIEM'; Name = '^scsm$';    Display = 'LogRhythm' }
    @{ Product = 'Graylog Sidecar';                 Role = 'Log forwarder / SIEM'; Display = 'Graylog' }
    @{ Product = 'Fluent Bit';                      Role = 'Log forwarder / SIEM'; Name = '^fluent-bit$' }
    @{ Product = 'FortiSIEM agent';                 Role = 'Log forwarder / SIEM'; Display = 'FortiSIEM' }
)

# Event channels inventoried and sampled (event types per ID over -EventWindowDays).
$Script:SampledLogs = @(
    'Security', 'System', 'Application', 'Windows PowerShell',
    'Microsoft-Windows-PowerShell/Operational', 'Microsoft-Windows-Sysmon/Operational',
    'Microsoft-Windows-Windows Defender/Operational', 'Microsoft-Windows-TaskScheduler/Operational',
    'Microsoft-Windows-TerminalServices-RemoteConnectionManager/Operational',
    'Microsoft-Windows-TerminalServices-LocalSessionManager/Operational',
    'Microsoft-Windows-WMI-Activity/Operational'
)
$Script:LogShortNames = @{
    'Microsoft-Windows-PowerShell/Operational'                              = 'PowerShell/Operational'
    'Microsoft-Windows-Sysmon/Operational'                                  = 'Sysmon'
    'Microsoft-Windows-Windows Defender/Operational'                        = 'Defender'
    'Microsoft-Windows-TaskScheduler/Operational'                           = 'TaskScheduler'
    'Microsoft-Windows-TerminalServices-RemoteConnectionManager/Operational' = 'RDP RemoteConnectionManager'
    'Microsoft-Windows-TerminalServices-LocalSessionManager/Operational'    = 'RDP LocalSessionManager'
    'Microsoft-Windows-WMI-Activity/Operational'                            = 'WMI-Activity'
}

# Key detection events: what must be produced (and forwarded) to detect common attacks.
# Req = what makes Windows generate the event:
#   Audit (advanced audit subcategory GUID + bit 1=Success 2=Failure), Always (channel enabled),
#   Channel (operational channel enabled), Sysmon, ScriptBlock, Module, Defender.
# Critical = the absence of this event is rated High in HA-5011.
$Script:KeyEvents = @(
    @{ Log = 'Security'; Id = 4624; Event = 'Successful logon';                       UseCase = 'Logon tracking, lateral movement (T1021, T1078)';   Req = 'Audit'; Guid = '{0CCE9215-69AE-11D9-BED3-505054503030}'; Sub = 'Logon';                     Bit = 1; Critical = $true }
    @{ Log = 'Security'; Id = 4625; Event = 'Failed logon';                           UseCase = 'Brute force, password spraying (T1110)';           Req = 'Audit'; Guid = '{0CCE9215-69AE-11D9-BED3-505054503030}'; Sub = 'Logon';                     Bit = 2; Critical = $true }
    @{ Log = 'Security'; Id = 4648; Event = 'Logon with explicit credentials';        UseCase = 'RunAs / credential use (T1078)';                   Req = 'Audit'; Guid = '{0CCE9215-69AE-11D9-BED3-505054503030}'; Sub = 'Logon';                     Bit = 1 }
    @{ Log = 'Security'; Id = 4672; Event = 'Special privileges assigned to logon';   UseCase = 'Privileged logon monitoring (T1078.002)';          Req = 'Audit'; Guid = '{0CCE921B-69AE-11D9-BED3-505054503030}'; Sub = 'Special Logon';             Bit = 1 }
    @{ Log = 'Security'; Id = 4688; Event = 'Process creation';                       UseCase = 'Execution, LOLBins (T1059, T1218)';                Req = 'Audit'; Guid = '{0CCE922B-69AE-11D9-BED3-505054503030}'; Sub = 'Process Creation';          Bit = 1; Critical = $true }
    @{ Log = 'Security'; Id = 4697; Event = 'Service installed';                      UseCase = 'Persistence, PsExec (T1543.003)';                  Req = 'Audit'; Guid = '{0CCE9211-69AE-11D9-BED3-505054503030}'; Sub = 'Security System Extension'; Bit = 1 }
    @{ Log = 'Security'; Id = 4698; Event = 'Scheduled task created';                 UseCase = 'Persistence (T1053.005)';                          Req = 'Audit'; Guid = '{0CCE9227-69AE-11D9-BED3-505054503030}'; Sub = 'Other Object Access Events'; Bit = 1 }
    @{ Log = 'Security'; Id = 4720; Event = 'User account created';                   UseCase = 'Persistence (T1136.001)';                          Req = 'Audit'; Guid = '{0CCE9235-69AE-11D9-BED3-505054503030}'; Sub = 'User Account Management';   Bit = 1; Critical = $true }
    @{ Log = 'Security'; Id = 4722; Event = 'User account enabled';                   UseCase = 'Account manipulation (T1098)';                     Req = 'Audit'; Guid = '{0CCE9235-69AE-11D9-BED3-505054503030}'; Sub = 'User Account Management';   Bit = 1 }
    @{ Log = 'Security'; Id = 4724; Event = 'Password reset attempt';                 UseCase = 'Account manipulation (T1098)';                     Req = 'Audit'; Guid = '{0CCE9235-69AE-11D9-BED3-505054503030}'; Sub = 'User Account Management';   Bit = 1 }
    @{ Log = 'Security'; Id = 4726; Event = 'User account deleted';                   UseCase = 'Account removal (T1531)';                          Req = 'Audit'; Guid = '{0CCE9235-69AE-11D9-BED3-505054503030}'; Sub = 'User Account Management';   Bit = 1 }
    @{ Log = 'Security'; Id = 4740; Event = 'Account locked out';                     UseCase = 'Brute force (T1110)';                              Req = 'Audit'; Guid = '{0CCE9235-69AE-11D9-BED3-505054503030}'; Sub = 'User Account Management';   Bit = 1 }
    @{ Log = 'Security'; Id = 4732; Event = 'Member added to a local security group'; UseCase = 'Privilege escalation via group (T1098)';           Req = 'Audit'; Guid = '{0CCE9237-69AE-11D9-BED3-505054503030}'; Sub = 'Security Group Management'; Bit = 1; Critical = $true }
    @{ Log = 'Security'; Id = 4719; Event = 'System audit policy changed';            UseCase = 'Defense evasion (T1562.002)';                      Req = 'Audit'; Guid = '{0CCE922F-69AE-11D9-BED3-505054503030}'; Sub = 'Audit Policy Change';       Bit = 1; Critical = $true }
    @{ Log = 'Security'; Id = 4776; Event = 'NTLM credential validation';             UseCase = 'Pass-the-hash, password spraying (T1550.002)';     Req = 'Audit'; Guid = '{0CCE923F-69AE-11D9-BED3-505054503030}'; Sub = 'Credential Validation';     Bit = 1 }
    @{ Log = 'Security'; Id = 4673; Event = 'Sensitive privilege use';                UseCase = 'Privilege abuse (T1134)';                          Req = 'Audit'; Guid = '{0CCE9228-69AE-11D9-BED3-505054503030}'; Sub = 'Sensitive Privilege Use';   Bit = 1 }
    @{ Log = 'Security'; Id = 4768; Event = 'Kerberos TGT requested';                 UseCase = 'AS-REP roasting, logon tracking (T1558.004)';      Req = 'Audit'; Guid = '{0CCE9242-69AE-11D9-BED3-505054503030}'; Sub = 'Kerberos Authentication Service'; Bit = 1; DcOnly = $true }
    @{ Log = 'Security'; Id = 4769; Event = 'Kerberos service ticket requested';      UseCase = 'Kerberoasting (T1558.003)';                        Req = 'Audit'; Guid = '{0CCE9240-69AE-11D9-BED3-505054503030}'; Sub = 'Kerberos Service Ticket Operations'; Bit = 1; DcOnly = $true }
    @{ Log = 'Security'; Id = 1102; Event = 'Security log cleared';                   UseCase = 'Defense evasion (T1070.001)';                      Req = 'Always' }
    @{ Log = 'System';   Id = 7045; Event = 'New service installed';                  UseCase = 'Persistence, PsExec (T1543.003)';                  Req = 'Always'; Critical = $true }
    @{ Log = 'System';   Id = 7040; Event = 'Service start type changed';             UseCase = 'Defense evasion (T1562.001)';                      Req = 'Always' }
    @{ Log = 'System';   Id = 104;  Event = 'Event log cleared';                      UseCase = 'Defense evasion (T1070.001)';                      Req = 'Always' }
    @{ Log = 'System';   Id = 6005; Event = 'Event Log service started (boot)';       UseCase = 'Timeline, reboot tracking';                        Req = 'Always' }
    @{ Log = 'Microsoft-Windows-PowerShell/Operational'; Id = 4104; Event = 'Script block logged';  UseCase = 'Malicious PowerShell (T1059.001)';     Req = 'ScriptBlock'; Critical = $true }
    @{ Log = 'Microsoft-Windows-PowerShell/Operational'; Id = 4103; Event = 'Module / pipeline execution'; UseCase = 'PowerShell activity (T1059.001)'; Req = 'Module' }
    @{ Log = 'Windows PowerShell'; Id = 400; Event = 'PowerShell engine started';     UseCase = 'PowerShell v2 downgrade (T1059.001)';              Req = 'Always' }
    @{ Log = 'Microsoft-Windows-Sysmon/Operational'; Id = 1;  Event = 'Process creation (hashes, parent)'; UseCase = 'Execution (T1059)';            Req = 'Sysmon' }
    @{ Log = 'Microsoft-Windows-Sysmon/Operational'; Id = 3;  Event = 'Network connection';    UseCase = 'C2, lateral movement (T1071)';               Req = 'Sysmon' }
    @{ Log = 'Microsoft-Windows-Sysmon/Operational'; Id = 8;  Event = 'CreateRemoteThread';    UseCase = 'Process injection (T1055)';                  Req = 'Sysmon' }
    @{ Log = 'Microsoft-Windows-Sysmon/Operational'; Id = 10; Event = 'Process access';        UseCase = 'LSASS credential dumping (T1003.001)';       Req = 'Sysmon' }
    @{ Log = 'Microsoft-Windows-Sysmon/Operational'; Id = 11; Event = 'File created';          UseCase = 'Payload drop (T1105)';                       Req = 'Sysmon' }
    @{ Log = 'Microsoft-Windows-Sysmon/Operational'; Id = 13; Event = 'Registry value set';    UseCase = 'Run-key persistence (T1547.001)';            Req = 'Sysmon' }
    @{ Log = 'Microsoft-Windows-Sysmon/Operational'; Id = 22; Event = 'DNS query';             UseCase = 'C2 domains (T1071.004)';                     Req = 'Sysmon' }
    @{ Log = 'Microsoft-Windows-Windows Defender/Operational'; Id = 1116; Event = 'Malware detected';               UseCase = 'Malware (T1204)';                   Req = 'Defender' }
    @{ Log = 'Microsoft-Windows-Windows Defender/Operational'; Id = 1117; Event = 'Malware action taken';           UseCase = 'Malware (T1204)';                   Req = 'Defender' }
    @{ Log = 'Microsoft-Windows-Windows Defender/Operational'; Id = 5001; Event = 'Real-time protection disabled';  UseCase = 'Defense evasion (T1562.001)';       Req = 'Defender' }
    @{ Log = 'Microsoft-Windows-Windows Defender/Operational'; Id = 5007; Event = 'Defender configuration changed'; UseCase = 'Defense evasion, exclusions (T1562.001)'; Req = 'Defender' }
    @{ Log = 'Microsoft-Windows-TaskScheduler/Operational'; Id = 106; Event = 'Scheduled task registered';          UseCase = 'Persistence (T1053.005)';           Req = 'Channel' }
    @{ Log = 'Microsoft-Windows-TerminalServices-RemoteConnectionManager/Operational'; Id = 1149; Event = 'RDP authentication succeeded'; UseCase = 'Lateral movement (T1021.001)'; Req = 'Channel' }
    @{ Log = 'Microsoft-Windows-TerminalServices-LocalSessionManager/Operational'; Id = 21; Event = 'Session logon (RDP / console)'; UseCase = 'Lateral movement (T1021.001)'; Req = 'Channel' }
    @{ Log = 'Microsoft-Windows-WMI-Activity/Operational'; Id = 5861; Event = 'WMI permanent event subscription'; UseCase = 'Persistence (T1546.003)'; Req = 'Channel' }
)

# Descriptions for frequent non-key events, so that the "event types" table is readable.
$Script:EventDescriptions = @{
    'Security|4608' = 'Windows is starting'; 'Security|4616' = 'System time changed'; 'Security|4627' = 'Group membership information'
    'Security|4634' = 'Logoff'; 'Security|4647' = 'User initiated logoff'; 'Security|4656' = 'Handle to an object requested'
    'Security|4658' = 'Handle to an object closed'; 'Security|4663' = 'Attempt to access an object'; 'Security|4670' = 'Object permissions changed'
    'Security|4674' = 'Operation attempted on a privileged object'; 'Security|4689' = 'Process exited'; 'Security|4696' = 'Primary token assigned to process'
    'Security|4703' = 'Token right adjusted'; 'Security|4725' = 'User account disabled'; 'Security|4738' = 'User account changed'
    'Security|4728' = 'Member added to a global security group'; 'Security|4756' = 'Member added to a universal security group'
    'Security|4778' = 'Session reconnected'; 'Security|4779' = 'Session disconnected'; 'Security|4798' = 'Local group membership of a user enumerated'
    'Security|4799' = 'Security-enabled local group membership enumerated'; 'Security|4800' = 'Workstation locked'; 'Security|4801' = 'Workstation unlocked'
    'Security|4826' = 'Boot configuration data loaded'; 'Security|4902' = 'Per-user audit policy table created'; 'Security|4904' = 'Security event source registered'
    'Security|4907' = 'Auditing settings on object changed'; 'Security|4957' = 'Windows Firewall did not apply a rule'; 'Security|5024' = 'Windows Firewall service started'
    'Security|5033' = 'Windows Firewall driver started'; 'Security|5058' = 'Key file operation'; 'Security|5059' = 'Key migration operation'
    'Security|5061' = 'Cryptographic operation'; 'Security|5140' = 'Network share accessed'; 'Security|5145' = 'Network share object checked'
    'Security|5156' = 'Windows Filtering Platform connection allowed'; 'Security|5158' = 'Windows Filtering Platform bind allowed'; 'Security|5379' = 'Credential Manager credentials read'
    'Security|5382' = 'Vault credentials read'; 'Security|4985' = 'Transaction state changed'
    'System|1' = 'Time service / power event'; 'System|12' = 'Operating system started'; 'System|13' = 'Operating system shutdown'
    'System|16' = 'Kernel / HAL event'; 'System|41' = 'Unexpected reboot (Kernel-Power)'; 'System|1014' = 'DNS name resolution timeout'
    'System|1074' = 'Shutdown or restart initiated'; 'System|6006' = 'Event Log service stopped'; 'System|6008' = 'Unexpected shutdown'
    'System|6013' = 'System uptime'; 'System|7001' = 'Service dependency failure'; 'System|7031' = 'Service terminated unexpectedly'
    'System|7034' = 'Service crashed'; 'System|7036' = 'Service state changed'; 'System|10016' = 'DCOM permission warning'
    'System|19' = 'Windows Update installation succeeded'; 'System|43' = 'Windows Update installation started'; 'System|44' = 'Windows Update download started'
    'Application|1000' = 'Application crash'; 'Application|1001' = 'Windows Error Reporting'; 'Application|1002' = 'Application hang'
    'Application|1033' = 'Windows Installer: product installed'; 'Application|1034' = 'Windows Installer: product removed'; 'Application|11707' = 'Windows Installer: installation completed'
    'Application|8224' = 'Volume Shadow Copy service idle stop'; 'Application|16384' = 'Software Protection service scheduled restart'
    'Application|999' = 'HardenAudit canary (if emitted)'
    'Windows PowerShell|403' = 'PowerShell engine stopped'; 'Windows PowerShell|600' = 'PowerShell provider started'; 'Windows PowerShell|800' = 'Pipeline execution details'
    'Microsoft-Windows-PowerShell/Operational|40961' = 'PowerShell console starting'; 'Microsoft-Windows-PowerShell/Operational|40962' = 'PowerShell console ready'
    'Microsoft-Windows-PowerShell/Operational|53504' = 'PowerShell IPC listener started'
    'Microsoft-Windows-Windows Defender/Operational|1150' = 'Defender platform healthy'; 'Microsoft-Windows-Windows Defender/Operational|1151' = 'Defender health report'
    'Microsoft-Windows-Windows Defender/Operational|2000' = 'Signature update succeeded'; 'Microsoft-Windows-Windows Defender/Operational|1000' = 'Scan started'
    'Microsoft-Windows-Windows Defender/Operational|1001' = 'Scan completed'
    'Microsoft-Windows-TaskScheduler/Operational|100' = 'Task started'; 'Microsoft-Windows-TaskScheduler/Operational|102' = 'Task completed'
    'Microsoft-Windows-TaskScheduler/Operational|140' = 'Scheduled task updated'; 'Microsoft-Windows-TaskScheduler/Operational|141' = 'Scheduled task deleted'
    'Microsoft-Windows-TaskScheduler/Operational|200' = 'Task action started'; 'Microsoft-Windows-TaskScheduler/Operational|201' = 'Task action completed'
    'Microsoft-Windows-TerminalServices-LocalSessionManager/Operational|23' = 'Session logoff'; 'Microsoft-Windows-TerminalServices-LocalSessionManager/Operational|24' = 'Session disconnected'
    'Microsoft-Windows-TerminalServices-LocalSessionManager/Operational|25' = 'Session reconnected'
    'Microsoft-Windows-WMI-Activity/Operational|5857' = 'WMI provider loaded'; 'Microsoft-Windows-WMI-Activity/Operational|5858' = 'WMI query error'
    'Microsoft-Windows-WMI-Activity/Operational|5860' = 'WMI temporary event subscription'
    'Microsoft-Windows-Sysmon/Operational|5' = 'Process terminated'; 'Microsoft-Windows-Sysmon/Operational|7' = 'Image loaded'
    'Microsoft-Windows-Sysmon/Operational|12' = 'Registry key created/deleted'; 'Microsoft-Windows-Sysmon/Operational|23' = 'File deleted (archived)'
}
foreach ($k in $Script:KeyEvents) { $Script:EventDescriptions["$($k.Log)|$($k.Id)"] = $k.Event }

# Listening services catalogue (exposed = listening on a non-loopback address).
$Script:PortCatalog = @(
    @{ ID = 'HA-2101'; Name = 'FTP service listening';                 Tcp = @(21);                  Udp = @();          Severity = 'High';   Risk = 'FTP sends credentials and data in clear text and is a common foothold.'; Fix = 'Remove the FTP service, or replace it with SFTP/FTPS restricted by the firewall.' }
    @{ ID = 'HA-2102'; Name = 'Telnet service listening';              Tcp = @(23);                  Udp = @();          Severity = 'High';   Risk = 'Telnet sends credentials in clear text.'; Fix = 'Remove the Telnet server feature; use SSH or WinRM over HTTPS.' }
    @{ ID = 'HA-2103'; Name = 'TFTP service listening';                Tcp = @();                    Udp = @(69);        Severity = 'High';   Risk = 'TFTP has no authentication; anyone on the network can read or write files.'; Fix = 'Remove the TFTP client/server feature unless strictly required.' }
    @{ ID = 'HA-2104'; Name = 'VNC remote control listening';          Tcp = @(5800, 5900, 5901, 5902, 5903); Udp = @(); Severity = 'High'; Risk = 'VNC often uses weak or shared passwords and bypasses Windows authentication and logging.'; Fix = 'Uninstall VNC; use the approved remote access solution with MFA.' }
    @{ ID = 'HA-2105'; Name = 'SNMP agent listening';                  Tcp = @();                    Udp = @(161);       Severity = 'Medium'; Risk = 'SNMP v1/v2c uses clear-text community strings that can disclose the configuration.'; Fix = 'Disable SNMP or move to SNMPv3 with authentication/encryption, restricted to the monitoring hosts.' }
    @{ ID = 'HA-2106'; Name = 'Remote Desktop (RDP) listening';        Tcp = @(3389);                Udp = @(3389);      Severity = 'Medium'; Risk = 'RDP is a prime target for brute force and lateral movement.'; Fix = 'Allow RDP only from admin jump hosts/VPN via firewall, enforce NLA, MFA or RD Gateway.' }
    @{ ID = 'HA-2107'; Name = 'Database engine listening on the network'; Tcp = @(1433, 1521, 3306, 5432, 27017); Udp = @(1434); Severity = 'Medium'; Risk = 'Direct database exposure enables credential attacks and data theft.'; Fix = 'Bind the database to required interfaces only and restrict to application servers by firewall.' }
    @{ ID = 'HA-2108'; Name = 'Third-party remote control tool listening'; Tcp = @(5938, 7070, 21115, 21116, 21118); Udp = @(21116); Severity = 'Medium'; Risk = 'Unmanaged remote tools (TeamViewer, AnyDesk, RustDesk) are abused for initial access and persistence.'; Fix = 'Remove unless approved and centrally managed; block on the firewall.' }
    @{ ID = 'HA-2109'; Name = 'LLMNR responder listening';             Tcp = @();                    Udp = @(5355);      Severity = 'Medium'; Risk = 'LLMNR poisoning (e.g. Responder) captures NTLM hashes on the local network.'; Fix = 'Disable multicast name resolution by GPO (Turn off multicast name resolution).' }
    @{ ID = 'HA-2110'; Name = 'NetBIOS over TCP/IP listening';         Tcp = @(139);                 Udp = @(137, 138);  Severity = 'Low';    Risk = 'NBT-NS poisoning and legacy SMB over NetBIOS.'; Fix = 'Disable NetBIOS over TCP/IP on all interfaces (DHCP option or adapter setting).' }
    @{ ID = 'HA-2111'; Name = 'WinRM over HTTP listening';             Tcp = @(5985);                Udp = @();          Severity = 'Low';    Risk = 'Remote management surface reachable by any host if the firewall is open.'; Fix = 'Restrict WinRM to admin hosts by firewall; prefer HTTPS (5986) outside domain networks.' }
    @{ ID = 'HA-2112'; Name = 'Web server listening';                  Tcp = @(80, 443, 8000, 8080, 8443); Udp = @();    Severity = 'Low';    Risk = 'A web service on a workstation or a non-web server increases the attack surface.'; Fix = 'Confirm the business need; remove or restrict otherwise.' }
)

# Installed software heuristic rules. FixedVersion = first non-vulnerable version.
# SECURITY: this catalogue is a heuristic, not a vulnerability database. Keep it up to
# date and complement it with a credentialed vulnerability scan.
$Script:SoftwareRules = @(
    @{ ID = 'HA-3101'; Name = 'Adobe Flash Player (end of life)';               Pattern = 'Adobe Flash';                                      Severity = 'High';   Reason = 'End of life since December 2020; no security updates.' }
    @{ ID = 'HA-3102'; Name = 'Microsoft Silverlight (end of life)';            Pattern = 'Microsoft Silverlight';                            Severity = 'High';   Reason = 'End of support since October 2021.' }
    @{ ID = 'HA-3103'; Name = 'Python 2.x (end of life)';                       Pattern = '^Python 2\.';                                      Severity = 'High';   Reason = 'End of life since January 2020.' }
    @{ ID = 'HA-3104'; Name = 'Java 6 / Java 7 (end of life)';                  Pattern = '^Java( \(TM\))? ?(6|7)\b|^Java\(TM\) (6|7)\b';      Severity = 'High';   Reason = 'Unsupported Java runtimes with many public exploits.' }
    @{ ID = 'HA-3105'; Name = 'Microsoft Office 2007-2021 (end of support)';    Pattern = '^Microsoft (Office|Visio|Project)\b.*\b(2007|2010|2013|2016|2019|2021)\b'; Severity = 'High'; Reason = 'Office 2021 and LTSC 2021 reached end of support on 13 October 2026, Office 2016 and 2019 on 14 October 2025; older versions earlier.' }
    @{ ID = 'HA-3106'; Name = 'Microsoft SQL Server 2014 or older (end of support)'; Pattern = '^Microsoft SQL Server (2005|2008|2012|2014)\b(?!.*(Native Client|Management Objects|Compact|LocalDB|ODBC|T-SQL|Transact))'; Severity = 'High'; Reason = 'SQL Server 2014 extended support ended in July 2024; older versions earlier.' }
    @{ ID = 'HA-3107'; Name = 'Microsoft Exchange Server 2019 or older (end of support)'; Pattern = '^Microsoft Exchange Server (2010|2013|2016|2019)'; Severity = 'High'; Reason = 'Exchange 2016/2019 reached end of support on 14 October 2025.' }
    @{ ID = 'HA-3108'; Name = 'WinRAR older than 7.13';                         Pattern = '^WinRAR';                FixedVersion = '7.13';    Severity = 'High';   Reason = 'CVE-2025-8088 (path traversal exploited in the wild) fixed in 7.13.' }
    @{ ID = 'HA-3109'; Name = '7-Zip older than 25.00';                         Pattern = '^7-Zip';                 FixedVersion = '25.00';   Severity = 'Medium'; Reason = 'CVE-2025-11001 and CVE-2025-11002 (code execution through a crafted archive) fixed in 25.00; CVE-2025-0411 (Mark-of-the-Web bypass) fixed in 24.09.' }
    @{ ID = 'HA-3110'; Name = 'PuTTY older than 0.81';                          Pattern = '^PuTTY';                 FixedVersion = '0.81';    Severity = 'Medium'; Reason = 'CVE-2024-31497 (NIST P-521 private key recovery) fixed in 0.81.' }
    @{ ID = 'HA-3111'; Name = 'Remote control / RMM tool installed';            Pattern = 'TeamViewer|AnyDesk|RustDesk|ScreenConnect|ConnectWise Control|Splashtop|LogMeIn|RealVNC|TightVNC|UltraVNC|Ammyy|Supremo|Atera'; Severity = 'Medium'; Reason = 'Remote control tools are frequently abused for initial access and persistence; they must be approved and centrally managed.' }
    @{ ID = 'HA-3112'; Name = 'Network / offensive security tools installed';   Pattern = '^(Nmap|Wireshark|Npcap|Cain|Metasploit|Burp Suite|Hashcat|John the Ripper)'; Severity = 'Low'; Reason = 'Such tools must be limited to authorized IT/security staff assets.' }
)

# ============================================================================
#  Generic helpers
# ============================================================================

Function Write-HAMessage {
    Param ([string] $Text, [ValidateSet('Info', 'Warning', 'Error')] [string] $Level = 'Info')
    If ($Script:Ui) {
        $g = $Script:Ui.G
        $mark = @{ Warning = @($g.warn, 'warn'); Error = @($g.fail, 'high'); Info = @($g.bullet, 'dim') }[$Level]
        # word-wrapped under the mark so long messages keep their indentation
        $width = 79; try { $width = [Math]::Min([Console]::WindowWidth - 1, 110) } catch { }
        $room = [Math]::Max(20, $width - 8); $lines = @(); $cur = ''
        foreach ($w in ($Text -split ' ')) {
            If ($cur -and ($cur.Length + 1 + $w.Length) -gt $room) { $lines += $cur; $cur = $w } Else { $cur = $(If ($cur) { "$cur $w" } Else { $w }) }
        }
        If ($cur) { $lines += $cur }
        for ($i = 0; $i -lt $lines.Count; $i++) {
            If ($i -eq 0) { $segs = @(@('     ', 'text'), $mark) } Else { $segs = @(, @('      ', 'text')) }   # (an If block would unroll the array)
            $segs += , @((' ' + $lines[$i]), $mark[1])
            Write-HAUi -Segs $segs
        }
        return
    }
    $time = Get-Date -Format 'G'
    Switch ($Level) {
        'Warning' { Write-Host "[?] $time - $Text" -ForegroundColor Yellow }
        'Error'   { Write-Host "[!] $time - $Text" -ForegroundColor Red }
        Default   { Write-Host "[*] $time - $Text" }
    }
}

# ============================================================================
#  Console: animated CLI in an interactive console, plain lines everywhere else
#  (output redirected, CI, ISE / VS Code host, NO_COLOR, -Plain or HA_PLAIN=1).
#  Display only: nothing here changes what is collected or written to the report.
# ============================================================================

$Script:Ui = $null

# Writes colour segments @(@(text, role), ...). Kept as text because the spinner runs in its own
# runspace, where a script block created here cannot be invoked (runspace affinity).
$Script:HAUiWriterText = @'
param($S, $Segs)
foreach ($g in $Segs) {
    If ($S.Vt) { [Console]::Write([string]$S.Ansi[$g[1]] + [string]$g[0] + [string]$S.Ansi['reset']) }
    Else { [Console]::ForegroundColor = $S.Con[$g[1]]; [Console]::Write([string]$g[0]) }
}
If (-not $S.Vt) { [Console]::ForegroundColor = $S.Fg0 }
'@

Function Test-HAAnimatedConsole {
    If ($Plain -or $env:HA_PLAIN -eq '1' -or $env:NO_COLOR -or $env:CI -or $env:GITHUB_ACTIONS -or $env:TF_BUILD) { return $false }
    If ($Host.Name -ne 'ConsoleHost') { return $false }
    try {
        If ([Console]::IsOutputRedirected) { return $false }
        If ([Console]::WindowWidth -lt 50) { return $false }
    } catch { return $false }
    return $true
}

Function Start-HAUi {
    If (-not (Test-HAAnimatedConsole)) { $Script:Ui = $null; return }
    $ui = [hashtable]::Synchronized(@{})
    $vt = $false; try { $vt = [bool]$Host.UI.SupportsVirtualTerminal } catch { $vt = $false }
    # 24-bit colours need Windows 10 1703+ (or Windows Terminal); older consoles use the 16 console colours
    try { If ($vt -and -not $env:WT_SESSION -and (Test-HAIsWindows) -and [Environment]::OSVersion.Version.Build -lt 15063) { $vt = $false } } catch { }
    $ui.Vt = $vt; $ui.Lock = New-Object -TypeName System.Object
    $ui.Run = $true; $ui.Active = $false; $ui.Label = ''; $ui.Sub = ''; $ui.Watch = ''; $ui.Start = [DateTime]::UtcNow
    $ui.Fg0 = [Console]::ForegroundColor; $ui.Enc0 = $null; $ui.Cursor0 = $true
    $ui.Ascii = ($env:HA_ASCII -eq '1')
    # consoles older than Windows 10 / Server 2016 (legacy conhost, raster fonts): ASCII glyphs
    try { If ((Test-HAIsWindows) -and [Environment]::OSVersion.Version.Major -lt 10) { $ui.Ascii = $true } } catch { }
    If (-not $ui.Ascii) { try { $ui.Enc0 = [Console]::OutputEncoding; [Console]::OutputEncoding = New-Object System.Text.UTF8Encoding($false) } catch { $ui.Ascii = $true } }
    try { $ui.Cursor0 = [Console]::CursorVisible } catch { }
    $e = [char]27
    $ui.Ansi = @{ reset = "$e[0m"; accent = "$e[38;2;111;182;255m"; strong = "$e[1;97m"; text = "$e[0;37m"; dim = "$e[0;90m"
        ok = "$e[38;2;90;212;154m"; low = "$e[38;2;125;211;252m"; med = "$e[38;2;246;179;87m"; high = "$e[38;2;255;122;127m"; crit = "$e[38;2;201;161;245m"; warn = "$e[38;2;246;179;87m" }
    # Classic console colours (PowerShell 5.1 window is dark blue: no Blue / DarkBlue text)
    $ui.Con = @{ accent = 'Cyan'; strong = 'White'; text = 'Gray'; dim = 'DarkGray'; ok = 'Green'; low = 'DarkCyan'; med = 'Yellow'; high = 'Red'; crit = 'Magenta'; warn = 'Yellow' }
    If ($ui.Ascii) {
        $ui.G = @{ done = '+'; warn = '!'; fail = 'x'; dot = '.'; rule = '-'; full = '#'; empty = '.'; bullet = '-'; mid = '|' }
        $comet = @('.', ':', '+', '#')
    } Else {
        $ui.G = @{ done = [string][char]0x25A0; warn = [string][char]0x25B2; fail = [string][char]0x00D7; dot = [string][char]0x00B7; rule = [string][char]0x2500
            full = [string][char]0x2588; empty = [string][char]0x2591; bullet = [string][char]0x00B7; mid = [string][char]0x00B7 }
        $comet = @([string][char]0x2591, [string][char]0x2592, [string][char]0x2593, [string][char]0x2588)
    }
    # Scanning beam: a 4-cell comet that sweeps an 8-cell track and comes back
    $frames = New-Object System.Collections.Generic.List[string]
    $track = 8
    foreach ($dir in 1, -1) {
        $heads = If ($dir -eq 1) { 0..($track - 1) } Else { ($track - 1)..0 }
        foreach ($h in $heads) {
            $cells = @(); for ($i = 0; $i -lt $track; $i++) { $cells += $ui.G.dot }
            for ($k = 0; $k -lt 4; $k++) { $p = $h - ($k * $dir); If ($p -ge 0 -and $p -lt $track) { $cells[$p] = $comet[3 - $k] } }
            $frames.Add(($cells -join ''))
        }
    }
    $ui.Frames = $frames.ToArray()
    $ui.WriterText = $Script:HAUiWriterText
    $ui.Pending = New-Object System.Collections.Generic.List[object]
    $Script:HAUiWriter = [scriptblock]::Create($Script:HAUiWriterText)
    try { [Console]::CursorVisible = $false } catch { }

    $spin = {
        param($S)
        $W = [scriptblock]::Create($S.WriterText)
        $i = 0; $n = 0; $last = ''
        while ($S.Run) {
            If ($S.Active) {
                [System.Threading.Monitor]::Enter($S.Lock)
                try {
                    If ($S.Active) {
                        $sub = [string]$S.Sub
                        If ($S.Watch -and ($i % 6 -eq 0)) {
                            try {
                                $fs = [System.IO.File]::Open($S.Watch, 'Open', 'Read', 'ReadWrite'); $sr = New-Object System.IO.StreamReader($fs); $n = 0
                                while ($null -ne ($l = $sr.ReadLine())) { If ($l.StartsWith('ID ', [StringComparison]::Ordinal)) { $n++ } }
                                $sr.Close()
                            } catch { }
                        }
                        If ($S.Watch -and $n) { $sub = "$n checks" }
                        $sec = [int][Math]::Floor(([DateTime]::UtcNow - $S.Start).TotalSeconds)
                        $t = If ($sec -ge 60) { '{0}m{1:00}s' -f [Math]::Floor($sec / 60), ($sec % 60) } Else { "${sec}s" }
                        $width = 79; try { $width = [Math]::Min([Console]::WindowWidth - 1, 100) } catch { }
                        $label = [string]$S.Label; $tail = '  ' + $(If ($sub) { "$sub  " } Else { '' }) + $t
                        $room = $width - 13 - $tail.Length
                        If ($label.Length -gt $room) { $label = $label.Substring(0, [Math]::Max(0, $room - 1)) + '.' }
                        $line = '  ' + $S.Frames[$i % $S.Frames.Count] + '  ' + $label + $tail
                        [Console]::Write("`r")
                        & $W $S @(@('  ', 'text'), @($S.Frames[$i % $S.Frames.Count], 'accent'), @("  $label", 'strong'), @($tail, 'dim'))
                        $pad = $last.Length - $line.Length; If ($pad -gt 0) { [Console]::Write(' ' * $pad) }
                        $last = $line; $i++
                    }
                } catch { } finally { [System.Threading.Monitor]::Exit($S.Lock) }
            } Else { $last = ''; $n = 0 }
            [System.Threading.Thread]::Sleep(80)
        }
    }
    try {
        $ui.Ps = [PowerShell]::Create()
        [void]$ui.Ps.AddScript($spin).AddArgument($ui)
        $ui.Handle = $ui.Ps.BeginInvoke()
    } catch { $ui.Ps = $null }
    $Script:Ui = $ui
}

Function Stop-HAUi {
    $ui = $Script:Ui
    If (-not $ui) { return }
    $ui.Active = $false; $ui.Run = $false
    try { If ($ui.Ps) { [void]$ui.Handle.AsyncWaitHandle.WaitOne(1000); $ui.Ps.Dispose() } } catch { }
    try { [Console]::CursorVisible = $ui.Cursor0 } catch { }
    try { If ($ui.Enc0) { [Console]::OutputEncoding = $ui.Enc0 } } catch { }
    try { [Console]::ForegroundColor = $ui.Fg0 } catch { }
    $Script:Ui = $null
}

Function Write-HAUi {
    # Prints segments under the lock; clears the spinner line first and lets it redraw after.
    Param ([object[]] $Segs, [switch] $NoNewLine)
    $ui = $Script:Ui
    [System.Threading.Monitor]::Enter($ui.Lock)
    try {
        If ($ui.Active) { [Console]::Write("`r" + (' ' * [Math]::Max(1, ([Console]::WindowWidth - 1))) + "`r") }
        & $Script:HAUiWriter $ui $Segs
        If (-not $NoNewLine) { [Console]::WriteLine() }
    } finally { [System.Threading.Monitor]::Exit($ui.Lock) }
}

Function Write-HAUiSlow {
    # Typewriter effect for short texts (banner only).
    Param ([string] $Text, [string] $Role = 'text', [int] $Ms = 7)
    foreach ($c in $Text.ToCharArray()) { Write-HAUi -Segs @(, @([string]$c, $Role)) -NoNewLine; If ($c -ne ' ') { Start-Sleep -Milliseconds $Ms } }
}

Function Format-HAUiTime {
    Param ([double] $Seconds)
    If ($Seconds -lt 1) { return ('{0}ms' -f [int]($Seconds * 1000)) }
    If ($Seconds -lt 60) { return ('{0:0.0}s' -f $Seconds).Replace(',', '.') }
    return ('{0}m{1:00}s' -f [Math]::Floor($Seconds / 60), [int]($Seconds % 60))
}

Function Show-HABanner {
    Param ([string] $Subtitle)
    If (-not $Script:Ui) {
        Write-Host ''
        Write-Host '         /----\'
        Write-Host "        |  HA  |  HardenAudit $($Script:ToolVersion)"
        Write-Host '         \____/   read-only hardening audit'
        Write-Host ''
        return
    }
    $b = [char]0x2588; $u = [char]0x2580; $d = [char]0x2584
    If ($Script:Ui.Ascii) { $b = '#'; $u = "'"; $d = '.' }
    $art = @(
        "  $d$b$b$b$b$b$b$b$b$d  ",
        "  $b$b      $b$b  ",
        "  $b$b  $b$b  $b$b  ",
        "  $u$b$d $b$b $d$b$u  ",
        "    $u$b$d$d$b$u    ",
        "      $u$u      "
    )
    $right = @(
        $null,
        @(, @($Subtitle, 'accent')),
        @(@('read-only ', 'dim'), @($Script:Ui.G.mid, 'dim'), @(' nothing is changed on this host', 'dim')),
        @(, @('', 'text')), @(, @('', 'text')), @(, @('', 'text'))
    )
    Write-HAUi -Segs @(, @('', 'text'))
    for ($r = 0; $r -lt $art.Count; $r++) {
        Write-HAUi -Segs @(@('  ', 'text'), @($art[$r], 'accent'), @('   ', 'text')) -NoNewLine
        If ($r -eq 0) { Write-HAUiSlow -Text 'HardenAudit' -Role 'strong'; Write-HAUi -Segs @(, @("  $($Script:ToolVersion)", 'dim')) }
        Else { Write-HAUi -Segs $right[$r] }
        Start-Sleep -Milliseconds 45
    }
    Write-HAUi -Segs @(, @('', 'text'))
}

Function Show-HAUiInfo {
    Param ([string] $Key, [string] $Value, [string] $Role = 'text', [switch] $Truncate)
    If (-not $Script:Ui) { return }
    If ($Truncate) {
        $width = 79; try { $width = [Math]::Min([Console]::WindowWidth - 1, 110) } catch { }
        If ($Value.Length -gt $width - 12) { $Value = $Value.Substring(0, [Math]::Max(1, $width - 13)) + '.' }
    }
    Write-HAUi -Segs @(@(('  {0,-9}' -f $Key), 'dim'), @($Value, $Role))
}

Function Show-HAUiSection {
    Param ([string] $Title)
    If (-not $Script:Ui) { return }
    $w = 72; try { $w = [Math]::Min([Console]::WindowWidth - 3, 78) } catch { }
    $t = " $Title "
    Write-HAUi -Segs @(, @('', 'text'))
    Write-HAUi -Segs @(@('  ', 'text'), @(($Script:Ui.G.rule * 2), 'dim'), @($t.ToUpper(), 'accent'), @(($Script:Ui.G.rule * [Math]::Max(2, $w - 2 - $t.Length)), 'dim'))
}

Function Start-HAStep {
    Param ([string] $Label, [string] $Watch = '')
    If (-not $Script:Ui) { Write-HAMessage -Text $Label; return }
    $ui = $Script:Ui
    [System.Threading.Monitor]::Enter($ui.Lock)
    try { $ui.Label = $Label; $ui.Sub = ''; $ui.Watch = $Watch; $ui.Start = [DateTime]::UtcNow; $ui.StepStart = [DateTime]::UtcNow; $ui.Active = $true }
    finally { [System.Threading.Monitor]::Exit($ui.Lock) }
}

Function Stop-HAStep {
    Param ([ValidateSet('done', 'warn', 'fail')] [string] $Status = 'done', [string] $Note = '', [object[]] $NoteSegs = $null)
    $ui = $Script:Ui
    If (-not $ui) { return }
    If (-not $ui.Active) { return }
    $el = ([DateTime]::UtcNow - $ui.StepStart).TotalSeconds
    $mark = @{ done = @($ui.G.done, 'accent'); warn = @($ui.G.warn, 'warn'); fail = @($ui.G.fail, 'high') }[$Status]
    $width = 79; try { $width = [Math]::Min([Console]::WindowWidth - 1, 100) } catch { }
    $label = [string]$ui.Label; $col = [Math]::Max(16, [Math]::Min(36, $width - 44))
    If ($label.Length -gt $col - 2) { $label = $label.Substring(0, $col - 3) + '.' }
    $lead = ' ' + ($ui.G.dot * [Math]::Max(2, $col - $label.Length)) + ' '
    $time = Format-HAUiTime $el
    $segs = @(@('  ', 'text'), $mark, @("  $label", 'text'), @($lead, 'dim'))
    If ($NoteSegs) {
        # drop the last counts when the line would wrap (the \r redraw needs one line)
        $keep = @($NoteSegs); $len = 5 + $col + 2 + $time.Length + 2
        while ($keep.Count -gt 1 -and ($len + (($keep | ForEach-Object { ([string]$_[0]).Length }) | Measure-Object -Sum).Sum) -gt $width) { $keep = @($keep[0..($keep.Count - 2)]) }
        foreach ($k in $keep) { $segs += , $k }
    } ElseIf ($Note) {
        $room = $width - 5 - $col - 2 - $time.Length - 2
        If ($Note.Length -gt $room) { $Note = $Note.Substring(0, [Math]::Max(0, $room - 1)) + '.' }
        $segs += , @($Note, 'text')
    }
    $segs += , @("  $time", 'dim')
    [System.Threading.Monitor]::Enter($ui.Lock)
    try { $ui.Active = $false; [Console]::Write("`r" + (' ' * [Math]::Max(1, $width)) + "`r") } finally { [System.Threading.Monitor]::Exit($ui.Lock) }
    Write-HAUi -Segs $segs
    # High / Critical findings of the step, under its line
    $max = 6
    for ($i = 0; $i -lt [Math]::Min($ui.Pending.Count, $max); $i++) {
        $f = $ui.Pending[$i]; $name = [string]$f[1]
        If ($name.Length -gt $width - 20) { $name = $name.Substring(0, $width - 21) + '.' }
        Write-HAUi -Segs @(@('       ', 'text'), @($ui.G.warn, $f[2]), @((' {0,-8}' -f $f[0]), 'dim'), @(" $name", $f[2]))
    }
    If ($ui.Pending.Count -gt $max) { Write-HAUi -Segs @(@('         ', 'text'), @(('+{0} more in the report' -f ($ui.Pending.Count - $max)), 'dim')) }
    $ui.Pending.Clear()
}

Function Get-HAUiCounts {
    # Severity counts of the findings added since index $From.
    Param ([int] $From)
    $c = @{ Critical = 0; High = 0; Medium = 0; Low = 0; Passed = 0; Info = 0 }
    for ($i = $From; $i -lt $Script:Findings.Count; $i++) { $c[$Script:Findings[$i].Severity]++ }
    return $c
}

Function Get-HAUiCountSegs {
    Param ($Counts)
    $segs = @(); $sep = $false
    foreach ($p in @(@('Critical', 'crit', 'critical'), @('High', 'high', 'high'), @('Medium', 'med', 'medium'), @('Low', 'low', 'low'))) {
        If ($Counts[$p[0]]) { If ($sep) { $segs += , @('  ', 'dim') }; $segs += , @(('{0} {1}' -f $Counts[$p[0]], $p[2]), $p[1]); $sep = $true }
    }
    If (-not $sep -and $Counts.Passed) { $segs += , @(('all {0} passed' -f $Counts.Passed), 'ok') }
    ElseIf (-not $sep) { $segs += , @(('{0} info' -f $Counts.Info), 'dim') }
    Else { $segs += , @(('  {0} ok' -f $Counts.Passed), 'dim') }
    return , $segs     # the comma keeps a one-segment list from being unrolled
}

Function Open-HAReport {
    # Opens the report with the default browser. $false when not wanted or not possible
    # (CI, redirected output, no browser / no file association, e.g. Windows Server Core).
    Param ([string] $Path)
    If ($NoOpen -or $env:HA_NO_OPEN -eq '1' -or $env:CI -or $env:GITHUB_ACTIONS -or $env:TF_BUILD) { return $false }
    If (-not (Test-HAIsWindows)) { return $false }
    try { If (-not [Environment]::UserInteractive -or [Console]::IsOutputRedirected) { return $false } } catch { }
    try { Start-Process -FilePath $Path -ErrorAction Stop; return $true } catch { return $false }
}

Function Show-HASummary {
    Param ([double] $Score, $Counts, [int] $Scored, [string] $Html, [string] $Csv, [string] $Json, $HkData)
    $ui = $Script:Ui
    If (-not $ui) { return }
    $G = $ui.G
    Show-HAUiSection -Title 'result'
    Write-HAUi -Segs @(, @('', 'text'))
    # score gauge: fills up to the score while the number counts up (kept on one line: \r redraw)
    $width = 79; try { $width = [Math]::Min([Console]::WindowWidth - 1, 100) } catch { }
    $cells = [Math]::Max(8, [Math]::Min(30, $width - 37))
    $verdict = If ($Score -ge 5) { @('good', 'ok') } ElseIf ($Score -ge 4) { @('sufficient', 'med') } ElseIf ($Score -ge 3) { @('insufficient', 'high') } Else { @('poor', 'crit') }
    $fill = [int][Math]::Round((($Score - 1) / 5) * $cells)
    $steps = 18
    for ($s = 1; $s -le $steps; $s++) {
        $k = 1 - [Math]::Pow(1 - $s / $steps, 3)
        $f = [int][Math]::Round($fill * $k); $v = 1 + ($Score - 1) * $k
        [System.Threading.Monitor]::Enter($ui.Lock)
        try {
            [Console]::Write("`r")
            & $Script:HAUiWriter $ui @(@('  score    ', 'dim'), @(('{0:0.00}' -f $v).Replace(',', '.'), 'strong'), @(' / 6   ', 'dim'),
                @(($G.full * $f), $verdict[1]), @(($G.empty * ($cells - $f)), 'dim'), @(('   ' + $(If ($s -eq $steps) { $verdict[0] } Else { ' ' * 12 })), $verdict[1]))
        } finally { [System.Threading.Monitor]::Exit($ui.Lock) }
        Start-Sleep -Milliseconds 28
    }
    [Console]::WriteLine()
    If ($HkData -and $HkData.available -and $null -ne $HkData.score) {
        $list = [string]$HkData.list; If ($list.Length -gt 44) { $list = $list.Substring(0, 43) + '.' }
        Show-HAUiInfo -Key 'baseline' -Value (('{0:0.00} / 6' -f [double]$HkData.score).Replace(',', '.') + "  HardeningKitty, $list") -Truncate
    }
    # severity strip: one cell per finding, by severity
    $order = @(@('Critical', 'crit'), @('High', 'high'), @('Medium', 'med'), @('Low', 'low'), @('Passed', 'ok'))
    $total = 0; foreach ($o in $order) { $total += $Counts[$o[0]] }
    If ($total) {
        $segs = @(, @('  checks   ', 'dim'))
        $bar = [Math]::Max(10, [Math]::Min(40, $width - 13))
        foreach ($o in $order) { $n = [int][Math]::Round($Counts[$o[0]] / $total * $bar); If ($Counts[$o[0]] -and $n -lt 1) { $n = 1 }; If ($n) { $segs += , @(($G.full * $n), $o[1]) } }
        Write-HAUi -Segs $segs
        # legend, wrapped to the window
        $segs = @(, @('           ', 'dim')); $used = 11
        $items = @(); foreach ($o in $order) { $items += , @($o[1], (' {0} {1}   ' -f $Counts[$o[0]], $o[0].ToLower())) }
        foreach ($it in $items) {
            If ($used + 1 + $it[1].Length -gt $width) { Write-HAUi -Segs $segs; $segs = @(, @('           ', 'dim')); $used = 11 }
            $segs += , @($G.done, $it[0]); $segs += , @($it[1], 'text'); $used += 1 + $it[1].Length
        }
        If ($Counts.Info) { $segs += , @(('+{0} info' -f $Counts.Info), 'dim') }
        Write-HAUi -Segs $segs
    }
    Write-HAUi -Segs @(, @('', 'text'))
    $dir = Split-Path -Path $Html -Parent
    Show-HAUiInfo -Key 'folder' -Value $dir
    Show-HAUiInfo -Key 'report' -Value (Split-Path -Path $Html -Leaf) -Role 'accent'
    Show-HAUiInfo -Key 'csv' -Value (Split-Path -Path $Csv -Leaf)
    Show-HAUiInfo -Key 'json' -Value (Split-Path -Path $Json -Leaf)
    Write-HAUi -Segs @(, @('', 'text'))
    Write-HAUi -Segs @(@('  ', 'text'), @($G.warn, 'warn'), @(' CONFIDENTIAL ', 'warn'), @($G.mid, 'dim'), @(' these files describe security weaknesses of the host', 'dim'))
    Write-HAUi -Segs @(, @('', 'text'))
}

Function Add-HAError {
    Param ([string] $Collector, [string] $Message, [switch] $Quiet)
    $Script:Errors.Add([pscustomobject][ordered]@{ Collector = $Collector; Message = $Message })
    If (-not $Quiet) { Write-HAMessage -Text "$Collector - $Message" -Level Warning }
}

Function Add-HAFinding {
    <#
    .SYNOPSIS
        Registers one extended finding (audit format) and prints it HardeningKitty-style.
    #>
    Param (
        [Parameter(Mandatory = $true)] [string] $ID,
        [Parameter(Mandatory = $true)] [string] $Category,
        [Parameter(Mandatory = $true)] [string] $Name,
        [Parameter(Mandatory = $true)] [ValidateSet('Critical', 'High', 'Medium', 'Low', 'Info', 'Passed')] [string] $Severity,
        [string] $Result = '',
        [string] $Recommended = '',
        [string] $Risk = '',
        [string] $Recommendation = '',
        [string] $Reference = '',
        [string] $Evidence = '',
        [string] $Details = ''
    )
    $testResult = 'Failed'
    If ($Severity -eq 'Passed') { $testResult = 'Passed' }
    ElseIf ($Severity -eq 'Info') { $testResult = 'Info' }

    $Script:Findings.Add([pscustomobject][ordered]@{
        ID             = $ID
        Category       = $Category
        Name           = $Name
        Severity       = $Severity
        TestResult     = $testResult
        Result         = $Result
        Recommended    = $Recommended
        Risk           = $Risk
        Recommendation = $Recommendation
        Reference      = $Reference
        Evidence       = $Evidence
        Details        = $Details
    })

    If ($Script:Ui) {
        # animated console: High and Critical are listed under their category line, the rest is counted
        If ($Severity -eq 'High' -or $Severity -eq 'Critical') { $Script:Ui.Pending.Add(@($ID, $Name, $(If ($Severity -eq 'Critical') { 'crit' } Else { 'high' }))) }
        return
    }
    $marker = @{ Passed = '[+]'; Info = '[*]'; Low = '[-]'; Medium = '[$]'; High = '[!]'; Critical = '[!!]' }
    $color  = @{ Passed = 'Gray'; Info = 'White'; Low = 'Cyan'; Medium = 'Yellow'; High = 'Red'; Critical = 'Magenta' }
    $short = $Result
    If ($short.Length -gt 110) { $short = $short.Substring(0, 107) + '...' }
    Write-Host ("{0} ID {1}, {2}, Result={3}, Severity={4}" -f $marker[$Severity], $ID, $Name, $short, $Severity) -ForegroundColor $color[$Severity]
}

Function Join-HAList {
    # Compact "a; b; c (+N more)" list for finding results.
    Param ([object[]] $Items, [int] $Max = 12)
    $arr = @($Items | Where-Object { $null -ne $_ -and "$_" -ne '' })
    If ($arr.Count -eq 0) { return '' }
    If ($arr.Count -le $Max) { return ($arr -join '; ') }
    return (($arr | Select-Object -First $Max) -join '; ') + " (+$($arr.Count - $Max) more)"
}

Function Get-HAStamp {
    # Date as text, always in the Gregorian calendar with ':' separators. Without the invariant
    # culture the regional settings change the result: other calendars (ar-SA, fa-IR, th-TH) give
    # another year, and da-DK or fi-FI write 14.30 instead of 14:30.
    Param ([string] $Format = 'yyyy-MM-dd HH:mm', [datetime] $Date = (Get-Date))
    return $Date.ToString($Format, [System.Globalization.CultureInfo]::InvariantCulture)
}

Function Format-HADate {
    Param ($Date)
    If ($null -eq $Date -or "$Date" -eq '') { return $null }
    try { return (Get-HAStamp -Date ([datetime]$Date)) } catch { return [string]$Date }
}

Function ConvertTo-HAUInt32 {
    # FileSystemRights can carry generic bits (e.g. 0x80000000) that become negative Int32.
    Param ($Value)
    return [BitConverter]::ToUInt32([BitConverter]::GetBytes([int]$Value), 0)
}

Function Compare-HAVersion {
    # Loose numeric comparison ("7.13.0" vs "7.13", "24.09" vs "23.01"). Returns -1, 0, 1.
    Param ([string] $A, [string] $B)
    $na = @([regex]::Matches($A, '\d+') | ForEach-Object { If ($_.Value.Length -gt 18) { [long]::MaxValue } Else { [long]$_.Value } })
    $nb = @([regex]::Matches($B, '\d+') | ForEach-Object { If ($_.Value.Length -gt 18) { [long]::MaxValue } Else { [long]$_.Value } })
    $len = [Math]::Max($na.Count, $nb.Count)
    For ($i = 0; $i -lt $len; $i++) {
        $x = 0; $y = 0
        If ($i -lt $na.Count) { $x = $na[$i] }
        If ($i -lt $nb.Count) { $y = $nb[$i] }
        If ($x -lt $y) { return -1 }
        If ($x -gt $y) { return 1 }
    }
    return 0
}

Function Test-HABroadSid {
    Param ([string] $Sid)
    If ($Script:BroadSids.ContainsKey($Sid)) { return $true }
    # Domain Users (513), Domain Guests (514), Domain Computers (515)
    return ($Sid -match '^S-1-5-21-\d+-\d+-\d+-(513|514|515)$')
}

Function Test-HAAnonymousSid {
    Param ([string] $Sid)
    # Anonymous, BUILTIN\Guests, Guest account (501), Domain Guests (514)
    return ($Sid -eq 'S-1-5-7' -or $Sid -eq 'S-1-5-32-546' -or $Sid -match '^S-1-5-21-[\d-]+-(501|514)$')
}

Function Resolve-HASid {
    Param ([string] $Sid)
    If ($Script:SidCache.ContainsKey($Sid)) { return $Script:SidCache[$Sid] }
    $name = $Sid
    try { $name = (New-Object System.Security.Principal.SecurityIdentifier($Sid)).Translate([System.Security.Principal.NTAccount]).Value } catch { <# ignored: unresolvable SID: keep the SID string #> }
    $Script:SidCache[$Sid] = $name
    return $name
}

Function Resolve-HAAccountSid {
    Param ([string] $Account)
    try { return (New-Object System.Security.Principal.NTAccount($Account)).Translate([System.Security.Principal.SecurityIdentifier]).Value } catch { return '' }
}

Function Format-HARights {
    Param ([uint32] $Mask, [string] $Text)
    $known = @{ '2032127' = 'FullControl'; '1245631' = 'Modify'; '1179817' = 'ReadAndExecute'; '1179785' = 'Read'; '278' = 'Write'; '1180063' = 'Read, Write' }
    If ($known.ContainsKey([string]$Mask)) { return $known[[string]$Mask] }
    If ($Text -match '^-?\d+$') {
        $parts = @()
        If ($Mask -band [uint32]0x10000000) { $parts += 'GenericAll' }
        If ($Mask -band [uint32]2147483648) { $parts += 'GenericRead' }
        If ($Mask -band [uint32]0x40000000) { $parts += 'GenericWrite' }
        If ($Mask -band [uint32]0x20000000) { $parts += 'GenericExecute' }
        If ($parts.Count -gt 0) { return ($parts -join ', ') }
    }
    return $Text
}

Function Test-HAIsAdmin {
    try {
        $p = New-Object System.Security.Principal.WindowsPrincipal([System.Security.Principal.WindowsIdentity]::GetCurrent())
        return $p.IsInRole([System.Security.Principal.WindowsBuiltInRole]::Administrator)
    } catch { return $false }
}

Function Invoke-HACollector {
    # Runs one collector; any exception is recorded and the default value returned,
    # so a failing collector never stops the whole assessment.
    Param ([string] $Name, [scriptblock] $Collector, $Default)
    If (-not $Script:Ui) { Write-HAMessage -Text "Collecting: $Name" } Else { Start-HAStep -Label $Name }
    try { $out = (& $Collector); Stop-HAStep; return $out } catch {
        $Script:CollectorFailed[$Name] = $true
        $msg = $_.Exception.Message
        Stop-HAStep -Status fail -Note $msg
        Add-HAError -Collector $Name -Message $msg -Quiet:([bool]$Script:Ui)
        return $Default
    }
}

Function Invoke-HACategory {
    # Runs the checks of one category: a plain "Starting Category" line, or an animated step whose
    # line ends with the severity counts of the findings it added (High / Critical listed below).
    # A check that fails is reported as a collection error: the other categories still run and the
    # report is always written.
    Param ([string] $Label, [scriptblock] $Checks)
    $from = $Script:Findings.Count
    If (-not $Script:Ui) { Write-HAMessage -Text "Starting Category $Label" } Else { Start-HAStep -Label $Label }
    try { & $Checks } catch {
        $msg = "Checks stopped before the end, this category is incomplete: $($_.Exception.Message)"
        If ($Script:Ui) { Stop-HAStep -Status fail -Note $msg }
        Add-HAError -Collector $Label -Message $msg -Quiet:([bool]$Script:Ui)
        return
    }
    If (-not $Script:Ui) { return }
    Stop-HAStep -NoteSegs (Get-HAUiCountSegs (Get-HAUiCounts -From $from))
}

Function Get-HAProp {
    # Safe property read under Set-StrictMode (returns $null when the property does not exist,
    # e.g. AMRunningMode on older Windows builds).
    Param ($Object, [string] $Name)
    If ($null -eq $Object) { return $null }
    $p = $Object.PSObject.Properties[$Name]
    If ($p) { return $p.Value }
    return $null
}

Function Get-HAParentPath {
    # Parent folder of a Windows path, independent of the platform running the code.
    Param ([string] $Path)
    If (-not $Path) { return $null }
    $t = $Path.TrimEnd('\')
    $i = $t.LastIndexOf([char]'\')
    If ($i -le 0) { return $null }
    $parent = $t.Substring(0, $i)
    If ($parent -match '^[A-Za-z]:$') { $parent += '\' }
    return $parent
}

Function Get-HALogShortName {
    Param ([string] $LogName)
    If ($Script:LogShortNames.ContainsKey($LogName)) { return $Script:LogShortNames[$LogName] }
    return $LogName
}

Function Test-HAIsWindows { return ([Environment]::OSVersion.Platform -eq 'Win32NT') }

Function Get-HAMachinePath { return [Environment]::GetEnvironmentVariable('Path', 'Machine') }

Function Test-HARegValue {
    Param ([string] $Path, [string] $Name, $Expected)
    try {
        $v = Get-ItemProperty -Path $Path -Name $Name -ErrorAction Stop
        return ((Get-HAProp $v $Name) -eq $Expected)
    } catch { return $false }
}

Function Invoke-HAAuditpolBackup {
    # Writes the effective audit policy (auditpol /backup CSV) to $File.
    Param ([string] $File)
    $exe = Join-Path -Path $env:SystemRoot -ChildPath 'System32\auditpol.exe'
    If (-not (Test-Path -LiteralPath $exe)) { throw 'auditpol.exe not found' }
    & $exe /backup "/file:$File" | Out-Null
    If (-not (Test-Path -LiteralPath $File)) { throw "auditpol /backup failed (exit code $LASTEXITCODE)" }
}

Function Get-HAFileText {
    # Reads a text file or returns $null. SECURITY: configuration files may contain secrets;
    # callers only extract channel names and secret KEY names, never the content itself.
    Param ([string] $Path)
    If (-not $Path -or -not (Test-Path -LiteralPath $Path -PathType Leaf)) { return $null }
    try { return [System.IO.File]::ReadAllText($Path) } catch { return $null }
}

Function Find-HAFiles {
    Param ([string] $Root, [string] $Filter)
    If (-not $Root -or -not (Test-Path -LiteralPath $Root)) { return @() }
    return @(Get-ChildItem -LiteralPath $Root -Filter $Filter -Recurse -File -ErrorAction SilentlyContinue | ForEach-Object { $_.FullName })
}

Function Read-HAEventIds {
    <#
    .SYNOPSIS
        Counts the events of one channel per Event ID over the last $Days days.
        Uses EventLogReader (streaming, newest first) which is much faster than Get-WinEvent;
        stops after $Max events so that very large logs do not slow the audit down.
    #>
    Param ([string] $LogName, [int] $Days, [int] $Max)
    $ms = [int64]$Days * 86400000
    $xpath = "*[System[TimeCreated[timediff(@SystemTime) <= $ms]]]"
    $query = New-Object System.Diagnostics.Eventing.Reader.EventLogQuery($LogName, [System.Diagnostics.Eventing.Reader.PathType]::LogName, $xpath)
    $query.ReverseDirection = $true
    $reader = New-Object System.Diagnostics.Eventing.Reader.EventLogReader($query)
    $stats = @{}
    $n = 0
    try {
        while ($n -lt $Max) {
            $e = $reader.ReadEvent()
            If ($null -eq $e) { break }
            $n++
            try {
                $id = [int]$e.Id
                $t = $e.TimeCreated
                If (-not $stats.ContainsKey($id)) { $stats[$id] = @{ Hits = 0; Newest = $t; Oldest = $t } }
                $stats[$id]['Hits'] += 1
                $stats[$id]['Oldest'] = $t
            } finally { $e.Dispose() }
        }
    } finally { $reader.Dispose() }
    return @{ Scanned = $n; Truncated = ($n -ge $Max); Stats = $stats }
}

Function Find-HASecrets {
    # Returns only the file and the KEY name of plain-text secrets, never the value.
    Param ([string] $Path, [string] $Text, [string] $Pattern)
    If (-not $Text) { return @() }
    $opts = [System.Text.RegularExpressions.RegexOptions]::Multiline -bor [System.Text.RegularExpressions.RegexOptions]::IgnoreCase
    return @([regex]::Matches($Text, $Pattern, $opts) | ForEach-Object { [pscustomobject][ordered]@{ File = $Path; Key = $_.Groups[1].Value } })
}

Function ConvertFrom-HASplunkInputs {
    <#
    .SYNOPSIS
        Returns the enabled WinEventLog channels from Splunk inputs.conf files.
        Precedence (simplified): system\default < apps\*\default < apps\*\local < system\local.
    #>
    Param ($Files)   # objects with Path and Text
    $state = @{}
    $ordered = @($Files | Sort-Object -Property @{ Expression = {
        If ($_.Path -match '\\system\\local\\') { 3 } ElseIf ($_.Path -match '\\local\\') { 2 } ElseIf ($_.Path -match '\\system\\default\\') { 0 } Else { 1 } } })
    foreach ($f in $ordered) {
        If (-not $f.Text) { continue }
        $current = $null
        foreach ($line in ($f.Text -split "`r?`n")) {
            If ($line -match '^\s*\[(?:Xml)?WinEventLog://([^\]]+)\]') {
                $current = $Matches[1].Trim()
                If (-not $state.ContainsKey($current)) { $state[$current] = $true }   # Splunk default: disabled = 0
                continue
            }
            If ($line -match '^\s*\[') { $current = $null; continue }
            If ($current -and $line -match '^\s*disabled\s*=\s*(\S+)') { $state[$current] = -not ($Matches[1] -match '^(1|true|t|yes|y)$') }
        }
    }
    return @($state.Keys | Where-Object { $state[$_] } | Sort-Object)
}

Function Get-HAForwarderInventory {
    <#
    .SYNOPSIS
        Finds the local configuration of common log forwarders and extracts which Windows
        event channels they send (Splunk UF, Winlogbeat, NXLog, Wazuh/OSSEC). Agents managed
        centrally (WinCollect, Azure Monitor Agent, Elastic Agent...) are listed as such.
    #>
    Param ($Agents)
    $pf = $env:ProgramFiles; $pf86 = ${env:ProgramFiles(x86)}
    $running = @{}
    foreach ($a in @($Agents)) { If ($a.Status -eq 'Running') { $running[$a.Product] = $true } }
    $out = @()
    Function New-Rec($Agent, $Products, $File, $Channels, $All, $Secrets, $Note) {
        $isRunning = $false
        foreach ($p in $Products) { If ($running.ContainsKey($p)) { $isRunning = $true } }
        return [pscustomobject][ordered]@{
            Agent = $Agent; AgentRunning = $isRunning; ConfigFile = $File; Status = 'Parsed'
            Channels = @($Channels); AllChannels = [bool]$All; Secrets = @($Secrets); Note = $Note
        }
    }

    # --- Splunk Universal Forwarder ---
    foreach ($root in @("$pf\SplunkUniversalForwarder", "$pf\Splunk")) {
        $inputs = @(Find-HAFiles -Root "$root\etc" -Filter 'inputs.conf')
        If ($inputs.Count -eq 0) { continue }
        $files = @($inputs | ForEach-Object { [pscustomobject]@{ Path = $_; Text = (Get-HAFileText $_) } })
        $secrets = @()
        foreach ($name in @('outputs.conf', 'server.conf', 'deploymentclient.conf')) {
            foreach ($sf in @(Find-HAFiles -Root "$root\etc" -Filter $name)) {
                # Splunk encrypts secrets as $7$... after a restart; anything else is plain text.
                $secrets += Find-HASecrets -Path $sf -Text (Get-HAFileText $sf) -Pattern '^\s*(sslPassword|pass4SymmKey|password)\s*=\s*(?!\$7\$)\S+'
            }
        }
        $out += New-Rec 'Splunk Universal Forwarder' @('Splunk Universal Forwarder') "$root\etc\...\inputs.conf ($($inputs.Count) file(s))" (ConvertFrom-HASplunkInputs -Files $files) $false $secrets ''
    }

    # --- Elastic Winlogbeat ---
    foreach ($p in @("$pf\Winlogbeat\winlogbeat.yml", "$pf\Elastic\Beats\winlogbeat\winlogbeat.yml", "$env:ProgramData\Elastic\Beats\winlogbeat\winlogbeat.yml")) {
        $t = Get-HAFileText $p
        If ($null -eq $t) { continue }
        $ch = @([regex]::Matches($t, '(?m)^\s*-\s*name\s*:\s*["'']?([^"''#\r\n]+?)["'']?\s*(#.*)?$') | ForEach-Object { $_.Groups[1].Value.Trim() } | Select-Object -Unique)
        $sec = Find-HASecrets -Path $p -Text $t -Pattern '^\s*(password|api_key)\s*:\s*(?!["'']?\$\{)["'']?[^\s"''#]+'
        $out += New-Rec 'Elastic Winlogbeat' @('Elastic Winlogbeat') $p $ch $false $sec ''
    }

    # --- NXLog (im_msvistalog without query = all channels) ---
    foreach ($root in @("$pf\nxlog", "$pf86\nxlog")) {
        $files = @("$root\conf\nxlog.conf") + @(Find-HAFiles -Root "$root\conf\nxlog.d" -Filter '*.conf')
        $texts = @($files | ForEach-Object { Get-HAFileText $_ } | Where-Object { $_ })
        If ($texts.Count -eq 0) { continue }
        $t = $texts -join "`n"
        If ($t -notmatch 'im_msvistalog') { $out += New-Rec 'NXLog' @('NXLog') "$root\conf" @() $false @() 'No Windows Event Log input (im_msvistalog)'; continue }
        $ch = @([regex]::Matches($t, 'Path\s*=\s*["'']([^"'']+)["'']') | ForEach-Object { $_.Groups[1].Value }) +
              @([regex]::Matches($t, '(?m)^\s*Channel\s+([^\r\n#]+)') | ForEach-Object { $_.Groups[1].Value.Trim() })
        $ch = @($ch | Select-Object -Unique)
        $out += New-Rec 'NXLog' @('NXLog') "$root\conf" $ch ($ch.Count -eq 0) @() ''
    }

    # --- Wazuh / OSSEC agent ---
    foreach ($p in @("$pf86\ossec-agent\ossec.conf", "$pf\ossec-agent\ossec.conf", "$pf86\ossec-agent\shared\agent.conf")) {
        $t = Get-HAFileText $p
        If ($null -eq $t) { continue }
        $ch = @()
        foreach ($m in [regex]::Matches($t, '(?s)<localfile>(.*?)</localfile>')) {
            $block = $m.Groups[1].Value
            If ($block -match '<log_format>\s*(eventchannel|eventlog)\s*</log_format>' -and $block -match '<location>\s*([^<]+?)\s*</location>') { $ch += $Matches[1] }
        }
        $out += New-Rec 'Wazuh / OSSEC agent' @('Wazuh agent', 'OSSEC agent') $p @($ch | Select-Object -Unique) $false @() ''
    }

    # --- Running collectors whose channel list is not readable on the host ---
    $parsedProducts = @{ 'Splunk Universal Forwarder' = 'Splunk Universal Forwarder'; 'Elastic Winlogbeat' = 'Elastic Winlogbeat'; 'NXLog' = 'NXLog'; 'Wazuh agent' = 'Wazuh / OSSEC agent'; 'OSSEC agent' = 'Wazuh / OSSEC agent' }
    foreach ($a in @($Agents | Where-Object { $_.Role -eq 'Log forwarder / SIEM' })) {
        $already = $parsedProducts.ContainsKey($a.Product) -and @($out | Where-Object { $_.Agent -eq $parsedProducts[$a.Product] }).Count -gt 0
        If ($already) { continue }
        $out += [pscustomobject][ordered]@{
            Agent = $a.Product; AgentRunning = ($a.Status -eq 'Running'); ConfigFile = ''; Status = 'Centrally managed or config not found'
            Channels = @(); AllChannels = $false; Secrets = @(); Note = 'Channel list must be obtained from the SIEM / agent policy'
        }
    }
    return $out
}

Function Invoke-HASeceditExport {
    # Exports the effective security policy (includes the basic audit categories) to $File.
    Param ([string] $File, [string[]] $Areas = @('SECURITYPOLICY'))
    $exe = Join-Path -Path $env:SystemRoot -ChildPath 'System32\secedit.exe'
    If (-not (Test-Path -LiteralPath $exe)) { throw 'secedit.exe not found' }
    & $exe /export /cfg $File /areas @Areas /quiet | Out-Null
    If (-not (Test-Path -LiteralPath $File)) { throw "secedit /export failed (exit code $LASTEXITCODE)" }
}

Function ConvertFrom-HASeceditAudit {
    # Reads the [Event Audit] section of a secedit export: AuditLogonEvents = 3, ...
    Param ([string] $Text)
    $out = [ordered]@{}
    $inSection = $false
    foreach ($line in ($Text -split "`r?`n")) {
        If ($line -match '^\s*\[(.+)\]\s*$') { $inSection = ($Matches[1] -eq 'Event Audit'); continue }
        If ($inSection -and $line -match '^\s*(\w+)\s*=\s*(\d+)\s*$') { $out[$Matches[1]] = [int]$Matches[2] }
    }
    return $out
}

Function Invoke-HAGpresult {
    # Resultant Set of Policy (computer part) as XML, used to name the GPO behind each audit setting.
    Param ([string] $File)
    $exe = Join-Path -Path $env:SystemRoot -ChildPath 'System32\gpresult.exe'
    If (-not (Test-Path -LiteralPath $exe)) { throw 'gpresult.exe not found' }
    & $exe /scope computer /x $File /f | Out-Null
    If (-not (Test-Path -LiteralPath $File)) { throw "gpresult /x failed (exit code $LASTEXITCODE)" }
}

Function ConvertFrom-HAGpresultAudit {
    <#
    .SYNOPSIS
        Extracts, from gpresult /x XML, the winning GPO (precedence 1) of every advanced audit
        subcategory and basic audit category. Namespace-agnostic (local-name()) parsing.
        SECURITY: DTD processing and external entities are disabled when loading the XML.
    #>
    Param ([string] $XmlText)
    $settings = New-Object System.Xml.XmlReaderSettings
    $settings.DtdProcessing = [System.Xml.DtdProcessing]::Prohibit
    $settings.XmlResolver = $null
    $reader = [System.Xml.XmlReader]::Create((New-Object System.IO.StringReader($XmlText)), $settings)
    $xml = New-Object System.Xml.XmlDocument
    $xml.XmlResolver = $null
    $xml.Load($reader)
    $reader.Close()

    $gpoNames = @{}
    foreach ($g in @($xml.SelectNodes("//*[local-name()='ComputerResults']/*[local-name()='GPO']"))) {
        $n = $g.SelectSingleNode("*[local-name()='Name']")
        $i = $g.SelectSingleNode("*[local-name()='Path']/*[local-name()='Identifier']")
        If ($n -and $i) { $gpoNames[$i.InnerText.Trim().ToUpper()] = $n.InnerText.Trim() }
    }
    Function Get-GpoName($Node) {
        $i = $Node.SelectSingleNode("*[local-name()='GPO']/*[local-name()='Identifier']")
        If (-not $i) { return 'Unknown GPO' }
        $id = $i.InnerText.Trim().ToUpper()
        If ($gpoNames.ContainsKey($id)) { return $gpoNames[$id] }
        return $id
    }
    Function Get-Precedence($Node) {
        $p = $Node.SelectSingleNode("*[local-name()='Precedence']")
        If ($p -and $p.InnerText -match '^\d+$') { return [int]$p.InnerText }
        return 1
    }
    $advanced = @{}
    foreach ($n in @($xml.SelectNodes("//*[local-name()='AuditSetting']"))) {
        $g = $n.SelectSingleNode("*[local-name()='SubcategoryGuid']")
        $v = $n.SelectSingleNode("*[local-name()='SettingValue']")
        If (-not $g) { continue }
        $guid = $g.InnerText.Trim().ToUpper()
        If ($guid -notmatch '^\{') { $guid = '{' + $guid + '}' }
        $prec = Get-Precedence $n
        If ($advanced.ContainsKey($guid) -and $advanced[$guid].Precedence -le $prec) { continue }
        $val = 0; If ($v -and $v.InnerText -match '^\d+$') { $val = [int]$v.InnerText }
        $advanced[$guid] = @{ Gpo = (Get-GpoName $n); Value = $val; Precedence = $prec }
    }
    $basic = @{}
    foreach ($n in @($xml.SelectNodes("//*[local-name()='Audit'][*[local-name()='Name']]"))) {
        $name = $n.SelectSingleNode("*[local-name()='Name']").InnerText.Trim()
        If ($name -notmatch '^Audit') { continue }
        $prec = Get-Precedence $n
        If ($basic.ContainsKey($name) -and $basic[$name].Precedence -le $prec) { continue }
        $s = $n.SelectSingleNode("*[local-name()='SuccessAttempts']"); $f = $n.SelectSingleNode("*[local-name()='FailureAttempts']")
        $val = 0
        If ($s -and $s.InnerText -eq 'true') { $val += 1 }
        If ($f -and $f.InnerText -eq 'true') { $val += 2 }
        $basic[$name] = @{ Gpo = (Get-GpoName $n); Value = $val; Precedence = $prec }
    }
    return @{ Advanced = $advanced; Basic = $basic; Gpos = @($gpoNames.Values | Sort-Object -Unique) }
}

# ============================================================================
#  Collectors (read-only)
# ============================================================================

Function Get-HAContext {
    $os = Get-CimInstance -ClassName Win32_OperatingSystem -ErrorAction Stop
    $cs = Get-CimInstance -ClassName Win32_ComputerSystem -ErrorAction Stop
    $roles = @{ 0 = 'Standalone workstation'; 1 = 'Member workstation'; 2 = 'Standalone server'; 3 = 'Member server'; 4 = 'Backup domain controller'; 5 = 'Primary domain controller' }
    $netbios = ''
    If ($cs.PartOfDomain -and $env:USERDOMAIN -and $env:USERDOMAIN -ne $env:COMPUTERNAME) { $netbios = $env:USERDOMAIN }
    return [ordered]@{
        hostname      = [string]$env:COMPUTERNAME
        domain        = [string]$cs.Domain
        netbiosDomain = $netbios
        partOfDomain  = [bool]$cs.PartOfDomain
        domainRole    = $roles[[int]$cs.DomainRole]
        domainRoleId  = [int]$cs.DomainRole
        os            = [string]$os.Caption
        build         = [string]$os.Version
        productType   = [int]$os.ProductType
        buildNumber   = [string]$os.BuildNumber
        isAdmin       = (Test-HAIsAdmin)
        generated     = (Get-HAStamp 'yyyy-MM-dd HH:mm')
        toolVersion   = $Script:ToolVersion
        staleDays     = $StaleDays
        pseudonymized = [bool]$Pseudonymize
        demo          = $false
    }
}

Function Get-HAAdsiAdministrators {
    # Raw members of BUILTIN\Administrators through ADSI: path, class and SID.
    $groupName = (Get-LocalGroup -SID 'S-1-5-32-544').Name
    $group = [ADSI]"WinNT://$env:COMPUTERNAME/$groupName,group"
    return @($group.psbase.Invoke('Members') | ForEach-Object {
        $m = $_
        $path  = [string]$m.GetType().InvokeMember('ADsPath', 'GetProperty', $null, $m, $null)
        $class = [string]$m.GetType().InvokeMember('Class', 'GetProperty', $null, $m, $null)
        $sid = ''
        try { $sid = (New-Object System.Security.Principal.SecurityIdentifier([byte[]]$m.GetType().InvokeMember('objectSid', 'GetProperty', $null, $m, $null), 0)).Value } catch { <# ignored: SID not readable: left empty #> }
        [pscustomobject]@{ Path = $path; Class = $class; Sid = $sid }
    })
}

Function Get-HAPrincipalSource {
    # Same values as the PrincipalSource of Get-LocalGroupMember, from the SID.
    Param ([string] $Sid, [string] $MachineSid, [string] $Name)
    If ($Sid -like 'S-1-12-1-*') { return 'AzureAD' }
    If ($Sid -like 'S-1-11-96-*') { return 'MicrosoftAccount' }
    If ($Sid -like 'S-1-5-21-*') {
        If (-not $MachineSid) { return 'Unknown' }
        If ($Sid -like "$MachineSid-*") { return 'Local' }
        If ($Name -like 'S-1-*') { return 'Unknown' }      # orphaned: the account no longer resolves
        return 'ActiveDirectory'
    }
    If ($Sid -like 'S-1-5-*') { return 'Local' }           # built-in identities
    return 'Unknown'
}

Function Get-HAAccountInventory {
    $inv = [ordered]@{ accounts = @(); admins = @(); skipped = $null }
    If ($Script:Context.domainRoleId -ge 4) {
        $inv.skipped = 'Domain controller: there is no local SAM. Audit domain accounts with Active Directory tooling (e.g. PingCastle).'
        return $inv
    }

    # --- Members of BUILTIN\Administrators (by SID, works on localized Windows) ---
    $admins = @()
    try {
        $admins = @(Get-LocalGroupMember -SID 'S-1-5-32-544' -ErrorAction Stop | ForEach-Object {
            [pscustomobject][ordered]@{ Name = [string]$_.Name; ObjectClass = [string]$_.ObjectClass; PrincipalSource = [string]$_.PrincipalSource; SID = [string]$_.SID.Value }
        })
    } catch {
        # Known issue: Get-LocalGroupMember fails when the group contains an orphaned SID.
        Add-HAError -Collector 'Accounts' -Message "Get-LocalGroupMember failed ($($_.Exception.Message)); using ADSI fallback."
        try {
            $machineSid = ''
            try { $machineSid = [string](@(Get-LocalUser -ErrorAction Stop | ForEach-Object { $_.SID.Value } | Where-Object { $_ -like 'S-1-5-21-*' }) | Select-Object -First 1) -replace '-\d+$', '' } catch { <# ignored: the origin of the members stays Unknown #> }
            $admins = @(Get-HAAdsiAdministrators | ForEach-Object {
                # WinNT://DOMAIN/COMPUTER/user for a local account, WinNT://DOMAIN/user for a domain one
                $name = (@(($_.Path -replace '^WinNT://', '').Split('/')) | Select-Object -Last 2) -join '\'
                [pscustomobject][ordered]@{ Name = $name; ObjectClass = $_.Class; PrincipalSource = (Get-HAPrincipalSource -Sid $_.Sid -MachineSid $machineSid -Name $name); SID = $_.Sid }
            })
        } catch { Add-HAError -Collector 'Accounts' -Message "ADSI fallback failed: $($_.Exception.Message)" }
    }
    $inv.admins = $admins
    $adminSids = @($admins | ForEach-Object { $_.SID })

    # --- Local user accounts ---
    $now = Get-Date
    $inv.accounts = @(Get-LocalUser -ErrorAction Stop | ForEach-Object {
        $days = $null; If ($_.LastLogon -and $_.LastLogon.Year -gt 1980) { $days = [int]($now - $_.LastLogon).TotalDays }
        $age  = $null; If ($_.PasswordLastSet -and $_.PasswordLastSet.Year -gt 1980) { $age = [int]($now - $_.PasswordLastSet).TotalDays }
        [pscustomobject][ordered]@{
            Name                 = [string]$_.Name
            SID                  = [string]$_.SID.Value
            Enabled              = [bool]$_.Enabled
            IsAdmin              = ($adminSids -contains $_.SID.Value)
            LastLogon            = (Format-HADate $_.LastLogon)
            DaysSinceLogon       = $days
            PasswordLastSet      = (Format-HADate $_.PasswordLastSet)
            PasswordAgeDays      = $age
            PasswordNeverExpires = ($null -eq $_.PasswordExpires)
            PasswordRequired     = [bool]$_.PasswordRequired
        }
    })
    return $inv
}

Function New-HAListener {
    Param ([string] $Protocol, [string] $Address, [int] $Port, [int] $OwnerPid, [hashtable] $Procs, [hashtable] $Services)
    $exposure = 'Specific interface'
    If ($Address -eq '::1' -or $Address -like '127.*') { $exposure = 'Loopback' }
    ElseIf ($Address -eq '0.0.0.0' -or $Address -eq '::') { $exposure = 'All interfaces' }
    $pname = ''; $ppath = ''
    If ($Procs.ContainsKey($OwnerPid)) { $pname = [string]$Procs[$OwnerPid].Name; $ppath = [string]$Procs[$OwnerPid].ExecutablePath }
    If ($OwnerPid -eq 4) { $pname = 'System (kernel)' }
    $svc = ''
    If ($Services.ContainsKey($OwnerPid)) { $svc = ($Services[$OwnerPid] -join ', ') }
    return [pscustomobject][ordered]@{
        Protocol = $Protocol; LocalAddress = $Address; LocalPort = $Port; Exposure = $exposure
        PID = $OwnerPid; ProcessName = $pname; ProcessPath = $ppath; Services = $svc
    }
}

Function Get-HAListenerInventory {
    $procs = @{}
    try { Get-CimInstance -ClassName Win32_Process -ErrorAction Stop | ForEach-Object { $procs[[int]$_.ProcessId] = $_ } } catch { Add-HAError -Collector 'Network listeners' -Message "Win32_Process: $($_.Exception.Message)" }
    $services = @{}
    try {
        Get-CimInstance -ClassName Win32_Service -ErrorAction Stop | Where-Object { $_.ProcessId -gt 0 } | ForEach-Object {
            $k = [int]$_.ProcessId
            If (-not $services.ContainsKey($k)) { $services[$k] = @() }
            $services[$k] += [string]$_.Name
        }
    } catch { Add-HAError -Collector 'Network listeners' -Message "Win32_Service: $($_.Exception.Message)" }

    $rows = @{}
    $okTcp = $false; $okUdp = $false
    try {
        foreach ($c in @(Get-NetTCPConnection -State Listen -ErrorAction Stop)) {
            $key = "TCP|$($c.LocalAddress)|$($c.LocalPort)|$($c.OwningProcess)"
            If (-not $rows.ContainsKey($key)) { $rows[$key] = New-HAListener -Protocol 'TCP' -Address $c.LocalAddress -Port $c.LocalPort -OwnerPid $c.OwningProcess -Procs $procs -Services $services }
        }
        $okTcp = $true
    } catch { Add-HAError -Collector 'Network listeners' -Message "Get-NetTCPConnection: $($_.Exception.Message)" }
    try {
        foreach ($c in @(Get-NetUDPEndpoint -ErrorAction Stop)) {
            $key = "UDP|$($c.LocalAddress)|$($c.LocalPort)|$($c.OwningProcess)"
            If (-not $rows.ContainsKey($key)) { $rows[$key] = New-HAListener -Protocol 'UDP' -Address $c.LocalAddress -Port $c.LocalPort -OwnerPid $c.OwningProcess -Procs $procs -Services $services }
        }
        $okUdp = $true
    } catch { Add-HAError -Collector 'Network listeners' -Message "Get-NetUDPEndpoint: $($_.Exception.Message)" }
    # Without any data the checks would wrongly report "not listening": fail the collector instead.
    If (-not $okTcp -and -not $okUdp) { throw 'Neither TCP nor UDP endpoints could be enumerated' }
    return @($rows.Values | Sort-Object -Property Protocol, LocalPort, LocalAddress)
}

Function Get-HASoftwareInventory {
    $sources = @(
        @{ Path = 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\*';             Scope = 'Machine'; Arch = 'x64' }
        @{ Path = 'HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall\*'; Scope = 'Machine'; Arch = 'x86' }
    )
    # Per-user installs: only hives currently loaded (logged-on users).
    try {
        Get-ChildItem -Path 'Registry::HKEY_USERS' -ErrorAction Stop | Where-Object { $_.PSChildName -match '^S-1-5-21-[\d-]+$' } | ForEach-Object {
            $sources += @{ Path = "Registry::HKEY_USERS\$($_.PSChildName)\Software\Microsoft\Windows\CurrentVersion\Uninstall\*"; Scope = 'User'; Arch = '' }
        }
    } catch { <# ignored: value absent: user hives may be unloaded #> }

    $seen = @{}
    $list = New-Object System.Collections.Generic.List[object]
    foreach ($s in $sources) {
        foreach ($i in @(Get-ItemProperty -Path $s.Path -ErrorAction SilentlyContinue | Where-Object { $null -ne $_ })) {
            $p = $i.PSObject.Properties
            If (-not $p['DisplayName'] -or -not $i.DisplayName) { continue }
            If ($p['SystemComponent'] -and $i.SystemComponent -eq 1) { continue }
            If ($p['ParentKeyName'] -and $i.ParentKeyName) { continue }   # updates attached to a product
            $version = ''; If ($p['DisplayVersion']) { $version = [string]$i.DisplayVersion }
            $publisher = ''; If ($p['Publisher']) { $publisher = [string]$i.Publisher }
            $date = $null
            If ($p['InstallDate'] -and "$($i.InstallDate)" -match '^(\d{4})(0[1-9]|1[0-2])(0[1-9]|[12]\d|3[01])$') { $date = "$($Matches[1])-$($Matches[2])-$($Matches[3])" }
            $key = "$($i.DisplayName)|$version|$($s.Scope)"
            If ($seen.ContainsKey($key)) { continue }
            $seen[$key] = $true
            $list.Add([pscustomobject][ordered]@{
                Name = [string]$i.DisplayName; Version = $version; Publisher = $publisher
                InstallDate = $date; Scope = $s.Scope; Architecture = $s.Arch
            })
        }
    }
    # A Windows host always has machine-wide entries: an empty result means the collection failed.
    If (@($list | Where-Object { $_.Scope -eq 'Machine' }).Count -eq 0) { throw 'No installed software entry could be read from the registry' }
    return @($list | Sort-Object -Property Name)
}

Function Get-HANtfsAces {
    Param ([string] $Path, [string] $Context)
    $out = @()
    try {
        $acl = Get-Acl -LiteralPath $Path -ErrorAction Stop
        foreach ($r in $acl.GetAccessRules($true, $true, [System.Security.Principal.SecurityIdentifier])) {
            $sid   = [string]$r.IdentityReference.Value
            $mask  = ConvertTo-HAUInt32 $r.FileSystemRights
            $allow = ([string]$r.AccessControlType -eq 'Allow')
            $broad = Test-HABroadSid $sid
            $out += [pscustomobject][ordered]@{
                Path       = $Path
                Context    = $Context
                Identity   = (Resolve-HASid $sid)
                SID        = $sid
                Rights     = (Format-HARights -Mask $mask -Text ([string]$r.FileSystemRights))
                Type       = [string]$r.AccessControlType
                Inherited  = [bool]$r.IsInherited
                BroadWrite = ($allow -and $broad -and (($mask -band $Script:WriteMask) -ne 0))
                BroadRead  = ($allow -and $broad -and (($mask -band $Script:ReadMask) -ne 0))
                Anonymous  = ($allow -and (Test-HAAnonymousSid $sid))
            }
        }
    } catch { Add-HAError -Collector 'Shares & NTFS' -Message "Get-Acl '$Path': $($_.Exception.Message)" }
    return $out
}

Function Get-HAServiceImagePath {
    # Extracts the executable from Win32_Service.PathName (quoted or unquoted).
    Param ([string] $PathName)
    If (-not $PathName) { return $null }
    $p = [Environment]::ExpandEnvironmentVariables($PathName.Trim())
    If ($p.StartsWith('"', [StringComparison]::Ordinal)) {
        $end = $p.IndexOf([char]'"', 1)
        If ($end -gt 1) { return $p.Substring(1, $end - 1) }
    }
    $m = [regex]::Match($p, '^(.+?\.(exe|com|bat|cmd))(\s|$)', 'IgnoreCase')
    If ($m.Success) { return $m.Groups[1].Value }
    return ($p -split '\s')[0]
}

Function Get-HAShareInventory {
    $inv = [ordered]@{ shares = @(); shareAccess = @(); ntfs = @(); unquoted = @(); sharesCollected = $false; servicesCollected = $false }

    # --- SMB shares and share-level permissions ---
    try {
        $shares = @(Get-SmbShare -ErrorAction Stop)
        $inv.sharesCollected = $true
        foreach ($s in $shares) {
            $inv.shares += [pscustomobject][ordered]@{ Name = [string]$s.Name; Path = [string]$s.Path; Description = [string]$s.Description; Special = [bool]$s.Special; ShareType = [string]$s.ShareType }
            try {
                foreach ($a in @(Get-SmbShareAccess -Name $s.Name -ErrorAction Stop)) {
                    $inv.shareAccess += [pscustomobject][ordered]@{
                        Share = [string]$s.Name; Path = [string]$s.Path; Special = [bool]$s.Special
                        Account = [string]$a.AccountName; SID = (Resolve-HAAccountSid ([string]$a.AccountName))
                        AccessControlType = [string]$a.AccessControlType; AccessRight = [string]$a.AccessRight
                    }
                }
            } catch { Add-HAError -Collector 'Shares & NTFS' -Message "Get-SmbShareAccess '$($s.Name)': $($_.Exception.Message)" }
            If (-not $s.Special -and [string]$s.ShareType -eq 'FileSystemDirectory' -and $s.Path -and (Test-Path -LiteralPath $s.Path)) {
                $inv.ntfs += @(Get-HANtfsAces -Path $s.Path -Context "Share root ($($s.Name))")
            }
        }
    } catch { Add-HAError -Collector 'Shares & NTFS' -Message "Get-SmbShare: $($_.Exception.Message)" }

    # --- Folders of service executables (writable => privilege escalation to the service account) ---
    $winDir = $env:SystemRoot
    $svcFolders = @{}
    try {
        $allSvc = @(Get-CimInstance -ClassName Win32_Service -ErrorAction Stop)
        $inv.servicesCollected = $true
        foreach ($svc in $allSvc) {
            $image = Get-HAServiceImagePath ([string]$svc.PathName)
            If (-not $image -or $image -notmatch '^([A-Za-z]:\\|\\\\)') { continue }   # absolute Windows path only
            # Unquoted path with spaces outside the Windows folder
            $raw = ([string]$svc.PathName).Trim()
            If (-not $raw.StartsWith('"', [StringComparison]::Ordinal) -and $image -match '\s' -and $image -notlike "$winDir\*") {
                $inv.unquoted += [pscustomobject][ordered]@{ Service = [string]$svc.Name; PathName = $raw; StartName = [string]$svc.StartName }
            }
            If ($image -like "$winDir\*") { continue }
            $dir = Get-HAParentPath $image
            If ($dir) {
                If (-not $svcFolders.ContainsKey($dir)) { $svcFolders[$dir] = @() }
                $svcFolders[$dir] += [string]$svc.Name
            }
        }
    } catch { Add-HAError -Collector 'Shares & NTFS' -Message "Win32_Service: $($_.Exception.Message)" }
    foreach ($dir in $svcFolders.Keys) {
        If (Test-Path -LiteralPath $dir) { $inv.ntfs += @(Get-HANtfsAces -Path $dir -Context ("Service folder (" + (Join-HAList -Items $svcFolders[$dir] -Max 4) + ")")) }
    }

    # --- System PATH folders (writable => DLL / binary planting for every process) ---
    $machinePath = Get-HAMachinePath
    foreach ($entry in @($machinePath -split ';' | Where-Object { $_ } | ForEach-Object { [Environment]::ExpandEnvironmentVariables($_.Trim()).TrimEnd('\') } | Select-Object -Unique)) {
        If ($entry -and (Test-Path -LiteralPath $entry -PathType Container)) { $inv.ntfs += @(Get-HANtfsAces -Path $entry -Context 'System PATH entry') }
    }

    # --- Program Files + auditor-supplied paths ---
    # ProgramData is not included: by design it lets users create sub-folders (false positive).
    $extra = @($env:ProgramFiles, ${env:ProgramFiles(x86)}) + $NtfsPaths
    foreach ($p in @($extra | Where-Object { $_ } | Select-Object -Unique)) {
        If (Test-Path -LiteralPath $p) { $inv.ntfs += @(Get-HANtfsAces -Path $p -Context 'Custom / Program Files path') }
        Else { Add-HAError -Collector 'Shares & NTFS' -Message "Path not found: $p" }
    }
    return $inv
}

Function Get-HALoggingInventory {
    $inv = [ordered]@{
        eventLogs = @(); auditRaw = @(); audit = @(); auditAvailable = $false
        cmdLine = $null; sysmonInstalled = $false; wef = [ordered]@{ Configured = $false; Managers = @() }
        agents = @(); agentsCollected = $false; defender = [ordered]@{ Available = $false }; securityCenterAV = @(); cleared = @(); summaryLocal = ''
        psLogging = [ordered]@{ ScriptBlock = $false; Module = $false; Transcription = $false }
        forwarders = @(); eventStats = @(); eventSampling = @(); eventTypes = @(); coverage = @()
        legacyOverride = $null; basicAudit = $null; basicAvailable = $false; auditSources = $null
    }

    # --- Event logs: size, mode, last event ---
    foreach ($n in $Script:SampledLogs) {
        try {
            $l = Get-WinEvent -ListLog $n -ErrorAction Stop
            $last = $null; $ageH = $null
            try {
                $e = Get-WinEvent -LogName $n -MaxEvents 1 -ErrorAction Stop
                $last = $e.TimeCreated; $ageH = [Math]::Round(((Get-Date) - $e.TimeCreated).TotalHours, 1)
            } catch { <# ignored: no last event (empty log or access denied) #> }
            If ($n -eq 'Microsoft-Windows-Sysmon/Operational') { $inv.sysmonInstalled = $true }
            $inv.eventLogs += [pscustomobject][ordered]@{
                LogName = $n; Enabled = [bool]$l.IsEnabled; MaxSizeKB = [int64]($l.MaximumSizeInBytes / 1KB)
                LogMode = [string]$l.LogMode; RecordCount = $l.RecordCount; LastEvent = (Format-HADate $last); LastEventAgeHours = $ageH
            }
        } catch {
            If ($n -eq 'Security') { Add-HAError -Collector 'Logging & detection' -Message "Security log not readable: $($_.Exception.Message)" }
        }
    }

    # --- Effective audit policy (auditpol backup format: column 3 = GUID, column 6 = value) ---
    # SECURITY: the temporary file is created in the current user's TEMP folder (not a
    # world-writable location) and deleted right after parsing.
    $tmp = Join-Path -Path $env:TEMP -ChildPath ("hardenaudit_audit_" + [guid]::NewGuid().ToString('N') + '.csv')
    try {
        Invoke-HAAuditpolBackup -File $tmp
        foreach ($line in @(Get-Content -LiteralPath $tmp | Select-Object -Skip 1)) {
            $cols = $line.Split(',')
            If ($cols.Count -ge 7 -and $cols[3] -match '^\{[0-9A-Fa-f-]+\}$') {
                $inv.auditRaw += [pscustomobject]@{ Guid = $cols[3].ToUpper(); Value = $cols[6].Trim() }
            }
        }
        $inv.auditAvailable = ($inv.auditRaw.Count -gt 0)
    } catch { Add-HAError -Collector 'Logging & detection' -Message "auditpol: $($_.Exception.Message)" }
    finally { If (Test-Path -LiteralPath $tmp) { Remove-Item -LiteralPath $tmp -Force -ErrorAction SilentlyContinue } }

    # --- Basic audit categories ([Simple Audit]) and the subcategory override switch ---
    try {
        $lsa = Get-ItemProperty -Path 'HKLM:\SYSTEM\CurrentControlSet\Control\Lsa' -Name 'SCENoApplyLegacyAuditPolicy' -ErrorAction Stop
        $inv.legacyOverride = [int](Get-HAProp $lsa 'SCENoApplyLegacyAuditPolicy')
    } catch { <# ignored: value not set #> }
    $tmpSec = Join-Path -Path $env:TEMP -ChildPath ("hardenaudit_secpol_" + [guid]::NewGuid().ToString('N') + '.inf')
    try {
        Invoke-HASeceditExport -File $tmpSec
        $inv.basicAudit = ConvertFrom-HASeceditAudit -Text ([System.IO.File]::ReadAllText($tmpSec))
        $inv.basicAvailable = $true
    } catch { Add-HAError -Collector 'Logging & detection' -Message "secedit (basic audit policy): $($_.Exception.Message)" }
    finally { If (Test-Path -LiteralPath $tmpSec) { Remove-Item -LiteralPath $tmpSec -Force -ErrorAction SilentlyContinue } }

    # --- GPO that sets each audit setting (domain members only) ---
    If ($Script:Context.partOfDomain) {
        $tmpGp = Join-Path -Path $env:TEMP -ChildPath ("hardenaudit_rsop_" + [guid]::NewGuid().ToString('N') + '.xml')
        try {
            Invoke-HAGpresult -File $tmpGp
            $inv.auditSources = ConvertFrom-HAGpresultAudit -XmlText ([System.IO.File]::ReadAllText($tmpGp))
        } catch { Add-HAError -Collector 'Logging & detection' -Message "gpresult (audit GPO sources): $($_.Exception.Message)" }
        finally { If (Test-Path -LiteralPath $tmpGp) { Remove-Item -LiteralPath $tmpGp -Force -ErrorAction SilentlyContinue } }
    }

    # --- Command line in process creation events (4688) ---
    try {
        $v = Get-ItemProperty -Path 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System\Audit' -Name 'ProcessCreationIncludeCmdLine_Enabled' -ErrorAction Stop
        $inv.cmdLine = ($v.ProcessCreationIncludeCmdLine_Enabled -eq 1)
    } catch { $inv.cmdLine = $false }

    # --- PowerShell logging policies (4104 / 4103 / transcription) ---
    $psKey = 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\PowerShell'
    $inv.psLogging = [ordered]@{
        ScriptBlock   = (Test-HARegValue -Path "$psKey\ScriptBlockLogging" -Name 'EnableScriptBlockLogging' -Expected 1)
        Module        = (Test-HARegValue -Path "$psKey\ModuleLogging" -Name 'EnableModuleLogging' -Expected 1)
        Transcription = (Test-HARegValue -Path "$psKey\Transcription" -Name 'EnableTranscripting' -Expected 1)
    }

    # --- Windows Event Forwarding (source-initiated subscription) ---
    try {
        $k = Get-Item -Path 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\EventLog\EventForwarding\SubscriptionManager' -ErrorAction Stop
        $managers = @($k.GetValueNames() | ForEach-Object { [string]$k.GetValue($_) } | Where-Object { $_ })
        $inv.wef = [ordered]@{ Configured = ($managers.Count -gt 0); Managers = $managers }
    } catch { <# ignored: no WEF subscription manager configured #> }

    # --- Security agents (services) ---
    try {
        $svcs = @(Get-CimInstance -ClassName Win32_Service -ErrorAction Stop)
        $inv.agentsCollected = $true
        foreach ($c in $Script:AgentCatalog) {
            foreach ($s in $svcs) {
                $hit = $false
                If ($c.ContainsKey('Name') -and [string]$s.Name -match $c.Name) { $hit = $true }
                If ($c.ContainsKey('Display') -and [string]$s.DisplayName -match $c.Display) { $hit = $true }
                If ($hit) {
                    $inv.agents += [pscustomobject][ordered]@{ Product = $c.Product; Role = $c.Role; Service = [string]$s.Name; DisplayName = [string]$s.DisplayName; Status = [string]$s.State; StartType = [string]$s.StartMode }
                    break
                }
            }
        }
    } catch { Add-HAError -Collector 'Logging & detection' -Message "Service enumeration: $($_.Exception.Message)" }

    # --- Microsoft Defender status (properties read safely: they vary across Windows builds) ---
    try {
        $mp = Get-MpComputerStatus -ErrorAction Stop
        $sigAge = Get-HAProp $mp 'AntivirusSignatureAge'
        $inv.defender = [ordered]@{
            Available        = $true
            RealTime         = [bool](Get-HAProp $mp 'RealTimeProtectionEnabled')
            RunningMode      = $(If (Get-HAProp $mp 'AMRunningMode') { [string](Get-HAProp $mp 'AMRunningMode') } Else { 'Normal' })
            SignatureAgeDays = $(If ($null -ne $sigAge) { [int64]$sigAge } Else { $null })   # can be 4294967295 when not applicable
            TamperProtected  = [bool](Get-HAProp $mp 'IsTamperProtected')
        }
    } catch { <# ignored: Defender cmdlets unavailable (server core / third-party AV) #> }

    # --- Log forwarders: which channels are sent to the SIEM ---
    try { $inv.forwarders = @(Get-HAForwarderInventory -Agents $inv.agents) } catch { Add-HAError -Collector 'Logging & detection' -Message "Forwarder configuration: $($_.Exception.Message)" }

    # --- Antivirus registered in Security Center (client SKUs only) ---
    try { $inv.securityCenterAV = @(Get-CimInstance -Namespace 'root/SecurityCenter2' -ClassName AntiVirusProduct -ErrorAction Stop | ForEach-Object { [string]$_.displayName }) } catch { <# ignored: Security Center exists on client SKUs only #> }

    # --- Log clearing in the last 30 days (Security 1102, System 104) ---
    $since = (Get-Date).AddDays(-30)
    foreach ($q in @(@{ LogName = 'Security'; Id = 1102 }, @{ LogName = 'System'; Id = 104 })) {
        try {
            foreach ($e in @(Get-WinEvent -FilterHashtable @{ LogName = $q.LogName; Id = $q.Id; StartTime = $since } -ErrorAction Stop)) {
                $user = ''
                try { $n = ([xml]$e.ToXml()).SelectSingleNode("//*[local-name()='SubjectUserName']"); If ($n) { $user = $n.InnerText } } catch { <# ignored: event XML without SubjectUserName #> }
                $inv.cleared += [pscustomobject][ordered]@{ Time = (Format-HADate $e.TimeCreated); LogName = $q.LogName; EventId = $q.Id; User = $user }
            }
        } catch { }   # "No events were found" is thrown as an error: nothing to record
    }

    # --- Event types per channel over the window (read-only, newest first, capped) ---
    If (-not $SkipEventSampling) {
        foreach ($row in @($inv.eventLogs)) {
            If (-not $row.Enabled -or -not $row.RecordCount) { continue }
            try {
                $r = Read-HAEventIds -LogName $row.LogName -Days $EventWindowDays -Max $EventSampleMax
                $inv.eventSampling += [pscustomobject][ordered]@{ LogName = $row.LogName; Scanned = $r.Scanned; Truncated = $r.Truncated; Error = '' }
                foreach ($id in @($r.Stats.Keys)) {
                    $st = $r.Stats[$id]
                    $inv.eventStats += [pscustomobject][ordered]@{ LogName = $row.LogName; EventId = [int]$id; Count = [int64]$st['Hits']; Newest = (Format-HADate $st['Newest']); Oldest = (Format-HADate $st['Oldest']) }
                }
            } catch {
                $inv.eventSampling += [pscustomobject][ordered]@{ LogName = $row.LogName; Scanned = 0; Truncated = $false; Error = $_.Exception.Message }
            }
        }
    }
    return $inv
}

# ============================================================================
#  System information, time synchronization, updates, firewall exposure
# ============================================================================

Function ConvertFrom-HAInstalledOn {
    # Win32_QuickFixEngineering.InstalledOn is a string: "M/d/yyyy" on most systems,
    # sometimes a hexadecimal FILETIME. Returns [datetime] or $null.
    Param ([string] $Text)
    If (-not $Text) { return $null }
    If ($Text -match '^[0-9A-Fa-f]{15,16}$') { try { return [DateTime]::FromFileTime([Convert]::ToInt64($Text, 16)) } catch { return $null } }
    $inv = [System.Globalization.CultureInfo]::InvariantCulture
    foreach ($f in @('M/d/yyyy', 'MM/dd/yyyy', 'M/d/yyyy h:mm:ss tt', 'yyyy-MM-dd', 'yyyyMMdd')) {
        $d = [datetime]::MinValue
        If ([datetime]::TryParseExact($Text, $f, $inv, [System.Globalization.DateTimeStyles]::None, [ref]$d)) { return $d }
    }
    $d = [datetime]::MinValue
    $cul = $Script:UserCulture; If (-not $cul) { $cul = [System.Globalization.CultureInfo]::CurrentCulture }   # last resort: the format of the user
    If ([datetime]::TryParse($Text, $cul, [System.Globalization.DateTimeStyles]::None, [ref]$d)) { return $d }
    return $null
}

Function ConvertFrom-HADate {
    # Parses the 'yyyy-MM-dd HH:mm' strings produced by Format-HADate.
    Param ([string] $Text)
    $d = [datetime]::MinValue
    If ($Text -and [datetime]::TryParseExact($Text, 'yyyy-MM-dd HH:mm', [System.Globalization.CultureInfo]::InvariantCulture, [System.Globalization.DateTimeStyles]::None, [ref]$d)) { return $d }
    return $null
}

Function Get-HARegistryValues {
    # All values of a registry key as rows (Key / Name / Value); nothing if the key is absent.
    Param ([string] $Path, [string] $Label)
    try {
        $p = Get-ItemProperty -Path $Path -ErrorAction Stop
        return @($p.PSObject.Properties | Where-Object { $_.Name -notlike 'PS*' } | ForEach-Object {
            $v = $_.Value
            If ($v -is [array]) { $v = ($v | ForEach-Object { "$_" }) -join '; ' }
            [pscustomobject][ordered]@{ Key = $Label; Name = [string]$_.Name; Value = [string]$v }
        })
    } catch { return @() }
}

Function Invoke-HAW32tm {
    Param ([string[]] $Arguments)
    $exe = Join-Path -Path $env:SystemRoot -ChildPath 'System32\w32tm.exe'
    return @(& $exe @Arguments 2>&1 | ForEach-Object { "$_" } | Where-Object { $_.Trim() })
}

Function Test-HASecureBoot {
    try { If (Confirm-SecureBootUEFI -ErrorAction Stop) { return 'Enabled' } Else { return 'Disabled' } }
    catch { return 'Not supported (legacy BIOS) or not readable' }
}

Function Get-HASystemInventory {
    $os = Get-CimInstance -ClassName Win32_OperatingSystem -ErrorAction Stop
    $cs = Get-CimInstance -ClassName Win32_ComputerSystem -ErrorAction Stop
    $bios = $null; try { $bios = @(Get-CimInstance -ClassName Win32_BIOS -ErrorAction Stop)[0] } catch { <# ignored: optional #> }
    $enc = $null; try { $enc = @(Get-CimInstance -ClassName Win32_SystemEnclosure -ErrorAction Stop)[0] } catch { <# ignored: optional #> }
    $cpu = @(); try { $cpu = @(Get-CimInstance -ClassName Win32_Processor -ErrorAction Stop) } catch { <# ignored: optional #> }
    $vid = @(); try { $vid = @(Get-CimInstance -ClassName Win32_VideoController -ErrorAction Stop) } catch { <# ignored: optional #> }
    $disks = @(); try { $disks = @(Get-CimInstance -ClassName Win32_LogicalDisk -ErrorAction Stop | Where-Object { $_.DriveType -eq 3 }) } catch { <# ignored: optional #> }
    $cv = $null; try { $cv = Get-ItemProperty -Path 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion' -ErrorAction Stop } catch { <# ignored: optional #> }
    $site = ''
    try {
        $np = Get-ItemProperty -Path 'HKLM:\SYSTEM\CurrentControlSet\Services\Netlogon\Parameters' -ErrorAction Stop
        $site = [string](Get-HAProp $np 'SiteName'); If (-not $site) { $site = [string](Get-HAProp $np 'DynamicSiteName') }
    } catch { <# ignored: workgroup host #> }
    $dx = ''; try { $dx = [string](Get-HAProp (Get-ItemProperty -Path 'HKLM:\SOFTWARE\Microsoft\DirectX' -ErrorAction Stop) 'Version') } catch { <# ignored #> }

    $productType = [int](Get-HAProp $os 'ProductType')
    $roleText = @{ 1 = 'Workstation'; 2 = 'Server, Domain Controller'; 3 = 'Server, Non-Domain Controller Server' }[$productType]
    $lastBoot = Get-HAProp $os 'LastBootUpTime'
    $uptime = ''
    If ($lastBoot) { $span = (Get-Date) - [datetime]$lastBoot; $uptime = '{0} Days {1} Hours {2} Minutes' -f $span.Days, $span.Hours, $span.Minutes }
    $disp = @($vid | Where-Object { Get-HAProp $_ 'CurrentHorizontalResolution' } | ForEach-Object {
        $bpp = [int](Get-HAProp $_ 'CurrentBitsPerPixel')
        '{0} x {1} pixels, {2}' -f (Get-HAProp $_ 'CurrentHorizontalResolution'), (Get-HAProp $_ 'CurrentVerticalResolution'), $(If ($bpp -ge 24) { 'true colour' } Else { "$bpp bits" })
    }) -join '; '
    $diskTotal = 0; $diskTxt = @()
    foreach ($d in $disks) {
        $size = [double](Get-HAProp $d 'Size'); $free = [double](Get-HAProp $d 'FreeSpace'); $diskTotal += $size
        $diskTxt += '{0} {1:N1} GB ({2:N1} GB free)' -f (Get-HAProp $d 'DeviceID'), ($size / 1GB), ($free / 1GB)
    }
    $build = [string](Get-HAProp $os 'BuildNumber'); If ($cv -and (Get-HAProp $cv 'CurrentBuildNumber')) { $build = [string](Get-HAProp $cv 'CurrentBuildNumber') }
    $ubr = ''; If ($cv) { $ubr = [string](Get-HAProp $cv 'UBR') }
    $ver = [string](Get-HAProp $os 'Version'); $parts = $ver.Split('.')
    $langName = ''
    try { $langName = [System.Globalization.CultureInfo]::GetCultureInfo([int](Get-HAProp $os 'OSLanguage')).Name } catch { <# ignored #> }
    $locName = ''
    try { $locName = [System.Globalization.CultureInfo]::GetCultureInfo([Convert]::ToInt32([string](Get-HAProp $os 'Locale'), 16)).Name } catch { <# ignored #> }
    Function Item($k, $v) { return [pscustomobject][ordered]@{ Item = $k; Value = $(If ($null -eq $v) { '' } Else { [string]$v }) } }

    $overview = @(
        (Item 'Computer Name' (Get-HAProp $cs 'Name'))
        (Item 'Domain Name' (Get-HAProp $cs 'Domain'))
        (Item 'Site Name' $site)
        (Item 'Roles' $roleText)
        (Item 'Domain role' $Script:Context.domainRole)
        (Item 'Description' (Get-HAProp $os 'Description'))
        (Item 'Operating System' ("{0} {1}" -f (Get-HAProp $os 'Caption'), (Get-HAProp $os 'OSArchitecture')))
        (Item 'Manufacturer' (Get-HAProp $cs 'Manufacturer'))
        (Item 'Model' (Get-HAProp $cs 'Model'))
        (Item 'Serial Number' (Get-HAProp $bios 'SerialNumber'))
        (Item 'Asset Tag' (Get-HAProp $enc 'SMBIOSAssetTag'))
        (Item 'Number of Processors' ("{0} (logical: {1})" -f (Get-HAProp $cs 'NumberOfProcessors'), (Get-HAProp $cs 'NumberOfLogicalProcessors')))
        (Item 'Processor Description' (($cpu | ForEach-Object { ([string](Get-HAProp $_ 'Name')).Trim() } | Select-Object -Unique) -join '; '))
        (Item 'Total Memory' ('{0} MB' -f [math]::Round([double](Get-HAProp $cs 'TotalPhysicalMemory') / 1MB)))
        (Item 'Total Hard Drive' $(If ($disks.Count) { '{0:N1} GB - {1}' -f ($diskTotal / 1GB), ($diskTxt -join '; ') } Else { '' }))
        (Item 'Display' $disp)
        (Item 'BIOS Version' ("{0} - {1} ({2})" -f (Get-HAProp $bios 'Manufacturer'), (Get-HAProp $bios 'SMBIOSBIOSVersion'), (Format-HADate (Get-HAProp $bios 'ReleaseDate'))))
        (Item 'Secure Boot' (Test-HASecureBoot))
        (Item 'User Account (running the audit)' ("{0}\{1}" -f $env:USERDOMAIN, $env:USERNAME))
        (Item 'Logged-on user (console)' (Get-HAProp $cs 'UserName'))
        (Item 'Last boot' (Format-HADate $lastBoot))
        (Item 'System Uptime' $uptime)
        (Item 'Local Time' ("{0} ({1})" -f (Get-HAStamp 'yyyy-MM-dd HH:mm:ss'), [System.TimeZoneInfo]::Local.DisplayName))
    )
    $osItems = @(
        (Item 'Edition' $(If ($cv) { Get-HAProp $cv 'EditionID' } Else { Get-HAProp $os 'Caption' }))
        (Item 'Version (feature update)' $(If ($cv) { $dv = Get-HAProp $cv 'DisplayVersion'; If (-not $dv) { $dv = Get-HAProp $cv 'ReleaseId' }; $dv } Else { '' }))
        (Item 'Install Date' (Format-HADate (Get-HAProp $os 'InstallDate')))
        (Item 'Registered Owner' (Get-HAProp $os 'RegisteredUser'))
        (Item 'Registered Organization' (Get-HAProp $os 'Organization'))
        (Item 'Product ID' (Get-HAProp $os 'SerialNumber'))
        (Item 'Major Version Number' $parts[0])
        (Item 'Minor Version Number' $(If ($parts.Count -gt 1) { $parts[1] } Else { '' }))
        (Item 'Build Number' $build)
        (Item 'Update Build Revision (patch level)' $(If ($ubr) { "$build.$ubr" } Else { '' }))
        (Item 'Service Pack' ("{0}.{1}" -f (Get-HAProp $os 'ServicePackMajorVersion'), (Get-HAProp $os 'ServicePackMinorVersion')))
        (Item 'DirectX Version (registry)' $dx)
        (Item 'Windows Directory' (Get-HAProp $os 'WindowsDirectory'))
        (Item 'System Directory' (Get-HAProp $os 'SystemDirectory'))
        (Item 'Temporary Directory' $env:TEMP)
        (Item 'Operating System Language' $langName)
        (Item 'System Locale' $locName)
        (Item 'Number of Bits' (Get-HAProp $os 'OSArchitecture'))
    )
    return [ordered]@{
        overview = $overview; os = $osItems
        productType = $productType; build = $build; ubr = $ubr; caption = [string](Get-HAProp $os 'Caption')
        editionId = $(If ($cv) { [string](Get-HAProp $cv 'EditionID') } Else { '' })
        displayVersion = $(If ($cv) { [string](Get-HAProp $cv 'DisplayVersion') } Else { '' })
        registeredOwner = [string](Get-HAProp $os 'RegisteredUser')
    }
}

Function Get-HATimeInventory {
    $base = 'HKLM:\SYSTEM\CurrentControlSet\Services\W32Time'
    $rows = @()
    $rows += Get-HARegistryValues -Path "$base\Parameters" -Label 'Parameters'
    $rows += Get-HARegistryValues -Path "$base\Config" -Label 'Config'
    $rows += Get-HARegistryValues -Path "$base\TimeProviders\NtpClient" -Label 'TimeProviders\NtpClient'
    $rows += Get-HARegistryValues -Path "$base\TimeProviders\NtpServer" -Label 'TimeProviders\NtpServer'
    $rows += Get-HARegistryValues -Path "$base\TimeProviders\VMICTimeProvider" -Label 'TimeProviders\VMICTimeProvider'
    $rows += Get-HARegistryValues -Path 'HKLM:\SOFTWARE\Policies\Microsoft\W32Time\Parameters' -Label 'Policy (GPO)\Parameters'
    $rows += Get-HARegistryValues -Path 'HKLM:\SOFTWARE\Policies\Microsoft\W32Time\TimeProviders\NtpClient' -Label 'Policy (GPO)\NtpClient'
    $svc = $null
    try { $s = Get-Service -Name W32Time -ErrorAction Stop; $svc = [ordered]@{ Status = [string]$s.Status; StartType = [string](Get-HAProp $s 'StartType') } } catch { <# ignored: service absent #> }
    $source = ''; $status = @()
    try { $source = (@(Invoke-HAW32tm -Arguments @('/query', '/source')) | Select-Object -First 1); $source = ([string]$source).Trim() } catch { <# ignored #> }
    try { $status = @(Invoke-HAW32tm -Arguments @('/query', '/status')) } catch { <# ignored #> }
    return [ordered]@{ settings = $rows; service = $svc; source = $source; status = $status }
}

Function Get-HAUpdateKind {
    # Kind of an entry of the Windows Update history, from its title (English and French).
    # The order matters: Store apps, drivers and applications reuse words of the OS updates.
    Param ([string] $Title)
    If ($Title -match '^9[A-Z0-9]{11}-') { return 'Store app' }                # 9WZDNCRFJ3TJ-4DF9E0F8.Netflix
    If ($Title -match '\bdriver update\b|Mise . jour d[ue]s? pilotes?\b') { return 'Driver' }
    If ($Title -match 'Security Intelligence|Definition Update|veille de s.curit.|\bd[^e\s]finitions?\b|KB2267602|KB2461484|Antimalware|anti-programme|Windows Security platform|KB5007651') { return 'Defender definitions / platform' }
    If ($Title -match 'Malicious Software Removal|suppression de logiciels malveillants|KB890830') { return 'MSRT' }
    If ($Title -match '^[^-]+ - [^-]+ - ') { return 'Driver' }                 # Intel - net - 12.19.1.37
    If ($Title -match 'Servicing Stack|pile de maintenance') { return 'Servicing stack' }
    If ($Title -match 'Microsoft Edge|\bOffice\b|Microsoft 365|Visual Studio|Visual C\+\+|SQL Server|Exchange Server|SharePoint') { return 'Application' }
    If ($Title -match '\.NET\b') { return '.NET' }
    If ($Title -match 'Cumulative Update|Mise . jour cumulative|Preview Update|Mise . jour de pr.version') { return 'Cumulative update' }
    If ($Title -match 'Security Update|Mise . jour de s.curit.|Monthly Quality Rollup|Security Only|Correctif cumulatif') { return 'Security update' }
    If ($Title -match 'Feature update|Mise . jour de fonctionnalit') { return 'Feature update' }
    return 'Other'
}

Function Get-HAUpdateHistory {
    # Windows Update history through the Windows Update Agent API (read-only COM object).
    Param ([int] $Max = 300)
    $session = New-Object -ComObject Microsoft.Update.Session
    $searcher = $session.CreateUpdateSearcher()
    $count = $searcher.GetTotalHistoryCount()
    If ($count -le 0) { return @() }
    $ops = @{ 1 = 'Installation'; 2 = 'Uninstallation'; 3 = 'Other' }
    $res = @{ 0 = 'Not started'; 1 = 'In progress'; 2 = 'Succeeded'; 3 = 'Succeeded with errors'; 4 = 'Failed'; 5 = 'Aborted' }
    $out = @()
    foreach ($i in $searcher.QueryHistory(0, [Math]::Min($count, $Max))) {
        $title = [string]$i.Title
        If (-not $title) { continue }
        $kb = ''; If ($title -match '(KB\d{6,7})') { $kb = $Matches[1] }
        $out += [pscustomobject][ordered]@{
            Date = (Format-HADate ([datetime]$i.Date).ToLocalTime()); Title = $title; KB = $kb; Kind = (Get-HAUpdateKind $title)
            Operation = $ops[[int]$i.Operation]; Result = $res[[int]$i.ResultCode]; HResult = ('0x{0:X8}' -f [int]$i.HResult)
        }
    }
    return $out
}

Function Get-HAUpdateInventory {
    $inv = [ordered]@{ hotfixes = @(); hotfixesCollected = $false; history = @(); historyAvailable = $false; rebootPending = @(); policy = @(); wuauserv = $null }
    try {
        $inv.hotfixes = @(Get-CimInstance -ClassName Win32_QuickFixEngineering -ErrorAction Stop | ForEach-Object {
            [pscustomobject][ordered]@{ HotFixID = [string]$_.HotFixID; Description = [string]$_.Description
                InstalledOn = (Format-HADate (ConvertFrom-HAInstalledOn ([string]$_.InstalledOn))); InstalledBy = [string]$_.InstalledBy }
        } | Sort-Object -Property InstalledOn -Descending)
        $inv.hotfixesCollected = $true
    } catch { Add-HAError -Collector 'Updates' -Message "Win32_QuickFixEngineering: $($_.Exception.Message)" }
    try { $inv.history = @(Get-HAUpdateHistory -Max 300); $inv.historyAvailable = $true } catch { Add-HAError -Collector 'Updates' -Message "Windows Update history: $($_.Exception.Message)" }
    $pending = [ordered]@{
        'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\WindowsUpdate\Auto Update\RebootRequired' = 'Windows Update'
        'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Component Based Servicing\RebootPending' = 'Component Based Servicing'
    }
    foreach ($k in $pending.Keys) { If (Test-Path -LiteralPath $k) { $inv.rebootPending += $pending[$k] } }
    $inv.policy = @(Get-HARegistryValues -Path 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\WindowsUpdate' -Label 'WindowsUpdate') +
                  @(Get-HARegistryValues -Path 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\WindowsUpdate\AU' -Label 'WindowsUpdate\AU')
    try { $s = Get-Service -Name wuauserv -ErrorAction Stop; $inv.wuauserv = [ordered]@{ Status = [string]$s.Status; StartType = [string](Get-HAProp $s 'StartType') } } catch { <# ignored #> }
    return $inv
}

Function Get-HAFirewallInventory {
    $inv = [ordered]@{ profiles = @(); activeProfiles = @(); rules = @(); collected = $false }
    $inv.profiles = @(Get-NetFirewallProfile -PolicyStore ActiveStore -ErrorAction Stop | ForEach-Object {
        [pscustomobject][ordered]@{ Name = [string]$_.Name; Enabled = [string]$_.Enabled; DefaultInboundAction = [string]$_.DefaultInboundAction
            DefaultOutboundAction = [string]$_.DefaultOutboundAction; LogAllowed = [string]$_.LogAllowed; LogBlocked = [string]$_.LogBlocked
            NotifyOnListen = [string](Get-HAProp $_ 'NotifyOnListen'); AllowLocalFirewallRules = [string](Get-HAProp $_ 'AllowLocalFirewallRules')
            AllowLocalIPsecRules = [string](Get-HAProp $_ 'AllowLocalIPsecRules'); LogFileName = [string](Get-HAProp $_ 'LogFileName')
            LogMaxSizeKilobytes = [string](Get-HAProp $_ 'LogMaxSizeKilobytes') }
    })
    try {
        $map = @{ DomainAuthenticated = 'Domain'; Private = 'Private'; Public = 'Public' }
        $inv.activeProfiles = @(Get-NetConnectionProfile -ErrorAction Stop | ForEach-Object { $map[[string]$_.NetworkCategory] } | Where-Object { $_ } | Select-Object -Unique)
    } catch { <# ignored: no connected network #> }
    If ($inv.activeProfiles.Count -eq 0) { $inv.activeProfiles = @('Domain', 'Private', 'Public') }
    # Filters are read in bulk and joined on InstanceID (much faster than per-rule queries).
    $pf = @{}; foreach ($f in @(Get-NetFirewallPortFilter -PolicyStore ActiveStore -All -ErrorAction Stop)) { $pf[[string]$f.InstanceID] = $f }
    $af = @{}; foreach ($f in @(Get-NetFirewallApplicationFilter -PolicyStore ActiveStore -All -ErrorAction Stop)) { $af[[string]$f.InstanceID] = $f }
    $sf = @{}; foreach ($f in @(Get-NetFirewallServiceFilter -PolicyStore ActiveStore -All -ErrorAction Stop)) { $sf[[string]$f.InstanceID] = $f }
    $ad = @{}; foreach ($f in @(Get-NetFirewallAddressFilter -PolicyStore ActiveStore -All -ErrorAction Stop)) { $ad[[string]$f.InstanceID] = $f }
    $inv.rules = @(Get-NetFirewallRule -PolicyStore ActiveStore -Direction Inbound -Enabled True -ErrorAction Stop | ForEach-Object {
        $id = [string](Get-HAProp $_ 'InstanceID'); If (-not $id) { $id = [string]$_.Name }
        $p = $pf[$id]; $a = $af[$id]; $s = $sf[$id]; $r = $ad[$id]
        [pscustomobject][ordered]@{
            Name = [string]$_.DisplayName; Action = [string]$_.Action; Profile = [string]$_.Profile; Group = [string](Get-HAProp $_ 'DisplayGroup')
            Protocol = $(If ($p) { [string]$p.Protocol } Else { 'Any' }); LocalPort = $(If ($p) { (@($p.LocalPort) | ForEach-Object { "$_" }) -join ',' } Else { 'Any' })
            Program = $(If ($a) { [string]$a.Program } Else { 'Any' }); Service = $(If ($s) { [string]$s.Service } Else { 'Any' })
            Package = $(If ($a) { [string](Get-HAProp $a 'Package') } Else { '' }); Owner = [string](Get-HAProp $_ 'Owner')
            RemoteAddress = $(If ($r) { (@($r.RemoteAddress) | ForEach-Object { "$_" }) -join ',' } Else { 'Any' })
            Source = [string](Get-HAProp $_ 'PolicyStoreSourceType')
        }
    })
    $inv.collected = $true
    return $inv
}

Function ConvertFrom-HANmapXml {
    # nmap -oX output. SECURITY: DTD ignored (nmap declares one), no resolver, no entity expansion.
    Param ([string] $XmlText)
    $settings = New-Object System.Xml.XmlReaderSettings
    $settings.DtdProcessing = [System.Xml.DtdProcessing]::Ignore
    $settings.XmlResolver = $null
    $reader = [System.Xml.XmlReader]::Create((New-Object System.IO.StringReader($XmlText)), $settings)
    $xml = New-Object System.Xml.XmlDocument; $xml.XmlResolver = $null; $xml.Load($reader); $reader.Close()
    $rows = @()
    foreach ($h in @($xml.SelectNodes('//host'))) {
        $addr = @($h.SelectNodes("address[@addrtype='ipv4' or @addrtype='ipv6']") | ForEach-Object { $_.GetAttribute('addr') }) -join ', '
        foreach ($p in @($h.SelectNodes('ports/port'))) {
            $st = $p.SelectSingleNode('state'); $sv = $p.SelectSingleNode('service')
            $rows += [pscustomobject][ordered]@{
                Address = $addr; Protocol = $p.GetAttribute('protocol').ToUpper(); Port = [int]$p.GetAttribute('portid')
                State = $(If ($st) { $st.GetAttribute('state') } Else { '' }); Service = $(If ($sv) { $sv.GetAttribute('name') } Else { '' })
                Product = $(If ($sv) { ($sv.GetAttribute('product') + ' ' + $sv.GetAttribute('version')).Trim() } Else { '' })
            }
        }
    }
    $args0 = ''; If ($xml.DocumentElement) { $args0 = $xml.DocumentElement.GetAttribute('args') }
    return [ordered]@{ scanArgs = $args0; ports = $rows }
}

# ============================================================================
#  Domain-related information stored on THIS host (domain-joined machines only).
#  Nothing is queried from Active Directory: profiles, Security log, registry only.
# ============================================================================

$Script:LogonTypeNames = @{ 2 = 'Interactive'; 3 = 'Network'; 4 = 'Batch'; 5 = 'Service'; 7 = 'Unlock'; 8 = 'NetworkCleartext'
                            9 = 'NewCredentials (RunAs /netonly)'; 10 = 'RemoteInteractive (RDP)'; 11 = 'CachedInteractive' }

Function Read-HALogonEvents {
    <#
    .SYNOPSIS
        Reads logon successes (4624) and failures (4625) from this host's Security log over the
        last $Days days (newest first, capped). Property indexes follow the event schema.
    #>
    Param ([int] $Days, [int] $Max)
    $ms = [int64]$Days * 86400000
    $xpath = "*[System[(EventID=4624 or EventID=4625) and TimeCreated[timediff(@SystemTime) <= $ms]]]"
    $query = New-Object System.Diagnostics.Eventing.Reader.EventLogQuery('Security', [System.Diagnostics.Eventing.Reader.PathType]::LogName, $xpath)
    $query.ReverseDirection = $true
    $reader = New-Object System.Diagnostics.Eventing.Reader.EventLogReader($query)
    $out = New-Object System.Collections.Generic.List[object]
    try {
        while ($out.Count -lt $Max) {
            $e = $reader.ReadEvent()
            If ($null -eq $e) { break }
            try {
                $p = $e.Properties
                If ($e.Id -eq 4624) { $i = @{ Sid = 4; User = 5; Dom = 6; Type = 8; Ws = 11; Ip = 18; Status = -1 } }
                Else { $i = @{ Sid = 4; User = 5; Dom = 6; Type = 10; Ws = 13; Ip = 19; Status = 9 } }
                $val = { Param ($n) If ($n -ge 0 -and $n -lt $p.Count) { return [string]$p[$n].Value } Else { return '' } }
                $out.Add([pscustomobject]@{
                    Id = [int]$e.Id; Time = $e.TimeCreated; UserSid = (& $val $i.Sid); User = (& $val $i.User); Domain = (& $val $i.Dom)
                    LogonType = [int](& $val $i.Type); Workstation = (& $val $i.Ws); Ip = (& $val $i.Ip); SubStatus = (& $val $i.Status)
                })
            } finally { $e.Dispose() }
        }
    } finally { $reader.Dispose() }
    return $out.ToArray()
}

Function ConvertTo-HALogonSummary {
    # Groups raw logon events per account, logon type and result. Machine and built-in service
    # accounts are excluded: only people and service accounts that matter for the audit remain.
    Param ($Events, [string] $HostName)
    $groups = @{}
    foreach ($e in @($Events)) {
        $sid = [string]$e.UserSid
        If ($sid -in @('S-1-5-18', 'S-1-5-19', 'S-1-5-20') -or $sid -like 'S-1-5-90-*' -or $sid -like 'S-1-5-96-*') { continue }
        If (-not $e.User -or $e.User -eq '-' -or $e.User -like '*$' -or $e.User -eq 'ANONYMOUS LOGON') { continue }
        $scope = 'Other'
        If ($e.Domain -and $HostName -and $e.Domain -ieq $HostName) { $scope = 'Local account' }
        ElseIf ($sid -like 'S-1-12-1-*' -or $e.Domain -eq 'AzureAD') { $scope = 'Entra ID' }
        ElseIf ($sid -like 'S-1-5-21-*' -or ($e.Id -eq 4625 -and $e.Domain)) { $scope = 'Domain account' }
        $result = $(If ($e.Id -eq 4624) { 'Success' } Else { 'Failure' })
        $type = $Script:LogonTypeNames[[int]$e.LogonType]; If (-not $type) { $type = "Type $($e.LogonType)" }
        $acct = $(If ($e.Domain) { "$($e.Domain)\$($e.User)" } Else { $e.User })
        $k = "$acct|$type|$result"
        If (-not $groups.ContainsKey($k)) {
            $groups[$k] = [ordered]@{ Account = $acct; Scope = $scope; LogonType = $type; LogonTypeId = [int]$e.LogonType; Result = $result; Count = 0; First = $e.Time; Last = $e.Time; Sources = @{} }
        }
        $g = $groups[$k]; $g['Count'] += 1
        If ($e.Time -lt $g.First) { $g.First = $e.Time }
        If ($e.Time -gt $g.Last) { $g.Last = $e.Time }
        $src = @($e.Ip, $e.Workstation | Where-Object { $_ -and $_ -notin @('-', '::1', '127.0.0.1') }) -join ' / '
        If ($src) { $g.Sources[$src] = $true }
    }
    return @($groups.Values | ForEach-Object {
        [pscustomobject][ordered]@{
            Account = $_['Account']; Scope = $_['Scope']; LogonType = $_['LogonType']; LogonTypeId = $_['LogonTypeId']; Result = $_['Result']; Count = $_['Count']
            First = (Format-HADate $_['First']); Last = (Format-HADate $_['Last']); Sources = (Join-HAList @($_['Sources'].Keys | Sort-Object) 5)
        }
    } | Sort-Object -Property @{ Expression = 'Count'; Descending = $true })
}

Function Get-HADomainHostInventory {
    $inv = [ordered]@{ profiles = @(); profilesCollected = $false; logons = @(); logonsCollected = $false; logonEventsRead = 0
                       cachedLogons = $null; machinePassword = [ordered]@{ DisablePasswordChange = $null; MaximumPasswordAge = $null } }
    # --- User profiles stored on this host ---
    try {
        $inv.profiles = @(Get-CimInstance -ClassName Win32_UserProfile -ErrorAction Stop | Where-Object { -not (Get-HAProp $_ 'Special') } | ForEach-Object {
            $sid = [string]$_.SID
            $name = Resolve-HASid $sid
            $scope = 'Other'
            If ($sid -like 'S-1-12-1-*') { $scope = 'Entra ID' }
            ElseIf ($name -match '^([^\\]+)\\' -and $Matches[1] -ieq $env:COMPUTERNAME) { $scope = 'Local account' }
            ElseIf ($sid -like 'S-1-5-21-*') { $scope = 'Domain account' }
            $last = Get-HAProp $_ 'LastUseTime'
            [pscustomobject][ordered]@{
                Account = $name; Scope = $scope; ProfilePath = [string]$_.LocalPath; LastUse = (Format-HADate $last)
                DaysSinceUse = $(If ($last) { [int]((Get-Date) - [datetime]$last).TotalDays } Else { $null }); Loaded = [bool](Get-HAProp $_ 'Loaded'); SID = $sid
            }
        } | Sort-Object -Property LastUse -Descending)
        $inv.profilesCollected = $true
    } catch { Add-HAError -Collector 'Accounts' -Message "Win32_UserProfile: $($_.Exception.Message)" }
    # --- Logons recorded in this host's Security log ---
    try {
        $events = @(Read-HALogonEvents -Days $EventWindowDays -Max 50000)
        $inv.logonEventsRead = $events.Count
        $inv.logons = @(ConvertTo-HALogonSummary -Events $events -HostName $env:COMPUTERNAME)
        $inv.logonsCollected = $true
    } catch { Add-HAError -Collector 'Accounts' -Message "Security log (logon events): $($_.Exception.Message)" }
    # --- Cached domain logons and machine account password (registry) ---
    try { $inv.cachedLogons = [string](Get-HAProp (Get-ItemProperty -Path 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon' -ErrorAction Stop) 'CachedLogonsCount') } catch { <# ignored #> }
    try {
        $np = Get-ItemProperty -Path 'HKLM:\SYSTEM\CurrentControlSet\Services\Netlogon\Parameters' -ErrorAction Stop
        $inv.machinePassword = [ordered]@{ DisablePasswordChange = (Get-HAProp $np 'DisablePasswordChange'); MaximumPasswordAge = (Get-HAProp $np 'MaximumPasswordAge') }
    } catch { <# ignored #> }
    return $inv
}

Function Test-HADomainHost {
    Param ($Inv)
    $cat = 'Accounts'
    $ref = 'ISO 27002:2022 5.16, 5.18, 8.5, 8.15; CIS Controls v8 5.1, 5.3, 6.1'
    If ($null -eq $Inv) { return }

    # HA-1009 Cached domain logons
    $c = $Inv.cachedLogons; $n = $null; If ("$c" -match '^\d+$') { $n = [int]$c }
    $sev = 'Passed'; $res = "CachedLogonsCount = $c"
    If ($null -eq $n) { $sev = 'Info'; $res = 'Value not set (Windows default: 10)'; $n = 10 }
    If ($n -gt 4) { $sev = 'Low'; $res = "CachedLogonsCount = $n" + $(If ("$c" -notmatch '^\d+$') { ' (default)' } Else { '' }) }
    Add-HAFinding -ID 'HA-1009' -Category $cat -Name 'Number of cached domain logons' -Severity $sev -Result $res -Recommended '4 or fewer (0-1 on servers that always reach a DC)' `
        -Risk 'Each cached logon stores a password verifier (DCC2) of a domain account on the disk; an attacker with administrator rights can extract and crack them offline, including privileged accounts that once logged on.' `
        -Recommendation 'Interactive logon: Number of previous logons to cache = 4 or fewer by GPO (CIS Benchmarks, Security Options).' `
        -Reference $ref -Evidence 'Registry Winlogon\CachedLogonsCount; GPO report.'

    # HA-1010 Machine account password
    $mp = $Inv.machinePassword
    $sev = 'Passed'; $res = 'Automatic change enabled'
    If ("$($mp.DisablePasswordChange)" -eq '1') { $sev = 'Medium'; $res = 'DisablePasswordChange = 1 (machine account password never changes)' }
    ElseIf ($null -ne $mp.MaximumPasswordAge -and ([int]$mp.MaximumPasswordAge -eq 0 -or [int]$mp.MaximumPasswordAge -gt 30)) { $sev = 'Low'; $res = "MaximumPasswordAge = $($mp.MaximumPasswordAge) days" }
    ElseIf ($null -ne $mp.MaximumPasswordAge) { $res = "Automatic change every $($mp.MaximumPasswordAge) days" }
    Add-HAFinding -ID 'HA-1010' -Category $cat -Name 'Machine account password changed automatically' -Severity $sev -Result $res -Recommended 'Change enabled, maximum age 30 days or less' `
        -Risk 'A machine account password that never changes can be reused indefinitely once stolen (silver tickets, access to the domain as this computer).' `
        -Recommendation 'Domain member: Disable machine account password changes = Disabled; Maximum machine account password age = 30 (CIS Benchmarks, section 2.3.6).' `
        -Reference $ref -Evidence 'Registry Netlogon\Parameters; GPO report.'

    # HA-1011 Domain user profiles stored on this host
    $dp = @($Inv.profiles | Where-Object { $_.Scope -in @('Domain account', 'Entra ID') })
    $res = $(If (-not $Inv.profilesCollected) { 'Not collected' } ElseIf ($dp.Count) { "$($dp.Count) profile(s): " + (Join-HAList ($dp | ForEach-Object { "$($_.Account) (last use $($_.LastUse))" }) 12) } Else { 'None' })
    Add-HAFinding -ID 'HA-1011' -Category $cat -Name 'Domain user profiles stored on this host (to review)' -Severity Info -Result $res `
        -Recommendation 'Check that every account with a profile still needs access to this host; remove the profiles of people who left or changed role.' `
        -Reference $ref -Evidence 'Profile list reviewed by the host owner.'

    $logons = @($Inv.logons)
    If (-not $Inv.logonsCollected) {
        Add-HAFinding -ID 'HA-1013' -Category $cat -Name 'Logons recorded on this host' -Severity Info -Result 'Security log not readable (run as administrator)' -Reference $ref
        return
    }
    $ok = @($logons | Where-Object { $_.Result -eq 'Success' })
    # HA-1012 Cleartext network logons
    $clear = @($ok | Where-Object { $_.LogonTypeId -eq 8 })
    $sev = 'Passed'; $res = 'None'
    If ($clear.Count) { $sev = 'Medium'; $res = Join-HAList ($clear | ForEach-Object { "$($_.Account) x$($_.Count) from $($_.Sources)" }) }
    Add-HAFinding -ID 'HA-1012' -Category $cat -Name 'Network logons with cleartext credentials (logon type 8)' -Severity $sev -Result $res -Recommended 'None' `
        -Risk 'The password was sent to this host in clear text (typically HTTP Basic authentication or a script): it can be captured on the network or on the host.' `
        -Recommendation 'Identify the application (process in event 4624) and move it to Kerberos/NTLM or TLS-protected authentication.' -Reference $ref -Evidence 'No event 4624 with logon type 8 after remediation.'
    # HA-1013 Who logs on interactively / by RDP
    $inter = @($ok | Where-Object { $_.LogonTypeId -in @(2, 10, 11) })
    $res = $(If ($inter.Count) { Join-HAList ($inter | ForEach-Object { "$($_.Account) [$($_.LogonType) x$($_.Count), last $($_.Last)]" }) 15 } Else { 'No interactive or RDP logon in the window' })
    Add-HAFinding -ID 'HA-1013' -Category $cat -Name 'Accounts that logged on interactively or by RDP (to review)' -Severity Info -Result $res `
        -Recommendation 'Privileged domain accounts (Domain Admins, Tier 0) must not log on to workstations or member servers; compare this list with the administration model.' `
        -Reference $ref -Evidence 'Logon summary reviewed by the host owner.'
    # HA-1014 Failed logons
    $fail = @($logons | Where-Object { $_.Result -eq 'Failure' })
    $top = @($fail | Sort-Object -Property Count -Descending | Select-Object -First 8)
    $sev = 'Info'; $res = 'No failed logon in the window'
    If ($fail.Count) {
        $total = 0; foreach ($f in $fail) { $total += $f.Count }
        $res = "$total failed logon(s): " + (Join-HAList ($top | ForEach-Object { "$($_.Account) x$($_.Count) ($($_.LogonType), from $($_.Sources))" }) 8)
        If (@($fail | Where-Object { $_.Count -ge 20 }).Count) { $sev = 'Low' }
    }
    Add-HAFinding -ID 'HA-1014' -Category $cat -Name 'Failed logons on this host' -Severity $sev -Result $res `
        -Recommended 'Occasional failures only' -Risk 'Many failures for one account or from one source indicate password guessing or a service with an outdated password.' `
        -Recommendation 'Investigate accounts with 20 or more failures (source IP, sub-status in event 4625) and confirm the SIEM alerts on them.' -Reference $ref -Evidence 'Investigation notes.'
    # HA-1015 Local accounts used remotely
    $remoteLocal = @($ok | Where-Object { $_.Scope -eq 'Local account' -and $_.LogonTypeId -in @(3, 10) })
    $sev = 'Passed'; $res = 'None'
    If ($remoteLocal.Count) { $sev = 'Low'; $res = Join-HAList ($remoteLocal | ForEach-Object { "$($_.Account) [$($_.LogonType) x$($_.Count) from $($_.Sources)]" }) }
    Add-HAFinding -ID 'HA-1015' -Category $cat -Name 'Local accounts used for network or RDP logons' -Severity $sev -Result $res -Recommended 'Remote administration with domain accounts only' `
        -Risk 'Local accounts used remotely are the classic path for lateral movement (pass-the-hash), especially when the same password exists on several hosts.' `
        -Recommendation 'Use named domain admin accounts; rotate local passwords with Windows LAPS; deny network and RDP logon to local accounts (Local account SID S-1-5-113) by GPO.' `
        -Reference $ref -Evidence 'No local account network/RDP logon after remediation; LAPS policy.'
}

# ============================================================================
#  CIS Benchmark view: HardeningKitty results per CIS section + exhaustive detected data
# ============================================================================

$Script:CisSections = [ordered]@{
    '1'     = 'Account Policies'
    '2.2'   = 'Local Policies: User Rights Assignment'
    '2.3'   = 'Local Policies: Security Options'
    '5'     = 'System Services'
    '9'     = 'Windows Defender Firewall with Advanced Security'
    '17'    = 'Advanced Audit Policy Configuration'
    '18'    = 'Administrative Templates (Computer)'
    '19'    = 'Administrative Templates (User)'
    'other' = 'Other HardeningKitty checks (outside the CIS numbering)'
}

$Script:UserRightNames = [ordered]@{
    SeTrustedCredManAccessPrivilege = 'Access Credential Manager as a trusted caller'; SeNetworkLogonRight = 'Access this computer from the network'
    SeTcbPrivilege = 'Act as part of the operating system'; SeMachineAccountPrivilege = 'Add workstations to domain'
    SeIncreaseQuotaPrivilege = 'Adjust memory quotas for a process'; SeInteractiveLogonRight = 'Allow log on locally'
    SeRemoteInteractiveLogonRight = 'Allow log on through Remote Desktop Services'; SeBackupPrivilege = 'Back up files and directories'
    SeChangeNotifyPrivilege = 'Bypass traverse checking'; SeSystemtimePrivilege = 'Change the system time'; SeTimeZonePrivilege = 'Change the time zone'
    SeCreatePagefilePrivilege = 'Create a pagefile'; SeCreateTokenPrivilege = 'Create a token object'; SeCreateGlobalPrivilege = 'Create global objects'
    SeCreatePermanentPrivilege = 'Create permanent shared objects'; SeCreateSymbolicLinkPrivilege = 'Create symbolic links'; SeDebugPrivilege = 'Debug programs'
    SeDenyNetworkLogonRight = 'Deny access to this computer from the network'; SeDenyBatchLogonRight = 'Deny log on as a batch job'
    SeDenyServiceLogonRight = 'Deny log on as a service'; SeDenyInteractiveLogonRight = 'Deny log on locally'
    SeDenyRemoteInteractiveLogonRight = 'Deny log on through Remote Desktop Services'; SeEnableDelegationPrivilege = 'Enable computer and user accounts to be trusted for delegation'
    SeRemoteShutdownPrivilege = 'Force shutdown from a remote system'; SeAuditPrivilege = 'Generate security audits'
    SeImpersonatePrivilege = 'Impersonate a client after authentication'; SeIncreaseWorkingSetPrivilege = 'Increase a process working set'
    SeIncreaseBasePriorityPrivilege = 'Increase scheduling priority'; SeLoadDriverPrivilege = 'Load and unload device drivers'; SeLockMemoryPrivilege = 'Lock pages in memory'
    SeBatchLogonRight = 'Log on as a batch job'; SeServiceLogonRight = 'Log on as a service'; SeSecurityPrivilege = 'Manage auditing and security log'
    SeRelabelPrivilege = 'Modify an object label'; SeSystemEnvironmentPrivilege = 'Modify firmware environment values'
    SeDelegateSessionUserImpersonatePrivilege = 'Obtain an impersonation token for another user in the same session'
    SeManageVolumePrivilege = 'Perform volume maintenance tasks'; SeProfileSingleProcessPrivilege = 'Profile single process'
    SeSystemProfilePrivilege = 'Profile system performance'; SeUndockPrivilege = 'Remove computer from docking station'
    SeAssignPrimaryTokenPrivilege = 'Replace a process level token'; SeRestorePrivilege = 'Restore files and directories'; SeShutdownPrivilege = 'Shut down the system'
    SeSyncAgentPrivilege = 'Synchronize directory service data'; SeTakeOwnershipPrivilege = 'Take ownership of files or other objects'
}

$Script:SystemAccessNames = [ordered]@{
    PasswordHistorySize = @('1', 'Enforce password history'); MaximumPasswordAge = @('1', 'Maximum password age (days)'); MinimumPasswordAge = @('1', 'Minimum password age (days)')
    MinimumPasswordLength = @('1', 'Minimum password length'); PasswordComplexity = @('1', 'Password must meet complexity requirements')
    ClearTextPassword = @('1', 'Store passwords using reversible encryption'); LockoutDuration = @('1', 'Account lockout duration (minutes)')
    LockoutBadCount = @('1', 'Account lockout threshold'); AllowAdministratorLockout = @('1', 'Allow Administrator account lockout')
    ResetLockoutCount = @('1', 'Reset account lockout counter after (minutes)'); RequireLogonToChangePassword = @('1', 'Require logon to change password')
    EnableAdminAccount = @('2.3', 'Accounts: Administrator account status'); EnableGuestAccount = @('2.3', 'Accounts: Guest account status')
    NewAdministratorName = @('2.3', 'Accounts: Rename administrator account'); NewGuestName = @('2.3', 'Accounts: Rename guest account')
    LSAAnonymousNameLookup = @('2.3', 'Network access: Allow anonymous SID/Name translation'); ForceLogoffWhenHourExpire = @('2.3', 'Network security: Force logoff when logon hours expire')
}

Function ConvertTo-HARegKey {
    # Normalized "path|value" key, whatever the notation (HKLM:\, MACHINE\, HKEY_USERS\<SID>\...).
    Param ([string] $Path, [string] $Item)
    $p = $Path -replace '^Registry::', ''
    $p = $p -replace '^(HKLM:|HKCU:|HKEY_LOCAL_MACHINE|HKEY_CURRENT_USER|MACHINE|USER|HKLM|HKCU)\\', ''
    $p = $p -replace '^(HKU|HKEY_USERS)\\[^\\]+\\', ''
    return ("$($p.TrimEnd('\'))|$Item").ToLowerInvariant()
}

Function ConvertFrom-HAInfSections {
    # Generic parser of a secedit .inf export: section -> ordered list of key/value.
    Param ([string] $Text)
    $out = @{}; $cur = $null
    foreach ($line in ($Text -split "`r?`n")) {
        If ($line -match '^\s*\[(.+)\]\s*$') { $cur = $Matches[1]; $out[$cur] = New-Object System.Collections.Generic.List[object]; continue }
        If ($cur -and $line -match '^\s*([^=]+?)\s*=\s*(.*)$') { $out[$cur].Add(@($Matches[1], $Matches[2])) }
    }
    return $out
}

Function Get-HASecurityPolicyInventory {
    $tmp = Join-Path -Path $env:TEMP -ChildPath ("hardenaudit_secpol_full_" + [guid]::NewGuid().ToString('N') + '.inf')
    try {
        Invoke-HASeceditExport -File $tmp -Areas @('SECURITYPOLICY', 'USER_RIGHTS')
        $sec = ConvertFrom-HAInfSections -Text ([System.IO.File]::ReadAllText($tmp))
    } finally { If (Test-Path -LiteralPath $tmp) { Remove-Item -LiteralPath $tmp -Force -ErrorAction SilentlyContinue } }
    $inv = [ordered]@{ systemAccess = [ordered]@{}; privilegeRights = [ordered]@{}; registryValues = @(); collected = $true }
    If ($sec.ContainsKey('System Access')) { foreach ($kv in $sec['System Access']) { $inv.systemAccess[$kv[0]] = $kv[1].Trim('"') } }
    If ($sec.ContainsKey('Privilege Rights')) { foreach ($kv in $sec['Privilege Rights']) { $inv.privilegeRights[$kv[0]] = $kv[1] } }
    If ($sec.ContainsKey('Registry Values')) {
        $types = @{ '1' = 'REG_SZ'; '2' = 'REG_EXPAND_SZ'; '3' = 'REG_BINARY'; '4' = 'REG_DWORD'; '7' = 'REG_MULTI_SZ' }
        $inv.registryValues = @(foreach ($kv in $sec['Registry Values']) {
            $full = $kv[0]; $i = $full.LastIndexOf([char]'\')
            $t, $v = $kv[1].Split(',', 2)
            [pscustomobject][ordered]@{ Path = $full.Substring(0, $i); Name = $full.Substring($i + 1); Type = $(If ($types.ContainsKey($t)) { $types[$t] } Else { $t }); Value = ([string]$v).Trim('"') }
        })
    }
    return $inv
}

Function Get-HAServicesInventory {
    return @(Get-CimInstance -ClassName Win32_Service -ErrorAction Stop | ForEach-Object {
        [pscustomobject][ordered]@{ Name = [string]$_.Name; DisplayName = [string]$_.DisplayName; State = [string]$_.State; StartMode = [string]$_.StartMode
                                    Account = [string](Get-HAProp $_ 'StartName'); Path = [string]$_.PathName }
    } | Sort-Object -Property Name)
}

Function Get-HARegistryTree {
    # Every value under a registry key (recursive). Values are read raw (environment variables not expanded).
    Param ([string] $Path, [string] $Scope, [int] $Max = 20000)
    $rows = New-Object System.Collections.Generic.List[object]
    If (-not (Test-Path -LiteralPath $Path)) { return @() }
    $keys = @(Get-Item -LiteralPath $Path -ErrorAction Stop) + @(Get-ChildItem -LiteralPath $Path -Recurse -ErrorAction SilentlyContinue)
    foreach ($k in $keys) {
        foreach ($n in @($k.GetValueNames())) {
            If ($rows.Count -ge $Max) { break }
            $v = $k.GetValue($n, $null, [Microsoft.Win32.RegistryValueOptions]::DoNotExpandEnvironmentNames)
            If ($v -is [byte[]]) { $v = ([BitConverter]::ToString($v[0..([Math]::Min($v.Length, 32) - 1)])) + $(If ($v.Length -gt 32) { '...' } Else { '' }) }
            ElseIf ($v -is [array]) { $v = ($v | ForEach-Object { "$_" }) -join '; ' }
            $rows.Add([pscustomobject][ordered]@{ Scope = $Scope; Key = ([string]$k.Name -replace '^HKEY_LOCAL_MACHINE', 'HKLM' -replace '^HKEY_CURRENT_USER', 'HKCU' -replace '^HKEY_USERS', 'HKU'); Name = $(If ($n) { $n } Else { '(Default)' }); Value = [string]$v })
        }
    }
    return $rows.ToArray()
}

Function Get-HAPolicyInventory {
    $inv = [ordered]@{ machine = @(); user = @(); asr = @(); collected = $true }
    $inv.machine = @(Get-HARegistryTree -Path 'HKLM:\SOFTWARE\Policies' -Scope 'Computer') +
                   @(Get-HARegistryTree -Path 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies' -Scope 'Computer')
    # Users: every loaded user hive (logged-on users, including the auditor)
    $hives = @()
    try { $hives = @(Get-ChildItem -Path 'Registry::HKEY_USERS' -ErrorAction Stop | Where-Object { $_.PSChildName -match '^S-1-(5-21|12-1)-[\d-]+$' } | ForEach-Object { $_.PSChildName }) } catch { <# ignored #> }
    foreach ($sid in $hives) {
        $who = Resolve-HASid $sid
        $inv.user += @(Get-HARegistryTree -Path "Registry::HKEY_USERS\$sid\Software\Policies" -Scope $who)
        $inv.user += @(Get-HARegistryTree -Path "Registry::HKEY_USERS\$sid\Software\Microsoft\Windows\CurrentVersion\Policies" -Scope $who)
    }
    try {
        $mp = Get-MpPreference -ErrorAction Stop
        $ids = @(Get-HAProp $mp 'AttackSurfaceReductionRules_Ids'); $acts = @(Get-HAProp $mp 'AttackSurfaceReductionRules_Actions')
        $names = @{ 0 = 'Disabled'; 1 = 'Block'; 2 = 'Audit'; 5 = 'Not configured'; 6 = 'Warn' }
        $inv.asr = @(for ($i = 0; $i -lt $ids.Count; $i++) { If ($ids[$i]) { [pscustomobject][ordered]@{ RuleId = ([string]$ids[$i]).ToLower(); Action = $(If ($i -lt $acts.Count) { $names[[int]$acts[$i]] } Else { '' }) } } })
    } catch { <# ignored: Defender not available #> }
    return $inv
}

Function Get-HACisListFile {
    # CIS finding list shipped with HardeningKitty that matches the detected OS (latest version available).
    Param ([int] $ProductType, [string] $Build)
    $b = 0; [void][int]::TryParse($Build, [ref]$b)
    $base = $null; $note = ''
    If ($ProductType -ne 1) {
        $base = @{ 9600 = 'cis_microsoft_windows_server_2012_r2_3.0.0'; 14393 = 'cis_microsoft_windows_server_2016_1607_3.0.0'; 17763 = 'cis_microsoft_windows_server_2019_1809_3.0.0'
                   20348 = 'cis_microsoft_windows_server_2022_22h2_4.0.0'; 26100 = 'cis_microsoft_windows_server_2025_24h2_1.0.0' }[$b]
    } Else {
        If ($b -in 19044, 19045) { $base = 'cis_microsoft_windows_10_enterprise_22h2_3.0.0' }
        Else {
            $base = @{ 22000 = 'cis_microsoft_windows_11_enterprise_21h2'; 22621 = 'cis_microsoft_windows_11_enterprise_22h2'; 22631 = 'cis_microsoft_windows_11_enterprise_23h2'
                       26100 = 'cis_microsoft_windows_11_enterprise_24h2' }[$b]
            If (-not $base -and $b -gt 26100) { $base = 'cis_microsoft_windows_11_enterprise_24h2'; $note = 'Nearest available list (no CIS list for this build in HardeningKitty yet)' }
        }
    }
    If (-not $base) { return $null }
    return [ordered]@{ Machine = "finding_list_$($base)_machine.csv"; User = "finding_list_$($base)_user.csv"; Note = $note }
}

Function Find-HAListPath {
    Param ([string] $FileName)
    If (-not $FileName) { return $null }
    $dirs = @()
    If ($HardeningKittyPath) { $dirs += Join-Path -Path (Split-Path -Path $HardeningKittyPath -Parent) -ChildPath 'lists' }
    $dirs += Join-Path -Path (Join-Path -Path $PSScriptRoot -ChildPath 'HardeningKitty') -ChildPath 'lists'
    foreach ($d in $dirs) { $p = Join-Path -Path $d -ChildPath $FileName; If (Test-Path -LiteralPath $p) { return $p } }
    return $null
}

Function Get-HACisCatalog {
    # Index of CIS recommendations by what they check (registry value, user right, audit GUID, service, ASR rule...).
    Param ([string[]] $ListPaths)
    $cat = @{ Registry = @{}; Rights = @{}; Secedit = @{}; Audit = @{}; Service = @{}; Asr = @{}; Local = @{} }
    $add = { Param ($t, $k, $label) If (-not $k) { return }; If (-not $cat[$t].ContainsKey($k)) { $cat[$t][$k] = @() }; If ($cat[$t][$k] -notcontains $label) { $cat[$t][$k] += $label } }
    foreach ($lp in @($ListPaths | Where-Object { $_ })) {
        foreach ($r in @(Import-Csv -LiteralPath $lp)) {
            $label = "$($r.ID) $($r.Name)"
            Switch ($r.Method) {
                'Registry'        { & $add 'Registry' (ConvertTo-HARegKey $r.RegistryPath $r.RegistryItem) $label }
                'accesschk'       { & $add 'Rights' $r.MethodArgument $label }
                'secedit'         { & $add 'Secedit' (($r.MethodArgument -split '\\')[-1]) $label }
                'auditpol'        { & $add 'Audit' $r.MethodArgument.ToUpper() $label }
                'service'         { & $add 'Service' $r.MethodArgument.ToLower() $label }
                'MpPreferenceAsr' { & $add 'Asr' $r.MethodArgument.ToLower() $label }
                'localaccount'    { & $add 'Local' $r.MethodArgument $label }
                'accountpolicy'   {
                    $map = @{ 'account lockout duration' = 'LockoutDuration'; 'account lockout threshold' = 'LockoutBadCount'; 'length of password history maintained' = 'PasswordHistorySize'
                              'maximum password age' = 'MaximumPasswordAge'; 'minimum password age' = 'MinimumPasswordAge'; 'minimum password length' = 'MinimumPasswordLength'; 'reset account lockout counter' = 'ResetLockoutCount' }
                    & $add 'Secedit' $map[$r.Name.ToLower()] $label
                }
            }
        }
    }
    return $cat
}

Function Get-HACisSectionOf {
    Param ([string] $Labels, [string] $Default)
    If ($Labels -match '^(\d+)(\.(\d+))?') {
        If ($Matches[1] -eq '2' -and $Matches[3]) { return "2.$($Matches[3])" }
        If ($Script:CisSections.Contains($Matches[1])) { return $Matches[1] }
    }
    return $Default
}

Function Build-HACisView {
    Param ($Hk, $HkUser, $SecPol, $Services, $Policies, $Firewall, $Logging, [bool] $IsDc)
    $listName = $(If ($Hk -and $Hk.available) { [string]$Hk.list } Else { '' })
    $isCis = ($listName -like '*cis_*')
    $rec = $null; If ($Script:Context.Contains('productType')) { $rec = Get-HACisListFile -ProductType $Script:Context.productType -Build $Script:Context.buildNumber }
    $recM = $null; $recU = $null; If ($rec) { $recM = Find-HAListPath $rec.Machine; $recU = Find-HAListPath $rec.User }
    # Catalogue: the CIS list actually used, else the recommended one for this host
    $catFiles = @()
    If ($isCis -and $FileFindingList -and (Test-Path -LiteralPath $FileFindingList)) { $catFiles += $FileFindingList; If ($recU) { $catFiles += $recU } }
    Else { $catFiles = @(@($recM, $recU) | Where-Object { $_ }) }
    $cat = $null; try { If ($catFiles.Count) { $cat = Get-HACisCatalog -ListPaths $catFiles } } catch { Add-HAError -Collector 'CIS Benchmark' -Message "CIS catalogue: $($_.Exception.Message)" }
    Function Lbl($type, $key) { If ($cat -and $key -and $cat[$type].ContainsKey($key)) { return ($cat[$type][$key] -join ' | ') }; return '' }

    # ---- Checks (HardeningKitty rows) per section ----
    $catMap = @{ 'Account Policies' = '1'; 'User Rights Assignment' = '2.2'; 'Security Options' = '2.3'; 'System Services' = '5'; 'Windows Firewall' = '9'; 'Advanced Audit Policy Configuration' = '17' }
    $checks = @()
    foreach ($src in @(@{ Rows = $(If ($Hk -and $Hk.available) { $Hk.rows } Else { @() }); User = $false }, @{ Rows = $(If ($HkUser -and $HkUser.available) { $HkUser.rows } Else { @() }); User = $true })) {
        foreach ($r in @($src.Rows)) {
            $sec = $null
            If ($r.ID -match '^\d+(\.\d+)+$') { $sec = Get-HACisSectionOf -Labels $r.ID -Default 'other' }
            Else {
                $c = [string]$r.Category
                If ($catMap.ContainsKey($c)) { $sec = $catMap[$c] }
                ElseIf ($c -like 'Administrative Templates*' -or $c -in @('MS Security Guide', 'MSS (Legacy)')) { $sec = $(If ($src.User) { '19' } Else { '18' }) }
                Else { $sec = 'other' }
            }
            $status = $(If ($r.TestResult -eq 'Passed') { 'Passed' } Else { 'Failed' })
            $na = ''
            If ($r.Name -match '\((DC|DC only)\)' -and -not $IsDc) { $na = 'Domain controllers only' }
            ElseIf ($r.Name -match '\((MS|MS only)\)' -and $IsDc) { $na = 'Member servers only' }
            If ($na) { $status = 'Not applicable' }
            $checks += [pscustomobject][ordered]@{
                Section = $sec; ID = $r.ID; Name = $r.Name; Status = $status; Severity = $(If ($status -eq 'Failed') { $(If ($r.SeverityFinding) { $r.SeverityFinding } Else { $r.Severity }) } Else { '' })
                Result = $r.Result; Recommended = $r.Recommended; Note = $na; List = $(If ($src.User) { 'user' } Else { 'machine' })
            }
        }
    }
    $sections = @(foreach ($id in $Script:CisSections.Keys) {
        $cs = @($checks | Where-Object { $_.Section -eq $id })
        $p = @($cs | Where-Object { $_.Status -eq 'Passed' }).Count; $f = @($cs | Where-Object { $_.Status -eq 'Failed' }).Count; $n = @($cs | Where-Object { $_.Status -eq 'Not applicable' }).Count
        [pscustomobject][ordered]@{ Id = $id; Title = $Script:CisSections[$id]; Passed = $p; Failed = $f; NotApplicable = $n
                                    Compliance = $(If ($p + $f) { [Math]::Round(100.0 * $p / ($p + $f), 1) } Else { $null }); Checks = $cs }
    })

    # ---- Detected data, labelled with CIS recommendations ----
    $det = [ordered]@{ accountPolicies = @(); userRights = @(); securityOptions = @(); services = @(); policiesMachine = @(); policiesUser = @(); asr = @() }
    If ($SecPol -and $SecPol.collected) {
        foreach ($k in $SecPol.systemAccess.Keys) {
            $meta = $Script:SystemAccessNames[$k]; $sec = $(If ($meta) { $meta[0] } Else { '2.3' }); $name = $(If ($meta) { $meta[1] } Else { $k })
            $l = Lbl 'Secedit' $k
            If ($k -in @('EnableGuestAccount', 'NewGuestName')) { $l = @(Lbl 'Local' '501') -join '' }
            If ($k -in @('EnableAdminAccount', 'NewAdministratorName')) { $l = @(Lbl 'Local' '500') -join '' }
            $row = [pscustomobject][ordered]@{ Section = $sec; Setting = $name; Key = $k; Value = $SecPol.systemAccess[$k]; Cis = $l }
            If ($sec -eq '1') { $det.accountPolicies += $row } Else { $det.securityOptions += [pscustomobject][ordered]@{ Section = '2.3'; Source = 'Security policy'; Path = 'System Access'; Name = "$name ($k)"; Type = ''; Value = $row.Value; Cis = $l } }
        }
        foreach ($c in $Script:UserRightNames.Keys) {
            $raw = ''; If ($SecPol.privilegeRights.Contains($c)) { $raw = [string]$SecPol.privilegeRights[$c] }
            $who = @($raw.Split(',') | Where-Object { $_ } | ForEach-Object { $e = $_.Trim(); If ($e.StartsWith('*', [StringComparison]::Ordinal)) { Resolve-HASid $e.Substring(1) } Else { $e } })
            $det.userRights += [pscustomobject][ordered]@{ Section = '2.2'; Right = $Script:UserRightNames[$c]; Constant = $c
                                                          AssignedTo = $(If ($who.Count) { $who -join '; ' } Else { 'No one' }); Cis = (Lbl 'Rights' $c) }
        }
        foreach ($rv in @($SecPol.registryValues)) {
            $l = Lbl 'Registry' (ConvertTo-HARegKey $rv.Path $rv.Name)
            $det.securityOptions += [pscustomobject][ordered]@{ Section = (Get-HACisSectionOf -Labels $l -Default '2.3'); Source = 'Security policy (registry)'; Path = $rv.Path; Name = $rv.Name; Type = $rv.Type; Value = $rv.Value; Cis = $l }
        }
    }
    foreach ($s in @($Services)) {
        $det.services += [pscustomobject][ordered]@{ Section = '5'; Name = $s.Name; DisplayName = $s.DisplayName; State = $s.State; StartMode = $s.StartMode; Account = $s.Account; Cis = (Lbl 'Service' $s.Name.ToLower()) }
    }
    If ($Policies) {
        foreach ($p in @($Policies.machine)) {
            $l = Lbl 'Registry' (ConvertTo-HARegKey $p.Key $p.Name)
            $def = $(If ($p.Key -match '\\WindowsFirewall') { '9' } Else { '18' })
            $det.policiesMachine += [pscustomobject][ordered]@{ Section = (Get-HACisSectionOf -Labels $l -Default $def); Key = $p.Key; Name = $p.Name; Value = $p.Value; Cis = $l }
        }
        foreach ($p in @($Policies.user)) {
            $l = Lbl 'Registry' (ConvertTo-HARegKey $p.Key $p.Name)
            $det.policiesUser += [pscustomobject][ordered]@{ Section = '19'; User = $p.Scope; Key = $p.Key; Name = $p.Name; Value = $p.Value; Cis = $l }
        }
        foreach ($a in @($Policies.asr)) { $det.asr += [pscustomobject][ordered]@{ Section = '18'; RuleId = $a.RuleId; Action = $a.Action; Cis = (Lbl 'Asr' $a.RuleId) } }
    }
    # Audit policy table (section 17) gets its CIS labels too
    If ($Logging -and $Logging.audit) { foreach ($a in @($Logging.audit)) { If ($a.Guid) { $a | Add-Member -NotePropertyName Cis -NotePropertyValue (Lbl 'Audit' ([string]$a.Guid).ToUpper()) -Force } } }

    $tot = @($checks | Where-Object { $_.Status -in @('Passed', 'Failed') }); $totP = @($tot | Where-Object { $_.Status -eq 'Passed' }).Count
    return [ordered]@{
        listUsed = $listName; isCisList = $isCis; role = $(If ($IsDc) { 'Domain controller' } ElseIf ($Script:Context.Contains('productType') -and $Script:Context.productType -ne 1) { 'Member / standalone server' } Else { 'Workstation' })
        recommendedMachine = $(If ($rec) { $rec.Machine } Else { '' }); recommendedUser = $(If ($rec) { $rec.User } Else { '' }); recommendedNote = $(If ($rec) { $rec.Note } Else { 'No CIS list for this OS in HardeningKitty' })
        recommendedAvailable = [bool]$recM; catalog = (($catFiles | ForEach-Object { Split-Path -Path $_ -Leaf }) -join ', ')
        compliance = $(If ($tot.Count) { [Math]::Round(100.0 * $totP / $tot.Count, 1) } Else { $null }); userListIncluded = [bool]($HkUser -and $HkUser.available)
        sections = $sections; detected = $det
    }
}

# ============================================================================
#  Analysis (pure functions on inventories -> findings). Also used by -Demo.
# ============================================================================

Function Test-HAAccounts {
    Param ($Inv)
    $cat = 'Accounts'
    $ref = 'ISO 27002:2022 5.15, 5.18, 8.2; CIS Controls v8 5.1, 5.3, 5.4'
    If ($Inv.skipped) {
        Add-HAFinding -ID 'HA-1000' -Category $cat -Name 'Local account inventory' -Severity Info -Result $Inv.skipped -Reference $ref
        return
    }
    $accounts = @($Inv.accounts)
    $admins   = @($Inv.admins)
    $enabled  = @($accounts | Where-Object { $_.Enabled })

    # HA-1001 Size of the local Administrators group
    $sev = 'Passed'; If ($admins.Count -gt $MaxAdminMembers) { $sev = 'Medium' }
    Add-HAFinding -ID 'HA-1001' -Category $cat -Name 'Members of the local Administrators group' -Severity $sev `
        -Result ("{0} member(s): {1}" -f $admins.Count, (Join-HAList ($admins | ForEach-Object { $_.Name }) 20)) `
        -Recommended "At most $MaxAdminMembers members: the LAPS-managed built-in account and a dedicated admin group" `
        -Risk 'Every additional administrator widens the attack surface: one compromised member gives full control of the host and access to cached credentials for lateral movement.' `
        -Recommendation 'Remove non-required members, manage local admin rights through a single restricted group by GPO, rotate the built-in account password with Windows LAPS.' `
        -Reference $ref -Evidence 'Export of the Administrators group membership (Get-LocalGroupMember -SID S-1-5-32-544), restricted groups GPO, LAPS policy.'

    # HA-1002 Local named accounts with admin rights (other than the built-in RID 500)
    $named = @($enabled | Where-Object { $_.IsAdmin -and $_.SID -notmatch '-500$' })
    $sev = 'Passed'; If ($named.Count -gt 0) { $sev = 'Medium' }
    $res = 'None'; If ($named.Count -gt 0) { $res = Join-HAList ($named | ForEach-Object { $_.Name }) }
    Add-HAFinding -ID 'HA-1002' -Category $cat -Name 'Enabled local user accounts with administrative rights' -Severity $sev -Result $res `
        -Recommended 'No local named account in Administrators (domain-managed admin accounts or LAPS only)' `
        -Risk 'Local admin accounts with static passwords are often reused across hosts (pass-the-hash, lateral movement) and escape central account review.' `
        -Recommendation 'Replace local admin accounts with dedicated domain admin accounts (tiered) or LAPS; disable or delete the others after validation.' `
        -Reference $ref -Evidence 'List of local accounts with justification and owner; ticket of removal.'

    # HA-1003 Dormant accounts
    $stale = @($enabled | Where-Object {
        ($null -ne $_.DaysSinceLogon -and $_.DaysSinceLogon -gt $StaleDays) -or
        ($null -eq $_.DaysSinceLogon -and ($null -eq $_.PasswordAgeDays -or $_.PasswordAgeDays -gt $StaleDays))
    })
    $sev = 'Passed'
    If ($stale.Count -gt 0) { $sev = 'Medium'; If (@($stale | Where-Object { $_.IsAdmin }).Count -gt 0) { $sev = 'High' } }
    $res = 'None'
    If ($stale.Count -gt 0) {
        $res = Join-HAList ($stale | ForEach-Object {
            $d = 'never logged on'; If ($null -ne $_.DaysSinceLogon) { $d = "$($_.DaysSinceLogon) days" }
            $a = ''; If ($_.IsAdmin) { $a = ', ADMIN' }
            "$($_.Name) ($d$a)"
        })
    }
    Add-HAFinding -ID 'HA-1003' -Category $cat -Name "Enabled accounts inactive for more than $StaleDays days" -Severity $sev -Result $res `
        -Recommended "Accounts inactive for more than $StaleDays days are disabled" `
        -Risk 'Dormant accounts are not monitored by their owner; their compromise or misuse goes unnoticed.' `
        -Recommendation 'Disable dormant accounts, then delete them after a retention period; implement a periodic access review.' `
        -Reference $ref -Evidence 'Account review report signed by the owner; list of disabled accounts with dates.'

    # HA-1004 Non-expiring passwords
    $never = @($enabled | Where-Object { $_.PasswordNeverExpires })
    $sev = 'Passed'
    If ($never.Count -gt 0) { $sev = 'Medium'; If (@($never | Where-Object { $_.IsAdmin }).Count -gt 0) { $sev = 'High' } }
    $res = 'None'
    If ($never.Count -gt 0) { $res = Join-HAList ($never | ForEach-Object { $a = ''; If ($_.IsAdmin) { $a = ' (ADMIN)' }; "$($_.Name)$a" }) }
    Add-HAFinding -ID 'HA-1004' -Category $cat -Name 'Enabled accounts with a non-expiring password' -Severity $sev -Result $res `
        -Recommended 'No enabled account with "password never expires", except LAPS-managed or documented service accounts with long random passwords' `
        -Risk 'A password that never changes stays valid indefinitely once leaked, guessed or cracked.' `
        -Recommendation 'Enable password expiry, or rotate automatically (LAPS for the built-in admin, gMSA for services). Document any accepted exception.' `
        -Reference 'ISO 27002:2022 5.17; CIS Controls v8 5.2' -Evidence 'Net user / Get-LocalUser output showing PasswordExpires; LAPS or gMSA configuration; exception register.'

    # HA-1005 Password not required
    $nopwd = @($enabled | Where-Object { -not $_.PasswordRequired })
    $sev = 'Passed'; If ($nopwd.Count -gt 0) { $sev = 'High' }
    $res = 'None'; If ($nopwd.Count -gt 0) { $res = Join-HAList ($nopwd | ForEach-Object { $_.Name }) }
    Add-HAFinding -ID 'HA-1005' -Category $cat -Name 'Enabled accounts allowed to have an empty password' -Severity $sev -Result $res `
        -Recommended 'PasswordRequired = True for every enabled account' `
        -Risk 'The account may have a blank password and be usable without any credential.' `
        -Recommendation 'Run "net user <name> /passwordreq:yes", set a strong password or disable the account.' `
        -Reference 'ISO 27002:2022 5.17; CIS Controls v8 5.2' -Evidence 'Get-LocalUser | Select Name,PasswordRequired after remediation.'

    # HA-1006 Old passwords
    $old = @($enabled | Where-Object { $null -ne $_.PasswordAgeDays -and $_.PasswordAgeDays -gt $PasswordMaxAgeDays })
    $sev = 'Passed'; If ($old.Count -gt 0) { $sev = 'Low' }
    $res = 'None'; If ($old.Count -gt 0) { $res = Join-HAList ($old | ForEach-Object { "$($_.Name) ($($_.PasswordAgeDays) days)" }) }
    Add-HAFinding -ID 'HA-1006' -Category $cat -Name "Passwords not changed for more than $PasswordMaxAgeDays days" -Severity $sev -Result $res `
        -Recommended "Password changed within $PasswordMaxAgeDays days (or automatically rotated)" `
        -Risk 'Old passwords have had more time to leak or be cracked offline.' `
        -Recommendation 'Rotate the passwords; automate rotation for administrative and service accounts.' `
        -Reference 'ISO 27002:2022 5.17; CIS Controls v8 5.2' -Evidence 'PasswordLastSet values after rotation.'

    # HA-1007 Unresolved SIDs in Administrators
    $orphans = @($admins | Where-Object { $_.Name -match '^S-1-\d' -or -not $_.Name })
    $sev = 'Passed'; If ($orphans.Count -gt 0) { $sev = 'Low' }
    $res = 'None'; If ($orphans.Count -gt 0) { $res = Join-HAList ($orphans | ForEach-Object { $_.SID }) }
    Add-HAFinding -ID 'HA-1007' -Category $cat -Name 'Unresolved (orphaned) SIDs in the Administrators group' -Severity $sev -Result $res `
        -Recommended 'No orphaned SID' `
        -Risk 'Orphaned SIDs show that the group is not maintained; with SID history abuse they can grant unexpected rights.' `
        -Recommendation 'Remove orphaned SIDs from the group.' -Reference $ref -Evidence 'Group membership after cleanup.'

    # HA-1008 Domain principals with local admin rights (review list)
    $dom = @($admins | Where-Object { $_.PrincipalSource -match 'ActiveDirectory|AzureAD' })
    $res = 'None'; If ($dom.Count -gt 0) { $res = Join-HAList ($dom | ForEach-Object { "$($_.Name) [$($_.ObjectClass)]" }) }
    Add-HAFinding -ID 'HA-1008' -Category $cat -Name 'Domain / Entra ID principals with local admin rights (to review)' -Severity Info -Result $res `
        -Recommended 'Only dedicated, tier-appropriate admin groups' `
        -Risk 'Broad domain groups (helpdesk, Domain Users) in local Administrators enable lateral movement across many hosts.' `
        -Recommendation 'Validate each group with the IAM owner; nested membership must be reviewed in Active Directory.' `
        -Reference $ref -Evidence 'AD membership export of each listed group.'
}

# Windows lifecycle (end of security updates). Sources: Microsoft Lifecycle pages / message center.
# Checked December 2026. Edition-dependent for Windows 10/11 (Enterprise/Education vs Home/Pro, LTSC).
Function Get-HALifecycle {
    Param ([int] $ProductType, [string] $Build, [string] $EditionId)
    $b = 0; [void][int]::TryParse($Build, [ref]$b)
    $ltsc = ($EditionId -match 'S(N|K)?$' -and $EditionId -match 'Enterprise')          # EnterpriseS, IoTEnterpriseS, IoTEnterpriseSK
    # Enterprise and Education have a longer servicing than Home / Pro. "ProfessionalEducation" follows Pro;
    # ServerRdsh is Windows Enterprise multi-session (it reports itself as a server).
    $ent = ($EditionId -match 'Enterprise|Education|^ServerRdsh$' -and $EditionId -notmatch '^Professional') -and -not $ltsc
    If ($EditionId -eq 'ServerRdsh') { $ProductType = 1 }
    Function D($date) { If ($date) { return [datetime]::ParseExact($date, 'yyyy-MM-dd', [System.Globalization.CultureInfo]::InvariantCulture) }; return $null }
    # EsuEnd = last day of the Extended Security Updates, for the products that have them
    Function L($name, $date, $esuEnd = '') { return @{ Product = $name; End = (D $date); EsuEnd = (D $esuEnd) } }
    If ($ProductType -ne 1) {
        Switch ($b) {
            { $_ -in 6001, 6002, 6003 } { return (L 'Windows Server 2008' '2020-01-14' '2023-01-10') }
            { $_ -in 7600, 7601 }       { return (L 'Windows Server 2008 R2' '2020-01-14' '2023-01-10') }
            9200  { return (L 'Windows Server 2012' '2023-10-10' '2026-10-13') }
            9600  { return (L 'Windows Server 2012 R2' '2023-10-10' '2026-10-13') }
            14393 { return (L 'Windows Server 2016' '2027-01-12' '2030-01-08') }
            16299 { return (L 'Windows Server, version 1709 (Semi-Annual Channel)' '2019-04-09') }
            17134 { return (L 'Windows Server, version 1803 (Semi-Annual Channel)' '2019-11-12') }
            17763 { If ($EditionId -match 'ACor$') { return (L 'Windows Server, version 1809 (Semi-Annual Channel)' '2020-11-10') } Else { return (L 'Windows Server 2019' '2029-01-09') } }
            18362 { return (L 'Windows Server, version 1903 (Semi-Annual Channel)' '2020-12-08') }
            18363 { return (L 'Windows Server, version 1909 (Semi-Annual Channel)' '2021-05-11') }
            19041 { return (L 'Windows Server, version 2004 (Semi-Annual Channel)' '2021-12-14') }
            19042 { return (L 'Windows Server, version 20H2 (Semi-Annual Channel)' '2022-08-09') }
            20348 { return (L 'Windows Server 2022' '2031-10-14') }
            25398 { return (L 'Windows Server, version 23H2 (Annual Channel)' '2026-05-12') }
            26100 { return (L 'Windows Server 2025' '2034-11-14') }
        }
        return (L "Windows Server (build $Build)" $null)
    }
    If ($b -in 7600, 7601) { return (L 'Windows 7' '2020-01-14' '2023-01-10') }
    If ($b -eq 9200) { return (L 'Windows 8' '2016-01-12') }
    If ($b -eq 9600) { return (L 'Windows 8.1' '2023-01-10') }
    If ($b -ge 10240 -and $b -lt 22000) {
        If ($ltsc) {
            Switch ($b) {
                10240 { return (L 'Windows 10 Enterprise LTSB 2015' '2025-10-14') }
                14393 { return (L 'Windows 10 Enterprise LTSB 2016' '2026-10-13' '2029-10-09') }
                17763 { return (L 'Windows 10 Enterprise LTSC 2019' '2029-01-09') }
                19044 { If ($EditionId -match 'IoT') { return (L 'Windows 10 IoT Enterprise LTSC 2021' '2032-01-13') } Else { return (L 'Windows 10 Enterprise LTSC 2021' '2027-01-12' '2030-01-08') } }
            }
        }
        If ($b -eq 19045) { return (L 'Windows 10 22H2 (consumer / Pro / Enterprise; ESU may apply)' '2025-10-14' '2028-10-10') }
        # build = version, end for Home / Pro, end for Enterprise / Education
        $w10 = @{ 10240 = @('1507', '2017-05-09', '2017-05-09'); 10586 = @('1511', '2017-10-10', '2017-10-10'); 14393 = @('1607', '2018-04-10', '2019-04-09')
            15063 = @('1703', '2018-10-09', '2019-10-08'); 16299 = @('1709', '2019-04-09', '2020-10-13'); 17134 = @('1803', '2019-11-12', '2021-05-11')
            17763 = @('1809', '2020-11-10', '2021-05-11'); 18362 = @('1903', '2020-12-08', '2020-12-08'); 18363 = @('1909', '2021-05-11', '2022-05-10')
            19041 = @('2004', '2021-12-14', '2021-12-14'); 19042 = @('20H2', '2022-05-10', '2023-05-09'); 19043 = @('21H1', '2022-12-13', '2022-12-13'); 19044 = @('21H2', '2023-06-13', '2024-06-11') }
        If ($w10.ContainsKey($b)) { $v = $w10[$b]; If ($ent) { return (L "Windows 10 $($v[0]) Enterprise/Education" $v[2]) } Else { return (L "Windows 10 $($v[0]) Home/Pro" $v[1]) } }
        return (L "Windows 10 (build $b)" $null)
    }
    Switch ($b) {
        22000 { If ($ent) { return (L 'Windows 11 21H2 Enterprise/Education' '2024-10-08') } Else { return (L 'Windows 11 21H2 Home/Pro' '2023-10-10') } }
        22621 { If ($ent) { return (L 'Windows 11 22H2 Enterprise/Education' '2025-10-14') } Else { return (L 'Windows 11 22H2 Home/Pro' '2024-10-08') } }
        22631 { If ($ent) { return (L 'Windows 11 23H2 Enterprise/Education' '2026-11-10') } Else { return (L 'Windows 11 23H2 Home/Pro' '2025-11-11') } }
        26100 {
            If ($ltsc -and $EditionId -match 'IoT') { return (L 'Windows 11 IoT Enterprise LTSC 2024' '2034-10-10') }
            If ($ltsc) { return (L 'Windows 11 Enterprise LTSC 2024' '2029-10-09') }
            If ($ent) { return (L 'Windows 11 24H2 Enterprise/Education' '2027-10-12') } Else { return (L 'Windows 11 24H2 Home/Pro' '2026-10-13') }
        }
        26200 { If ($ent) { return (L 'Windows 11 25H2 Enterprise/Education' '2028-10-10') } Else { return (L 'Windows 11 25H2 Home/Pro' '2027-10-12') } }
        26300 { If ($ent) { return (L 'Windows 11 26H2 Enterprise/Education' '2029-10-09') } Else { return (L 'Windows 11 26H2 Home/Pro' '2028-10-10') } }
        28000 { If ($ent) { return (L 'Windows 11 26H1 Enterprise/Education' '2029-03-13') } Else { return (L 'Windows 11 26H1 Home/Pro' '2028-03-14') } }
    }
    return (L "Windows (build $Build)" $null)
}

Function Test-HATimeSync {
    Param ($Inv)
    $cat = 'Time synchronization'
    $ref = 'ISO 27002:2022 8.17; CIS Controls v8 8.4'
    If ($null -eq $Inv) {
        Add-HAFinding -ID 'HA-7000' -Category $cat -Name 'Time synchronization not collected' -Severity Info -Result 'Collection failed (see collection errors)' -Reference $ref
        return
    }
    # HA-7001 Windows Time service
    $sev = 'Passed'; $res = 'Running'
    If ($null -eq $Inv.service) { $sev = 'Medium'; $res = 'W32Time service not found' }
    ElseIf ($Inv.service.Status -ne 'Running') { $sev = 'Medium'; $res = "Status: $($Inv.service.Status), start type: $($Inv.service.StartType)" }
    Else { $res = "Running (start type: $($Inv.service.StartType))" }
    Add-HAFinding -ID 'HA-7001' -Category $cat -Name 'Windows Time service (W32Time) running' -Severity $sev -Result $res -Recommended 'Running' `
        -Risk 'Without time synchronization, log timestamps drift: events cannot be correlated across hosts, and Kerberos authentication fails beyond 5 minutes of skew.' `
        -Recommendation 'Set W32Time to Automatic and start it.' -Reference $ref -Evidence 'Get-Service W32Time; w32tm /query /status.'
    # HA-7002 Effective time source
    $src = [string]$Inv.source
    $sev = 'Passed'; $res = $src
    If (-not $src) { $sev = 'Info'; $res = 'Not readable (w32tm /query /source)' }
    ElseIf ($src -match 'Local CMOS Clock|Free-running System Clock|Horloge CMOS locale|Horloge syst.me') { $sev = 'Medium'; $res = "$src (not synchronized with a time server)" }
    ElseIf ($src -match 'VM IC Time' -and $Script:Context.domainRoleId -ge 4) { $sev = 'Medium'; $res = "$src (domain controller synchronized from the hypervisor)" }
    Add-HAFinding -ID 'HA-7002' -Category $cat -Name 'Effective time source' -Severity $sev -Result $res `
        -Recommended 'Domain hierarchy (members) or an internal / national reference NTP server (PDC emulator, standalone hosts)' `
        -Risk 'A host that uses its own clock drifts; timestamps of security events become unreliable as evidence.' `
        -Recommendation 'Members: Type = NT5DS. PDC emulator: Type = NTP with reliable sources. On virtual DCs disable VMICTimeProvider time synchronization.' `
        -Reference $ref -Evidence 'w32tm /query /source and /status output.'
    # HA-7003 Domain member configured outside the domain hierarchy
    If ($Script:Context.partOfDomain -and $Script:Context.domainRoleId -lt 4) {
        $type = ($Inv.settings | Where-Object { $_.Name -eq 'Type' -and $_.Key -like 'Policy*' } | Select-Object -First 1)
        If (-not $type) { $type = ($Inv.settings | Where-Object { $_.Name -eq 'Type' -and $_.Key -eq 'Parameters' } | Select-Object -First 1) }
        $t = $(If ($type) { [string]$type.Value } Else { '' })
        $sev = 'Passed'; $res = "Type = $t"
        If (-not $t) { $sev = 'Info'; $res = 'Type value not found' }
        ElseIf ($t -notin @('NT5DS', 'AllSync')) {
            $sev = 'Low'
            $peer = ($Inv.settings | Where-Object { $_.Name -eq 'NtpServer' } | Select-Object -First 1)
            $res = "Type = $t" + $(If ($peer) { " (NtpServer = $($peer.Value))" } Else { '' })
        }
        Add-HAFinding -ID 'HA-7003' -Category $cat -Name 'Domain member synchronizes through the domain hierarchy' -Severity $sev -Result $res -Recommended 'Type = NT5DS' `
            -Risk 'A member using external NTP peers can diverge from the domain controllers (Kerberos failures) and depends on Internet time sources.' `
            -Recommendation 'Set Type = NT5DS (default for domain members) or configure it by GPO (Windows Time Service > Configure Windows NTP Client).' `
            -Reference $ref -Evidence 'w32tm /query /configuration; GPO report.'
    }
}

Function Test-HAUpdates {
    Param ($Inv, $Sys, [string[]] $Esu = @())
    $cat = 'Updates & lifecycle'
    $ref = 'ISO 27002:2022 8.8; CIS Controls v8 7.3, 7.4'
    If ($null -eq $Inv) {
        Add-HAFinding -ID 'HA-6000' -Category $cat -Name 'Updates not collected' -Severity Info -Result 'Collection failed (see collection errors)' -Reference $ref
    } Else {
        $now = Get-Date
        # Only Windows itself: a Store app, a driver or an application updated yesterday says nothing about the OS.
        $osKinds = @('Cumulative update', 'Security update', 'Servicing stack', 'Feature update')
        $dates = @()
        foreach ($h in @($Inv.history)) {
            If ($h.Operation -eq 'Installation' -and $h.Result -like 'Succeeded*' -and $h.Kind -in $osKinds) { $d = ConvertFrom-HADate $h.Date; If ($d) { $dates += [pscustomobject]@{ D = $d; T = "$($h.Title)" } } }
        }
        foreach ($q in @($Inv.hotfixes)) { $d = ConvertFrom-HADate $q.InstalledOn; If ($d) { $dates += [pscustomobject]@{ D = $d; T = "$($q.HotFixID) ($($q.Description))" } } }
        $last = @($dates | Sort-Object -Property D -Descending) | Select-Object -First 1
        $patch = ''; If ($Sys -and $Sys.ubr) { $patch = " - patch level $($Sys.build).$($Sys.ubr)" }
        If ($null -eq $last) { $sev = 'Medium'; $res = 'No installed OS update found in the update history or Win32_QuickFixEngineering' + $patch }
        Else {
            $age = [int]($now - $last.D).TotalDays
            $sev = 'Passed'; If ($age -gt 90) { $sev = 'High' } ElseIf ($age -gt 35) { $sev = 'Medium' }
            $res = "Last OS update installed on $(Format-HADate $last.D) ($age days ago): $($last.T)$patch"
        }
        Add-HAFinding -ID 'HA-6001' -Category $cat -Name 'Last operating system update installed' -Severity $sev -Result $res `
            -Recommended 'Monthly cumulative update installed (less than 35 days old)' `
            -Risk 'Missing monthly security updates leave publicly known, often exploited vulnerabilities open.' `
            -Recommendation 'Install the latest cumulative update; check the WSUS / Intune approvals and the patch management process (monthly cycle, critical updates within a defined delay).' `
            -Reference $ref -Evidence 'Update history (Settings > Windows Update > Update history) or patch management console report for this host.'

        $since = $now.AddDays(-30)
        $failed = @($Inv.history | Where-Object { $_.Result -in @('Failed', 'Aborted') -and $_.Kind -ne 'Defender definitions / platform' -and (ConvertFrom-HADate $_.Date) -ge $since })
        $sev = 'Passed'; $res = 'No failed update in the last 30 days'
        If (-not $Inv.historyAvailable) { $sev = 'Info'; $res = 'Update history not readable' }
        ElseIf ($failed.Count) { $sev = 'Low'; $res = Join-HAList ($failed | ForEach-Object { "$($_.Date) $($_.Title) [$($_.HResult)]" }) 6 }
        Add-HAFinding -ID 'HA-6002' -Category $cat -Name 'Failed update installations (last 30 days)' -Severity $sev -Result $res -Recommended 'None' `
            -Risk 'Repeated failures usually mean the host silently stays unpatched.' `
            -Recommendation 'Investigate the error codes (WindowsUpdate.log via Get-WindowsUpdateLog, CBS.log) and repair the update components.' `
            -Reference $ref -Evidence 'Successful installation in the history after remediation.'

        $sev = 'Passed'; $res = 'No reboot pending'
        If (@($Inv.rebootPending).Count) { $sev = 'Low'; $res = 'Reboot pending (' + (@($Inv.rebootPending) -join ', ') + ')' }
        Add-HAFinding -ID 'HA-6003' -Category $cat -Name 'Reboot pending to complete updates' -Severity $sev -Result $res -Recommended 'No pending reboot' `
            -Risk 'Installed updates are not active until the host restarts.' -Recommendation 'Schedule the restart within the maintenance window.' `
            -Reference $ref -Evidence 'Registry RebootRequired / RebootPending keys absent after restart.'

        $pol = @{}; foreach ($p in @($Inv.policy)) { $pol["$($p.Key)\$($p.Name)"] = [string]$p.Value }
        $noAuto = $pol['WindowsUpdate\AU\NoAutoUpdate'] -eq '1'
        $svcOff = ($Inv.wuauserv -and $Inv.wuauserv.StartType -eq 'Disabled')
        $sev = 'Passed'; $res = 'Automatic updates not disabled'
        If ($noAuto -or $svcOff) { $sev = 'Medium'; $res = @($(If ($noAuto) { 'NoAutoUpdate = 1 (policy)' }), $(If ($svcOff) { 'wuauserv service disabled' }) | Where-Object { $_ }) -join '; ' }
        Add-HAFinding -ID 'HA-6004' -Category $cat -Name 'Automatic updates enabled' -Severity $sev -Result $res -Recommended 'Enabled (AUOptions 3/4 or managed by WSUS / Intune / SCCM)' `
            -Risk 'With automatic updates disabled and no other patch tool, the host is only patched manually, if ever.' `
            -Recommendation 'Re-enable Windows Update or document the alternative patch tool covering this host.' -Reference $ref -Evidence 'GPO report; patch tool inventory.'

        $wsus = $pol['WindowsUpdate\WUServer']; $useWsus = $pol['WindowsUpdate\AU\UseWUServer'] -eq '1'
        If ($wsus -and $useWsus) {
            $sev = 'Passed'; $res = "WSUS: $wsus"
            If ($wsus -match '^http://') { $sev = 'Medium'; $res = "WSUS over HTTP: $wsus" }
            Add-HAFinding -ID 'HA-6005' -Category $cat -Name 'Update source protected (WSUS over HTTPS)' -Severity $sev -Result $res -Recommended 'https://' `
                -Risk 'Update metadata over HTTP can be intercepted and modified on the network (WSUS attacks), leading to code execution as SYSTEM.' `
                -Recommendation 'Configure WSUS with TLS (port 8531) and update the WUServer / WUStatusServer policies.' -Reference $ref -Evidence 'GPO report showing https:// WSUS URLs.'
        }
    }
    # HA-6006 Operating system lifecycle (Extended Security Updates licences taken into account)
    If ($Sys) {
        $lc = Get-HALifecycle -ProductType $Sys.productType -Build $Sys.build -EditionId $Sys.editionId
        $esuTxt = (@($Esu | Where-Object { $_ }) -join ', ')
        $Script:OsEol = [ordered]@{ status = 'unknown'; date = ''; label = [string]$lc.Product; daysLeft = $null; extended = $esuTxt }
        If ($null -eq $lc.End) { $sev = 'Info'; $res = "$($lc.Product): end date not in the tool catalogue - check Microsoft Lifecycle" }
        Else {
            $days = [int]($lc.End - (Get-Date)).TotalDays
            $Script:OsEol.date = Get-HAStamp 'yyyy-MM-dd' $lc.End; $Script:OsEol.daysLeft = $days
            If ($days -lt 0) {
                $Script:OsEol.status = 'eol'
                If ($esuTxt -and $lc.EsuEnd -and $lc.EsuEnd -lt (Get-Date).Date) { $sev = 'High'; $res = "$($lc.Product): end of security updates on $(Get-HAStamp 'yyyy-MM-dd' $lc.End); the Extended Security Updates ended too, on $(Get-HAStamp 'yyyy-MM-dd' $lc.EsuEnd) (licence found: $esuTxt)" }
                ElseIf ($esuTxt) { $sev = 'Medium'; $res = "$($lc.Product): end of standard security updates on $(Get-HAStamp 'yyyy-MM-dd' $lc.End) (passed $(-$days) days ago); Extended Security Updates licence active: $esuTxt" }
                Else { $sev = 'High'; $res = "$($lc.Product): end of security updates on $(Get-HAStamp 'yyyy-MM-dd' $lc.End) (passed $(-$days) days ago), no ESU licence found" }
            }
            Else {
                $Script:OsEol.status = $(If ($days -le 180) { 'soon' } Else { 'supported' })
                $sev = 'Passed'; If ($days -le 180) { $sev = 'Medium' } ElseIf ($days -le 365) { $sev = 'Low' }
                $res = "$($lc.Product): security updates until $(Get-HAStamp 'yyyy-MM-dd' $lc.End) ($days days left)"
            }
        }
        Add-HAFinding -ID 'HA-6006' -Category $cat -Name 'Operating system still receives security updates' -Severity $sev -Result $res `
            -Recommended 'Supported version with more than 12 months of security updates left' `
            -Risk 'After the end of support no security fix is published: every new vulnerability stays open permanently.' `
            -Recommendation 'Plan the upgrade (in-place or migration) before the end date; if impossible, subscribe to Extended Security Updates and isolate the host.' `
            -Reference 'ISO 27002:2022 8.8, 8.19; CIS Controls v8 2.2' -Evidence 'Migration plan with dates, or ESU licence for this host.'
    }
}

Function Test-HAFirewallRuleMatch {
    Param ($Rule, $Listener, [string[]] $ActiveProfiles)
    If ($Rule.Profile -ne 'Any' -and -not (@($ActiveProfiles | Where-Object { $Rule.Profile -match $_ }).Count)) { return $false }
    $proto = [string]$Rule.Protocol
    If ($proto -notin @('Any', '') -and $proto -ne $Listener.Protocol -and -not (($proto -eq '6' -and $Listener.Protocol -eq 'TCP') -or ($proto -eq '17' -and $Listener.Protocol -eq 'UDP'))) { return $false }
    $port = [int]$Listener.LocalPort
    $portOk = $false
    foreach ($lp in ([string]$Rule.LocalPort).Split(',')) {
        $lp = $lp.Trim()
        If ($lp -in @('Any', '')) { $portOk = $true }
        ElseIf ($lp -match '^(\d+)-(\d+)$') { If ($port -ge [int]$Matches[1] -and $port -le [int]$Matches[2]) { $portOk = $true } }
        ElseIf ($lp -match '^\d+$') { If ($port -eq [int]$lp) { $portOk = $true } }
        ElseIf ($lp -eq 'RPCEPMap') { If ($port -eq 135) { $portOk = $true } }
        ElseIf ($lp -eq 'RPC') { If ($port -ge 49152) { $portOk = $true } }
    }
    If (-not $portOk) { return $false }
    $prog = [string]$Rule.Program
    If ($prog -notin @('Any', '')) {
        If ($prog -eq 'System') { If ($Listener.PID -ne 4) { return $false } }
        ElseIf (-not $Listener.ProcessPath -or ([Environment]::ExpandEnvironmentVariables($prog) -ne [string]$Listener.ProcessPath)) { return $false }
    }
    # Rules scoped to a Store app (AppX package SID, e.g. "Desktop App Web Viewer") only let that
    # app's container through: they never open a port for a classic process.
    # Signals of such a rule: a package SID on the application filter, a per-user owner, or a
    # display group that is a package resource string ("@{Microsoft.Win32WebViewHost...}").
    $pkg = [string](Get-HAProp $Rule 'Package')
    If ($pkg -and $pkg -notin @('Any', '*')) { return $false }
    If ([string](Get-HAProp $Rule 'Owner')) { return $false }
    If ([string](Get-HAProp $Rule 'Group') -like '@{*') { return $false }
    $svc = [string]$Rule.Service
    If ($svc -notin @('Any', '', '*')) {
        If (-not (@(([string]$Listener.Services).Split(',') | ForEach-Object { $_.Trim() }) -contains $svc)) { return $false }
    }
    return $true
}

Function Add-HAPortExposure {
    # Adds Firewall / Reachable columns to the listener rows and returns summary data.
    # A block rule limited to some remote addresses leaves the port open for everybody else: it is
    # mentioned, but only a block rule for any address closes the port.
    Param ($Ports, $Fw)
    $reach = @()
    foreach ($p in @($Ports)) {
        $verdict = ''; $reachable = $null
        If ($p.Exposure -eq 'Loopback') { $verdict = 'Local only (loopback)'; $reachable = $false }
        ElseIf ($null -eq $Fw -or -not $Fw.collected) { $verdict = 'Firewall not collected' }
        Else {
            $active = @($Fw.profiles | Where-Object { $_.Name -in $Fw.activeProfiles })
            $off = @($active | Where-Object { $_.Enabled -ne 'True' })
            If ($off.Count) { $verdict = 'Reachable - firewall disabled (' + (($off | ForEach-Object { $_.Name }) -join ', ') + ')'; $reachable = $true }
            Else {
                $block = @($Fw.rules | Where-Object { $_.Action -eq 'Block' -and (Test-HAFirewallRuleMatch $_ $p $Fw.activeProfiles) })
                $scoped = @($block | Where-Object { [string](Get-HAProp $_ 'RemoteAddress') -notin @('', '*', 'Any') })
                $block = @($block | Where-Object { [string](Get-HAProp $_ 'RemoteAddress') -in @('', '*', 'Any') })
                $allow = @($Fw.rules | Where-Object { $_.Action -eq 'Allow' -and (Test-HAFirewallRuleMatch $_ $p $Fw.activeProfiles) })
                If ($block.Count) { $verdict = 'Blocked by rule: ' + (Join-HAList ($block | ForEach-Object { $_.Name } | Select-Object -Unique) 3); $reachable = $false }
                ElseIf ($allow.Count) {
                    $verdict = 'Reachable - allowed by: ' + (Join-HAList ($allow | ForEach-Object { "$($_.Name) [remote: $($_.RemoteAddress)]" } | Select-Object -Unique) 3); $reachable = $true
                } ElseIf (@($active | Where-Object { $_.DefaultInboundAction -eq 'Allow' }).Count) { $verdict = 'Reachable - default inbound action Allow'; $reachable = $true }
                Else { $verdict = 'Not reachable - no inbound allow rule (default block)'; $reachable = $false }
                If ($scoped.Count -and $reachable) { $verdict += ' - except the addresses blocked by: ' + (Join-HAList ($scoped | ForEach-Object { "$($_.Name) [remote: $($_.RemoteAddress)]" } | Select-Object -Unique) 3) }
            }
        }
        $p | Add-Member -NotePropertyName Firewall -NotePropertyValue $verdict -Force
        $p | Add-Member -NotePropertyName Reachable -NotePropertyValue $reachable -Force
        If ($reachable) { $reach += $p }
    }
    return $reach
}

Function Test-HAListeners {
    Param ($Ports, $Firewall, $Nmap)
    $cat = 'Network listeners'
    $ref = 'ISO 27002:2022 8.20, 8.21; CIS Controls v8 4.4, 4.8'
    If ($Script:CollectorFailed.ContainsKey('Network listeners')) {
        Add-HAFinding -ID 'HA-2000' -Category $cat -Name 'Network listeners not collected' -Severity Info -Result 'Collection failed (see collection errors); listening services could not be assessed' -Reference $ref
        return
    }
    $all = @($Ports)
    $exposed = @($all | Where-Object { $_.Exposure -ne 'Loopback' })

    foreach ($c in $Script:PortCatalog) {
        $hits = @($exposed | Where-Object {
            ($_.Protocol -eq 'TCP' -and $c.Tcp -contains [int]$_.LocalPort) -or ($_.Protocol -eq 'UDP' -and $c.Udp -contains [int]$_.LocalPort)
        })
        $sev = 'Passed'; $res = 'Not listening on a network interface'
        If ($hits.Count -gt 0) {
            $sev = $c.Severity
            $res = Join-HAList ($hits | ForEach-Object {
                $who = $_.ProcessName; If ($_.Services) { $who = "$who / $($_.Services)" }
                "$($_.Protocol) $($_.LocalAddress):$($_.LocalPort) ($who)"
            })
        }
        $portsTxt = @()
        If ($c.Tcp.Count -gt 0) { $portsTxt += 'TCP ' + ($c.Tcp -join ',') }
        If ($c.Udp.Count -gt 0) { $portsTxt += 'UDP ' + ($c.Udp -join ',') }
        Add-HAFinding -ID $c.ID -Category $cat -Name $c.Name -Severity $sev -Result $res `
            -Recommended ("Not listening, or justified and restricted by firewall (" + ($portsTxt -join ' / ') + ")") `
            -Risk $c.Risk -Recommendation $c.Fix -Reference $ref `
            -Evidence 'Get-NetTCPConnection / Get-NetUDPEndpoint output after remediation; firewall rules restricting the source; business justification.'
    }

    # HA-2001 Listener started from a user-writable location
    $userPath = @($exposed | Where-Object { $_.ProcessPath -match '\\Users\\|\\AppData\\|\\Windows\\Temp\\|\\Temp\\|\\Downloads\\' })
    $sev = 'Passed'; If ($userPath.Count -gt 0) { $sev = 'High' }
    $res = 'None'
    If ($userPath.Count -gt 0) { $res = Join-HAList ($userPath | ForEach-Object { "$($_.Protocol)/$($_.LocalPort) $($_.ProcessPath)" }) }
    Add-HAFinding -ID 'HA-2001' -Category $cat -Name 'Network listener running from a user-writable folder' -Severity $sev -Result $res `
        -Recommended 'Listening programs run from protected folders (Program Files, Windows)' `
        -Risk 'A program in a user-writable folder can be replaced by malware, or is itself unmanaged software (portable remote tool, backdoor).' `
        -Recommendation 'Identify the program and its owner; remove it or reinstall it in a protected folder; consider application control (WDAC/AppLocker).' `
        -Reference 'ISO 27002:2022 8.19, 8.7; CIS Controls v8 2.5, 2.7' -Evidence 'Process path and signature (Get-AuthenticodeSignature) after remediation.'

    # HA-2002 Summary
    $allIf = @($exposed | Where-Object { $_.Exposure -eq 'All interfaces' })
    Add-HAFinding -ID 'HA-2002' -Category $cat -Name 'Listening endpoints summary' -Severity Info `
        -Result ("{0} endpoint(s) in total, {1} on network interfaces ({2} on all interfaces). TCP ports: {3}" -f $all.Count, $exposed.Count, $allIf.Count,
                 (Join-HAList (@($exposed | Where-Object { $_.Protocol -eq 'TCP' } | ForEach-Object { [int]$_.LocalPort } | Sort-Object -Unique)) 40)) `
        -Recommendation 'Compare with the approved services baseline for this host role; confirm reachability with a network scan inside the authorized scope.' `
        -Reference $ref -Evidence 'Approved port matrix for the host role.'

    # ---- Firewall exposure of every listening port (TCP and UDP, 0-65535) ----
    $fref = 'ISO 27002:2022 8.20, 8.22; CIS Controls v8 4.4, 4.5'
    $reach = @(Add-HAPortExposure -Ports $all -Fw $Firewall)
    If ($null -eq $Firewall -or -not $Firewall.collected) {
        Add-HAFinding -ID 'HA-2003' -Category $cat -Name 'Ports reachable from the network (firewall evaluation)' -Severity Info -Result 'Windows Firewall configuration not collected (see collection errors)' -Reference $fref
    } Else {
        $res = 'No listening port is reachable according to the firewall rules'
        If ($reach.Count) { $res = "$($reach.Count) endpoint(s): " + (Join-HAList ($reach | Sort-Object -Property Protocol, LocalPort | ForEach-Object { "$($_.Protocol)/$($_.LocalPort) $($_.ProcessName)" } | Select-Object -Unique) 30) }
        Add-HAFinding -ID 'HA-2003' -Category $cat -Name 'Ports reachable from the network (firewall evaluation)' -Severity Info -Result $res `
            -Recommendation 'Compare with the approved port matrix; close or restrict (remote address scope) every port without a business need. Confirm with an external scan (-NmapXml).' `
            -Reference $fref -Evidence 'Firewall rule export (Get-NetFirewallRule) and external scan results.'
        $active = @($Firewall.profiles | Where-Object { $_.Name -in $Firewall.activeProfiles })
        $off = @($active | Where-Object { $_.Enabled -ne 'True' })
        $sev = 'Passed'; $res = 'Enabled on active profile(s): ' + ($Firewall.activeProfiles -join ', ')
        If ($off.Count) { $sev = 'High'; $res = 'Disabled on active profile(s): ' + (($off | ForEach-Object { $_.Name }) -join ', ') }
        Add-HAFinding -ID 'HA-2004' -Category $cat -Name 'Windows Firewall enabled on the active network profile' -Severity $sev -Result $res -Recommended 'Enabled, default inbound action Block' `
            -Risk 'With the firewall off, every listening service is reachable by any host on the network.' `
            -Recommendation 'Enable the firewall for all profiles by GPO and allow only the required inbound flows.' -Reference $fref -Evidence 'Get-NetFirewallProfile -PolicyStore ActiveStore.'
        $loose = @($Firewall.rules | Where-Object { $_.Action -eq 'Allow' -and $_.LocalPort -eq 'Any' -and $_.Program -eq 'Any' -and $_.Service -in @('Any', '') -and $_.RemoteAddress -eq 'Any' -and $_.Protocol -in @('Any', 'TCP', 'UDP', '6', '17') })
        $sev = 'Passed'; $res = 'None'
        If ($loose.Count) { $sev = 'Medium'; $res = Join-HAList ($loose | ForEach-Object { "$($_.Name) ($($_.Protocol), profile $($_.Profile), source $($_.Source))" }) 10 }
        Add-HAFinding -ID 'HA-2005' -Category $cat -Name 'Overly permissive inbound allow rules (any port, any program, any source)' -Severity $sev -Result $res -Recommended 'None' `
            -Risk 'Such a rule makes the firewall ineffective: any present or future listening service is exposed.' `
            -Recommendation 'Delete the rule or restrict it to a program, a port and the source addresses that need it.' -Reference $fref -Evidence 'Rule export after remediation.'
    }
    # ---- External scan imported with -NmapXml ----
    If ($Nmap) {
        $open = @($Nmap.ports | Where-Object { $_.State -eq 'open' })
        $localKeys = @{}; foreach ($p in $all) { $localKeys["$($p.Protocol)/$($p.LocalPort)"] = $true }
        $noLocal = @($open | Where-Object { -not $localKeys.ContainsKey("$($_.Protocol)/$($_.Port)") })
        $notSeen = @($reach | Where-Object { $k = "$($_.Protocol)/$($_.LocalPort)"; -not @($Nmap.ports | Where-Object { "$($_.Protocol)/$($_.Port)" -eq $k -and $_.State -eq 'open' }).Count } | Where-Object { $_.Protocol -eq 'TCP' })
        $res = "$($open.Count) port(s) open from the scanner ($($Nmap.scanArgs)). Open but not listening locally: " + $(If ($noLocal.Count) { Join-HAList ($noLocal | ForEach-Object { "$($_.Protocol)/$($_.Port)" }) 15 } Else { 'none' }) +
               '. Reachable per firewall but not seen open: ' + $(If ($notSeen.Count) { Join-HAList ($notSeen | ForEach-Object { "$($_.Protocol)/$($_.LocalPort)" } | Select-Object -Unique) 15 } Else { 'none' })
        Add-HAFinding -ID 'HA-2006' -Category $cat -Name 'External port scan compared with local listeners' -Severity Info -Result $res `
            -Recommendation 'Differences usually come from network filtering or NAT, or from scanning another address: explain each one.' -Reference $fref -Evidence 'nmap XML output attached to the report.'
    }
}

Function Test-HASoftware {
    Param ($Software)
    $cat = 'Installed software'
    $ref = 'ISO 27002:2022 5.9, 8.8, 8.19; CIS Controls v8 2.1, 2.2, 2.3'
    If ($Script:CollectorFailed.ContainsKey('Installed software')) {
        Add-HAFinding -ID 'HA-3000' -Category $cat -Name 'Installed software not collected' -Severity Info -Result 'Collection failed (see collection errors); software could not be assessed' -Reference $ref
        return
    }
    $sw = @($Software)
    foreach ($r in $Script:SoftwareRules) {
        $hits = @($sw | Where-Object { $_.Name -match $r.Pattern })
        If ($r.ContainsKey('FixedVersion')) {
            $hits = @($hits | Where-Object { $_.Version -match '\d' -and (Compare-HAVersion $_.Version $r.FixedVersion) -lt 0 })
        }
        $sev = 'Passed'; $res = 'Not found'
        If ($hits.Count -gt 0) { $sev = $r.Severity; $res = Join-HAList ($hits | ForEach-Object { "$($_.Name) $($_.Version)".Trim() }) }
        $rec = 'Not installed'
        If ($r.ContainsKey('FixedVersion')) { $rec = "Version $($r.FixedVersion) or later" }
        Add-HAFinding -ID $r.ID -Category $cat -Name $r.Name -Severity $sev -Result $res -Recommended $rec `
            -Risk $r.Reason `
            -Recommendation 'Update or uninstall; if the software is required, document the exception with compensating controls and an exit date.' `
            -Reference $ref -Evidence 'Software inventory after remediation; approved software list; exception register.'
    }
    $noPub = @($sw | Where-Object { -not $_.Publisher }).Count
    Add-HAFinding -ID 'HA-3001' -Category $cat -Name 'Installed software inventory' -Severity Info `
        -Result ("{0} product(s) installed ({1} machine-wide, {2} per-user, {3} without publisher)" -f $sw.Count, @($sw | Where-Object { $_.Scope -eq 'Machine' }).Count, @($sw | Where-Object { $_.Scope -eq 'User' }).Count, $noPub) `
        -Recommendation 'Reconcile with the approved software list (whitelist) and the CMDB; per-user installs usually bypass software management.' `
        -Reference $ref -Evidence 'Approved software list and CMDB extract for this host.'
}

Function Test-HAShares {
    Param ($Inv)
    $cat = 'Shares & NTFS'
    $ref = 'ISO 27002:2022 5.15, 8.3; CIS Controls v8 3.3'
    $access = @($Inv.shareAccess)
    $ntfs   = @($Inv.ntfs)
    $fileShares = @($Inv.shares | Where-Object { -not $_.Special -and $_.ShareType -eq 'FileSystemDirectory' })

    $writable = @(); $oneLayer = @(); $readable = @(); $anon = @()
    foreach ($s in $fileShares) {
        $sa = @($access | Where-Object { $_.Share -eq $s.Name -and $_.AccessControlType -eq 'Allow' })
        $na = @($ntfs | Where-Object { $_.Context -eq "Share root ($($s.Name))" })
        $shareW = @($sa | Where-Object { (Test-HABroadSid $_.SID) -and $_.AccessRight -in @('Full', 'Change') }).Count -gt 0
        $shareR = @($sa | Where-Object { Test-HABroadSid $_.SID }).Count -gt 0
        $ntfsW  = @($na | Where-Object { $_.BroadWrite }).Count -gt 0
        $ntfsR  = @($na | Where-Object { $_.BroadRead }).Count -gt 0
        $isAnon = (@($sa | Where-Object { Test-HAAnonymousSid $_.SID }).Count + @($na | Where-Object { $_.Anonymous }).Count) -gt 0
        $label = "$($s.Name) ($($s.Path))"
        If ($isAnon) { $anon += $label }
        If ($shareW -and $ntfsW) { $writable += $label }
        ElseIf ($shareW -xor $ntfsW) {
            $layer = 'share'; If ($ntfsW) { $layer = 'NTFS' }
            $oneLayer += "$label - broad write on $layer level only"
        }
        ElseIf ($shareR -and $ntfsR) { $readable += $label }
    }
    $evShare = 'Get-SmbShareAccess and icacls output of the share root after remediation; data owner approval of the access groups.'
    $sharesOk = ($Inv.Contains('sharesCollected') -and $Inv.sharesCollected)
    If (-not $sharesOk) {
        Add-HAFinding -ID 'HA-4000' -Category $cat -Name 'SMB shares not collected' -Severity Info -Result 'Get-SmbShare failed (see collection errors); share permissions could not be assessed' -Reference $ref
    } Else {

    $sev = 'Passed'; $res = 'None'; If ($writable.Count) { $sev = 'High'; $res = Join-HAList $writable }
    Add-HAFinding -ID 'HA-4001' -Category $cat -Name 'Shares writable by all users (share AND NTFS)' -Severity $sev -Result $res `
        -Recommended 'Write access granted only to named business groups (least privilege)' `
        -Risk 'Any user or compromised account can modify, delete or encrypt the data (ransomware spread) and drop malicious files for other users.' `
        -Recommendation 'Replace Everyone / Authenticated Users / Domain Users by role groups (AGDLP); keep share permissions and NTFS aligned.' `
        -Reference $ref -Evidence $evShare

    $sev = 'Passed'; $res = 'None'; If ($oneLayer.Count) { $sev = 'Low'; $res = Join-HAList $oneLayer }
    Add-HAFinding -ID 'HA-4002' -Category $cat -Name 'Broad write permission on a single layer (share or NTFS)' -Severity $sev -Result $res `
        -Recommended 'Both layers restricted (defence in depth)' `
        -Risk 'Effective access is currently limited by the other layer, but one change on that layer would expose the data.' `
        -Recommendation 'Restrict the permissive layer as well.' -Reference $ref -Evidence $evShare

    $sev = 'Passed'; $res = 'None'; If ($readable.Count) { $sev = 'Medium'; $res = Join-HAList $readable }
    Add-HAFinding -ID 'HA-4003' -Category $cat -Name 'Shares readable by all users' -Severity $sev -Result $res `
        -Recommended 'Read access limited to the groups that need the data (classification-based)' `
        -Risk 'Information disclosure: any account can read the content (credentials in scripts, HR or financial data).' `
        -Recommendation 'Validate with the data owner; restrict if the content is not public internal information.' -Reference $ref -Evidence $evShare

    $sev = 'Passed'; $res = 'None'; If ($anon.Count) { $sev = 'High'; $res = Join-HAList $anon }
    Add-HAFinding -ID 'HA-4004' -Category $cat -Name 'Anonymous or Guest access on a share' -Severity $sev -Result $res `
        -Recommended 'No access for ANONYMOUS LOGON, Guests or the Guest account' `
        -Risk 'Data reachable without authentication.' `
        -Recommendation 'Remove anonymous and guest entries; check "Network access: Restrict anonymous access to Named Pipes and Shares".' -Reference $ref -Evidence $evShare

    Add-HAFinding -ID 'HA-4005' -Category $cat -Name 'Non-administrative SMB shares' -Severity Info `
        -Result $(If ($fileShares.Count) { Join-HAList ($fileShares | ForEach-Object { "$($_.Name) ($($_.Path))" }) 20 } Else { 'None' }) `
        -Recommendation 'Workstations should not host file shares; servers should only host documented shares.' -Reference $ref -Evidence 'Share register with owners.'
    }

    # Writable system locations => local privilege escalation
    $evAcl = 'icacls output of the listed folders after remediation.'
    $svcOk = ($Inv.Contains('servicesCollected') -and $Inv.servicesCollected)
    $svcW = @($ntfs | Where-Object { $_.BroadWrite -and $_.Context -like 'Service folder*' })
    $sev = 'Passed'; $res = 'None'
    If (-not $svcOk) { $sev = 'Info'; $res = 'Services not enumerated (see collection errors)' }
    ElseIf ($svcW.Count) { $sev = 'High'; $res = Join-HAList (@($svcW | ForEach-Object { "$($_.Path) [$($_.Identity): $($_.Rights)] - $($_.Context)" } | Select-Object -Unique)) }
    Add-HAFinding -ID 'HA-4101' -Category $cat -Name 'Service executable folders writable by non-administrators' -Severity $sev -Result $res `
        -Recommended 'Only Administrators, SYSTEM and TrustedInstaller can write in service folders' `
        -Risk 'Any user can replace the service binary or plant a DLL and execute code as the service account (often LocalSystem): local privilege escalation.' `
        -Recommendation 'Remove write rights of Users / Authenticated Users / Everyone (icacls <dir> /remove:g *S-1-5-32-545 ...), reinstall the software in Program Files.' `
        -Reference 'ISO 27002:2022 8.2, 8.9; CIS Controls v8 3.3, 4.1' -Evidence $evAcl

    $pathW = @($ntfs | Where-Object { $_.BroadWrite -and $_.Context -eq 'System PATH entry' })
    $sev = 'Passed'; $res = 'None'
    If (@($ntfs | Where-Object { $_.Context -eq 'System PATH entry' }).Count -eq 0) { $sev = 'Info'; $res = 'No PATH folder ACL could be read (see collection errors)' }
    ElseIf ($pathW.Count) { $sev = 'High'; $res = Join-HAList (@($pathW | ForEach-Object { "$($_.Path) [$($_.Identity): $($_.Rights)]" } | Select-Object -Unique)) }
    Add-HAFinding -ID 'HA-4102' -Category $cat -Name 'System PATH folders writable by non-administrators' -Severity $sev -Result $res `
        -Recommended 'No user-writable folder in the machine PATH' `
        -Risk 'DLL/binary planting: privileged processes searching the PATH can load attacker files (privilege escalation).' `
        -Recommendation 'Remove the folder from the machine PATH or remove the broad write rights.' `
        -Reference 'ISO 27002:2022 8.9; CIS Controls v8 4.1' -Evidence $evAcl

    $custW = @($ntfs | Where-Object { $_.BroadWrite -and $_.Context -eq 'Custom / Program Files path' })
    $sev = 'Passed'; $res = 'None'
    If (@($ntfs | Where-Object { $_.Context -eq 'Custom / Program Files path' }).Count -eq 0) { $sev = 'Info'; $res = 'No folder ACL could be read (see collection errors)' }
    ElseIf ($custW.Count) { $sev = 'Medium'; $res = Join-HAList (@($custW | ForEach-Object { "$($_.Path) [$($_.Identity): $($_.Rights)]" } | Select-Object -Unique)) }
    Add-HAFinding -ID 'HA-4103' -Category $cat -Name 'Program Files / audited paths writable by all users' -Severity $sev -Result $res `
        -Recommended 'Default Windows ACLs (Users: Read & Execute)' `
        -Risk 'Binaries or configuration files can be tampered with by any user. Note: ProgramData grants users "create" rights by default; review the sub-folders.' `
        -Recommendation 'Restore restrictive ACLs; investigate which installer changed them.' `
        -Reference 'ISO 27002:2022 8.9; CIS Controls v8 3.3' -Evidence $evAcl

    $unq = @($Inv.unquoted)
    $sev = 'Passed'; $res = 'None'
    If (-not $svcOk) { $sev = 'Info'; $res = 'Services not enumerated (see collection errors)' }
    ElseIf ($unq.Count) { $sev = 'Medium'; $res = Join-HAList ($unq | ForEach-Object { "$($_.Service): $($_.PathName)" }) }
    Add-HAFinding -ID 'HA-4104' -Category $cat -Name 'Unquoted service paths containing spaces' -Severity $sev -Result $res `
        -Recommended 'Service ImagePath quoted' `
        -Risk 'If an intermediate folder is writable, Windows may start a planted executable (e.g. C:\Program.exe) as the service account.' `
        -Recommendation 'Quote the ImagePath in HKLM\SYSTEM\CurrentControlSet\Services\<service>.' `
        -Reference 'ISO 27002:2022 8.9; CIS Controls v8 4.1' -Evidence 'Service ImagePath values after correction.'
}

Function Test-HAAuditPolicy {
    <#
    .SYNOPSIS
        Exhaustive audit policy review: 59 advanced subcategories + 9 basic categories, with the
        GPO behind each setting, the CIS Level 1 value for the host role and a status.
        Fills $Inv.audit (report table) and returns compliance counters.
    #>
    Param ($Inv)
    $cat = 'Logging & detection'
    $ref = 'CIS Benchmarks (Windows 11 / Windows Server 2022) section 17, Level 1; ISO 27002:2022 8.15; CIS Controls v8 8.2, 8.5'
    $isDc = ($Script:Context.domainRoleId -ge 4)
    $roleTxt = $(If ($isDc) { 'domain controller' } Else { 'workstation / member server' })
    $vt = $Script:AuditValueText
    $raw = @{}
    foreach ($a in @($Inv.auditRaw)) { If ("$($a.Value)" -match '^\d$') { $raw[[string]$a.Guid] = [int]$a.Value } }
    $src = $Inv.auditSources
    $hasSrc = ($null -ne $src)
    $rows = @(); $required = 0; $ok = 0; $noisy = @()

    # ---- Basic categories first (as displayed in a GPO report: [Simple Audit]) ----
    $basicConfigured = @()
    $override = $Inv.legacyOverride
    foreach ($key in $Script:BasicAuditCategories.Keys) {
        $val = $null
        If ($Inv.basicAvailable -and $Inv.basicAudit.Contains($key)) { $val = [int]$Inv.basicAudit[$key] }
        $policy = 'Not configured'
        If ($hasSrc -and $src.Basic.ContainsKey($key)) { $policy = $src.Basic[$key].Gpo; If ($null -eq $val) { $val = $src.Basic[$key].Value } }
        ElseIf ($val) { $policy = $(If ($hasSrc) { 'Local policy' } Else { 'Local policy or GPO (gpresult not available)' }) }
        $status = 'Not configured'
        If ($null -eq $val) { $status = 'Not collected' }
        ElseIf ($val -gt 0) {
            $basicConfigured += $Script:BasicAuditCategories[$key]
            $status = $(If ($override -eq 1) { 'Ignored (subcategory override enabled)' } Else { 'Applied - overrides subcategories' })
        }
        $rows += [pscustomobject][ordered]@{
            PolicyName = $policy; Category = '[Simple Audit]'; Setting = $Script:BasicAuditCategories[$key]
            Value = $(If ($null -eq $val) { '?' } Else { $vt[$val] }); Recommended = 'Not configured (use advanced audit)'; Status = $status; Events = ''; Guid = ''
        }
    }

    # ---- Advanced subcategories ----
    foreach ($e in $Script:AuditSubcategories) {
        $cis = [int]$e.Cis
        If ($e.DcOnly -and -not $isDc) { $cis = 0 }
        $val = $null; If ($Inv.auditAvailable) { $val = 0; If ($raw.ContainsKey($e.Guid)) { $val = $raw[$e.Guid] } }
        $policy = 'Not configured'
        If ($hasSrc -and $src.Advanced.ContainsKey($e.Guid)) { $policy = $src.Advanced[$e.Guid].Gpo }
        ElseIf ($val) { $policy = $(If ($hasSrc) { 'Local policy' } Else { 'Local policy or GPO (gpresult not available)' }) }
        If ($null -eq $val) { $status = 'Not collected' }
        ElseIf ($cis -gt 0) {
            $required++
            If (($val -band $cis) -eq $cis) { $status = 'Compliant'; $ok++ }
            ElseIf ($val -eq 0) { $status = 'Missing' }
            Else { $status = 'Insufficient' }
        }
        ElseIf ($val -band $e.Noisy) { $status = 'Noisy - review' }
        ElseIf ($val -gt 0) { $status = 'Enabled (not required)' }
        Else { $status = 'Not required' }
        If ($null -ne $val -and ($val -band $e.Noisy)) { $noisy += "$($e.Name) ($($vt[$val]))" }
        $recTxt = $(If ($cis -gt 0) { $vt[$cis] + $(If ($e.DcOnly) { ' (DC)' } Else { '' }) } ElseIf ($e.DcOnly -and -not $isDc) { 'DC only' } Else { '-' })
        $rows += [pscustomobject][ordered]@{
            PolicyName = $policy; Category = $e.Category; Setting = $e.Name
            Value = $(If ($null -eq $val) { '?' } Else { $vt[$val] }); Recommended = $recTxt; Status = $status; Events = $e.Events; Guid = $e.Guid
        }
        # One finding per subcategory required by CIS for this role
        If ($cis -gt 0) {
            If ($null -eq $val) {
                Add-HAFinding -ID $e.Id -Category $cat -Name "Audit policy: $($e.Name)" -Severity Info -Result 'Not collected (auditpol requires administrator rights)' -Recommended $vt[$cis] -Reference $ref
            } Else {
                $sev = $(If ($status -eq 'Compliant') { 'Passed' } Else { 'Medium' })
                Add-HAFinding -ID $e.Id -Category $cat -Name "Audit policy: $($e.Name)" -Severity $sev `
                    -Result "$($vt[$val]) (source: $policy)" -Recommended "$($vt[$cis]) or more (CIS L1, $roleTxt)" `
                    -Risk "Events $($e.Events) are not generated as required: the related activity ($($e.Category)) cannot be detected or investigated." `
                    -Recommendation "Set '$($e.Category) > $($e.Name)' to '$($vt[$cis])' in the audit GPO (Computer Configuration > Policies > Windows Settings > Security Settings > Advanced Audit Policy Configuration)." `
                    -Reference $ref -Evidence 'auditpol /get /category:* output and GPO report (gpresult /h) after remediation.'
            }
        }
    }
    $Inv.audit = $rows

    If (-not $Inv.auditAvailable) { return @{ Required = $required; Ok = $ok } }

    # HA-5180 High-volume subcategories
    $sev = 'Passed'; $res = 'None'
    If ($noisy.Count) { $sev = 'Low'; $res = Join-HAList $noisy }
    Add-HAFinding -ID 'HA-5180' -Category $cat -Name 'High-volume audit subcategories enabled' -Severity $sev -Result $res `
        -Recommended 'No Auditing, or enabled only on targeted servers with a documented use case' `
        -Risk 'Very noisy subcategories flood the Security log and the SIEM: older useful events are overwritten sooner and licence/storage costs increase.' `
        -Recommendation 'Disable them in the GPO (e.g. Non Sensitive Privilege Use, Filtering Platform Connection/Packet Drop, Handle Manipulation, Detailed File Share Success) unless a specific detection needs them.' `
        -Reference $ref -Evidence 'GPO report; Security log events per hour before/after.'

    # HA-5181 Force subcategory override
    $sev = 'Passed'; $res = 'Enabled (SCENoApplyLegacyAuditPolicy = 1)'
    If ($override -ne 1) {
        $sev = 'Medium'
        $res = $(If ($null -eq $override) { 'Not set' } Else { "SCENoApplyLegacyAuditPolicy = $override" })
    }
    Add-HAFinding -ID 'HA-5181' -Category $cat -Name 'Audit: Force audit policy subcategory settings to override category settings' -Severity $sev -Result $res `
        -Recommended 'Enabled' `
        -Risk 'Without this option, basic audit categories can override the advanced subcategory configuration: the effective audit policy is unpredictable.' `
        -Recommendation 'Security Options: "Audit: Force audit policy subcategory settings (Windows Vista or later) to override audit policy category settings" = Enabled, in the same GPO as the advanced audit policy.' `
        -Reference 'CIS Benchmarks 2.3.2.1; ISO 27002:2022 8.15' -Evidence 'Registry HKLM\SYSTEM\CurrentControlSet\Control\Lsa\SCENoApplyLegacyAuditPolicy = 1.'

    # HA-5182 Basic categories configured alongside advanced audit
    If ($Inv.basicAvailable) {
        $sev = 'Passed'; $res = 'No basic audit category configured'
        If ($basicConfigured.Count) {
            $sev = $(If ($override -eq 1) { 'Low' } Else { 'Medium' })
            $res = 'Configured: ' + (Join-HAList $basicConfigured) + $(If ($override -eq 1) { ' (currently ignored because the override is enabled)' } Else { ' (applied: they override the subcategories)' })
        }
        Add-HAFinding -ID 'HA-5182' -Category $cat -Name 'Basic and advanced audit policies mixed' -Severity $sev -Result $res `
            -Recommended 'Only the advanced audit policy is configured' `
            -Risk 'Microsoft recommends not mixing both. If the override is ever disabled, a broad basic category (e.g. "Audit object access: Success and Failure") enables every subcategory of that category, including very noisy ones.' `
            -Recommendation 'Remove the [Simple Audit] settings from the GPO (Local Policies > Audit Policy = Not Defined) and keep the equivalent advanced subcategories.' `
            -Reference 'ISO 27002:2022 8.15; Microsoft advanced security audit policy guidance' -Evidence 'GPO report without "Audit Policy" (basic) settings.'
    }

    # HA-5183 Summary
    $gpos = 'gpresult not available (workgroup host or error)'
    If ($hasSrc) { $gpos = 'GPOs setting audit: ' + (Join-HAList (@($src.Advanced.Values | ForEach-Object { $_.Gpo }) + @($src.Basic.Values | ForEach-Object { $_.Gpo }) | Sort-Object -Unique)) }
    Add-HAFinding -ID 'HA-5183' -Category $cat -Name 'Audit policy compliance summary' -Severity Info `
        -Result "$ok/$required subcategories compliant with CIS L1 for a $roleTxt; $(@($rows | Where-Object { $_.Status -eq 'Missing' }).Count) missing, $(@($rows | Where-Object { $_.Status -eq 'Insufficient' }).Count) insufficient, $($noisy.Count) noisy. $gpos" `
        -Recommendation 'Use the exhaustive audit policy table of the report to update the audit GPO.' -Reference $ref -Evidence 'Exported audit policy table (CSV) attached to the report.'
    return @{ Required = $required; Ok = $ok }
}

Function Test-HALogging {
    Param ($Inv)
    $cat = 'Logging & detection'
    $ref = 'ISO 27002:2022 8.15, 8.16; CIS Controls v8 8.2, 8.3, 8.5, 8.9'
    $logs = @($Inv.eventLogs)
    Function Get-Log([string] $n) { return @($logs | Where-Object { $_.LogName -eq $n }) | Select-Object -First 1 }

    # HA-5001 Security log size
    $sec = Get-Log 'Security'
    If ($null -eq $sec) {
        Add-HAFinding -ID 'HA-5001' -Category $cat -Name 'Security log maximum size' -Severity Info -Result 'Not readable (run as administrator)' -Reference $ref
    } Else {
        $sev = 'Passed'; If ($sec.MaxSizeKB -lt 196608) { $sev = 'Medium' }
        Add-HAFinding -ID 'HA-5001' -Category $cat -Name 'Security log maximum size' -Severity $sev -Result "$($sec.MaxSizeKB) KB ($($sec.LogMode))" `
            -Recommended '>= 196,608 KB (CIS benchmark); larger if events are not forwarded' `
            -Risk 'A small log is overwritten within hours or days on a busy host: the evidence of an intrusion is lost before it is investigated.' `
            -Recommendation 'Set "Security: Specify the maximum log file size (KB)" by GPO to at least 196,608 KB and forward events to a SIEM.' `
            -Reference $ref -Evidence 'wevtutil gl Security output; GPO report.'
    }

    # HA-5002 System / Application size
    $small = @($logs | Where-Object { $_.LogName -in @('System', 'Application') -and $_.MaxSizeKB -lt 32768 })
    $sev = 'Passed'; $res = 'System and Application >= 32,768 KB'
    If ($logs.Count -eq 0) { $sev = 'Info'; $res = 'No event channel could be read (see collection errors)' }
    ElseIf ($small.Count) { $sev = 'Low'; $res = Join-HAList ($small | ForEach-Object { "$($_.LogName): $($_.MaxSizeKB) KB" }) }
    Add-HAFinding -ID 'HA-5002' -Category $cat -Name 'System and Application log maximum size' -Severity $sev -Result $res `
        -Recommended '>= 32,768 KB each (CIS benchmark)' -Risk 'Short retention of service, crash and application events.' `
        -Recommendation 'Increase the maximum size by GPO.' -Reference $ref -Evidence 'wevtutil gl System / Application output.'

    # HA-5101..5159 exhaustive audit policy (59 subcategories) + HA-5180..5183
    $auditStats = Test-HAAuditPolicy -Inv $Inv

    # HA-5003 Command line in 4688
    $sev = 'Passed'; If (-not $Inv.cmdLine) { $sev = 'Medium' }
    Add-HAFinding -ID 'HA-5003' -Category $cat -Name 'Command line included in process creation events' -Severity $sev `
        -Result $(If ($Inv.cmdLine) { 'Enabled' } Else { 'Not enabled' }) -Recommended 'ProcessCreationIncludeCmdLine_Enabled = 1' `
        -Risk 'Event 4688 without the command line hides most attacker activity (encoded PowerShell, LOLBins arguments).' `
        -Recommendation 'Enable "Include command line in process creation events" (Administrative Templates > System > Audit Process Creation).' `
        -Reference 'ISO 27002:2022 8.15; CIS Controls v8 8.8' -Evidence 'Registry value or GPO report; sample 4688 event with command line.'

    # HA-5004 Sysmon
    $sev = 'Passed'; If (-not $Inv.sysmonInstalled) { $sev = 'Low' }
    If ($logs.Count -eq 0) { $sev = 'Info' }
    Add-HAFinding -ID 'HA-5004' -Category $cat -Name 'Sysmon installed' -Severity $sev `
        -Result $(If ($Inv.sysmonInstalled) { 'Sysmon operational log present' } Else { 'Not detected' }) -Recommended 'Sysmon with a maintained configuration, or equivalent EDR telemetry' `
        -Risk 'Native logs lack network connections per process, hashes, DLL loads and registry persistence details.' `
        -Recommendation 'Deploy Sysmon with a reviewed configuration (e.g. SwiftOnSecurity / Olaf Hartong modular) if no EDR provides this telemetry.' `
        -Reference 'ISO 27002:2022 8.16; CIS Controls v8 8.5' -Evidence 'Sysmon service status and configuration hash.'

    # HA-5005 Central collection
    $agents = @($Inv.agents)
    $fwd = @($agents | Where-Object { $_.Role -eq 'Log forwarder / SIEM' -and $_.Status -eq 'Running' })
    $edrRunning = @($agents | Where-Object { $_.Role -eq 'EDR / AV' -and $_.Status -eq 'Running' -and $_.Service -ne 'WinDefend' })
    $collect = @()
    If ($Inv.wef.Configured) { $collect += 'Windows Event Forwarding -> ' + (Join-HAList $Inv.wef.Managers 3) }
    $collect += @($fwd | ForEach-Object { "$($_.Product) (running)" })
    If ($collect.Count -gt 0) { $sev = 'Passed'; $res = Join-HAList $collect }
    ElseIf ($edrRunning.Count -gt 0) { $sev = 'Medium'; $res = 'No Windows event forwarding; only EDR telemetry: ' + (Join-HAList ($edrRunning | ForEach-Object { $_.Product })) }
    Else { $sev = 'High'; $res = 'No WEF subscription and no running SIEM agent detected: logs stay on the host' }
    $agentsOk = (-not $Inv.Contains('agentsCollected')) -or $Inv.agentsCollected
    If (-not $agentsOk -and $collect.Count -eq 0) { $sev = 'Info'; $res = 'Services not enumerated (see collection errors): log collection could not be assessed' }
    Add-HAFinding -ID 'HA-5005' -Category $cat -Name 'Central collection of Windows event logs' -Severity $sev -Result $res `
        -Recommended 'Security events forwarded in near real time to a SIEM (WEF or agent)' `
        -Risk 'Local logs can be cleared by an attacker with admin rights and are never correlated: no alert can be raised.' `
        -Recommendation 'Forward at least the Security, System, PowerShell and Sysmon logs to the SIEM; monitor the forwarding health.' `
        -Reference 'ISO 27002:2022 8.15, 8.16; CIS Controls v8 8.9, 13.1' -Evidence 'SIEM search showing events from this host received within the last 24 hours; agent/WEF configuration.'

    # HA-5006 EDR / AV
    $def = $Inv.defender
    $defActive = ($def.Available -and $def.RealTime -and $def.RunningMode -match 'Normal')
    If ($edrRunning.Count -gt 0) { $sev = 'Passed'; $res = Join-HAList ($edrRunning | ForEach-Object { $_.Product }) ; If ($defActive) { $res += '; Microsoft Defender Antivirus active' } }
    ElseIf ($defActive) {
        $sense = @($agents | Where-Object { $_.Service -eq 'Sense' -and $_.Status -eq 'Running' }).Count -gt 0
        If ($sense) { $sev = 'Passed'; $res = 'Microsoft Defender Antivirus + Defender for Endpoint (Sense running)' }
        Else { $sev = 'Low'; $res = 'Microsoft Defender Antivirus active, no EDR detected (Sense not running)' }
    }
    ElseIf ($def.Available) { $sev = 'High'; $res = "Defender real-time protection: $($def.RealTime), mode: $($def.RunningMode); no other active agent detected" }
    ElseIf (-not $agentsOk) { $sev = 'Info'; $res = 'Services and Defender status not readable (see collection errors)' }
    Else { $sev = 'Critical'; $res = 'No active anti-malware or EDR detected' }
    If (@($Inv.securityCenterAV).Count -gt 0) { $res += ' | Security Center: ' + (Join-HAList $Inv.securityCenterAV 5) }
    Add-HAFinding -ID 'HA-5006' -Category $cat -Name 'Anti-malware / EDR protection active' -Severity $sev -Result $res `
        -Recommended 'An EDR (or at least an anti-malware with real-time protection) running and reporting to a console' `
        -Risk 'Without EDR, malware execution and attacker techniques are neither blocked nor reported.' `
        -Recommendation 'Deploy and onboard the corporate EDR; verify the host appears healthy in the EDR console.' `
        -Reference 'ISO 27002:2022 8.7, 8.16; CIS Controls v8 10.1, 13.7' -Evidence 'EDR console screenshot showing the host online with a recent check-in.'

    # HA-5007 Defender signatures age
    If ($defActive) {
        $sev = 'Passed'; If ($def.SignatureAgeDays -gt 7) { $sev = 'Medium' }
        Add-HAFinding -ID 'HA-5007' -Category $cat -Name 'Microsoft Defender signature age' -Severity $sev -Result $(If ($null -ne $def.SignatureAgeDays) { "$($def.SignatureAgeDays) day(s)" } Else { 'n/a' }) -Recommended '<= 7 days (daily updates expected)' `
            -Risk 'Outdated signatures miss recent malware.' -Recommendation 'Check WSUS/Intune/Internet update path for definitions.' `
            -Reference 'ISO 27002:2022 8.7; CIS Controls v8 10.2' -Evidence 'Get-MpComputerStatus output.'
    }

    # HA-5008 Log clearing
    $cl = @($Inv.cleared)
    $sev = 'Passed'; $res = 'No log clearing event in the last 30 days'
    If ($cl.Count) { $sev = 'High'; $res = Join-HAList ($cl | ForEach-Object { "$($_.Time) $($_.LogName) (event $($_.EventId)) by $($_.User)" }) }
    If ($null -eq $sec) { $sev = 'Info'; $res = 'Not verifiable (Security log not readable)' }
    Add-HAFinding -ID 'HA-5008' -Category $cat -Name 'Event log cleared in the last 30 days' -Severity $sev -Result $res -Recommended 'No unexplained log clearing' `
        -Risk 'Clearing logs is a classic anti-forensics technique (MITRE ATT&CK T1070.001).' `
        -Recommendation 'Investigate each event with the account owner; alert on events 1102 and 104 in the SIEM.' `
        -Reference 'ISO 27002:2022 8.15, 5.25' -Evidence 'Justification (change ticket) or incident investigation report.'

    # HA-5010 Security log activity
    If ($null -ne $sec) {
        $sev = 'Passed'; $res = "Last event: $($sec.LastEvent) ($($sec.LastEventAgeHours) h ago), $($sec.RecordCount) records"
        If ($null -eq $sec.LastEventAgeHours -or $sec.LastEventAgeHours -gt 24) { $sev = 'High'; If ($null -eq $sec.LastEventAgeHours) { $res = 'Security log is empty' } }
        Add-HAFinding -ID 'HA-5010' -Category $cat -Name 'Security log is producing events' -Severity $sev -Result $res -Recommended 'Events within the last 24 hours' `
            -Risk 'An empty or silent Security log means auditing is disabled or the log was tampered with.' `
            -Recommendation 'Check the audit policy, the EventLog service and possible tampering.' -Reference $ref -Evidence 'wevtutil qe Security /c:5 /rd:true output.'
    }

    # HA-5009 Alerting (cannot be proven from the endpoint)
    Add-HAFinding -ID 'HA-5009' -Category $cat -Name 'Alerting on security events (to verify on the SIEM / EDR)' -Severity Info `
        -Result 'Not verifiable from the host. Collection evidence is reported in HA-5005 and HA-5006.' `
        -Recommended 'Use cases implemented and tested: admin group changes (4732), account creation (4720), log cleared (1102), service install (4697/7045), brute force (4625)' `
        -Risk 'Logs collected without detection rules do not lead to any response.' `
        -Recommendation 'Ask the SOC for the list of active rules for Windows endpoints and run a controlled test (e.g. -EmitCanaryEvent, or creation/deletion of a test local account with the client''s approval).' `
        -Reference 'ISO 27002:2022 8.16, 5.24, 5.26; CIS Controls v8 8.11, 13.1' `
        -Evidence 'SIEM query returning the canary token; alert ticket raised by the test; detection rule list with owners.'

    # ------------------------------------------------------------------
    # Event types: which detection events are produced, observed and forwarded
    # ------------------------------------------------------------------
    $settingByGuid = @{}
    foreach ($a in @($Inv.auditRaw)) { If ("$($a.Value)" -match '^\d$') { $settingByGuid[[string]$a.Guid] = [int]$a.Value } }
    $logByName = @{}
    foreach ($l in $logs) { $logByName[$l.LogName] = $l }
    $statsByKey = @{}
    foreach ($s in @($Inv.eventStats)) { $statsByKey["$($s.LogName)|$($s.EventId)"] = $s }
    $sampled = @{}
    foreach ($s in @($Inv.eventSampling)) { If (-not $s.Error) { $sampled[$s.LogName] = $true } }
    $psl = $Inv.psLogging
    If ($null -eq $psl) { $psl = @{ ScriptBlock = $false; Module = $false; Transcription = $false } }

    # Forwarding resolution per channel
    $fwRecords = @($Inv.forwarders)
    $parsedRunning = @($fwRecords | Where-Object { $_.Status -eq 'Parsed' -and $_.AgentRunning })
    $fwdAll = @($parsedRunning | Where-Object { $_.AllChannels }).Count -gt 0
    $fwdSet = @{}
    foreach ($r in $parsedRunning) { foreach ($c in @($r.Channels)) { If ($c) { $fwdSet[[string]$c] = $r.Agent } } }
    $unknownCollector = [bool]$Inv.wef.Configured -or (@($fwRecords | Where-Object { $_.Status -ne 'Parsed' -and $_.AgentRunning }).Count -gt 0)
    $resolveFwd = {
        Param ([string] $LogName)
        If ($fwdSet.ContainsKey($LogName)) { return "Yes ($($fwdSet[$LogName]))" }
        If ($fwdAll) { return 'Yes (all channels)' }
        If ($unknownCollector) { return 'Unknown (WEF / centrally managed agent)' }
        If ($parsedRunning.Count -gt 0) { return 'No' }
        return 'No collector'
    }

    $coverage = @()
    foreach ($k in $Script:KeyEvents) {
        If ($k.ContainsKey('DcOnly') -and $k.DcOnly -and $Script:Context.domainRoleId -lt 4) { continue }
        $log = $null; If ($logByName.ContainsKey($k.Log)) { $log = $logByName[$k.Log] }
        $channelOn = ($null -ne $log -and $log.Enabled)
        $enabled = $null; $source = ''
        Switch ($k.Req) {
            'Audit' {
                If (-not $Inv.auditAvailable) { $source = "Audit: $($k.Sub) (not collected)" }
                Else {
                    $v = 0; If ($settingByGuid.ContainsKey($k.Guid)) { $v = $settingByGuid[$k.Guid] }
                    $enabled = (($v -band $k.Bit) -ne 0)
                    $what = 'Success'; If ($k.Bit -eq 2) { $what = 'Failure' }
                    $source = "Audit: $($k.Sub) / $what (" + $(If ($enabled) { 'enabled' } Else { 'not enabled' }) + ')'
                }
            }
            'Always'      { $enabled = $channelOn; $source = 'Always logged when the channel is enabled' }
            'Channel'     { $enabled = $channelOn; $source = 'Operational channel ' + $(If ($channelOn) { 'enabled' } Else { 'disabled or missing' }) }
            'Sysmon'      { $enabled = [bool]$Inv.sysmonInstalled; $source = 'Sysmon ' + $(If ($Inv.sysmonInstalled) { 'installed (depends on its configuration)' } Else { 'not installed' }) }
            'ScriptBlock' { $enabled = [bool]$psl.ScriptBlock; $source = 'PowerShell Script Block Logging ' + $(If ($psl.ScriptBlock) { 'enabled' } Else { 'not enabled (only "suspicious" blocks are logged)' }) }
            'Module'      { $enabled = [bool]$psl.Module; $source = 'PowerShell Module Logging ' + $(If ($psl.Module) { 'enabled' } Else { 'not enabled' }) }
            'Defender'    { $enabled = ([bool]$Inv.defender.Available -and $channelOn); $source = 'Microsoft Defender Antivirus ' + $(If ($Inv.defender.Available) { 'present' } Else { 'not present' }) }
        }
        $stat = $null; If ($statsByKey.ContainsKey("$($k.Log)|$($k.Id)")) { $stat = $statsByKey["$($k.Log)|$($k.Id)"] }
        # The current setting wins: events seen earlier in the window do not mean new ones will be
        # generated once the audit setting has been turned off.
        If ($stat -and $enabled -eq $false -and $k.Req -ne 'Sysmon') { $source += ' - events seen earlier in the window, the setting has been turned off since' }
        If ($stat -and -not ($enabled -eq $false -and $k.Req -ne 'Sysmon')) { $status = 'Collected' }
        ElseIf ($enabled -eq $true -and $sampled.ContainsKey($k.Log)) { $status = 'Enabled - none in window' }
        ElseIf ($enabled -eq $true) { $status = 'Enabled - not sampled' }
        ElseIf ($k.Req -eq 'Sysmon' -and -not $Inv.sysmonInstalled) { $status = 'Optional - Sysmon not installed' }
        ElseIf ($enabled -eq $false) { $status = 'Not enabled' }
        Else { $status = 'Unknown' }
        $coverage += [pscustomobject][ordered]@{
            Status = $status; LogName = $k.Log; Channel = (Get-HALogShortName $k.Log); EventId = $k.Id; Event = $k.Event; UseCase = $k.UseCase
            Count = $(If ($stat) { $stat.Count } Else { 0 }); LastSeen = $(If ($stat) { $stat.Newest } Else { $null })
            Source = $source; Forwarded = (& $resolveFwd $k.Log); Critical = ($k.ContainsKey('Critical') -and $k.Critical)
        }
    }
    $Inv.coverage = $coverage

    $keyIds = @{}
    foreach ($k in $Script:KeyEvents) { $keyIds["$($k.Log)|$($k.Id)"] = $true }
    $fwdByLog = @{}
    $Inv.eventTypes = @(@($Inv.eventStats) | ForEach-Object {
        $key = "$($_.LogName)|$($_.EventId)"
        $desc = ''; If ($Script:EventDescriptions.ContainsKey($key)) { $desc = $Script:EventDescriptions[$key] }
        If (-not $fwdByLog.ContainsKey($_.LogName)) { $fwdByLog[$_.LogName] = (& $resolveFwd $_.LogName) }
        [pscustomobject][ordered]@{
            LogName = $_.LogName; Channel = (Get-HALogShortName $_.LogName); EventId = $_.EventId; Description = $desc
            Count = $_.Count; Newest = $_.Newest; Oldest = $_.Oldest; KeyEvent = $keyIds.ContainsKey($key); Forwarded = $fwdByLog[$_.LogName]
        }
    } | Sort-Object -Property @{ Expression = 'Count'; Descending = $true })

    # HA-5011 Key detection events that cannot be generated
    $notEnabled = @($coverage | Where-Object { $_.Status -eq 'Not enabled' })
    $critMissing = @($notEnabled | Where-Object { $_.Critical })
    $sev = 'Passed'; $res = "All $(@($coverage | Where-Object { $_.Status -notlike 'Optional*' }).Count) applicable key events can be generated"
    If ($notEnabled.Count -gt 0) {
        $sev = 'Medium'; If ($critMissing.Count -gt 0) { $sev = 'High' }
        $res = "$($notEnabled.Count)/$(@($coverage | Where-Object { $_.Status -notlike 'Optional*' }).Count) cannot be generated: " + (Join-HAList ($notEnabled | ForEach-Object { "$($_.Channel) $($_.EventId) $($_.Event)" }) 15)
    }
    If (-not $Inv.auditAvailable -and $notEnabled.Count -eq 0) { $sev = 'Info'; $res = 'Audit policy not collected (run as administrator); see the coverage table' }
    If ($logs.Count -eq 0) { $sev = 'Info'; $res = 'No event channel could be read (see collection errors)' }
    Add-HAFinding -ID 'HA-5011' -Category $cat -Name 'Key detection events that the host cannot generate' -Severity $sev -Result $res `
        -Recommended 'Every key event of the coverage table can be generated (audit policy, PowerShell logging, operational channels, Sysmon/EDR)' `
        -Risk 'An event that is never generated can never be collected, correlated or alerted on: the corresponding attack technique stays invisible.' `
        -Recommendation 'Enable the missing sources listed in the "Event types collected" table (Advanced Audit Policy, Script Block Logging, operational channels, Sysmon).' `
        -Reference 'ISO 27002:2022 8.15, 8.16; CIS Controls v8 8.2, 8.5, 8.8' -Evidence 'Coverage table re-run after remediation; sample of each event in the SIEM.'

    # HA-5012 Key channels forwarded to the SIEM
    $interest = @('Security', 'System', 'Microsoft-Windows-PowerShell/Operational')
    If ($Inv.sysmonInstalled) { $interest += 'Microsoft-Windows-Sysmon/Operational' }
    If ($Inv.defender.Available) { $interest += 'Microsoft-Windows-Windows Defender/Operational' }
    If ($parsedRunning.Count -gt 0) {
        $missing = @($interest | Where-Object { -not $fwdAll -and -not $fwdSet.ContainsKey($_) })
        $sev = 'Passed'; $res = 'Forwarded: ' + (Join-HAList ($interest | ForEach-Object { Get-HALogShortName $_ }))
        If ($missing.Count -gt 0) {
            $sev = 'Medium'; If ($missing -contains 'Security') { $sev = 'High' }
            $res = 'Not forwarded: ' + (Join-HAList ($missing | ForEach-Object { Get-HALogShortName $_ })) + ' | forwarded: ' + (Join-HAList @($fwdSet.Keys | ForEach-Object { Get-HALogShortName $_ }))
        }
    } ElseIf ($unknownCollector) {
        $sev = 'Info'; $res = 'A collector is configured (WEF or centrally managed agent) but its channel list is not readable on the host'
    } Else {
        $sev = 'Info'; $res = 'No running log collector (see HA-5005)'
    }
    Add-HAFinding -ID 'HA-5012' -Category $cat -Name 'Key event channels forwarded to the SIEM' -Severity $sev -Result $res `
        -Recommended ('Forwarded: ' + (($interest | ForEach-Object { Get-HALogShortName $_ }) -join ', ')) `
        -Risk 'Channels kept only locally cannot raise alerts and are lost if the attacker clears them.' `
        -Recommendation 'Add the missing channels to the forwarder configuration / WEF subscription; for centrally managed agents, obtain the collection policy from the SOC.' `
        -Reference 'ISO 27002:2022 8.15, 8.16; CIS Controls v8 8.9' -Evidence 'Forwarder configuration or WEF subscription listing the channels; SIEM search per channel for this host.'

    # HA-5013 Plain-text secrets in forwarder configuration
    $secrets = @($fwRecords | ForEach-Object { @($_.Secrets) } | Where-Object { $_ })
    $parsedAny = @($fwRecords | Where-Object { $_.Status -eq 'Parsed' }).Count -gt 0
    If ($secrets.Count -gt 0 -or $parsedAny) {
        $sev = 'Passed'; $res = 'No plain-text secret found in the parsed configurations'
        If ($secrets.Count -gt 0) { $sev = 'High'; $res = 'Plain-text secret present (value not reproduced): ' + (Join-HAList ($secrets | ForEach-Object { "$($_.File) -> $($_.Key)" })) }
        Add-HAFinding -ID 'HA-5013' -Category $cat -Name 'Plain-text secrets in log forwarder configuration' -Severity $sev -Result $res `
            -Recommended 'Secrets stored in the agent keystore / encrypted form' `
            -Risk 'Anyone able to read the file obtains SIEM / Elasticsearch credentials and can read, inject or delete security events.' `
            -Recommendation 'Rotate the exposed secret, move it to the agent keystore (winlogbeat keystore, Splunk encrypted $7$ value) and restrict the file ACL to SYSTEM/Administrators.' `
            -Reference 'ISO 27002:2022 5.17, 8.15; CIS Controls v8 3.11' -Evidence 'Configuration without clear-text secret; rotation ticket.'
    }

    # HA-5014 Event volume (informational)
    If ($SkipEventSampling -or @($Inv.eventSampling).Count -eq 0) {
        $res = 'Event sampling not performed'
        If ($SkipEventSampling) { $res += ' (-SkipEventSampling)' }
    } Else {
        $total = 0; foreach ($t in @($Inv.eventTypes)) { $total += [int64]$t.Count }
        $trunc = @($Inv.eventSampling | Where-Object { $_.Truncated } | ForEach-Object { Get-HALogShortName $_.LogName })
        $res = "{0} event type(s), {1} event(s) in {2} channel(s) over {3} day(s). Top: {4}" -f @($Inv.eventTypes).Count, $total, @($Inv.eventSampling | Where-Object { -not $_.Error }).Count, $EventWindowDays,
            (Join-HAList (@($Inv.eventTypes) | Select-Object -First 6 | ForEach-Object { "$($_.Channel) $($_.EventId) ($($_.Count))" }) 6)
        If ($trunc.Count) { $res += " | sample capped at $EventSampleMax events for: " + ($trunc -join ', ') }
    }
    Add-HAFinding -ID 'HA-5014' -Category $cat -Name 'Event types observed on the host' -Severity Info -Result $res `
        -Recommendation 'Compare with the SIEM ingestion for this host: same event IDs and comparable volumes are expected.' `
        -Reference $ref -Evidence 'SIEM statistics per EventID for this host over the same period.'

    # Short synthesis for the report
    $auditTxt = 'audit policy not collected'
    If ($Inv.auditAvailable) { $auditTxt = "$($auditStats.Ok)/$($auditStats.Required) audit subcategories compliant (CIS L1)" }
    $secTxt = 'Security log not readable'
    If ($null -ne $sec) { $secTxt = "Security log $([Math]::Round($sec.MaxSizeKB / 1024)) MB, last event $($sec.LastEvent)" }
    $covTxt = "key events: $(@($coverage | Where-Object { $_.Status -eq 'Collected' }).Count) collected, $(@($coverage | Where-Object { $_.Status -like 'Enabled*' }).Count) enabled but not seen, $(@($coverage | Where-Object { $_.Status -eq 'Not enabled' }).Count) not enabled, $(@($coverage | Where-Object { $_.Status -like 'Optional*' }).Count) optional (Sysmon) absent (of $($coverage.Count))"
    $Inv.summaryLocal = "$secTxt; $auditTxt; $covTxt; command line in 4688: $(If ($Inv.cmdLine) { 'yes' } Else { 'no' }); Sysmon: $(If ($Inv.sysmonInstalled) { 'yes' } Else { 'no' })"
}

# ============================================================================
#  Password policy, end of life, applications & containers (read-only)
# ============================================================================

# Upstream end-of-life dates of runtimes and servers (vendor lifecycle pages, December 2026).
# Key = "<component>|<branch>"; 'supported' = maintained, no end date announced. A branch missing from the table is reported as "Not in the table".
$Script:EolDates = @{
    'PHP|4' = '2008-08-07'; 'PHP|5.0' = '2005-09-05'; 'PHP|5.1' = '2006-08-24'; 'PHP|5.2' = '2011-01-06'; 'PHP|5.3' = '2014-08-14'; 'PHP|5.4' = '2015-09-14'
    'PHP|5.5' = '2016-07-21'; 'PHP|5.6' = '2018-12-31'; 'PHP|7.0' = '2019-01-10'; 'PHP|7.1' = '2019-12-01'; 'PHP|7.2' = '2020-11-30'; 'PHP|7.3' = '2021-12-06'; 'PHP|7.4' = '2022-11-28'
    'PHP|8.0' = '2023-11-26'; 'PHP|8.1' = '2025-12-31'; 'PHP|8.2' = '2026-12-31'; 'PHP|8.3' = '2027-12-31'; 'PHP|8.4' = '2028-12-31'
    'PHP|8.5' = '2029-12-31'; 'PHP|8.6' = '2030-12-31'
    'Python|2' = '2020-01-01'; 'Python|3.0' = '2009-06-27'; 'Python|3.1' = '2012-04-09'; 'Python|3.2' = '2016-02-20'; 'Python|3.3' = '2017-09-29'; 'Python|3.4' = '2019-03-18'
    'Python|3.5' = '2020-09-30'; 'Python|3.6' = '2021-12-23'; 'Python|3.7' = '2023-06-27'; 'Python|3.8' = '2024-10-07'
    'Python|3.9' = '2025-10-31'; 'Python|3.10' = '2026-10-01'; 'Python|3.11' = '2027-10-31'; 'Python|3.12' = '2028-10-31'; 'Python|3.13' = '2029-10-31'
    'Python|3.14' = '2030-10-31'; 'Python|3.15' = '2031-10-31'
    'Node.js|0' = '2016-12-31'; 'Node.js|4' = '2018-04-30'; 'Node.js|5' = '2016-06-30'; 'Node.js|6' = '2019-04-30'; 'Node.js|7' = '2017-06-30'; 'Node.js|8' = '2019-12-31'; 'Node.js|9' = '2018-06-30'
    'Node.js|10' = '2021-04-30'; 'Node.js|11' = '2019-06-01'; 'Node.js|12' = '2022-04-30'; 'Node.js|13' = '2020-06-01'; 'Node.js|14' = '2023-04-30'
    'Node.js|15' = '2021-06-01'; 'Node.js|16' = '2023-09-11'; 'Node.js|17' = '2022-06-01'; 'Node.js|18' = '2025-04-30'; 'Node.js|19' = '2023-06-01'
    'Node.js|20' = '2026-04-30'; 'Node.js|21' = '2024-06-01'; 'Node.js|22' = '2027-04-30'; 'Node.js|23' = '2025-06-01'; 'Node.js|24' = '2028-04-30'
    'Node.js|25' = '2026-06-01'; 'Node.js|26' = '2029-04-30'; 'Node.js|27' = '2030-04-30'
    'PostgreSQL|8.0' = '2010-10-01'; 'PostgreSQL|8.1' = '2010-11-08'; 'PostgreSQL|8.2' = '2011-12-05'; 'PostgreSQL|8.3' = '2013-02-07'; 'PostgreSQL|8.4' = '2014-07-24'
    'PostgreSQL|9.0' = '2015-10-08'; 'PostgreSQL|9.1' = '2016-10-27'; 'PostgreSQL|9.2' = '2017-11-09'; 'PostgreSQL|9.3' = '2018-11-08'; 'PostgreSQL|9.4' = '2020-02-13'
    'PostgreSQL|9.5' = '2021-02-11'; 'PostgreSQL|9.6' = '2021-11-11'; 'PostgreSQL|10' = '2022-11-10'; 'PostgreSQL|11' = '2023-11-09'; 'PostgreSQL|12' = '2024-11-21'; 'PostgreSQL|13' = '2025-11-13'
    'PostgreSQL|14' = '2026-11-12'; 'PostgreSQL|15' = '2027-11-11'; 'PostgreSQL|16' = '2028-11-09'; 'PostgreSQL|17' = '2029-11-08'
    'PostgreSQL|18' = '2030-11-14'; 'PostgreSQL|19' = '2031-11-19'
    'MySQL|5.0' = '2011-12-31'; 'MySQL|5.1' = '2013-12-31'; 'MySQL|5.5' = '2018-12-31'; 'MySQL|5.6' = '2021-02-28'; 'MySQL|5.7' = '2023-10-31'; 'MySQL|8.0' = '2026-04-30'; 'MySQL|8.4' = '2032-04-30'
    'MySQL|8.1' = '2023-10-25'; 'MySQL|8.2' = '2024-01-16'; 'MySQL|8.3' = '2024-04-30'; 'MySQL|9.0' = '2024-10-15'; 'MySQL|9.1' = '2025-01-21'
    'MySQL|9.2' = '2025-04-15'; 'MySQL|9.3' = '2025-07-22'; 'MySQL|9.4' = '2025-10-21'; 'MySQL|9.5' = '2026-01-20'; 'MySQL|9.6' = '2026-04-21'
    'MySQL|9.7' = '2034-04-30'; 'MySQL|26.7' = '2026-10-20'; 'MySQL|26.10' = 'supported'
    'MariaDB|5.1' = '2015-02-01'; 'MariaDB|5.2' = '2015-11-10'; 'MariaDB|5.3' = '2017-03-01'; 'MariaDB|5.5' = '2020-04-11'
    'MariaDB|10.0' = '2019-03-31'; 'MariaDB|10.1' = '2020-10-17'; 'MariaDB|10.2' = '2022-05-23'; 'MariaDB|10.3' = '2023-05-25'; 'MariaDB|10.4' = '2024-06-18'
    'MariaDB|10.5' = '2025-06-24'; 'MariaDB|10.6' = '2026-07-06'; 'MariaDB|10.11' = '2028-02-16'; 'MariaDB|11.4' = '2029-05-29'
    'MariaDB|10.7' = '2023-02-09'; 'MariaDB|10.8' = '2023-05-20'; 'MariaDB|10.9' = '2023-08-22'; 'MariaDB|10.10' = '2023-11-17'; 'MariaDB|11.0' = '2024-06-06'
    'MariaDB|11.1' = '2024-08-21'; 'MariaDB|11.2' = '2024-11-21'; 'MariaDB|11.3' = '2024-05-29'; 'MariaDB|11.5' = '2024-11-21'; 'MariaDB|11.6' = '2025-02-13'
    'MariaDB|11.7' = '2025-05-12'; 'MariaDB|11.8' = '2028-06-04'; 'MariaDB|12.0' = '2025-11-18'; 'MariaDB|12.1' = '2026-02-13'; 'MariaDB|12.2' = '2026-05-28'
    'MariaDB|12.3' = '2029-06-12'; 'MariaDB|13.0' = '2026-12-31'; 'MariaDB|13.1' = '2027-03-31'; 'MariaDB|13.2' = '2027-06-30'
    'Apache Tomcat|7.0' = '2021-03-31'; 'Apache Tomcat|8.0' = '2018-06-30'; 'Apache Tomcat|8.5' = '2024-03-31'; 'Apache Tomcat|10.0' = '2022-10-31'
    'Apache Tomcat|5.0' = '2012-09-30'; 'Apache Tomcat|5.5' = '2012-09-30'; 'Apache Tomcat|6.0' = '2016-12-31'
    'Apache Tomcat|9.0' = '2027-03-31'; 'Apache Tomcat|10.1' = 'supported'; 'Apache Tomcat|11.0' = 'supported'
    'Apache httpd|2.0' = '2013-07-10'; 'Apache httpd|2.2' = '2018-01-01'; 'Apache httpd|2.4' = 'supported'
    '.NET|1.0' = '2019-06-27'; '.NET|1.1' = '2019-06-27'; '.NET|2.0' = '2018-10-01'; '.NET|2.1' = '2021-08-21'; '.NET|2.2' = '2019-12-23'; '.NET|3.0' = '2020-03-03'; '.NET|3.1' = '2022-12-13'; '.NET|5' = '2022-05-10'
    '.NET|6' = '2024-11-12'; '.NET|7' = '2024-05-14'; '.NET|8' = '2026-11-10'; '.NET|9' = '2026-11-10'; '.NET|10' = '2028-11-14'
    '.NET|11' = '2028-11-14'
    '.NET Framework|4.0' = '2016-01-12'; '.NET Framework|4.5' = '2016-01-12'; '.NET Framework|4.5.1' = '2016-01-12'; '.NET Framework|4.5.2' = '2022-04-26'
    '.NET Framework|4.6' = '2022-04-26'; '.NET Framework|4.6.1' = '2022-04-26'; '.NET Framework|4.6.2' = '2027-01-12'; '.NET Framework|3.5' = '2029-01-09'
    'SQL Server|8' = '2013-04-09'; 'SQL Server|9' = '2016-04-12'; 'SQL Server|10' = '2019-07-09'; 'SQL Server|11' = '2022-07-12'; 'SQL Server|12' = '2024-07-09'
    'SQL Server|13' = '2026-07-14'; 'SQL Server|14' = '2027-10-12'; 'SQL Server|15' = '2030-01-08'; 'SQL Server|16' = '2033-01-11'
    'SQL Server|17' = '2036-01-06'
}
# Components whose end of life is judged more severely (servers usually reachable from the network).
$Script:EolServerComponents = @('SQL Server', 'PostgreSQL', 'MySQL', 'MariaDB', 'Apache Tomcat', 'Apache httpd')

Function Get-HAVal {
    # Value of a key / property for both dictionaries (collected data) and objects (JSON demo data).
    Param ($Object, [string] $Name)
    If ($null -eq $Object) { return $null }
    If ($Object -is [System.Collections.IDictionary]) { If ($Object.Contains($Name)) { return $Object[$Name] }; return $null }
    return (Get-HAProp $Object $Name)
}

Function Get-HAEolBranch {
    # Version -> branch used by the lifecycle table (major for Node.js, PostgreSQL >= 10, .NET >= 5, SQL Server).
    Param ([string] $Component, [string] $Version)
    $n = @([regex]::Matches([string]$Version, '\d+') | ForEach-Object { $_.Value })
    If ($n.Count -eq 0) { return '' }
    $major = 0; If (-not [int]::TryParse($n[0], [ref]$major)) { return '' }
    Switch ($Component) {
        'Node.js'    { return [string]$major }
        'SQL Server' { return [string]$major }
        'PostgreSQL' { If ($major -ge 10) { return [string]$major } }
        '.NET'       { If ($major -ge 5) { return [string]$major }; If ($n.Count -gt 1) { return "$major.$($n[1])" }; return [string]$major }
        'Python'     { If ($major -eq 2) { return '2' } }
        'PHP'        { If ($major -lt 5) { return [string]$major } }
        '.NET Framework' { If ($n.Count -gt 2) { return "$major.$($n[1]).$($n[2])" } }
    }
    If ($n.Count -gt 1) { return "$major.$($n[1])" }
    return [string]$major
}

Function New-HAEolRow {
    Param ([string] $Component, [string] $Version, [string] $Source, [string] $Detail = '', [datetime] $Now = (Get-Date))
    $branch = Get-HAEolBranch -Component $Component -Version $Version
    $date = ''; $status = 'Not in the table'; $left = $null
    $k = "$Component|$branch"
    If ($branch -and $Script:EolDates.ContainsKey($k)) {
        $date = $Script:EolDates[$k]
        If ($date -eq 'supported') { $status = 'Supported'; $date = 'not announced' }
    }
    If ($date -match '^\d{4}-') {
        $left = [int]([datetime]::ParseExact($date, 'yyyy-MM-dd', [System.Globalization.CultureInfo]::InvariantCulture) - $Now).TotalDays
        If ($left -lt 0) { $status = 'End of life' } ElseIf ($left -le 180) { $status = 'End of life within 6 months' } Else { $status = 'Supported' }
    } ElseIf (-not $date -and $Component -eq '.NET Framework' -and $branch) { $status = 'Supported'; $date = 'follows the OS lifecycle' }
    return [pscustomobject][ordered]@{ Component = $Component; Version = $Version; Branch = $branch; EndOfLife = $date; Status = $status; DaysLeft = $left; Source = $Source; Detail = $Detail }
}

Function Invoke-HAExe {
    # Runs a read-only command line tool with a time limit and returns its standard output lines.
    # A tool that hangs (e.g. docker CLI waiting for an engine) is killed after TimeoutSec.
    Param ([string] $FilePath, [string] $Arguments, [int] $TimeoutSec = 20)
    $psi = New-Object System.Diagnostics.ProcessStartInfo
    $psi.FileName = $FilePath; $psi.Arguments = $Arguments
    $psi.UseShellExecute = $false; $psi.RedirectStandardOutput = $true; $psi.RedirectStandardError = $true; $psi.CreateNoWindow = $true
    $p = New-Object System.Diagnostics.Process
    $p.StartInfo = $psi
    try {
        [void]$p.Start()
        $out = $p.StandardOutput.ReadToEndAsync()
        $null = $p.StandardError.ReadToEndAsync()   # drained so that the tool cannot block on a full stderr pipe
        If (-not $p.WaitForExit($TimeoutSec * 1000)) {
            try { $p.Kill() } catch { <# ignored: the process already exited #> }
            return @()
        }
        return @(($out.Result -split "`r?`n") | Where-Object { $_ -ne '' })
    } catch { return @() } finally { $p.Dispose() }
}

Function Get-HAExePath {
    # Executable of a service PathName / command line ("C:\a b\x.exe" -args or C:\x.exe -args).
    Param ([string] $CommandLine)
    If (-not $CommandLine) { return '' }
    If ($CommandLine -match '^\s*"([^"]+)"') { return $Matches[1] }
    If ($CommandLine -match '^\s*(.+?\.exe)\b') { return $Matches[1] }
    return (($CommandLine.Trim() -split '\s+')[0])
}

Function Get-HAFileVersion {
    Param ([string] $Path)
    try {
        If (-not $Path -or -not (Test-Path -LiteralPath $Path)) { return '' }
        $vi = [System.Diagnostics.FileVersionInfo]::GetVersionInfo($Path)
        $v = [string]$vi.ProductVersion; If (-not $v) { $v = [string]$vi.FileVersion }
        return ($v -replace '[\s,]+', '.').Trim('.')
    } catch { return '' }
}

Function Get-HAConfLines {
    # Non-comment lines of a text configuration file ('#' or ';' comments).
    Param ([string] $Path)
    $t = Get-HAFileText $Path
    If (-not $t) { return @() }
    return @(($t -split "`r?`n") | Where-Object { $_ -match '\S' -and $_ -notmatch '^\s*[#;]' })
}

# ---------------------------------------------------------------------------- password policy

Function Get-HAPasswordPolicyInventory {
    <#
    .SYNOPSIS
        Consolidated password / lockout policy: effective local policy (secedit), LSA settings,
        domain policy read over LDAP (domain members), LAPS, and password state of each local account
        (equivalent of "chage -l" on Linux).
    #>
    Param ($SecPol)
    $inv = [ordered]@{ local = [ordered]@{}; lsa = [ordered]@{}; domain = $null; laps = $null; accounts = @() }
    If ($SecPol -and $SecPol.systemAccess) { foreach ($k in @($SecPol.systemAccess.Keys)) { $inv.local[$k] = [string]$SecPol.systemAccess[$k] } }
    foreach ($n in 'NoLMHash', 'LimitBlankPasswordUse', 'LmCompatibilityLevel') {
        $v = $null
        try { $v = Get-HAProp (Get-ItemProperty -Path 'HKLM:\SYSTEM\CurrentControlSet\Control\Lsa' -ErrorAction Stop) $n } catch { <# ignored: value absent = Windows default #> }
        $inv.lsa[$n] = $(If ($null -eq $v) { '' } Else { [string]$v })
    }

    # --- domain policy (Default Domain Policy values stored on the domain head) ---
    If ($Script:Context.partOfDomain -and $Script:Context.domain) {
        $d = [ordered]@{ collected = $false; name = [string]$Script:Context.domain; minPwdLength = ''; pwdHistoryLength = ''; maxPwdAgeDays = ''; minPwdAgeDays = ''
                         lockoutThreshold = ''; lockoutDurationMin = ''; lockoutWindowMin = ''; complexity = ''; reversible = ''; psoCount = $null; note = '' }
        try {
            $root = New-Object System.DirectoryServices.DirectoryEntry("LDAP://$($Script:Context.domain)")
            Function Ticks($coll) {
                # 100-ns intervals stored as negative numbers; MinValue / 0 = never
                If ($null -eq $coll -or $coll.Count -eq 0) { return $null }
                try { $t = [long]$coll[0]; If ($t -eq [long]::MinValue -or $t -eq 0) { return 0 }; return [math]::Abs($t) } catch { return $null }
            }
            $p = $root.Properties
            If ($p['minPwdLength'].Count) {
                $d.minPwdLength = [string]$p['minPwdLength'][0]; $d.pwdHistoryLength = [string]$p['pwdHistoryLength'][0]; $d.lockoutThreshold = [string]$p['lockoutThreshold'][0]
                $props = [int]$p['pwdProperties'][0]
                $d.complexity = $(If ($props -band 1) { '1' } Else { '0' }); $d.reversible = $(If ($props -band 16) { '1' } Else { '0' })
                # Large integers are COM objects through DirectoryEntry: read them with the searcher instead.
                $s = [System.DirectoryServices.DirectorySearcher]::new($root, '(objectClass=domainDNS)', [string[]]@('maxPwdAge', 'minPwdAge', 'lockoutDuration', 'lockOutObservationWindow'), [System.DirectoryServices.SearchScope]::Base)
                $r = $s.FindOne()
                If ($r) {
                    $mx = Ticks $r.Properties['maxpwdage']; If ($null -ne $mx) { $d.maxPwdAgeDays = [string][int]($mx / 864000000000) }
                    $mn = Ticks $r.Properties['minpwdage']; If ($null -ne $mn) { $d.minPwdAgeDays = [string][int]($mn / 864000000000) }
                    $ld = Ticks $r.Properties['lockoutduration']; If ($null -ne $ld) { $d.lockoutDurationMin = [string][int]($ld / 600000000) }
                    $lw = Ticks $r.Properties['lockoutobservationwindow']; If ($null -ne $lw) { $d.lockoutWindowMin = [string][int]($lw / 600000000) }
                }
                $d.collected = $true
            } Else { $d.note = 'Domain head not readable with the current account' }
            # Fine-grained password policies: readable by Domain Admins only (by default).
            try {
                $dn = [string]$root.Properties['distinguishedName'][0]
                $pso = [System.DirectoryServices.DirectorySearcher]::new((New-Object System.DirectoryServices.DirectoryEntry("LDAP://CN=Password Settings Container,CN=System,$dn")), '(objectClass=msDS-PasswordSettings)', [string[]]@('name'), [System.DirectoryServices.SearchScope]::OneLevel)
                $d.psoCount = @($pso.FindAll()).Count
            } catch { $d.psoCount = $null }
        } catch { $d.note = "Domain controller not reachable or LDAP read refused: $($_.Exception.Message)" }
        $inv.domain = $d
    }

    # --- LAPS (Windows LAPS policy / legacy Microsoft LAPS client) ---
    $laps = [ordered]@{ product = 'None detected'; backup = ''; detail = '' }
    $winLaps = $null
    # Windows LAPS reads these keys in this order and uses the first one that holds a setting;
    # settings are never merged between keys. BackupDirectory absent = 0 = disabled.
    foreach ($k in 'HKLM:\SOFTWARE\Microsoft\Policies\LAPS',                         # Intune (LAPS CSP)
                   'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\LAPS',  # Group Policy
                   'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\LAPS\Config') {  # local configuration
        $key = $null; try { $key = Get-ItemProperty -Path $k -ErrorAction Stop } catch { <# ignored: not configured #> }
        If ($null -eq $key -or -not @($key.PSObject.Properties | Where-Object { $_.Name -notlike 'PS*' }).Count) { continue }
        $winLaps = 0; $v = Get-HAProp $key 'BackupDirectory'
        If ("$v" -match '^\d+$') { $winLaps = [int]$v }
        $laps.detail = $k
        break
    }
    If ($null -ne $winLaps -and $winLaps -gt 0) {
        $laps.product = 'Windows LAPS'; $laps.backup = [string]@{ 1 = 'Microsoft Entra ID'; 2 = 'Active Directory' }[$winLaps]
    } Else {
        $legacy = $false
        try { $legacy = ([string](Get-HAProp (Get-ItemProperty -Path 'HKLM:\SOFTWARE\Policies\Microsoft Services\AdmPwd' -ErrorAction Stop) 'AdmPwdEnabled') -eq '1') } catch { <# ignored: not configured #> }
        $cse = Join-Path -Path $env:ProgramFiles -ChildPath 'LAPS\CSE\AdmPwd.dll'
        If ($legacy -and (Test-Path -LiteralPath $cse)) { $laps.product = 'Microsoft LAPS (legacy)'; $laps.backup = 'Active Directory'; $laps.detail = $cse }
        ElseIf ($legacy) { $laps.product = 'Legacy LAPS policy set, client (AdmPwd.dll) not installed'; $laps.detail = $cse }
        ElseIf ($null -ne $winLaps) { $laps.product = 'Windows LAPS policy present but disabled (BackupDirectory = 0)' }
    }
    $inv.laps = $laps

    # --- password state per local account ---
    If ($Script:Context.domainRoleId -lt 4) {
        $now = Get-Date
        try {
            $inv.accounts = @(Get-LocalUser -ErrorAction Stop | ForEach-Object {
                $u = $_
                $en = [bool](Get-HAProp $u 'Enabled'); $req = Get-HAProp $u 'PasswordRequired'
                $last = Get-HAProp $u 'PasswordLastSet'; $exp = Get-HAProp $u 'PasswordExpires'; $accExp = Get-HAProp $u 'AccountExpires'
                $st = 'OK'
                If (-not $en) { $st = 'Disabled' }
                ElseIf ($accExp -and $accExp -lt $now) { $st = 'Account expired' }
                ElseIf ($req -eq $false) { $st = 'Password not required' }
                ElseIf ($exp -and $exp -lt $now) { $st = 'Password expired' }
                ElseIf ($null -eq $last) { $st = 'Must change at next logon' }
                ElseIf ($null -eq $exp) { $st = 'Never expires' }
                $age = $null; If ($last) { $age = [int]($now - $last).TotalDays }
                [pscustomobject][ordered]@{
                    Account = [string](Get-HAProp $u 'Name'); Enabled = $en; Status = $st
                    PasswordLastSet = (Format-HADate $last); AgeDays = $age
                    PasswordExpires = $(If ($exp) { Format-HADate $exp } Else { 'never' })
                    CanChangeFrom = (Format-HADate (Get-HAProp $u 'PasswordChangeableDate'))
                    UserMayChangePassword = [bool](Get-HAProp $u 'UserMayChangePassword')
                    PasswordRequired = ($req -ne $false)
                    AccountExpires = $(If ($accExp) { Format-HADate $accExp } Else { 'never' })
                    LastLogon = (Format-HADate (Get-HAProp $u 'LastLogon'))
                }
            })
        } catch { Add-HAError -Collector 'Password policy' -Message "Password state of local accounts not read: $($_.Exception.Message)" }
    }
    return $inv
}

Function ConvertTo-HAPasswordSettings {
    # Policy values -> rows Source / Setting / Value / Recommended / Status (CIS Benchmarks Level 1 values).
    Param ($Inv)
    $rows = New-Object System.Collections.Generic.List[object]
    Function Add-Row($src, $name, $val, $rec, $ok, $unsetText) {
        $st = 'OK'; $shown = [string]$val
        If ($null -eq $val -or "$val" -eq '') { $st = 'Not set'; $shown = $unsetText; If ($unsetText -match '^Windows default') { $st = 'Info' } }
        ElseIf (-not $ok) { $st = 'Weak' }
        $rows.Add([pscustomobject][ordered]@{ Source = $src; Setting = $name; Value = $shown; Recommended = $rec; Status = $st })
    }
    Function N($v) { $x = 0; If ([int]::TryParse([string]$v, [ref]$x)) { return $x }; return $null }
    $L = Get-HAVal $Inv 'local'; $src = 'Effective local policy (secedit)'
    Function G($k) { return (Get-HAVal $L $k) }
    $v = N (G 'MinimumPasswordLength');  Add-Row $src 'Minimum password length' (G 'MinimumPasswordLength') '14 or more' ($null -ne $v -and $v -ge 14) 'not read'
    $v = N (G 'PasswordComplexity');     Add-Row $src 'Password must meet complexity requirements' (G 'PasswordComplexity') '1 (enabled)' ($v -eq 1) 'not read'
    $v = N (G 'PasswordHistorySize');    Add-Row $src 'Enforce password history' (G 'PasswordHistorySize') '24 or more' ($null -ne $v -and $v -ge 24) 'not read'
    $v = N (G 'MaximumPasswordAge');     Add-Row $src 'Maximum password age (days)' (G 'MaximumPasswordAge') '1 to 365 (0 or -1 = never expires)' ($null -ne $v -and $v -ge 1 -and $v -le 365) 'not read'
    $v = N (G 'MinimumPasswordAge');     Add-Row $src 'Minimum password age (days)' (G 'MinimumPasswordAge') '1 or more' ($null -ne $v -and $v -ge 1) 'not read'
    $v = N (G 'ClearTextPassword');      Add-Row $src 'Store passwords using reversible encryption' (G 'ClearTextPassword') '0 (disabled)' ($v -eq 0) 'not read'
    $v = N (G 'LockoutBadCount');        Add-Row $src 'Account lockout threshold' (G 'LockoutBadCount') '1 to 5 (0 = never locked)' ($null -ne $v -and $v -ge 1 -and $v -le 5) 'not read'
    $v = N (G 'LockoutDuration');        Add-Row $src 'Account lockout duration (minutes)' (G 'LockoutDuration') '15 or more' ($null -ne $v -and ($v -ge 15 -or $v -eq -1)) 'not applicable (no lockout threshold)'
    $v = N (G 'ResetLockoutCount');      Add-Row $src 'Reset account lockout counter after (minutes)' (G 'ResetLockoutCount') '15 or more' ($null -ne $v -and $v -ge 15) 'not applicable (no lockout threshold)'
    $v = N (G 'AllowAdministratorLockout'); Add-Row $src 'Allow Administrator account lockout' (G 'AllowAdministratorLockout') '1 (enabled)' ($v -eq 1) 'not available on this build'
    $A = Get-HAVal $Inv 'lsa'; $src = 'LSA (registry)'
    $a1 = Get-HAVal $A 'NoLMHash'; $a2 = Get-HAVal $A 'LimitBlankPasswordUse'; $a3 = Get-HAVal $A 'LmCompatibilityLevel'
    $v = N $a1; Add-Row $src 'Do not store LAN Manager hash (NoLMHash)' $a1 '1' ($v -eq 1) 'Windows default (1)'
    $v = N $a2; Add-Row $src 'Limit local use of blank passwords to console logon' $a2 '1' ($v -eq 1) 'Windows default (1)'
    $v = N $a3; Add-Row $src 'LAN Manager authentication level (LmCompatibilityLevel)' $a3 '5 (NTLMv2 only, refuse LM and NTLM)' ($v -eq 5) 'not set - Windows default 3 (NTLM still accepted)'
    $lp = Get-HAVal $Inv 'laps'
    If ($lp) {
        $ok = ($lp.product -match '^(Windows LAPS|Microsoft LAPS)')
        $rows.Add([pscustomobject][ordered]@{ Source = 'LAPS'; Setting = 'Local administrator password management'; Value = (($lp.product, $lp.backup | Where-Object { $_ }) -join ' - backup to '); Recommended = 'Windows LAPS (unique, rotated password)'; Status = $(If ($ok) { 'OK' } ElseIf ($Script:Context.partOfDomain -and $Script:Context.domainRoleId -lt 4) { 'Weak' } Else { 'Info' }) })
    }
    $D = Get-HAVal $Inv 'domain'
    If ($D -and $D.collected) {
        $src = "Domain policy ($($D.name))"
        $v = N $D.minPwdLength;     Add-Row $src 'Minimum password length' $D.minPwdLength '14 or more' ($null -ne $v -and $v -ge 14) 'not read'
        $v = N $D.complexity;       Add-Row $src 'Password complexity' $D.complexity '1 (enabled)' ($v -eq 1) 'not read'
        $v = N $D.pwdHistoryLength; Add-Row $src 'Password history' $D.pwdHistoryLength '24 or more' ($null -ne $v -and $v -ge 24) 'not read'
        $v = N $D.maxPwdAgeDays;    Add-Row $src 'Maximum password age (days)' $D.maxPwdAgeDays '1 to 365 (0 = never expires)' ($null -ne $v -and $v -ge 1 -and $v -le 365) 'not read'
        $v = N $D.lockoutThreshold; Add-Row $src 'Account lockout threshold' $D.lockoutThreshold '1 to 5 (0 = never locked)' ($null -ne $v -and $v -ge 1 -and $v -le 5) 'not read'
        $v = N $D.lockoutDurationMin; Add-Row $src 'Account lockout duration (minutes)' $D.lockoutDurationMin '15 or more (0 = until an admin unlocks)' ($null -ne $v -and ($v -ge 15 -or $v -eq 0)) 'not read'
        $v = N $D.reversible;       Add-Row $src 'Reversible encryption' $D.reversible '0 (disabled)' ($v -eq 0) 'not read'
        $rows.Add([pscustomobject][ordered]@{ Source = $src; Setting = 'Fine-grained password policies (PSO)'; Value = $(If ($null -eq $D.psoCount) { 'not readable with this account' } Else { [string]$D.psoCount }); Recommended = 'Stronger PSO for privileged accounts'; Status = 'Info' })
    }
    return $rows.ToArray()
}

Function Test-HAPasswordPolicy {
    Param ($Inv)
    $cat = 'Accounts'
    $ref = 'ISO 27002:2022 5.17, 8.5; CIS Controls v8 5.2, 6.3'
    If ($null -eq $Inv) {
        Add-HAFinding -ID 'HA-1100' -Category $cat -Name 'Password policy not collected' -Severity Info -Result 'Collection failed (see collection errors)' -Reference $ref
        return
    }
    $rows = @(ConvertTo-HAPasswordSettings -Inv $Inv)
    Function Get-PwRow($setting, $src = 'Effective local policy (secedit)') { return @($rows | Where-Object { $_.Setting -eq $setting -and $_.Source -eq $src }) | Select-Object -First 1 }
    Function Txt($r) { If ($r) { return "$($r.Setting): $($r.Value)" }; return '' }
    Function N($v) { $x = 0; If ([int]::TryParse([string]$v, [ref]$x)) { return $x }; return $null }

    # HA-1101 length / complexity
    $len = Get-PwRow 'Minimum password length'; $cx = Get-PwRow 'Password must meet complexity requirements'
    $l = N $len.Value
    $sev = 'Passed'
    If ($null -eq $l) { $sev = 'Info' }
    ElseIf ($l -lt 8 -or ($cx -and $cx.Status -eq 'Weak' -and $l -lt 14)) { $sev = 'High' }
    ElseIf ($len.Status -eq 'Weak' -or ($cx -and $cx.Status -eq 'Weak')) { $sev = 'Medium' }
    Add-HAFinding -ID 'HA-1101' -Category $cat -Name 'Password length and complexity (local accounts)' -Severity $sev -Result ((Txt $len), (Txt $cx) -join '; ') `
        -Recommended 'Minimum length 14 or more and complexity enabled' `
        -Risk 'Short or simple passwords of local accounts are guessed or cracked quickly (password spraying, offline cracking of SAM hashes).' `
        -Recommendation 'Set "Minimum password length" to 14 or more (and "Relax minimum password length limits" if needed) and enable complexity through the domain GPO or local policy; prefer passphrases.' `
        -Reference $ref -Evidence 'secedit /export or GPO report showing the account policy; net accounts output.'

    # HA-1102 history and age
    $weak = @(foreach ($s in 'Enforce password history', 'Maximum password age (days)', 'Minimum password age (days)') { $r = Get-PwRow $s; If ($r -and $r.Status -eq 'Weak') { Txt $r } })
    Add-HAFinding -ID 'HA-1102' -Category $cat -Name 'Password history and age' -Severity $(If ($weak.Count) { 'Low' } Else { 'Passed' }) `
        -Result $(If ($weak.Count) { $weak -join '; ' } Else { 'History, maximum and minimum age as recommended' }) `
        -Recommended 'History 24 or more, maximum age 1-365 days, minimum age 1 day or more' `
        -Risk 'Without history and minimum age a user can cycle back to the same password immediately; passwords that never expire stay valid after a leak.' `
        -Recommendation 'Configure history 24, minimum age 1 day and a maximum age adapted to the policy (365 days, or no expiry only with MFA and leaked-password screening).' `
        -Reference $ref -Evidence 'GPO report of the account policy.'

    # HA-1103 lockout
    $th = Get-PwRow 'Account lockout threshold'; $t = N $th.Value
    $det = @(foreach ($s in 'Account lockout duration (minutes)', 'Reset account lockout counter after (minutes)', 'Allow Administrator account lockout') { $r = Get-PwRow $s; If ($r -and $r.Status -eq 'Weak') { Txt $r } })
    $sev = 'Passed'
    If ($null -eq $t) { $sev = 'Info' } ElseIf ($t -eq 0) { $sev = 'Medium' } ElseIf ($th.Status -eq 'Weak' -or $det.Count) { $sev = 'Low' }
    Add-HAFinding -ID 'HA-1103' -Category $cat -Name 'Account lockout policy' -Severity $sev -Result (@((Txt $th)) + $det -join '; ') `
        -Recommended 'Threshold 1-5 invalid attempts, duration and reset 15 minutes or more, Administrator lockout allowed' `
        -Risk 'Without lockout, local accounts (and RDP / SMB logons) can be brute-forced without limit.' `
        -Recommendation 'Set the lockout threshold to 5 or fewer, lockout duration and reset counter to 15 minutes, and enable "Allow Administrator account lockout".' `
        -Reference 'ISO 27002:2022 8.5; CIS Controls v8 4.10' -Evidence 'GPO report of the account lockout policy.'

    # HA-1104 weak storage / legacy authentication
    $bad = @()
    $r = Get-PwRow 'Store passwords using reversible encryption'; If ($r -and $r.Status -eq 'Weak') { $bad += 'reversible encryption enabled' }
    $r = Get-PwRow 'Do not store LAN Manager hash (NoLMHash)' 'LSA (registry)'; If ($r -and $r.Status -eq 'Weak') { $bad += 'LM hashes stored (NoLMHash = 0)' }
    $r = Get-PwRow 'Limit local use of blank passwords to console logon' 'LSA (registry)'; If ($r -and $r.Status -eq 'Weak') { $bad += 'blank passwords usable over the network' }
    $lm = N (Get-HAVal (Get-HAVal $Inv 'lsa') 'LmCompatibilityLevel')
    $sev = 'Passed'
    If ($bad.Count -or ($null -ne $lm -and $lm -lt 3)) { $sev = 'High' } ElseIf ($null -eq $lm -or $lm -lt 5) { $sev = 'Medium' }
    If ($null -ne $lm -and $lm -lt 5) { $bad += "LmCompatibilityLevel = $lm" } ElseIf ($null -eq $lm) { $bad += 'LmCompatibilityLevel not set (Windows default 3: NTLM accepted)' }
    Add-HAFinding -ID 'HA-1104' -Category $cat -Name 'Password storage and legacy authentication (LM / NTLM)' -Severity $sev `
        -Result $(If ($bad.Count) { $bad -join '; ' } Else { 'No reversible encryption, no LM hash, blank passwords limited, NTLMv2 only' }) `
        -Recommended 'Reversible encryption off, NoLMHash = 1, LimitBlankPasswordUse = 1, LmCompatibilityLevel = 5' `
        -Risk 'Reversible encryption and LM hashes make passwords recoverable; LM / NTLMv1 responses can be cracked or relayed.' `
        -Recommendation 'Disable reversible encryption, keep NoLMHash and LimitBlankPasswordUse at 1, set "Network security: LAN Manager authentication level" to "Send NTLMv2 response only. Refuse LM & NTLM" after checking NTLM usage (event 4624 / NTLM audit).' `
        -Reference 'ISO 27002:2022 8.5, 5.17; CIS Controls v8 3.10, 5.2' -Evidence 'GPO report of the security options; registry values under HKLM\SYSTEM\CurrentControlSet\Control\Lsa.'

    # HA-1105 LAPS
    $lp = Get-HAVal $Inv 'laps'
    If ($lp -and $Script:Context.domainRoleId -lt 4) {
        $ok = ([string]$lp.product -match '^(Windows LAPS|Microsoft LAPS)')
        $sev = 'Passed'; If (-not $ok) { If ($Script:Context.partOfDomain) { $sev = 'Medium' } Else { $sev = 'Info' } }
        Add-HAFinding -ID 'HA-1105' -Category $cat -Name 'Local administrator password managed by LAPS' -Severity $sev `
            -Result ((([string]$lp.product), ([string]$lp.backup) | Where-Object { $_ }) -join ' - backup to ') -Recommended 'Windows LAPS enabled (backup to Active Directory or Entra ID)' `
            -Risk 'Without LAPS the built-in administrator password is usually identical on many hosts: one compromised host gives lateral movement to all of them (pass-the-hash).' `
            -Recommendation 'Enable Windows LAPS by GPO or Intune (BackupDirectory, password complexity and age), restrict read access to the stored passwords.' `
            -Reference 'ISO 27002:2022 5.17, 8.2; CIS Controls v8 5.2, 4.7' -Evidence 'GPO / Intune policy for Windows LAPS; Get-LapsADPassword or Entra ID portal for this host.'
    }

    # HA-1106 domain password policy
    $D = Get-HAVal $Inv 'domain'
    If ($D) {
        If ($D.collected) {
            $src = "Domain policy ($($D.name))"
            $w = @($rows | Where-Object { $_.Source -eq $src -and $_.Status -eq 'Weak' } | ForEach-Object { "$($_.Setting): $($_.Value)" })
            $ml = N $D.minPwdLength
            $sev = 'Passed'; If ($null -ne $ml -and $ml -lt 8) { $sev = 'High' } ElseIf ($w.Count) { $sev = 'Medium' }
            $res = $(If ($w.Count) { $w -join '; ' } Else { 'Domain password and lockout policy as recommended' })
            If ($null -ne $D.psoCount) { $res += "; fine-grained policies: $($D.psoCount)" }
            Add-HAFinding -ID 'HA-1106' -Category $cat -Name 'Domain password policy (Default Domain Policy, read from the domain)' -Severity $sev -Result $res `
                -Recommended 'Length 14+, complexity, history 24, lockout 1-5 attempts' `
                -Risk 'The domain policy applies to every domain account; a weak policy exposes the whole domain to password spraying.' `
                -Recommendation 'Strengthen the Default Domain Policy, add fine-grained password policies (PSO) for privileged and service accounts, and screen for leaked passwords.' `
                -Reference $ref -Evidence 'Get-ADDefaultDomainPasswordPolicy and Get-ADFineGrainedPasswordPolicy output.' `
                -Details 'Read from the domain head object over LDAP with the account running the audit. The full domain audit (accounts, PSO assignment) is done at Active Directory level.'
        } Else {
            Add-HAFinding -ID 'HA-1106' -Category $cat -Name 'Domain password policy (Default Domain Policy, read from the domain)' -Severity Info -Result "Not read: $($D.note)" -Reference $ref
        }
    }

    # HA-1107 password state of local accounts (chage -l equivalent)
    $acc = @(@(Get-HAVal $Inv 'accounts') | Where-Object { $_.Enabled })
    If ($acc.Count) {
        $iss = @($acc | Where-Object { $_.Status -in @('Password expired', 'Account expired', 'Password not required', 'Must change at next logon') } | ForEach-Object { "$($_.Account) ($($_.Status.ToLower()))" })
        Add-HAFinding -ID 'HA-1107' -Category $cat -Name 'Password state of enabled local accounts' -Severity $(If ($iss.Count) { 'Low' } Else { 'Info' }) `
            -Result $(If ($iss.Count) { Join-HAList $iss } Else { "$($acc.Count) enabled account(s), no expired password or account" }) `
            -Risk 'Enabled accounts with an expired password, no password requirement or a pending password change are forgotten accounts that an attacker can take over.' `
            -Recommendation 'Disable or remove accounts that are expired or no longer used; an account with an expired password or "must change at next logon" can be taken over by whoever logs on first.' `
            -Reference $ref -Evidence 'Get-LocalUser | Select Name, Enabled, PasswordLastSet, PasswordExpires, AccountExpires after remediation.'
    }
}

# ---------------------------------------------------------------------------- applications & containers

Function Get-HAIisConfig {
    # IIS settings read from applicationHost.config and the root web.config of each site (no IIS module needed).
    Param ([string] $Path, [hashtable] $ListenerMap)
    $x = New-Object System.Xml.XmlDocument
    $x.XmlResolver = $null   # SECURITY: no external entity / DTD resolution
    $x.LoadXml((Get-HAFileText $Path))
    Function Attr($xp, $name, $root = $x) { $n = $root.SelectSingleNode($xp); If ($n) { return $n.GetAttribute($name) }; return '' }
    $locs = @($x.SelectNodes('/configuration/location'))
    Function LocAttr($site, $sub, $name) {
        # value set for the site root in a <location path="Site"> or <location path="Site/"> section
        foreach ($l in $locs) { $p = $l.GetAttribute('path'); If ($p -eq $site -or $p -eq "$site/") { $n = $l.SelectSingleNode($sub); If ($n -and $n.GetAttribute($name)) { return $n.GetAttribute($name) } } }
        return ''
    }
    $globalDir = Attr '/configuration/system.webServer/directoryBrowse' 'enabled'
    $globalBasic = Attr '/configuration/system.webServer/security/authentication/basicAuthentication' 'enabled'
    $webdavModule = [bool]$x.SelectSingleNode("/configuration/system.webServer/globalModules/add[@name='WebDAVModule']")
    $webdavGlobal = Attr '/configuration/system.webServer/webdav/authoring' 'enabled'
    $removeServer = Attr '/configuration/system.webServer/security/requestFiltering' 'removeServerHeader'
    $poweredBy = [bool]$x.SelectSingleNode("/configuration/system.webServer/httpProtocol/customHeaders/add[@name='X-Powered-By']")
    $defPool = Attr '/configuration/system.applicationHost/sites/applicationDefaults' 'applicationPool'; If (-not $defPool) { $defPool = 'DefaultAppPool' }
    $defIdentity = Attr '/configuration/system.applicationHost/applicationPools/applicationPoolDefaults/processModel' 'identityType'; If (-not $defIdentity) { $defIdentity = 'ApplicationPoolIdentity' }
    $sites = @(); $ports = @(); $poolSites = @{}
    foreach ($s in @($x.SelectNodes('/configuration/system.applicationHost/sites/site'))) {
        $name = $s.GetAttribute('name')
        $b = @(); $hasHttps = $false; $hasHttp = $false
        foreach ($bn in @($s.SelectNodes('bindings/binding'))) {
            $proto = $bn.GetAttribute('protocol'); $info = $bn.GetAttribute('bindingInformation')
            $b += "$proto $info"
            If ($proto -eq 'https') { $hasHttps = $true }; If ($proto -eq 'http') { $hasHttp = $true }
            If ($proto -match '^https?$' -and $info -match ':(\d+):') { $ports += [int]$Matches[1] }
        }
        $app = $s.SelectSingleNode("application[@path='/']")
        $pool = $defPool; $phys = ''
        If ($app) { If ($app.GetAttribute('applicationPool')) { $pool = $app.GetAttribute('applicationPool') }; $vd = $app.SelectSingleNode("virtualDirectory[@path='/']"); If ($vd) { $phys = $vd.GetAttribute('physicalPath') } }
        $poolSites[$pool] = @($poolSites[$pool]) + $name | Where-Object { $_ }
        $physX = [Environment]::ExpandEnvironmentVariables($phys)
        $dir = LocAttr $name 'system.webServer/directoryBrowse' 'enabled'; $basic = LocAttr $name 'system.webServer/security/authentication/basicAuthentication' 'enabled'
        $dav = LocAttr $name 'system.webServer/webdav/authoring' 'enabled'
        $wc = Join-Path -Path $physX -ChildPath 'web.config'
        If ($physX -and (Test-Path -LiteralPath $wc)) {
            try {
                $w = New-Object System.Xml.XmlDocument; $w.XmlResolver = $null; $w.LoadXml((Get-HAFileText $wc))
                $v = Attr '/configuration/system.webServer/directoryBrowse' 'enabled' $w; If ($v) { $dir = $v }
            } catch { <# ignored: unreadable or invalid web.config #> }
        }
        If (-not $dir) { $dir = $globalDir }; If (-not $basic) { $basic = $globalBasic }; If (-not $dav) { $dav = $webdavGlobal }
        $sites += [pscustomobject][ordered]@{
            Site = $name; Bindings = ($b -join ', '); Https = $hasHttps; HttpOnly = ($hasHttp -and -not $hasHttps); PhysicalPath = $phys; AppPool = $pool
            DirectoryListing = $(If ($dir -eq 'true') { 'on' } Else { 'off' }); BasicAuth = ($basic -eq 'true'); WebDav = ($webdavModule -and $dav -eq 'true')
        }
    }
    $pools = @(foreach ($p in @($x.SelectNodes('/configuration/system.applicationHost/applicationPools/add'))) {
        $pm = $p.SelectSingleNode('processModel'); $id = ''; $user = ''
        If ($pm) { $id = $pm.GetAttribute('identityType'); $user = $pm.GetAttribute('userName') }
        If (-not $id) { $id = $defIdentity }
        $n = $p.GetAttribute('name')
        [pscustomobject][ordered]@{ Pool = $n; Identity = $(If ($id -eq 'SpecificUser' -and $user) { "SpecificUser ($user)" } Else { $id }); Runtime = $p.GetAttribute('managedRuntimeVersion'); Sites = (@($poolSites[$n]) -join ', ') }
    })
    $php = @(foreach ($f in @($x.SelectNodes('/configuration/system.webServer/fastCgi/application'))) { [Environment]::ExpandEnvironmentVariables($f.GetAttribute('fullPath')) })
    return [ordered]@{
        sites = $sites; pools = $pools; ports = @($ports | Sort-Object -Unique); php = $php
        disclosure = $(If ($removeServer -eq 'true' -and -not $poweredBy) { 'hidden' } Else { (@($(If ($removeServer -ne 'true') { 'Server: Microsoft-IIS' }), $(If ($poweredBy) { 'X-Powered-By: ASP.NET' })) | Where-Object { $_ }) -join '; ' })
        directoryListing = (@($sites | Where-Object { $_.DirectoryListing -eq 'on' }).Count -gt 0)
    }
}

Function Get-HASchannelState {
    # Server-side state of the SSL / TLS protocols (SCHANNEL), used by IIS, HTTP.sys, RDP, SQL Server...
    Param ([int] $Build, [int] $ProductType)
    $base = 'HKLM:\SYSTEM\CurrentControlSet\Control\SecurityProviders\SCHANNEL\Protocols'
    return @(foreach ($p in 'SSL 2.0', 'SSL 3.0', 'TLS 1.0', 'TLS 1.1', 'TLS 1.2', 'TLS 1.3') {
        $en = $null; $dbd = $null
        try { $k = Get-ItemProperty -Path "$base\$p\Server" -ErrorAction Stop; $en = Get-HAProp $k 'Enabled'; $dbd = Get-HAProp $k 'DisabledByDefault' } catch { <# ignored: not configured #> }
        $state = 'OS default'
        If ($null -ne $en) { If ([int64]$en -eq 0) { $state = 'Disabled' } Else { $state = 'Enabled (explicit)' } }
        ElseIf ($null -ne $dbd -and [int64]$dbd -ne 0) { $state = 'Disabled by default (explicit)' }
        # Documented OS defaults: SSL 2.0 / 3.0 off on all supported versions; TLS 1.0 / 1.1 off by default on Windows Server 2025.
        $legacy = $false
        If ($p -in 'SSL 2.0', 'SSL 3.0', 'TLS 1.0', 'TLS 1.1') {
            If ($state -eq 'Enabled (explicit)') { $legacy = $true }
            ElseIf ($state -eq 'OS default' -and $p -like 'TLS*' -and -not ($Build -ge 26100 -and $ProductType -ne 1)) { $legacy = $true }
        }
        [pscustomobject][ordered]@{ Protocol = $p; State = $state; LegacyActive = $legacy }
    })
}

Function Get-HAApplicationInventory {
    <#
    .SYNOPSIS
        Containers (Docker, WSL, Windows containers, kubelet), web servers (IIS, Apache, nginx, Tomcat),
        databases and caches, PHP and TLS certificates of the host. Read-only: configuration files,
        registry, certificate store and "docker ps / inspect" (with a time limit).
    #>
    Param ($Ports, $Software)
    $sw = @($Software)
    $ports = @($Ports)
    $svcs = @(); try { $svcs = @(Get-CimInstance -ClassName Win32_Service -ErrorAction Stop) } catch { Add-HAError -Collector 'Applications' -Message "Win32_Service: $($_.Exception.Message)" }
    $procs = @(); try { $procs = @(Get-CimInstance -ClassName Win32_Process -ErrorAction Stop) } catch { Add-HAError -Collector 'Applications' -Message "Win32_Process: $($_.Exception.Message)" }
    $inv = [ordered]@{ components = @(); docker = $null; containers = @(); wsl = @(); kubelet = @(); web = @(); iisSites = @(); iisPools = @(); schannel = @(); databases = @(); certificates = @(); php = @() }
    $comp = New-Object System.Collections.Generic.List[object]
    Function AddComp($cat, $name, $ver, $state, $detail) { $comp.Add([pscustomobject][ordered]@{ Category = $cat; Name = $name; Version = [string]$ver; State = $state; Detail = $detail }) }
    Function Svc($name) { return @($svcs | Where-Object { $_.Name -eq $name }) | Select-Object -First 1 }
    Function SwVer($pattern) { $h = @($sw | Where-Object { $_.Name -match $pattern }) | Select-Object -First 1; If ($h) { return [string]$h.Version }; return '' }
    # Listening ports of an executable or a process id ("TCP 0.0.0.0:1433, [::]:1433")
    Function PortsOf($exe, $procId) {
        $l = @($ports | Where-Object { ($exe -and $_.ProcessPath -and $_.ProcessPath -eq $exe) -or ($procId -and $_.PID -eq $procId) })
        return [pscustomobject]@{ Text = ((@($l | Where-Object { $_.Protocol -eq 'TCP' } | ForEach-Object { "$($_.LocalAddress):$($_.LocalPort)" }) | Select-Object -Unique) -join ', '); All = (@($l | Where-Object { $_.Exposure -eq 'All interfaces' }).Count -gt 0) }
    }
    # Running executables from services and processes (path -> service object or process)
    $exes = @{}
    foreach ($s in $svcs) { $e = Get-HAExePath ([string](Get-HAProp $s 'PathName')); If ($e -and -not $exes.ContainsKey($e.ToLower())) { $exes[$e.ToLower()] = [pscustomobject]@{ Path = $e; Service = $s; CommandLine = [string](Get-HAProp $s 'PathName'); ProcessId = [int](Get-HAProp $s 'ProcessId'); State = [string](Get-HAProp $s 'State') } } }
    foreach ($p in $procs) { $e = [string](Get-HAProp $p 'ExecutablePath'); If ($e -and -not $exes.ContainsKey($e.ToLower())) { $exes[$e.ToLower()] = [pscustomobject]@{ Path = $e; Service = $null; CommandLine = [string](Get-HAProp $p 'CommandLine'); ProcessId = [int](Get-HAProp $p 'ProcessId'); State = 'Running (process)' } } }
    Function FindExe($leafPattern) { return @($exes.Values | Where-Object { (Split-Path -Path $_.Path -Leaf) -match $leafPattern }) }

    # ---------------- Docker
    $dk = [ordered]@{ present = $false; product = ''; version = ''; service = ''; tcp = @(); tcpNoTls = $false; tcpExposed = $false; groupMembers = @(); listed = $false; note = '' }
    $desktopVer = SwVer '^Docker Desktop'
    $engineSvc = Svc 'docker'; $desktopSvc = Svc 'com.docker.service'
    If ($desktopVer -or $engineSvc -or $desktopSvc) {
        $dk.present = $true
        If ($engineSvc) { $dk.product = 'Docker Engine (dockerd service)'; $dk.service = "docker ($($engineSvc.State))" }
        If ($desktopVer -or $desktopSvc) { $dk.product = (@($dk.product, 'Docker Desktop') | Where-Object { $_ }) -join ' + '; If ($desktopSvc) { $dk.service = (@($dk.service, "com.docker.service ($($desktopSvc.State))") | Where-Object { $_ }) -join ', ' } }
        $dk.version = $desktopVer
        # Engine API over TCP: dockerd arguments, daemon.json "hosts", Docker Desktop "expose daemon on tcp://localhost:2375"
        If ($engineSvc -and [string]$engineSvc.PathName -match '(-H|--host)[ =]"?(tcp://[^\s"]+)') { $dk.tcp += "$($Matches[2]) (dockerd arguments)" }
        $dj = Join-Path -Path $env:ProgramData -ChildPath 'docker\config\daemon.json'
        $djt = Get-HAFileText $dj
        If ($djt) {
            foreach ($m in [regex]::Matches($djt, '"(tcp://[^"]+)"')) { $dk.tcp += "$($m.Groups[1].Value) (daemon.json)" }
            If ($djt -notmatch '"tlsverify"\s*:\s*true') { If ($dk.tcp.Count) { $dk.tcpNoTls = $true } }
        }
        foreach ($f in @(Get-ChildItem -Path "$env:SystemDrive\Users\*\AppData\Roaming\Docker\settings*.json" -ErrorAction SilentlyContinue)) {
            $t = Get-HAFileText $f.FullName
            If ($t -match '"[eE]xposeDockerAPIOnTCP2375"\s*:\s*true') { $dk.tcp += "tcp://localhost:2375 without TLS (Docker Desktop setting, profile $($f.FullName.Split('\')[2]))"; $dk.tcpNoTls = $true }
        }
        $l2375 = @($ports | Where-Object { $_.Protocol -eq 'TCP' -and $_.LocalPort -in 2375, 2376 })
        foreach ($l in $l2375) {
            $dk.tcp += "listening on $($l.LocalAddress):$($l.LocalPort) ($($l.ProcessName))"
            If ($l.Exposure -ne 'Loopback') { $dk.tcpExposed = $true }
            If ($l.LocalPort -eq 2375) { $dk.tcpNoTls = $true }
        }
        $dk.tcp = @($dk.tcp | Select-Object -Unique)
        try { $dk.groupMembers = @(Get-LocalGroupMember -Name 'docker-users' -ErrorAction Stop | ForEach-Object { [string]$_.Name }) } catch { <# ignored: group absent (Docker Engine only) #> }
        # Containers through the docker CLI (read-only commands, 20 s limit each)
        $cli = $null
        foreach ($c in @((Join-Path -Path $env:ProgramFiles -ChildPath 'Docker\Docker\resources\bin\docker.exe'), (Join-Path -Path $env:ProgramFiles -ChildPath 'Docker\docker.exe'), (Join-Path -Path $env:SystemRoot -ChildPath 'System32\docker.exe'))) { If (Test-Path -LiteralPath $c) { $cli = $c; break } }
        If (-not $cli) { $gc = Get-Command -Name docker.exe -CommandType Application -ErrorAction SilentlyContinue | Select-Object -First 1; If ($gc) { $cli = $gc.Source } }
        If ($cli) {
            $vline = @(Invoke-HAExe -FilePath $cli -Arguments 'version --format "{{.Server.Version}}"' -TimeoutSec 15) | Select-Object -First 1
            If ($vline -and $vline -match '^\d') { $dk.version = (@($dk.version, "engine $vline") | Where-Object { $_ }) -join ', ' }
            $lines = @(Invoke-HAExe -FilePath $cli -Arguments 'ps -a --no-trunc --format "{{json .}}"' -TimeoutSec 20)
            If ($lines.Count -and $lines[0] -match '^\{') {
                $dk.listed = $true
                $inv.containers = @(foreach ($ln in ($lines | Select-Object -First 100)) {
                    try { $c = $ln | ConvertFrom-Json } catch { continue }
                    $id = [string](Get-HAProp $c 'ID')
                    $ins = @(Invoke-HAExe -FilePath $cli -Arguments ('inspect --format "{{.HostConfig.Privileged}}|{{.Config.User}}|{{.HostConfig.NetworkMode}}|{{.HostConfig.PidMode}}|{{range .Mounts}}{{.Source}}>{{.Destination}};{{end}}" ' + $id) -TimeoutSec 15) | Select-Object -First 1
                    $f = ([string]$ins).Split('|')
                    $risk = @()
                    If ($f.Count -ge 5) {
                        If ($f[0] -eq 'true') { $risk += 'privileged' }
                        If ($f[4] -match 'docker\.sock|docker_engine') { $risk += 'container engine socket mounted' }
                        If ($f[4] -match '(^|;)(/|[A-Za-z]:\\?)>') { $risk += 'host root file system mounted' }
                        If ($f[2] -eq 'host') { $risk += 'host network' }
                        If ($f[3] -eq 'host') { $risk += 'host PID namespace' }
                    }
                    [pscustomobject][ordered]@{
                        Engine = 'Docker'; Name = [string](Get-HAProp $c 'Names'); Image = [string](Get-HAProp $c 'Image'); Status = [string](Get-HAProp $c 'Status')
                        User = $(If ($f.Count -ge 2) { If ($f[1]) { $f[1] } Else { 'image default' } } Else { '' })
                        Ports = [string](Get-HAProp $c 'Ports'); Network = $(If ($f.Count -ge 3) { $f[2] } Else { [string](Get-HAProp $c 'Networks') })
                        Risk = ($risk -join ', '); Mounts = $(If ($f.Count -ge 5) { $f[4].TrimEnd(';') } Else { '' }); Created = [string](Get-HAProp $c 'CreatedAt')
                    }
                })
            } Else { $dk.note = 'docker CLI found but the engine did not answer to this account (Docker Desktop runs per user, or the engine is stopped): containers not listed.' }
        } Else { $dk.note = 'docker CLI not found: containers not listed.' }
        AddComp 'Containers' $dk.product $dk.version $dk.service ((@($(If ($dk.tcp.Count) { 'API over TCP: ' + ($dk.tcp -join '; ') }), $(If ($dk.groupMembers.Count) { 'docker-users: ' + ($dk.groupMembers -join ', ') })) | Where-Object { $_ }) -join ' | ')
    }
    $inv.docker = $dk

    # ---------------- WSL, Windows containers, Hyper-V, Kubernetes
    $wslSvc = @($svcs | Where-Object { $_.Name -in 'LxssManager', 'WSLService' }) | Select-Object -First 1
    try {
        foreach ($h in @(Get-ChildItem -Path 'Registry::HKEY_USERS' -ErrorAction Stop | Where-Object { $_.PSChildName -match '^S-1-5-21-[\d-]+$' })) {
            foreach ($k in @(Get-ChildItem -Path "Registry::HKEY_USERS\$($h.PSChildName)\Software\Microsoft\Windows\CurrentVersion\Lxss" -ErrorAction SilentlyContinue)) {
                $p = Get-ItemProperty -Path $k.PSPath -ErrorAction SilentlyContinue
                If (-not $p -or -not (Get-HAProp $p 'DistributionName')) { continue }
                $inv.wsl += [pscustomobject][ordered]@{ Owner = (Resolve-HASid $h.PSChildName); Distribution = [string](Get-HAProp $p 'DistributionName'); WslVersion = [string](Get-HAProp $p 'Version'); Path = [string](Get-HAProp $p 'BasePath') }
            }
        }
    } catch { <# ignored: HKEY_USERS not readable #> }
    If ($wslSvc -or $inv.wsl.Count) { AddComp 'Containers' 'Windows Subsystem for Linux (WSL)' (SwVer '^Windows Subsystem for Linux') $(If ($wslSvc) { "$($wslSvc.Name) ($($wslSvc.State))" } Else { '' }) "$($inv.wsl.Count) distribution(s) in the loaded user profiles" }
    $hcs = Svc 'vmcompute'; If ($hcs) { AddComp 'Containers' 'Windows containers / Host Compute Service' '' "vmcompute ($($hcs.State))" 'Container feature (Hyper-V isolation or process isolation)' }
    $vmms = Svc 'vmms'; If ($vmms) { AddComp 'Virtualisation' 'Hyper-V virtual machine management' '' "vmms ($($vmms.State))" 'Hyper-V role or feature installed' }
    $kub = Svc 'kubelet'
    $kcfg = @('C:\var\lib\kubelet\config.yaml', 'C:\k\config.yaml', 'C:\k\kubelet-config.yaml') | Where-Object { Test-Path -LiteralPath $_ } | Select-Object -First 1
    If ($kub -or $kcfg) {
        $t = ''; If ($kcfg) { $t = Get-HAFileText $kcfg }
        $anon = 'not set (kubelet default: true)'; If ($t -match '(?ms)anonymous:\s*\r?\n\s*enabled:\s*(true|false)') { $anon = $Matches[1] }
        $ro = 'not set (default 0 = off)'; If ($t -match '(?m)^\s*readOnlyPort:\s*(\d+)') { $ro = $Matches[1] }
        $am = 'not set (kubelet default: AlwaysAllow)'; If ($t -match '(?ms)authorization:\s*\r?\n\s*mode:\s*(\S+)') { $am = $Matches[1] }
        $inv.kubelet = @([pscustomobject][ordered]@{ Config = $(If ($kcfg) { $kcfg } Else { 'kubelet arguments only' }); AnonymousAuth = $anon; ReadOnlyPort = $ro; AuthorizationMode = $am })
        AddComp 'Containers' 'Kubernetes node (kubelet)' '' $(If ($kub) { "kubelet ($($kub.State))" } Else { '' }) ([string]$kcfg)
    }

    # ---------------- Web servers
    $sys = $Script:Context
    $inv.schannel = @(Get-HASchannelState -Build ([int]$sys.buildNumber) -ProductType ([int]$sys.productType))
    $legacyTxt = (@($inv.schannel | Where-Object { $_.LegacyActive } | ForEach-Object { "$($_.Protocol) ($($_.State))" }) -join ', ')
    $w3 = Svc 'W3SVC'
    If ($w3) {
        $iisVer = ''
        try { $is = Get-ItemProperty -Path 'HKLM:\SOFTWARE\Microsoft\InetStp' -ErrorAction Stop; $iisVer = "$(Get-HAProp $is 'MajorVersion').$(Get-HAProp $is 'MinorVersion')" } catch { <# ignored #> }
        $cfg = Join-Path -Path $env:SystemRoot -ChildPath 'System32\inetsrv\config\applicationHost.config'
        If (-not (Test-Path -LiteralPath $cfg)) { $cfg = Join-Path -Path $env:SystemRoot -ChildPath 'Sysnative\inetsrv\config\applicationHost.config' }
        $iis = $null
        try { $iis = Get-HAIisConfig -Path $cfg } catch { Add-HAError -Collector 'Applications' -Message "IIS configuration not readable ($cfg): $($_.Exception.Message)" }
        If ($iis) {
            $inv.iisSites = @($iis.sites); $inv.iisPools = @($iis.pools)
            foreach ($pp in @($iis.php)) { If ($pp) { $inv.php += $pp } }
            $inv.web += [pscustomobject][ordered]@{ Server = 'IIS'; Version = $iisVer; State = "W3SVC ($($w3.State))"; Ports = (@($iis.ports) -join ', ')
                Disclosure = $iis.disclosure; TlsProtocols = 'SCHANNEL (see table)'; LegacyTls = $legacyTxt
                DirectoryListing = $(If ($iis.directoryListing) { 'on (' + ((@($iis.sites | Where-Object { $_.DirectoryListing -eq 'on' } | ForEach-Object { $_.Site })) -join ', ') + ')' } Else { 'off' })
                Sites = ((@($iis.sites | ForEach-Object { $_.Site })) -join ', '); Config = $cfg }
        } Else {
            $inv.web += [pscustomobject][ordered]@{ Server = 'IIS'; Version = $iisVer; State = "W3SVC ($($w3.State))"; Ports = ''; Disclosure = ''; TlsProtocols = ''; LegacyTls = $legacyTxt; DirectoryListing = 'not read'; Sites = ''; Config = $cfg }
        }
    }
    foreach ($e in @(FindExe '^httpd\.exe$')) {
        $root = Get-HAParentPath (Get-HAParentPath $e.Path); $confDir = Join-Path -Path $root -ChildPath 'conf'
        $lines = @(); foreach ($cf in @(Get-ChildItem -Path $confDir -Filter '*.conf' -Recurse -ErrorAction SilentlyContinue | Select-Object -First 40)) { $lines += Get-HAConfLines $cf.FullName }
        $tok = (@($lines | Where-Object { $_ -match '^\s*ServerTokens\s+(\S+)' } | ForEach-Object { $Matches[1] }) | Select-Object -Last 1)
        $idx = @($lines | Where-Object { $_ -match '^\s*Options\s.*(?<![-\w])Indexes\b' }).Count -gt 0
        $ssl = (@($lines | Where-Object { $_ -match '^\s*SSLProtocol\s+(.+)$' } | ForEach-Object { $Matches[1].Trim() }) | Select-Object -Unique) -join ' | '
        $pt = PortsOf $e.Path $e.ProcessId
        $inv.web += [pscustomobject][ordered]@{ Server = 'Apache httpd'; Version = (Get-HAFileVersion $e.Path); State = $e.State; Ports = $pt.Text
            Disclosure = $(If ($tok -match '^(Prod|ProductOnly)$') { 'hidden (ServerTokens ' + $tok + ')' } Else { 'version shown (ServerTokens ' + $(If ($tok) { $tok } Else { 'Full, default' }) + ')' })
            TlsProtocols = $ssl; LegacyTls = $(If ($ssl -match '(?<![-\w])(SSLv3|TLSv1(?!\.[23])|TLSv1\.1|all\b(?!.*-TLSv1\b))') { $ssl } Else { '' })
            DirectoryListing = $(If ($idx) { 'on (Options Indexes)' } Else { 'off' }); Sites = ''; Config = $confDir }
    }
    foreach ($e in @(FindExe '^nginx\.exe$')) {
        $root = Get-HAParentPath $e.Path; $confDir = Join-Path -Path $root -ChildPath 'conf'
        $lines = @(); foreach ($cf in @(Get-ChildItem -Path $confDir -Filter '*.conf' -Recurse -ErrorAction SilentlyContinue | Select-Object -First 40)) { $lines += Get-HAConfLines $cf.FullName }
        $tok = @($lines | Where-Object { $_ -match '^\s*server_tokens\s+off' }).Count -gt 0
        $auto = @($lines | Where-Object { $_ -match '^\s*autoindex\s+on' }).Count -gt 0
        $ssl = (@($lines | Where-Object { $_ -match '^\s*ssl_protocols\s+([^;]+);' } | ForEach-Object { $Matches[1].Trim() }) | Select-Object -Unique) -join ' | '
        $names = (@($lines | Where-Object { $_ -match '^\s*server_name\s+([^;]+);' } | ForEach-Object { $Matches[1].Trim() }) | Select-Object -Unique) -join ', '
        $pt = PortsOf $e.Path $e.ProcessId
        $inv.web += [pscustomobject][ordered]@{ Server = 'nginx'; Version = (Get-HAFileVersion $e.Path); State = $e.State; Ports = $pt.Text
            Disclosure = $(If ($tok) { 'hidden (server_tokens off)' } Else { 'version shown (server_tokens on, default)' }); TlsProtocols = $ssl
            LegacyTls = $(If ($ssl -match 'SSLv3|TLSv1(\s|$)|TLSv1\.1') { $ssl } Else { '' }); DirectoryListing = $(If ($auto) { 'on (autoindex)' } Else { 'off' }); Sites = $names; Config = $confDir }
    }
    foreach ($e in @(FindExe '^tomcat\d*\.exe$')) {
        $root = Get-HAParentPath (Get-HAParentPath $e.Path)
        $ver = ''; $rn = Get-HAFileText (Join-Path -Path $root -ChildPath 'RELEASE-NOTES'); If ($rn -match 'Apache Tomcat Version (\d[\w\.\-]*)') { $ver = $Matches[1] }
        $sx = Get-HAFileText (Join-Path -Path $root -ChildPath 'conf\server.xml')
        $prot = (@([regex]::Matches([string]$sx, '(?i)(sslEnabledProtocols|protocols|sslProtocol)="([^"]+)"') | ForEach-Object { $_.Groups[2].Value }) | Select-Object -Unique) -join ' | '
        $tu = Get-HAFileText (Join-Path -Path $root -ChildPath 'conf\tomcat-users.xml')
        $usersWithPwd = 0; If ($tu) { $tu2 = [regex]::Replace($tu, '(?s)<!--.*?-->', ''); $usersWithPwd = [regex]::Matches($tu2, '<user\s[^>]*password=').Count }
        $mgr = Test-Path -LiteralPath (Join-Path -Path $root -ChildPath 'webapps\manager')
        $pt = PortsOf $e.Path $e.ProcessId
        $inv.web += [pscustomobject][ordered]@{ Server = 'Apache Tomcat'; Version = $ver; State = $e.State; Ports = $pt.Text; Disclosure = ''
            TlsProtocols = $prot; LegacyTls = $(If ($prot -match 'SSLv3|TLSv1(?!\.[23])|TLSv1\.1') { $prot } Else { '' }); DirectoryListing = ''
            Sites = $(If ($mgr) { 'manager application deployed' } Else { '' }); Config = (Join-Path -Path $root -ChildPath 'conf')
            ClearTextUsers = $usersWithPwd }
    }

    # ---------------- PHP (IIS FastCGI or PATH)
    $phpPaths = @($inv.php)
    $gp = Get-Command -Name php.exe -CommandType Application -ErrorAction SilentlyContinue | Select-Object -First 1
    If ($gp) { $phpPaths += $gp.Source }
    $inv.php = @(foreach ($pp in ($phpPaths | Where-Object { $_ } | Select-Object -Unique)) {
        $ini = Join-Path -Path (Get-HAParentPath $pp) -ChildPath 'php.ini'
        $il = Get-HAConfLines $ini
        Function Ini($k) { $h = @($il | Where-Object { $_ -match "^\s*$k\s*=\s*(.*)$" } | ForEach-Object { $Matches[1].Trim().Trim('"') }) | Select-Object -Last 1; If ($null -eq $h) { return '' }; return $h }
        [pscustomobject][ordered]@{ Path = $pp; Version = (Get-HAFileVersion $pp); ExposePhp = (Ini 'expose_php'); DisplayErrors = (Ini 'display_errors'); AllowUrlInclude = (Ini 'allow_url_include'); Ini = $ini }
    })
    foreach ($p in $inv.php) { AddComp 'Runtimes' 'PHP' $p.Version '' $p.Path }

    # ---------------- Databases and caches
    $dbs = New-Object System.Collections.Generic.List[object]
    try {
        $names = Get-ItemProperty -Path 'HKLM:\SOFTWARE\Microsoft\Microsoft SQL Server\Instance Names\SQL' -ErrorAction Stop
        foreach ($pr in @($names.PSObject.Properties | Where-Object { $_.Name -notlike 'PS*' })) {
            $inst = $pr.Name; $id = [string]$pr.Value; $b = "HKLM:\SOFTWARE\Microsoft\Microsoft SQL Server\$id"
            $setup = Get-ItemProperty -Path "$b\Setup" -ErrorAction SilentlyContinue
            $mss = Get-ItemProperty -Path "$b\MSSQLServer" -ErrorAction SilentlyContinue
            $net = Get-ItemProperty -Path "$b\MSSQLServer\SuperSocketNetLib" -ErrorAction SilentlyContinue
            $tcp = Get-ItemProperty -Path "$b\MSSQLServer\SuperSocketNetLib\Tcp" -ErrorAction SilentlyContinue
            $ipall = Get-ItemProperty -Path "$b\MSSQLServer\SuperSocketNetLib\Tcp\IPAll" -ErrorAction SilentlyContinue
            $svcName = $(If ($inst -eq 'MSSQLSERVER') { 'MSSQLSERVER' } Else { "MSSQL`$$inst" }); $sv = Svc $svcName
            $login = [string](Get-HAProp $mss 'LoginMode')
            $tcpOn = ([string](Get-HAProp $tcp 'Enabled') -eq '1')
            $port = ((@([string](Get-HAProp $ipall 'TcpPort'), [string](Get-HAProp $ipall 'TcpDynamicPorts')) | Where-Object { $_ }) -join ' / dynamic ')
            $pt = $(If ($sv) { PortsOf (Get-HAExePath ([string]$sv.PathName)) ([int]$sv.ProcessId) } Else { [pscustomobject]@{ Text = ''; All = $false } })
            $dbs.Add([pscustomobject][ordered]@{
                Name = "SQL Server ($inst)"; Engine = 'SQL Server'; Version = [string](Get-HAProp $setup 'Version'); Edition = [string](Get-HAProp $setup 'Edition')
                State = $(If ($sv) { "$($sv.State), account $($sv.StartName)" } Else { 'service not found' })
                Ports = $(If ($pt.Text) { $pt.Text } ElseIf ($tcpOn) { "TCP enabled, port $port" } Else { 'TCP disabled' })
                Exposure = $(If ($pt.All -or ($tcpOn -and -not $pt.Text)) { 'all interfaces' } ElseIf ($pt.Text) { 'specific interface' } Else { 'local only' })
                Authentication = $(If ($login -eq '2') { 'Mixed mode (SQL logins and Windows)' } ElseIf ($login -eq '1') { 'Windows authentication only' } Else { 'unknown' })
                Encryption = $(If ([string](Get-HAProp $net 'ForceEncryption') -eq '1') { 'Force encryption on' } Else { 'Force encryption off' })
                Risk = ''; RiskSeverity = '' })
        }
    } catch { <# ignored: no SQL Server instance #> }
    $browser = Svc 'SQLBrowser'; If ($browser -and $browser.State -eq 'Running') { AddComp 'Databases' 'SQL Server Browser' '' 'Running' 'Announces the SQL Server instances on UDP 1434' }
    foreach ($e in @(FindExe '^(mysqld|mariadbd)\.exe$')) {
        $isMaria = ($e.Path -match 'MariaDB' -or (Split-Path -Path $e.Path -Leaf) -eq 'mariadbd.exe')
        $ini = ''; If ($e.CommandLine -match '--defaults-file="?([^"]+?)"?(\s|$)') { $ini = $Matches[1] } Else { $ini = Join-Path -Path (Get-HAParentPath (Get-HAParentPath $e.Path)) -ChildPath 'my.ini' }
        $il = Get-HAConfLines $ini
        $bind = (@($il | Where-Object { $_ -match '^\s*bind[-_]address\s*=\s*(\S+)' } | ForEach-Object { $Matches[1] }) | Select-Object -Last 1)
        $skip = @($il | Where-Object { $_ -match '^\s*skip[-_]grant[-_]tables' }).Count -gt 0
        $pt = PortsOf $e.Path $e.ProcessId
        $risk = ''; $rs = ''
        If ($skip) { $risk = 'skip-grant-tables: no authentication'; $rs = 'High' }
        $dbs.Add([pscustomobject][ordered]@{ Name = $(If ($isMaria) { 'MariaDB' } Else { 'MySQL' }); Engine = $(If ($isMaria) { 'MariaDB' } Else { 'MySQL' }); Version = (Get-HAFileVersion $e.Path); Edition = ''
            State = $e.State; Ports = $pt.Text; Exposure = $(If ($bind) { "bind-address $bind" } ElseIf ($pt.All) { 'all interfaces (no bind-address)' } Else { 'not set' })
            Authentication = $(If ($skip) { 'DISABLED (skip-grant-tables)' } Else { 'accounts (mysql.user)' }); Encryption = ''; Risk = $risk; RiskSeverity = $rs })
    }
    $pgSeen = @{}
    foreach ($e in @(FindExe '^(pg_ctl|postgres)\.exe$')) {
        If ($e.CommandLine -notmatch '-D\s+"?([^"]+?)"?(\s+-|\s*$)') { continue }
        $data = $Matches[1].TrimEnd('\')
        If ($pgSeen.ContainsKey($data.ToLower())) { continue }
        $pgSeen[$data.ToLower()] = $true
        $hba = @(Get-HAConfLines (Join-Path -Path $data -ChildPath 'pg_hba.conf'))
        $trust = @($hba | Where-Object { $_ -match '^\s*host\S*\s' -and $_ -match '\strust\s*$' -and $_ -notmatch '\s(127\.0\.0\.1/32|::1/128)\s' })
        $clear = @($hba | Where-Object { $_ -match '^\s*host\S*\s' -and $_ -match '\spassword\s*$' })
        $pc = @(Get-HAConfLines (Join-Path -Path $data -ChildPath 'postgresql.conf'))
        $listen = (@($pc | Where-Object { $_ -match "^\s*listen_addresses\s*=\s*'([^']*)'" } | ForEach-Object { $Matches[1] }) | Select-Object -Last 1)
        $ssl = (@($pc | Where-Object { $_ -match '^\s*ssl\s*=\s*(\w+)' } | ForEach-Object { $Matches[1] }) | Select-Object -Last 1)
        $ver = ''; $vf = Get-HAFileText (Join-Path -Path $data -ChildPath 'PG_VERSION'); If ($vf) { $ver = $vf.Trim() }
        $pt = PortsOf $e.Path $e.ProcessId
        If (-not $pt.Text) { $pg = @(FindExe '^postgres\.exe$') | Select-Object -First 1; If ($pg) { $pt = PortsOf $pg.Path 0 } }
        $risk = ''; $rs = ''
        If ($trust.Count) { $risk = "trust (no password) for network clients: $(($trust | ForEach-Object { ($_ -replace '\s+', ' ').Trim() }) -join '; ')"; $rs = 'High' }
        ElseIf ($clear.Count) { $risk = 'password method (clear-text password on the network)'; $rs = 'Medium' }
        $dbs.Add([pscustomobject][ordered]@{ Name = 'PostgreSQL'; Engine = 'PostgreSQL'; Version = $ver; Edition = ''; State = $e.State; Ports = $pt.Text
            Exposure = $(If ($listen) { "listen_addresses '$listen'" } Else { "listen_addresses not set (default 'localhost')" })
            Authentication = $(If ($trust.Count) { 'trust for network clients' } ElseIf ($clear.Count) { 'password (clear text)' } Else { 'scram-sha-256 / md5 / other' })
            Encryption = $(If ($ssl) { "ssl = $ssl" } Else { 'ssl not set (off)' }); Risk = $risk; RiskSeverity = $rs })
    }
    foreach ($e in @(FindExe '^(redis-server|memurai)\.exe$')) {
        $conf = ''; If ($e.CommandLine -match '"([^"]+\.conf)"|(\S+\.conf)') { $conf = $(If ($Matches[1]) { $Matches[1] } Else { $Matches[2] }); If (-not [System.IO.Path]::IsPathRooted($conf)) { $conf = Join-Path -Path (Get-HAParentPath $e.Path) -ChildPath $conf } }
        $cl = @(Get-HAConfLines $conf)
        $bind = (@($cl | Where-Object { $_ -match '^\s*bind\s+(.+)$' } | ForEach-Object { $Matches[1].Trim() }) | Select-Object -Last 1)
        $prot = (@($cl | Where-Object { $_ -match '^\s*protected-mode\s+(\w+)' } | ForEach-Object { $Matches[1] }) | Select-Object -Last 1)
        $hasPass = @($cl | Where-Object { $_ -match '^\s*requirepass\s+\S' }).Count -gt 0
        $pt = PortsOf $e.Path $e.ProcessId
        $risk = ''; $rs = ''
        If (-not $hasPass -and ($pt.All -or ($bind -and $bind -notmatch '^(127\.0\.0\.1|::1|localhost)(\s|$)')) -and $prot -ne 'yes') { $risk = 'no password and reachable from the network'; $rs = 'High' }
        $dbs.Add([pscustomobject][ordered]@{ Name = $(If ($e.Path -match 'memurai') { 'Memurai (Redis)' } Else { 'Redis' }); Engine = 'Redis'; Version = (Get-HAFileVersion $e.Path); Edition = ''; State = $e.State; Ports = $pt.Text
            Exposure = $(If ($bind) { "bind $bind" } Else { 'bind not set' }) + $(If ($prot) { ", protected-mode $prot" } Else { '' })
            Authentication = $(If ($hasPass) { 'requirepass set (value not copied)' } Else { 'no password' }); Encryption = ''; Risk = $risk; RiskSeverity = $rs })
    }
    foreach ($e in @(FindExe '^mongod\.exe$')) {
        $conf = ''; If ($e.CommandLine -match '(--config|-f)\s+"?([^"]+?\.(cfg|conf|yaml|yml))"?') { $conf = $Matches[2] } Else { $conf = Join-Path -Path (Get-HAParentPath $e.Path) -ChildPath 'mongod.cfg' }
        $t = Get-HAFileText $conf
        $bindIp = ''; If ($t -match '(?m)^\s*bindIp:\s*(\S+)') { $bindIp = $Matches[1] }
        $auth = ''; If ($t -match '(?m)^\s*authorization:\s*(\w+)') { $auth = $Matches[1] }
        $pt = PortsOf $e.Path $e.ProcessId
        $risk = ''; $rs = ''
        If ($auth -ne 'enabled' -and ($pt.All -or $bindIp -match '0\.0\.0\.0|::')) { $risk = 'authorization not enabled and reachable from the network'; $rs = 'High' }
        $dbs.Add([pscustomobject][ordered]@{ Name = 'MongoDB'; Engine = 'MongoDB'; Version = (Get-HAFileVersion $e.Path); Edition = ''; State = $e.State; Ports = $pt.Text
            Exposure = $(If ($bindIp) { "bindIp $bindIp" } Else { 'bindIp not set (default localhost)' }); Authentication = $(If ($auth) { "authorization $auth" } Else { 'authorization not set (off)' }); Encryption = ''; Risk = $risk; RiskSeverity = $rs })
    }
    foreach ($e in @(FindExe '^(elasticsearch-service-x64|elasticsearch|memcached)\.exe$')) {
        $pt = PortsOf $e.Path $e.ProcessId
        $nm = $(If ($e.Path -match 'memcached') { 'memcached' } Else { 'Elasticsearch' })
        $dbs.Add([pscustomobject][ordered]@{ Name = $nm; Engine = $nm; Version = (Get-HAFileVersion $e.Path); Edition = ''; State = $e.State; Ports = $pt.Text
            Exposure = $(If ($pt.All) { 'all interfaces' } ElseIf ($pt.Text) { 'specific interface' } Else { '' }); Authentication = $(If ($nm -eq 'memcached') { 'none (protocol without authentication)' } Else { 'see elasticsearch.yml (xpack.security)' }); Encryption = ''
            Risk = $(If ($nm -eq 'memcached' -and $pt.All) { 'no authentication and reachable from the network' } Else { '' }); RiskSeverity = $(If ($nm -eq 'memcached' -and $pt.All) { 'High' } Else { '' }) })
    }
    $inv.databases = $dbs.ToArray()

    # ---------------- Runtimes (installed software)
    foreach ($s in $sw) {
        If ($s.Name -match '^Python (\d+\.\d+(\.\d+)?)' -and $s.Name -notmatch 'Launcher') { AddComp 'Runtimes' 'Python' $Matches[1] '' $s.Name }
        ElseIf ($s.Name -match '^Node\.js') { AddComp 'Runtimes' 'Node.js' $s.Version '' $s.Name }
        ElseIf ($s.Name -match '^Microsoft (ASP\.NET Core|\.NET Core|\.NET|Windows Desktop) Runtime - (\d+\.\d+\.\d+)') { AddComp 'Runtimes' '.NET' $Matches[2] '' $s.Name }
        ElseIf ($s.Name -match '^(Java|Eclipse Temurin|Microsoft Build of OpenJDK|Amazon Corretto|Zulu)') { AddComp 'Runtimes' 'Java' $s.Version '' $s.Name }
    }
    $ndp = $null; try { $ndp = Get-ItemProperty -Path 'HKLM:\SOFTWARE\Microsoft\NET Framework Setup\NDP\v4\Full' -ErrorAction Stop } catch { <# ignored #> }
    If ($ndp) {
        # The "Release" value identifies the 4.x version (the "Version" string is a build number)
        $rel = [int](Get-HAProp $ndp 'Release'); $fx = ''
        foreach ($t in @(@(533320, '4.8.1'), @(528040, '4.8'), @(461808, '4.7.2'), @(461308, '4.7.1'), @(460798, '4.7'), @(394802, '4.6.2'), @(394254, '4.6.1'), @(393295, '4.6'), @(379893, '4.5.2'), @(378675, '4.5.1'), @(378389, '4.5'))) { If ($rel -ge $t[0]) { $fx = $t[1]; break } }
        If ($fx) { AddComp 'Runtimes' '.NET Framework' $fx '' "Release $rel (build $([string](Get-HAProp $ndp 'Version')))" }
    }
    $n35 = $null; try { $n35 = Get-ItemProperty -Path 'HKLM:\SOFTWARE\Microsoft\NET Framework Setup\NDP\v3.5' -ErrorAction Stop } catch { <# ignored #> }
    If ($n35 -and [string](Get-HAProp $n35 'Install') -eq '1') { AddComp 'Runtimes' '.NET Framework' '3.5' '' "NDP\v3.5 (build $([string](Get-HAProp $n35 'Version')))" }
    foreach ($d in $dbs) { AddComp 'Databases' $d.Name $d.Version $d.State $d.Exposure }
    foreach ($w in $inv.web) { AddComp 'Web servers' $w.Server $w.Version $w.State $w.Ports }
    $inv.components = $comp.ToArray()

    # ---------------- Certificates of the machine (stores My, WebHosting, Remote Desktop)
    $bound = @{}
    foreach ($bk in 'SslBindingInfo', 'SslSniBindingInfo') {
        foreach ($k in @(Get-ChildItem -Path "HKLM:\SYSTEM\CurrentControlSet\Services\HTTP\Parameters\$bk" -ErrorAction SilentlyContinue)) {
            $h = Get-HAProp (Get-ItemProperty -Path $k.PSPath -ErrorAction SilentlyContinue) 'SslCertHash'
            If ($h -is [byte[]]) { $tp = ([BitConverter]::ToString($h) -replace '-', ''); $bound[$tp] = @($bound[$tp]) + "HTTPS $($k.PSChildName)" | Where-Object { $_ } }
        }
    }
    try {
        $rdp = Get-HAProp (Get-ItemProperty -Path 'HKLM:\SYSTEM\CurrentControlSet\Control\Terminal Server\WinStations\RDP-Tcp' -ErrorAction Stop) 'SSLCertificateSHA1Hash'
        If ($rdp -is [byte[]]) { $tp = ([BitConverter]::ToString($rdp) -replace '-', ''); $bound[$tp] = @($bound[$tp]) + 'RDP' | Where-Object { $_ } }
    } catch { <# ignored: RDP uses its self-signed certificate #> }
    $now = Get-Date
    $certs = @()
    foreach ($store in 'My', 'WebHosting', 'Remote Desktop') {
        foreach ($c in @(Get-ChildItem -Path "Cert:\LocalMachine\$store" -ErrorAction SilentlyContinue | Select-Object -First 200)) {
            $used = @(); If ($bound.ContainsKey($c.Thumbprint)) { $used = @($bound[$c.Thumbprint]) }
            If ($store -eq 'Remote Desktop' -and -not $used.Count) { $used = @('RDP (default self-signed)') }
            If (-not $c.HasPrivateKey -and -not $used.Count) { continue }
            $ks = ''; $alg = ''
            try { $rsa = [System.Security.Cryptography.X509Certificates.RSACertificateExtensions]::GetRSAPublicKey($c); If ($rsa) { $ks = "RSA $($rsa.KeySize)" } } catch { <# ignored: not RSA #> }
            If (-not $ks) { try { $ec = [System.Security.Cryptography.X509Certificates.ECDsaCertificateExtensions]::GetECDsaPublicKey($c); If ($ec) { $ks = "ECDSA $($ec.KeySize)" } } catch { <# ignored #> } }
            $alg = [string]$c.SignatureAlgorithm.FriendlyName
            $days = [int]($c.NotAfter - $now).TotalDays
            $st = 'Valid'; If ($days -lt 0) { $st = 'Expired' } ElseIf ($days -le 30) { $st = 'Expires within 30 days' }
            $weak = @()
            If ($ks -match '^RSA (\d+)' -and [int]$Matches[1] -lt 2048) { $weak += "RSA key $($Matches[1]) bits" }
            If ($alg -match '^(sha1|md5|md2)') { $weak += "$alg signature" }
            If ($c.Subject -eq $c.Issuer) { $weak += 'self-signed' }
            $certs += [pscustomobject][ordered]@{
                Status = $st; Store = $store; Subject = [string]$c.Subject; Issuer = [string]$c.Issuer; NotAfter = (Format-HADate $c.NotAfter); DaysLeft = $days
                Key = $ks; Signature = $alg; Weakness = ($weak -join ', '); UsedBy = ($used -join ', '); Thumbprint = [string]$c.Thumbprint
            }
        }
    }
    $inv.certificates = @($certs | Sort-Object -Property @{ Expression = { If ($_.UsedBy) { 0 } Else { 1 } } }, DaysLeft)
    return $inv
}

Function Get-HAEolInventory {
    # End of life: operating system (with ESU licence detection) and runtimes / servers found on the host.
    Param ($Apps, $Software)
    $inv = [ordered]@{ esu = @(); components = @() }
    If (-not $Demo) {
        try {
            $inv.esu = @(Get-CimInstance -ClassName SoftwareLicensingProduct -Filter "ApplicationId='55c92734-d682-4d71-983e-d6ec3f16059f' AND LicenseStatus=1" -ErrorAction Stop |
                Where-Object { $_.Name -match 'ESU' } | ForEach-Object { [string]$_.Name })
        } catch { Add-HAError -Collector 'End of life' -Message "ESU licences not readable: $($_.Exception.Message)" }
    }
    $rows = New-Object System.Collections.Generic.List[object]
    $seen = @{}
    $now = Get-Date
    Function AddRow($c, $v, $src, $det) { $r = New-HAEolRow -Component $c -Version $v -Source $src -Detail $det -Now $now; $k = "$c|$($r.Branch)|$det"; If ($r.Branch -and -not $seen.ContainsKey($k)) { $seen[$k] = $true; $rows.Add($r) } }
    If ($Apps) {
        foreach ($c in @($Apps.components)) {
            If ($c.Category -eq 'Runtimes' -and $c.Name -in 'PHP', 'Python', 'Node.js', '.NET', '.NET Framework') { AddRow $c.Name $c.Version 'installed software / file version' $c.Detail }
        }
        foreach ($d in @($Apps.databases)) { If ($d.Engine -in 'SQL Server', 'PostgreSQL', 'MySQL', 'MariaDB') { AddRow $d.Engine $d.Version 'database server' $d.Name } }
        foreach ($w in @($Apps.web)) { If ($w.Server -in 'Apache Tomcat', 'Apache httpd') { AddRow $w.Server $w.Version 'web server' $w.Config } }
    }
    foreach ($s in @($Software)) {
        If ($s.Name -match '^PostgreSQL (\d+)') { AddRow 'PostgreSQL' $s.Version 'installed software' $s.Name }
        ElseIf ($s.Name -match '^MySQL Server (\d+\.\d+)') { AddRow 'MySQL' $s.Version 'installed software' $s.Name }
        ElseIf ($s.Name -match '^MariaDB (\d+\.\d+)') { AddRow 'MariaDB' $s.Version 'installed software' $s.Name }
        ElseIf ($s.Name -match '^Apache Tomcat (\d+\.\d+)') { AddRow 'Apache Tomcat' $s.Version 'installed software' $s.Name }
    }
    $order = @{ 'End of life' = 0; 'End of life within 6 months' = 1; 'Supported' = 2; 'Not in the table' = 3 }
    $inv.components = @($rows.ToArray() | Sort-Object -Property @{ Expression = { $order[$_.Status] } }, Component)
    return $inv
}

Function Test-HAEndOfLife {
    Param ($Inv)
    $cat = 'Installed software'
    If ($null -eq $Inv) { return }
    # Python 2 and SQL Server 2014 or older are already reported by HA-3103 / HA-3106 (not counted twice).
    $eol = @($Inv.components | Where-Object { $_.Status -eq 'End of life' -and -not (($_.Component -eq 'Python' -and $_.Branch -eq '2') -or ($_.Component -eq 'SQL Server' -and [int]$_.Branch -le 12)) })
    $soon = @($Inv.components | Where-Object { $_.Status -eq 'End of life within 6 months' })
    $sev = 'Passed'
    If (@($eol | Where-Object { $_.Component -in $Script:EolServerComponents }).Count) { $sev = 'High' } ElseIf ($eol.Count) { $sev = 'Medium' } ElseIf ($soon.Count) { $sev = 'Low' }
    $txt = @($eol + $soon | ForEach-Object { "$($_.Component) $($_.Version) ($(If ($_.Status -eq 'End of life') { 'since' } Else { 'on' }) $($_.EndOfLife))" })
    Add-HAFinding -ID 'HA-3201' -Category $cat -Name 'Runtimes and servers past their end of life (.NET, SQL Server, PHP, Python, Node.js, databases, Tomcat)' -Severity $sev `
        -Result $(If ($txt.Count) { Join-HAList ($txt | Select-Object -Unique) } ElseIf (@($Inv.components).Count) { "$(@($Inv.components).Count) component(s) checked, none past its end of life" } Else { 'No runtime or server of the lifecycle table found' }) `
        -Recommended 'Supported versions only' `
        -Risk 'After its end of life a runtime or server receives no security fix: every new vulnerability stays open (remote code execution on a web or database server).' `
        -Recommendation 'Upgrade to a supported branch; uninstall old side-by-side runtimes (.NET, Python) no longer used by an application; document temporary exceptions with an exit date.' `
        -Reference 'ISO 27002:2022 8.8, 8.19; CIS Controls v8 2.2, 7.3' -Evidence 'Software inventory after upgrade; vendor lifecycle page; exception register.' `
        -Details 'Upstream end-of-life dates from the built-in table (December 2026). Python 2 and SQL Server 2014 or older are reported by HA-3103 / HA-3106 and listed in the end-of-life table of the Software page. Applications can bundle their own runtime: check with the application owner before removing a runtime.'
}

Function Test-HAApplications {
    Param ($Inv)
    $cat = 'Applications & containers'
    $ref = 'ISO 27002:2022 8.9, 8.20, 8.27; CIS Controls v8 4.1, 4.8, 16.7'
    If ($null -eq $Inv) {
        Add-HAFinding -ID 'HA-8000' -Category $cat -Name 'Applications not collected' -Severity Info -Result 'Collection failed (see collection errors)' -Reference $ref
        return
    }
    $dk = $Inv.docker
    # HA-8001 Docker API over TCP
    If ($dk -and $dk.present) {
        $sev = 'Passed'
        If ($dk.tcp.Count) { If ($dk.tcpExposed -and $dk.tcpNoTls) { $sev = 'Critical' } ElseIf ($dk.tcpExposed) { $sev = 'High' } ElseIf ($dk.tcpNoTls) { $sev = 'Medium' } Else { $sev = 'Low' } }
        Add-HAFinding -ID 'HA-8001' -Category $cat -Name 'Docker Engine API exposed over TCP' -Severity $sev -Result $(If ($dk.tcp.Count) { $dk.tcp -join '; ' } Else { 'Docker API only on the local named pipe' }) `
            -Recommended 'Named pipe only; if TCP is needed: TLS with client certificates (port 2376), never 2375' `
            -Risk 'The Docker API gives full control of the engine: whoever reaches it starts a privileged container and takes over the host (SYSTEM / root). Port 2375 has no authentication at all.' `
            -Recommendation 'Remove the tcp:// hosts (daemon.json, dockerd arguments) and disable "Expose daemon on tcp://localhost:2375 without TLS" in Docker Desktop; if remote access is required, use TLS mutual authentication and restrict the source addresses in the firewall.' `
            -Reference 'ISO 27002:2022 8.20, 8.9; CIS Docker Benchmark 2.x; CIS Controls v8 4.8' -Evidence 'daemon.json and Docker Desktop settings after remediation; netstat showing no listener on 2375/2376.'
        # HA-8002 docker-users
        $members = @($dk.groupMembers)
        If ($members.Count) {
            Add-HAFinding -ID 'HA-8002' -Category $cat -Name 'Members of the docker-users group (administrator equivalent)' -Severity 'Medium' -Result (Join-HAList $members) `
                -Recommended 'Only the administrators of the host' `
                -Risk 'Members of docker-users drive the Docker engine; a container can mount the host file system, so membership is equivalent to administrator rights on the host.' `
                -Recommendation 'Limit docker-users to the people who need Docker on this host and treat them as local administrators (MFA, review).' `
                -Reference 'ISO 27002:2022 5.15, 8.2; CIS Controls v8 5.4, 6.8' -Evidence 'Get-LocalGroupMember docker-users after review.'
        }
        # HA-8003 risky containers
        If ($dk.listed) {
            $risky = @($Inv.containers | Where-Object { $_.Risk })
            Add-HAFinding -ID 'HA-8003' -Category $cat -Name 'Containers with host-level privileges (privileged, engine socket, host file system or network)' -Severity $(If ($risky.Count) { 'High' } Else { 'Passed' }) `
                -Result $(If ($risky.Count) { Join-HAList ($risky | ForEach-Object { "$($_.Name) [$($_.Image)]: $($_.Risk)" }) } Else { "$(@($Inv.containers).Count) container(s), none privileged or with host mounts" }) `
                -Recommended 'No privileged container, no engine socket or host root mount' `
                -Risk 'A privileged container or one that mounts the Docker socket / host root file system can escape to the host.' `
                -Recommendation 'Remove --privileged and host mounts, use specific capabilities and read-only volumes, run as a non-root user.' `
                -Reference 'ISO 27002:2022 8.9, 8.22; CIS Docker Benchmark 5.4, 5.31; CIS Controls v8 4.1' -Evidence 'docker inspect of the containers after remediation.'
        }
        Add-HAFinding -ID 'HA-8004' -Category $cat -Name 'Container platform inventory' -Severity Info `
            -Result ("{0} {1}; containers: {2}" -f $dk.product, $dk.version, $(If ($dk.listed) { @($Inv.containers).Count } Else { "not listed ($($dk.note))" })) `
            -Recommendation 'Include the container images in the vulnerability management (image scanning) and the software inventory.' -Reference $ref -Evidence 'Image inventory and scan reports.'
    }
    # HA-8005 WSL
    If (@($Inv.wsl).Count) {
        $srv = ([int]$Script:Context.productType -ne 1)
        Add-HAFinding -ID 'HA-8005' -Category $cat -Name 'Linux distributions under WSL' -Severity $(If ($srv) { 'Medium' } Else { 'Low' }) `
            -Result (Join-HAList ($Inv.wsl | ForEach-Object { "$($_.Distribution) (WSL $($_.WslVersion), $($_.Owner))" })) -Recommended 'Approved and managed distributions only' `
            -Risk 'WSL distributions are full Linux systems outside the Windows patch management and often outside EDR visibility; they can run tools and services unseen by the Windows controls.' `
            -Recommendation 'Allow WSL only where needed (policy AllowWSL / Intune), patch the distributions, enable the EDR plug-in for WSL if available.' `
            -Reference 'ISO 27002:2022 8.19, 8.7; CIS Controls v8 2.3, 2.5' -Evidence 'List of approved WSL users and distributions; EDR coverage of WSL.'
    }
    # HA-8006 kubelet
    foreach ($k in @($Inv.kubelet)) {
        $bad = @(); If ($k.AnonymousAuth -notmatch '^false$') { $bad += "anonymous auth: $($k.AnonymousAuth)" }; If ($k.AuthorizationMode -notmatch '^Webhook$') { $bad += "authorization: $($k.AuthorizationMode)" }; If ($k.ReadOnlyPort -match '^[1-9]') { $bad += "read-only port $($k.ReadOnlyPort)" }
        Add-HAFinding -ID 'HA-8006' -Category $cat -Name 'Kubernetes kubelet authentication' -Severity $(If ($bad.Count) { 'High' } Else { 'Passed' }) -Result $(If ($bad.Count) { $bad -join '; ' } Else { 'Anonymous auth off, Webhook authorization, no read-only port' }) `
            -Recommended 'anonymous auth false, authorization Webhook, readOnlyPort 0' -Risk 'An open kubelet API allows command execution in every pod of the node.' `
            -Recommendation 'Set authentication.anonymous.enabled=false, authorization.mode=Webhook and readOnlyPort=0 in the kubelet configuration.' `
            -Reference 'ISO 27002:2022 8.9; CIS Kubernetes Benchmark 4.2.1-4.2.4' -Evidence 'Kubelet configuration file after remediation.'
    }

    $web = @($Inv.web)
    If ($web.Count) {
        # HA-8010 version disclosure
        $disc = @($web | Where-Object { $_.Disclosure -and $_.Disclosure -notmatch '^hidden' } | ForEach-Object { "$($_.Server): $($_.Disclosure)" })
        Add-HAFinding -ID 'HA-8010' -Category $cat -Name 'Web server version disclosed in HTTP headers' -Severity $(If ($disc.Count) { 'Low' } Else { 'Passed' }) -Result $(If ($disc.Count) { $disc -join '; ' } Else { 'Version headers hidden' }) `
            -Recommended 'Server / X-Powered-By headers removed or generic' -Risk 'The exact version helps an attacker pick a working exploit.' `
            -Recommendation 'IIS: requestFiltering removeServerHeader="true" and remove X-Powered-By; Apache: ServerTokens Prod, ServerSignature Off; nginx: server_tokens off.' `
            -Reference 'ISO 27002:2022 8.9; CIS IIS 10 Benchmark 3.x; CIS Controls v8 4.1' -Evidence 'HTTP response headers after remediation (curl -I).'
        # HA-8011 directory listing
        $dl = @($web | Where-Object { $_.DirectoryListing -match '^on' } | ForEach-Object { "$($_.Server): $($_.DirectoryListing)" })
        Add-HAFinding -ID 'HA-8011' -Category $cat -Name 'Directory listing enabled on a web server' -Severity $(If ($dl.Count) { 'Medium' } Else { 'Passed' }) -Result $(If ($dl.Count) { $dl -join '; ' } Else { 'Directory listing off' }) `
            -Recommended 'Directory browsing disabled' -Risk 'Directory listing exposes files that were never meant to be published (backups, configuration, exports).' `
            -Recommendation 'IIS: directoryBrowse enabled="false"; Apache: Options -Indexes; nginx: autoindex off.' -Reference 'ISO 27002:2022 8.9, 8.12; CIS IIS 10 Benchmark 1.2' -Evidence 'Configuration after remediation.'
        # HA-8012 legacy TLS
        $lt = @($web | Where-Object { $_.LegacyTls } | ForEach-Object { "$($_.Server): $($_.LegacyTls)" } | Select-Object -Unique)
        $explicit = @($Inv.schannel | Where-Object { $_.LegacyActive -and $_.State -eq 'Enabled (explicit)' }).Count -gt 0
        $other = @($web | Where-Object { $_.Server -ne 'IIS' -and $_.LegacyTls }).Count -gt 0
        Add-HAFinding -ID 'HA-8012' -Category $cat -Name 'Obsolete SSL / TLS versions accepted by the web services' -Severity $(If ($explicit -or $other) { 'Medium' } ElseIf ($lt.Count) { 'Low' } Else { 'Passed' }) `
            -Result $(If ($lt.Count) { $lt -join '; ' } Else { 'SSL 3.0, TLS 1.0 and TLS 1.1 disabled' }) -Recommended 'TLS 1.2 and TLS 1.3 only' `
            -Risk 'SSL 3.0, TLS 1.0 and 1.1 have known weaknesses and are refused by compliance frameworks (PCI DSS); clients can be downgraded.' `
            -Recommendation 'Disable SSL 2.0/3.0, TLS 1.0/1.1 in SCHANNEL (HKLM\SYSTEM\CurrentControlSet\Control\SecurityProviders\SCHANNEL\Protocols\<protocol>\Server, Enabled = 0) after checking old clients; set SSLProtocol / ssl_protocols to TLSv1.2 TLSv1.3 on Apache / nginx.' `
            -Reference 'ISO 27002:2022 8.24; CIS IIS 10 Benchmark 7.x; PCI DSS v4 4.2.1' -Evidence 'SCHANNEL registry export; TLS scan (testssl.sh / nmap ssl-enum-ciphers) inside the authorised scope.' `
            -Details '"OS default" means the protocol is not configured in SCHANNEL: before Windows Server 2025, TLS 1.0 and 1.1 are then enabled for servers.'
    }
    # IIS specific
    $pools = @($Inv.iisPools | Where-Object { $_.Identity -match '^LocalSystem' })
    If (@($Inv.iisPools).Count) {
        Add-HAFinding -ID 'HA-8013' -Category $cat -Name 'IIS application pools running as LocalSystem' -Severity $(If ($pools.Count) { 'High' } Else { 'Passed' }) -Result $(If ($pools.Count) { Join-HAList ($pools | ForEach-Object { "$($_.Pool) ($($_.Sites))" }) } Else { "$(@($Inv.iisPools).Count) pool(s), none as LocalSystem" }) `
            -Recommended 'ApplicationPoolIdentity or a dedicated low-privileged account' -Risk 'A vulnerability in a web application running as LocalSystem gives full control of the server.' `
            -Recommendation 'Set processModel identityType to ApplicationPoolIdentity (or a dedicated gMSA) and grant only the needed folder rights.' `
            -Reference 'ISO 27002:2022 8.2, 8.9; CIS IIS 10 Benchmark 1.5, 1.6' -Evidence 'appcmd list apppool /text:* after remediation.'
    }
    $sites = @($Inv.iisSites)
    If ($sites.Count) {
        $basicHttp = @($sites | Where-Object { $_.BasicAuth -and $_.HttpOnly } | ForEach-Object { $_.Site })
        $httpOnly = @($sites | Where-Object { $_.HttpOnly } | ForEach-Object { $_.Site })
        Add-HAFinding -ID 'HA-8014' -Category $cat -Name 'IIS sites without HTTPS (and Basic authentication over HTTP)' -Severity $(If ($basicHttp.Count) { 'High' } ElseIf ($httpOnly.Count) { 'Low' } Else { 'Passed' }) `
            -Result $(If ($basicHttp.Count) { "Basic authentication over HTTP: $($basicHttp -join ', '); HTTP only: $($httpOnly -join ', ')" } ElseIf ($httpOnly.Count) { "HTTP only: $($httpOnly -join ', ')" } Else { 'Every site has an HTTPS binding' }) `
            -Recommended 'HTTPS on every site, HTTP redirected; no Basic authentication over HTTP' -Risk 'Credentials and session cookies sent over HTTP can be captured on the network; Basic authentication sends the password at every request.' `
            -Recommendation 'Add an HTTPS binding with a valid certificate, redirect HTTP to HTTPS (HSTS), replace Basic by Windows / forms authentication over TLS.' `
            -Reference 'ISO 27002:2022 8.24, 5.17; CIS IIS 10 Benchmark 2.x, 7.x' -Evidence 'IIS bindings and authentication settings after remediation.'
        $dav = @($sites | Where-Object { $_.WebDav } | ForEach-Object { $_.Site })
        If ($dav.Count) {
            Add-HAFinding -ID 'HA-8015' -Category $cat -Name 'WebDAV authoring enabled on IIS' -Severity 'Medium' -Result ($dav -join ', ') -Recommended 'WebDAV removed unless required' `
                -Risk 'WebDAV allows uploading and modifying files on the web server; misconfigured, it leads to web shell upload.' `
                -Recommendation 'Uninstall the WebDAV Publishing role service or disable authoring; restrict authoring rules to named accounts.' -Reference 'ISO 27002:2022 8.9; CIS IIS 10 Benchmark 1.x' -Evidence 'IIS features list after remediation.'
        }
    }
    # Tomcat users file
    $tc = @($web | Where-Object { $_.Server -eq 'Apache Tomcat' -and $_.PSObject.Properties['ClearTextUsers'] -and [int]$_.ClearTextUsers -gt 0 })
    If ($tc.Count) {
        Add-HAFinding -ID 'HA-8016' -Category $cat -Name 'Tomcat users with passwords stored in clear text (tomcat-users.xml)' -Severity 'Medium' -Result ((@($tc | ForEach-Object { "$($_.ClearTextUsers) user(s) in $($_.Config)\tomcat-users.xml" }) -join '; ') + ' (passwords not copied in this report)') `
            -Recommended 'No clear-text passwords; manager application removed or restricted' -Risk 'Anyone who can read the file obtains the Tomcat manager credentials (application deployment = code execution).' `
            -Recommendation 'Rotate these passwords, store them hashed (CredentialHandler), restrict the file ACL and the manager application to localhost / admin network.' `
            -Reference 'ISO 27002:2022 5.17, 8.4; CIS Apache Tomcat Benchmark' -Evidence 'tomcat-users.xml with hashed passwords; RemoteAddrValve on the manager application.'
    }

    # HA-8017 PHP settings (all PHP installations in one finding)
    $phpList = @($Inv.php)
    If ($phpList.Count) {
        $res = @(); $sev = 'Passed'
        foreach ($ph in $phpList) {
            $b = @()
            If ($ph.AllowUrlInclude -match '^(On|1|true)$') { $b += 'allow_url_include On'; $sev = 'High' }
            If ($ph.DisplayErrors -match '^(On|1|true|stdout)$') { $b += 'display_errors On' }
            If ($ph.ExposePhp -match '^(On|1|true)$' -or -not $ph.ExposePhp) { $b += 'expose_php On' }
            If ($b.Count) { $res += "PHP $($ph.Version) ($($ph.Ini)): $($b -join ', ')"; If ($sev -eq 'Passed') { $sev = 'Low' } }
        }
        Add-HAFinding -ID 'HA-8017' -Category $cat -Name 'PHP settings (allow_url_include, display_errors, expose_php)' -Severity $sev `
            -Result $(If ($res.Count) { $res -join '; ' } Else { "$($phpList.Count) PHP installation(s) with secure settings" }) -Recommended 'allow_url_include Off, display_errors Off, expose_php Off' `
            -Risk 'allow_url_include enables remote file inclusion; displayed errors and the X-Powered-By header leak paths and versions.' `
            -Recommendation 'Set allow_url_include = Off, display_errors = Off (log_errors = On) and expose_php = Off in php.ini, then recycle the application pool.' `
            -Reference 'ISO 27002:2022 8.9, 8.28; CIS Controls v8 4.1, 16.7' -Evidence 'php.ini after remediation; phpinfo() not published.'
    }
    # HA-8020 SQL Server
    $sql = @($Inv.databases | Where-Object { $_.Engine -eq 'SQL Server' })
    If ($sql.Count) {
        $iss = @(); $sev = 'Passed'
        foreach ($s in $sql) {
            $p = @()
            If ($s.Authentication -match '^Mixed') { $p += 'mixed mode (sa / SQL logins)' }
            If ($s.Exposure -eq 'all interfaces' -and $s.Encryption -match 'off') { $p += 'reachable on all interfaces without forced encryption' }
            If ($p.Count) { $iss += "$($s.Name): $($p -join ', ')" }
        }
        If ($iss.Count) { $sev = 'Medium'; If (-not (@($iss | Where-Object { $_ -match 'all interfaces' }).Count)) { $sev = 'Low' } }
        Add-HAFinding -ID 'HA-8020' -Category $cat -Name 'SQL Server authentication mode and network exposure' -Severity $sev -Result $(If ($iss.Count) { $iss -join '; ' } Else { 'Windows authentication only; no unencrypted exposure' }) `
            -Recommended 'Windows authentication only, sa disabled, Force Encryption on, TCP limited to the needed interfaces' `
            -Risk 'SQL logins (sa) are brute-forced and their passwords often weak or shared; unencrypted TDS traffic exposes data and credentials.' `
            -Recommendation 'Use Windows authentication only where possible, disable / rename sa, enable Force Encryption with a valid certificate, restrict TCP 1433 in the firewall to the application servers.' `
            -Reference 'ISO 27002:2022 5.17, 8.5, 8.24; CIS Microsoft SQL Server Benchmark 3.1, 3.4, 2.x' -Evidence 'SQL Server Configuration Manager screenshots; SELECT name, is_disabled FROM sys.sql_logins.' `
            -Details 'The sa account state and SQL logins can only be read with a database connection, which this tool does not open.'
    }
    # HA-8021 databases / caches without authentication
    $risky = @($Inv.databases | Where-Object { $_.Risk })
    If (@($Inv.databases | Where-Object { $_.Engine -ne 'SQL Server' }).Count -or $risky.Count) {
        $sev = 'Passed'; If (@($risky | Where-Object { $_.RiskSeverity -eq 'High' }).Count) { $sev = 'High' } ElseIf ($risky.Count) { $sev = 'Medium' }
        Add-HAFinding -ID 'HA-8021' -Category $cat -Name 'Databases and caches without authentication or exposed to the network' -Severity $sev `
            -Result $(If ($risky.Count) { ($risky | ForEach-Object { "$($_.Name): $($_.Risk)" }) -join '; ' } Else { 'Authentication required; no open database or cache found' }) `
            -Recommended 'Authentication required, listening on localhost or the application network only' `
            -Risk 'A database or cache reachable without authentication is read, modified or used to execute code (Redis, MongoDB, memcached, PostgreSQL trust).' `
            -Recommendation 'Enable authentication (requirepass / authorization / scram-sha-256), bind to localhost or the application interface, restrict the port in the firewall.' `
            -Reference 'ISO 27002:2022 8.3, 8.5, 8.20; CIS Controls v8 3.3, 4.4' -Evidence 'Configuration files after remediation; connection test without credentials refused.'
    }
    # HA-8030 certificates
    $certs = @($Inv.certificates)
    If ($certs.Count) {
        $usedBad = @($certs | Where-Object { $_.UsedBy -and $_.UsedBy -notmatch 'default self-signed' -and ($_.Status -ne 'Valid' -or $_.Weakness -match 'RSA key|signature') })
        $unusedExp = @($certs | Where-Object { -not $_.UsedBy -and $_.Status -eq 'Expired' })
        $sev = 'Passed'
        If (@($usedBad | Where-Object { $_.Status -eq 'Expired' -or $_.Weakness -match 'RSA key|signature' }).Count) { $sev = 'Medium' } ElseIf ($usedBad.Count) { $sev = 'Low' } ElseIf ($unusedExp.Count) { $sev = 'Info' }
        $res = @($usedBad | ForEach-Object { "$($_.Subject) [$($_.UsedBy)]: $($_.Status)$(If ($_.Weakness) { ', ' + $_.Weakness })" })
        If ($unusedExp.Count) { $res += "$($unusedExp.Count) expired certificate(s) not bound to a service" }
        Add-HAFinding -ID 'HA-8030' -Category $cat -Name 'TLS certificates of the host services (expired, expiring, weak)' -Severity $sev `
            -Result $(If ($res.Count) { Join-HAList $res } Else { "$($certs.Count) certificate(s), the ones in use are valid with RSA 2048+ / ECDSA and SHA-2" }) `
            -Recommended 'Valid certificates from the internal or public CA, RSA 2048+ or ECDSA, SHA-256+' `
            -Risk 'Expired or self-signed certificates train users to accept warnings (man-in-the-middle); weak keys and SHA-1 signatures can be forged.' `
            -Recommendation 'Renew certificates before expiry (monitoring / auto-enrolment), replace RSA < 2048 and SHA-1 certificates, remove expired certificates no longer used.' `
            -Reference 'ISO 27002:2022 8.24; CIS Controls v8 3.10' -Evidence 'Certificate inventory and renewal procedure.'
    }
    # HA-8040 inventory
    Add-HAFinding -ID 'HA-8040' -Category $cat -Name 'Applications, servers and runtimes found on the host' -Severity Info `
        -Result $(If (@($Inv.components).Count) { Join-HAList ($Inv.components | ForEach-Object { "$($_.Name) $($_.Version)".Trim() } | Select-Object -Unique) -Max 20 } Else { 'No container platform, web server or database server found' }) `
        -Recommendation 'Reconcile with the CMDB and the application owners; every listed server must have an owner and a patch process.' -Reference $ref -Evidence 'CMDB entry of the host with its applications.'
}

# ============================================================================
#  Pseudonymization
# ============================================================================

Function Add-HAPseudonymExtra {
    # Names that only appear in the system / update inventories.
    Param ([hashtable] $Map, $Sys, $Upd, $Dom, $Cis, $Apps)
    $n = 0; foreach ($v in $Map.Values) { If ($v -match '^USER-(\d+)$' -and [int]$Matches[1] -gt $n) { $n = [int]$Matches[1] } }
    $cands = @()
    If ($Sys -and $Sys.registeredOwner -and $Sys.registeredOwner -notmatch '^(Windows User|Utilisateur Windows|User|Admin|Administrator|Owner)$') { $cands += $Sys.registeredOwner }
    # Active Directory site (often a town), serial number and asset tag: found in the client's own inventory
    $labels = @{ 'Site Name' = 'SITE-01'; 'Serial Number' = 'SERIAL-01'; 'Asset Tag' = 'ASSET-01'; 'Description' = 'DESCRIPTION' }
    foreach ($row in @(Get-HAVal $Sys 'overview')) {
        If (-not $row -or -not $labels.ContainsKey([string]$row.Item)) { continue }
        $v = ([string]$row.Value).Trim()
        If ($v.Length -ge 4 -and -not $Map.ContainsKey($v) -and $v -notmatch '^(No Asset Tag|None|Default string|Not Specified|To be filled.*|System Serial Number|Default-First-Site-Name|0+)$') { $Map[$v] = $labels[[string]$row.Item] }
    }
    If ($Upd) { foreach ($h in @($Upd.hotfixes)) { If ($h.InstalledBy -and $h.InstalledBy -notmatch '^(NT AUTHORITY|AUTORITE NT)\\|^S-1-') { $cands += (($h.InstalledBy -split '\\')[-1]) } } }
    $generic = @('Administrator', 'Administrateur', 'Guest', 'Invité', 'admin', 'service', 'user', 'test', 'backup', 'support', 'system', 'DefaultAccount')
    If ($Cis -and $Cis.detected) {
        $names = @(); foreach ($ur in @($Cis.detected.userRights)) { $names += ([string]$ur.AssignedTo -split '; ') }
        $names += @($Cis.detected.policiesUser | ForEach-Object { [string]$_.User })
        foreach ($nm in ($names | Where-Object { $_ -match '\\' } | Select-Object -Unique)) {
            $parts = $nm -split '\\'
            If ($parts[0] -match '^(NT AUTHORITY|AUTORITE NT|BUILTIN|NT SERVICE|Window Manager|Font Driver Host|IIS APPPOOL|NT VIRTUAL MACHINE|AzureAD)$') { continue }
            If (-not $Map.ContainsKey($parts[0])) { $Map[$parts[0]] = 'CLIENT-A' }
            If ($parts[-1] -notin $generic -and $parts[-1] -notmatch '^(Domain |Enterprise |Schema |Administrat|Utilisateurs|Users$)') { $cands += $parts[-1] }
        }
    }
    If ($Dom) {
        foreach ($x in @($Dom.profiles) + @($Dom.logons)) {
            $parts = ([string]$x.Account) -split '\\'
            $leaf = $parts[-1]; If ($leaf -and $leaf -notin $generic) { $cands += $leaf }
            If ($parts.Count -gt 1 -and $parts[0] -and -not $Map.ContainsKey($parts[0]) -and $parts[0] -notmatch '^(NT AUTHORITY|AUTORITE NT|BUILTIN|AzureAD)$') { $Map[$parts[0]] = 'CLIENT-A' }
        }
        $h = 1; foreach ($v in $Map.Values) { If ($v -match '^HOST-(\d+)$' -and [int]$Matches[1] -gt $h) { $h = [int]$Matches[1] } }
        foreach ($x in @($Dom.logons)) {
            foreach ($tok in (([string]$x.Sources) -split ' / |; ')) {
                $tok = ($tok -replace '\s*\(\+\d+ more\)$', '').Trim()
                If ($tok -and $tok -notmatch '^[\d\.:a-fA-F]+$' -and -not $Map.ContainsKey($tok)) { $h++; $Map[$tok] = 'HOST-{0:00}' -f $h }
            }
        }
    }
    If ($Apps) {
        # Accounts of the docker-users group and WSL owners; host names in certificates and IIS bindings.
        foreach ($m in @(@(Get-HAVal (Get-HAVal $Apps 'docker') 'groupMembers') + @(@(Get-HAVal $Apps 'wsl') | ForEach-Object { $_.Owner }))) {
            $parts = ([string]$m) -split '\\'
            If ($parts[-1] -and $parts[-1] -notin $generic) { $cands += $parts[-1] }
            If ($parts.Count -gt 1 -and $parts[0] -and -not $Map.ContainsKey($parts[0]) -and $parts[0] -notmatch '^(NT AUTHORITY|AUTORITE NT|BUILTIN|AzureAD)$' -and $parts[0] -ne $env:COMPUTERNAME) { $Map[$parts[0]] = 'CLIENT-A' }
        }
        $h = 1; foreach ($v in $Map.Values) { If ($v -match '^HOST-(\d+)$' -and [int]$Matches[1] -gt $h) { $h = [int]$Matches[1] } }
        $hostNames = @()
        foreach ($c in @(Get-HAVal $Apps 'certificates')) { foreach ($m in [regex]::Matches(([string]$c.Subject + ',' + [string]$c.Issuer), 'CN=([^,]+)')) { $hostNames += $m.Groups[1].Value.Trim() } }
        foreach ($st in @(Get-HAVal $Apps 'iisSites')) { foreach ($m in [regex]::Matches([string]$st.Bindings, ':\d+:([^,\s]+)')) { $hostNames += $m.Groups[1].Value } }
        foreach ($hn in ($hostNames | Where-Object { $_ -and $_ -notmatch '^(localhost|\*|[\d\.]+)$' } | Select-Object -Unique)) {
            If (-not $Map.ContainsKey($hn)) { $h++; $Map[$hn] = 'HOST-{0:00}' -f $h }
        }
    }
    foreach ($c in ($cands | Select-Object -Unique)) {
        If ($c.Length -ge 2 -and -not $Map.ContainsKey($c)) { $n++; $Map[$c] = 'USER-{0:00}' -f $n }
    }
}

Function New-HAPseudonymMap {
    <#
    .SYNOPSIS
        Builds original -> pseudonym pairs for host, domain, users, groups and profile folders.
        SECURITY: best effort. Names absent from the collected identity sources (for example
        account names inside HardeningKitty user-rights results) may remain; review the
        report before sending it.
    #>
    Param ($Context, $AccountInv, $ShareInv)
    $map = @{}
    $counters = @{ USER = 0; GROUP = 0; PRINCIPAL = 0 }
    $exclude = @('Administrator', 'Administrateur', 'Guest', 'Invité', 'DefaultAccount', 'WDAGUtilityAccount', 'Public', 'Default',
                 'All Users', 'Default User', 'SYSTEM', 'BUILTIN', 'NT AUTHORITY', 'NT SERVICE', 'AUTORITE NT', 'Everyone',
                 'Administrators', 'Administrateurs', 'Users', 'Utilisateurs', 'TrustedInstaller', 'CREATOR OWNER', 'Domain Admins', 'Domain Users',
                 # Generic words are not personal data; replacing them would also corrupt unrelated text.
                 'admin', 'service', 'services', 'user', 'test', 'backup', 'support', 'scan', 'scanner', 'system', 'local', 'network', 'web', 'app', 'sql', 'helpdesk')
    $add = {
        Param ([string] $Name, [string] $Kind)
        If (-not $Name -or $Name.Length -lt 2 -or $map.ContainsKey($Name) -or $exclude -contains $Name -or $Name -match '^S-1-') { return }
        $counters[$Kind]++
        $map[$Name] = '{0}-{1:00}' -f $Kind, $counters[$Kind]
    }
    If ($Context.hostname) { $map[$Context.hostname] = 'HOST-01' }
    If ($Context.partOfDomain -and $Context.domain) { $map[$Context.domain] = 'CLIENT-A' }
    If ($Context.netbiosDomain) { $map[$Context.netbiosDomain] = 'CLIENT-A' }

    foreach ($a in @($AccountInv.accounts)) { & $add $a.Name 'USER' }
    foreach ($m in @($AccountInv.admins)) {
        $parts = $m.Name -split '\\'
        $leaf = $parts[-1]
        If ($m.SID -match '^S-1-5-21-') {
            $kind = 'USER'; If ($m.ObjectClass -match 'Group') { $kind = 'GROUP' }
            & $add $leaf $kind
        }
        If ($parts.Count -gt 1 -and $m.SID -match '^S-1-5-21-' -and -not $map.ContainsKey($parts[0])) { $map[$parts[0]] = 'CLIENT-A' }
    }
    $principals = @(@($ShareInv.shareAccess) | ForEach-Object { @{ N = $_.Account; S = $_.SID } }) + @(@($ShareInv.ntfs) | ForEach-Object { @{ N = $_.Identity; S = $_.SID } })
    foreach ($p in $principals) {
        If ($p.S -match '^S-1-5-21-' -and $p.N) {
            $parts = ([string]$p.N) -split '\\'
            & $add $parts[-1] 'PRINCIPAL'
            If ($parts.Count -gt 1 -and -not $map.ContainsKey($parts[0])) { $map[$parts[0]] = 'CLIENT-A' }
        }
    }
    $profiles = "$env:SystemDrive\Users"
    If ($env:SystemDrive -and (Test-Path -LiteralPath $profiles)) {
        Get-ChildItem -LiteralPath $profiles -Directory -Force -ErrorAction SilentlyContinue | ForEach-Object { & $add $_.Name 'USER' }
    }
    If ($env:USERNAME) { & $add $env:USERNAME 'USER' }
    return $map
}

Function Invoke-HAPseudonymize {
    Param ([string] $Text, [hashtable] $Map)
    If (-not $Text -or -not $Map -or $Map.Count -eq 0) { return $Text }
    # Longest names first so that "corp.client.tn" is replaced before "corp".
    foreach ($k in @($Map.Keys | Sort-Object -Property Length -Descending)) {
        $pattern = '(?<![A-Za-z0-9_\-])' + [regex]::Escape($k) + '(?![A-Za-z0-9_\-])'
        $Text = [regex]::Replace($Text, $pattern, $Map[$k], [System.Text.RegularExpressions.RegexOptions]::IgnoreCase)
    }
    return $Text
}

Function Protect-HAValue {
    <#
    .SYNOPSIS
        Recursively pseudonymizes the string values of collected data (arrays, dictionaries,
        objects). Applied to collected data only, so that static audit text (risk,
        recommendation...) is never altered.
    #>
    Param ($Value, [hashtable] $Map)
    If ($null -eq $Value) { return $null }
    If ($Value -is [string]) { return (Invoke-HAPseudonymize -Text $Value -Map $Map) }
    If ($Value -is [System.Collections.IDictionary]) {
        foreach ($key in @($Value.Keys)) { $Value[$key] = Protect-HAValue -Value $Value[$key] -Map $Map }
        return $Value
    }
    If ($Value -is [System.Management.Automation.PSCustomObject]) {
        foreach ($p in @($Value.PSObject.Properties)) { $p.Value = Protect-HAValue -Value $p.Value -Map $Map }
        return $Value
    }
    If ($Value -is [System.Collections.IList]) {
        $copy = @(foreach ($item in $Value) { Protect-HAValue -Value $item -Map $Map })
        return ,$copy
    }
    return $Value
}

# ============================================================================
#  HardeningKitty integration
# ============================================================================

Function Get-HAHardeningKittyScore {
    <#
    .SYNOPSIS
        Same computation as HardeningKitty (HardeningKitty.psm1, end of Audit mode), used only
        when HardeningKitty's own score line is not available (imported report CSV).
        Statistics come from the report rows: Passed rows have TestResult 'Passed', failed rows
        carry their Severity (Low / Medium / High); other rows are not counted, as in HardeningKitty.
    #>
    Param ($Rows)
    $passed = 0; $low = 0; $medium = 0; $high = 0
    foreach ($r in @($Rows)) {
        If ($r.TestResult -eq 'Passed') { $passed++; continue }
        Switch ($r.Severity) { 'Low' { $low++ } 'Medium' { $medium++ } 'High' { $high++ } }
    }
    $total = $passed + $low + $medium + $high
    $scoreTotal = $total * 4
    $achieved = $passed * 4 + $low * 2 + $medium
    $score = $null
    If ($scoreTotal -ne 0) { $score = ([int]$achieved / [int]$scoreTotal) * 5 + 1 }
    $rounded = [math]::round($score, 2)
    If ($passed -eq 0) { $rounded = 1.00 }   # HardeningKitty overwrites the score when nothing passed
    return [ordered]@{ Score = $rounded; Total = $total; Passed = $passed; Low = $low; Medium = $medium; High = $high }
}

Function Get-HAHardeningKittyUserData {
    # Imports a HardeningKitty report made with a *_user list (section 19 of the CIS view).
    Param ([string] $Csv)
    $data = [ordered]@{ available = $false; list = 'user list'; source = ''; rows = @() }
    If (-not $Csv) { return $data }
    If (-not (Test-Path -LiteralPath $Csv)) { Add-HAError -Collector 'HardeningKitty' -Message "User report not found: $Csv"; return $data }
    $data.rows = @(Import-Csv -LiteralPath $Csv | ForEach-Object {
        [pscustomobject][ordered]@{ ID = [string]$_.ID; Category = [string]$_.Category; Name = [string]$_.Name; Severity = [string]$_.Severity
            Result = [string]$_.Result; Recommended = [string]$_.Recommended; TestResult = [string]$_.TestResult; SeverityFinding = [string]$_.SeverityFinding }
    })
    $data.available = ($data.rows.Count -gt 0); $data.source = Split-Path -Path $Csv -Leaf
    return $data
}

Function Get-HAHardeningKittyData {
    Param ([string] $OutDir)
    $data = [ordered]@{ available = $false; list = ''; source = ''; rows = @(); score = $null; scoreSource = ''; stats = $null }
    $csv = $HardeningKittyReport
    $hkLog = $null
    $Script:HkRawFiles = @()

    If ($RunHardeningKitty -and -not $csv) {
        try {
            If ($HardeningKittyPath) { Import-Module -Name $HardeningKittyPath -Force -ErrorAction Stop }
            ElseIf (-not (Get-Command -Name Invoke-HardeningKitty -ErrorAction SilentlyContinue)) { Import-Module -Name HardeningKitty -ErrorAction Stop }
            $csv = Join-Path -Path $OutDir -ChildPath ("hardeningkitty_report_" + (Get-HAStamp 'yyyyMMdd-HHmmss') + '.csv')
            # HardeningKitty is called as published: Audit mode (read-only), its own finding list,
            # its own checks and scoring. -Log only makes it write its protocol (with its score line).
            $hkLog = Join-Path -Path $OutDir -ChildPath ("hardeningkitty_log_" + (Get-HAStamp 'yyyyMMdd-HHmmss') + '.log')
            $Script:HkRawFiles = @($csv, $hkLog)
            $hkArgs = @{ Mode = 'Audit'; Report = $true; ReportFile = $csv; Log = $true; LogFile = $hkLog; SkipMachineInformation = $true }
            If ($FileFindingList) { $hkArgs['FileFindingList'] = $FileFindingList }
            If ($Script:Ui) {
                Start-HAStep -Label 'HardeningKitty baseline' -Watch $hkLog
                Invoke-HardeningKitty @hkArgs 6>$null | Out-Null     # its own console lines (Write-Host) are replaced by the step
            } Else {
                Write-HAMessage -Text 'Running HardeningKitty (Audit mode, read-only)'
                Invoke-HardeningKitty @hkArgs | Out-Null
            }
        } catch {
            Add-HAError -Collector 'HardeningKitty' -Message "Could not run HardeningKitty: $($_.Exception.Message)"
            return $data
        }
    }
    If (-not $csv) { return $data }
    If (-not (Test-Path -LiteralPath $csv)) { Add-HAError -Collector 'HardeningKitty' -Message "Report not found: $csv"; return $data }
    try {
        $data.rows = @(Import-Csv -LiteralPath $csv | ForEach-Object {
            [pscustomobject][ordered]@{
                ID = [string]$_.ID; Category = [string]$_.Category; Name = [string]$_.Name; Severity = [string]$_.Severity
                Result = [string]$_.Result; Recommended = [string]$_.Recommended; TestResult = [string]$_.TestResult; SeverityFinding = [string]$_.SeverityFinding
            }
        })
        $data.available = ($data.rows.Count -gt 0)
        $data.source = Split-Path -Path $csv -Leaf
        # Score: HardeningKitty's own value when it is in its log, otherwise the identical formula.
        $line = $null
        If ($hkLog -and (Test-Path -LiteralPath $hkLog)) { $line = @(Select-String -LiteralPath $hkLog -Pattern 'Your HardeningKitty score is: ([\d.,]+)\. HardeningKitty Statistics: Total checks: (\d+) - Passed: (\d+), Low: (\d+), Medium: (\d+), High: (\d+)') | Select-Object -Last 1 }
        If ($line) {
            $g = $line.Matches[0].Groups
            $data.score = [double]($g[1].Value -replace ',', '.')
            $data.stats = [ordered]@{ Total = [int]$g[2].Value; Passed = [int]$g[3].Value; Low = [int]$g[4].Value; Medium = [int]$g[5].Value; High = [int]$g[6].Value }
            $data.scoreSource = 'Score printed by HardeningKitty itself'
        } Else {
            $sc = Get-HAHardeningKittyScore -Rows $data.rows
            $data.score = $sc.Score
            $data.stats = [ordered]@{ Total = $sc.Total; Passed = $sc.Passed; Low = $sc.Low; Medium = $sc.Medium; High = $sc.High }
            $data.scoreSource = 'Recomputed from the report with the HardeningKitty formula (score line not available)'
        }
        $data.list = 'default list'
        If ($FileFindingList) { $data.list = Split-Path -Path $FileFindingList -Leaf }
    } catch { Add-HAError -Collector 'HardeningKitty' -Message "Cannot read $csv : $($_.Exception.Message)" }
    return $data
}

# ============================================================================
#  Demo data (fictional, used with -Demo)
# ============================================================================

Function Get-HADemoData {
    $now = Get-Date
    Function D([int] $daysAgo) { return (Format-HADate $now.AddDays(-$daysAgo)) }
    $dom = 'S-1-5-21-1111111111-2222222222-3333333333'
    $loc = 'S-1-5-21-4444444444-5555555555-6666666666'

    $ctx = [ordered]@{
        hostname = 'WKS-CLIENT-A-01'; domain = 'client-a.local'; netbiosDomain = 'CLIENT-A'; partOfDomain = $true
        domainRole = 'Member workstation'; domainRoleId = 1; os = 'Microsoft Windows 11 Enterprise (24H2)'; build = '10.0.26100'; productType = 1; buildNumber = '26100'
        isAdmin = $true; generated = (Get-HAStamp 'yyyy-MM-dd HH:mm'); toolVersion = $Script:ToolVersion
        staleDays = $StaleDays; pseudonymized = $false; demo = $true
    }
    Function Acc($n, $rid, $en, $adm, $last, $pwdAge, $never, $req) {
        $l = $null; If ($null -ne $last) { $l = $last }
        return [pscustomobject][ordered]@{ Name = $n; SID = "$loc-$rid"; Enabled = $en; IsAdmin = $adm; LastLogon = $(If ($null -ne $l) { D $l } Else { $null }); DaysSinceLogon = $l
            PasswordLastSet = (D $pwdAge); PasswordAgeDays = $pwdAge; PasswordNeverExpires = $never; PasswordRequired = $req }
    }
    $accounts = [ordered]@{
        skipped  = $null
        accounts = @(
            (Acc 'Administrator' 500 $true $true 210 540 $true $true)
            (Acc 'Guest' 501 $false $false $null 900 $true $false)
            (Acc 'DefaultAccount' 503 $false $false $null 900 $true $false)
            (Acc 'WDAGUtilityAccount' 504 $false $false $null 900 $false $true)
            (Acc 'USER-01' 1001 $true $true 1 400 $true $true)
            (Acc 'USER-02' 1002 $true $false 160 160 $false $true)
            (Acc 'svc_backup' 1003 $true $true 3 1100 $true $true)
            (Acc 'USER-03' 1004 $true $false $null 70 $false $false)
        )
        admins = @(
            [pscustomobject][ordered]@{ Name = 'WKS-CLIENT-A-01\Administrator'; ObjectClass = 'User'; PrincipalSource = 'Local'; SID = "$loc-500" }
            [pscustomobject][ordered]@{ Name = 'CLIENT-A\Domain Admins'; ObjectClass = 'Group'; PrincipalSource = 'ActiveDirectory'; SID = "$dom-512" }
            [pscustomobject][ordered]@{ Name = 'CLIENT-A\GG-Helpdesk'; ObjectClass = 'Group'; PrincipalSource = 'ActiveDirectory'; SID = "$dom-1210" }
            [pscustomobject][ordered]@{ Name = 'WKS-CLIENT-A-01\USER-01'; ObjectClass = 'User'; PrincipalSource = 'Local'; SID = "$loc-1001" }
            [pscustomobject][ordered]@{ Name = 'WKS-CLIENT-A-01\svc_backup'; ObjectClass = 'User'; PrincipalSource = 'Local'; SID = "$loc-1003" }
            [pscustomobject][ordered]@{ Name = "$dom-1107"; ObjectClass = 'User'; PrincipalSource = 'Unknown'; SID = "$dom-1107" }
        )
    }
    Function P($pr, $a, $p, $procId, $n, $path, $svc) {
        $e = 'Specific interface'; If ($a -eq '127.0.0.1' -or $a -eq '::1') { $e = 'Loopback' } ElseIf ($a -eq '0.0.0.0' -or $a -eq '::') { $e = 'All interfaces' }
        return [pscustomobject][ordered]@{ Protocol = $pr; LocalAddress = $a; LocalPort = $p; Exposure = $e; PID = $procId; ProcessName = $n; ProcessPath = $path; Services = $svc }
    }
    $ports = @(
        (P 'TCP' '0.0.0.0' 135 1012 'svchost.exe' 'C:\Windows\system32\svchost.exe' 'RpcSs')
        (P 'TCP' '0.0.0.0' 445 4 'System (kernel)' '' '')
        (P 'TCP' '10.20.30.41' 139 4 'System (kernel)' '' '')
        (P 'TCP' '0.0.0.0' 3389 1240 'svchost.exe' 'C:\Windows\system32\svchost.exe' 'TermService')
        (P 'TCP' '0.0.0.0' 5985 4 'System (kernel)' '' '')
        (P 'TCP' '0.0.0.0' 5900 3312 'tvnserver.exe' 'C:\Program Files\TightVNC\tvnserver.exe' 'tvnserver')
        (P 'TCP' '0.0.0.0' 7070 7720 'AnyDesk.exe' 'C:\Users\USER-01\Downloads\AnyDesk.exe' '')
        (P 'TCP' '0.0.0.0' 1433 2988 'sqlservr.exe' 'C:\Program Files\Microsoft SQL Server\MSSQL12.SQLEXPRESS\MSSQL\Binn\sqlservr.exe' 'MSSQL$SQLEXPRESS')
        (P 'TCP' '0.0.0.0' 49664 988 'lsass.exe' 'C:\Windows\system32\lsass.exe' '')
        (P 'TCP' '127.0.0.1' 5939 4410 'TeamViewer_Service.exe' 'C:\Program Files\TeamViewer\TeamViewer_Service.exe' 'TeamViewer')
        (P 'TCP' '0.0.0.0' 80 4 'System (kernel)' '' 'W3SVC')
        (P 'TCP' '0.0.0.0' 443 4 'System (kernel)' '' 'W3SVC')
        (P 'TCP' '0.0.0.0' 6379 5120 'memurai.exe' 'C:\Program Files\Memurai\memurai.exe' 'Memurai')
        (P 'TCP' '127.0.0.1' 2375 6230 'com.docker.backend.exe' 'C:\Program Files\Docker\Docker\resources\com.docker.backend.exe' '')
        (P 'UDP' '0.0.0.0' 5355 1730 'svchost.exe' 'C:\Windows\system32\svchost.exe' 'Dnscache')
        (P 'UDP' '10.20.30.41' 137 4 'System (kernel)' '' '')
        (P 'UDP' '0.0.0.0' 161 2210 'snmp.exe' 'C:\Windows\System32\snmp.exe' 'SNMP')
        (P 'UDP' '0.0.0.0' 3389 1240 'svchost.exe' 'C:\Windows\system32\svchost.exe' 'TermService')
    )
    Function S($n, $v, $p, $d, $sc) { return [pscustomobject][ordered]@{ Name = $n; Version = $v; Publisher = $p; InstallDate = $d; Scope = $sc; Architecture = $(If ($sc -eq 'Machine') { 'x64' } Else { '' }) } }
    $software = @(
        (S '7-Zip 23.01 (x64)' '23.01' 'Igor Pavlov' '2023-09-12' 'Machine')
        (S 'Adobe Acrobat Reader (64-bit)' '25.001.20623' 'Adobe' '2025-08-02' 'Machine')
        (S 'AnyDesk' 'ad 9.0.4' 'AnyDesk Software GmbH' '2025-10-30' 'User')
        (S 'FortiClient VPN' '7.2.4.0972' 'Fortinet Technologies Inc' '2024-05-14' 'Machine')
        (S 'Google Chrome' '142.0.7444.176' 'Google LLC' '2025-11-20' 'Machine')
        (S 'Microsoft Edge' '142.0.3595.90' 'Microsoft Corporation' '2025-11-19' 'Machine')
        (S 'Microsoft Office Professional Plus 2016' '16.0.4266.1001' 'Microsoft Corporation' '2019-03-01' 'Machine')
        (S 'Microsoft SQL Server 2014 (64-bit)' '12.0.6024.0' 'Microsoft Corporation' '2020-01-15' 'Machine')
        (S 'Microsoft Visual C++ 2015-2022 Redistributable (x64)' '14.40.33810.0' 'Microsoft Corporation' '2024-06-11' 'Machine')
        (S 'Notepad++ (64-bit x64)' '8.8.7' 'Notepad++ Team' '2025-10-02' 'Machine')
        (S 'PuTTY release 0.79 (64-bit)' '0.79.0.0' 'Simon Tatham' '2023-08-28' 'Machine')
        (S 'Python 2.7.18' '2.7.18150' 'Python Software Foundation' '2020-05-04' 'Machine')
        (S 'TightVNC' '2.8.81.0' 'GlavSoft LLC.' '2023-02-10' 'Machine')
        (S 'VendorX Backup Agent' '4.2.1' 'VendorX' '2022-11-03' 'Machine')
        (S 'WinRAR 6.24 (64-bit)' '6.24.0' 'win.rar GmbH' '2023-10-05' 'Machine')
        (S 'Wireshark 4.2.5 x64' '4.2.5' 'The Wireshark developer community' '2024-05-20' 'Machine')
        (S 'ToolX Portable Updater' '1.0' '' '2025-02-11' 'User')
    )
    Function SA($sh, $path, $sp, $acc, $sid, $right) { return [pscustomobject][ordered]@{ Share = $sh; Path = $path; Special = $sp; Account = $acc; SID = $sid; AccessControlType = 'Allow'; AccessRight = $right } }
    Function N($path, $ctx, $id, $sid, $rights, $bw, $br) { return [pscustomobject][ordered]@{ Path = $path; Context = $ctx; Identity = $id; SID = $sid; Rights = $rights; Type = 'Allow'; Inherited = $false; BroadWrite = $bw; BroadRead = $br; Anonymous = ($sid -eq 'S-1-5-32-546') } }
    $shares = [ordered]@{
        shares = @(
            [pscustomobject][ordered]@{ Name = 'ADMIN$'; Path = 'C:\Windows'; Description = 'Remote Admin'; Special = $true; ShareType = 'FileSystemDirectory' }
            [pscustomobject][ordered]@{ Name = 'C$'; Path = 'C:\'; Description = 'Default share'; Special = $true; ShareType = 'FileSystemDirectory' }
            [pscustomobject][ordered]@{ Name = 'IPC$'; Path = ''; Description = 'Remote IPC'; Special = $true; ShareType = 'IPC' }
            [pscustomobject][ordered]@{ Name = 'Finance'; Path = 'D:\Shares\Finance'; Description = ''; Special = $false; ShareType = 'FileSystemDirectory' }
            [pscustomobject][ordered]@{ Name = 'Scans'; Path = 'D:\Scans'; Description = 'Scanner drop'; Special = $false; ShareType = 'FileSystemDirectory' }
            [pscustomobject][ordered]@{ Name = 'Public'; Path = 'D:\Public'; Description = ''; Special = $false; ShareType = 'FileSystemDirectory' }
            [pscustomobject][ordered]@{ Name = 'IT$'; Path = 'D:\IT'; Description = ''; Special = $false; ShareType = 'FileSystemDirectory' }
        )
        shareAccess = @(
            (SA 'ADMIN$' 'C:\Windows' $true 'BUILTIN\Administrators' 'S-1-5-32-544' 'Full')
            (SA 'C$' 'C:\' $true 'BUILTIN\Administrators' 'S-1-5-32-544' 'Full')
            (SA 'Finance' 'D:\Shares\Finance' $false 'Everyone' 'S-1-1-0' 'Full')
            (SA 'Scans' 'D:\Scans' $false 'Everyone' 'S-1-1-0' 'Change')
            (SA 'Public' 'D:\Public' $false 'Everyone' 'S-1-1-0' 'Read')
            (SA 'Public' 'D:\Public' $false 'BUILTIN\Guests' 'S-1-5-32-546' 'Read')
            (SA 'IT$' 'D:\IT' $false 'BUILTIN\Administrators' 'S-1-5-32-544' 'Full')
        )
        ntfs = @(
            (N 'D:\Shares\Finance' 'Share root (Finance)' 'NT AUTHORITY\SYSTEM' 'S-1-5-18' 'FullControl' $false $false)
            (N 'D:\Shares\Finance' 'Share root (Finance)' 'BUILTIN\Administrators' 'S-1-5-32-544' 'FullControl' $false $false)
            (N 'D:\Shares\Finance' 'Share root (Finance)' 'NT AUTHORITY\Authenticated Users' 'S-1-5-11' 'Modify' $true $true)
            (N 'D:\Scans' 'Share root (Scans)' 'BUILTIN\Users' 'S-1-5-32-545' 'ReadAndExecute' $false $true)
            (N 'D:\Public' 'Share root (Public)' 'BUILTIN\Users' 'S-1-5-32-545' 'ReadAndExecute' $false $true)
            (N 'D:\IT' 'Share root (IT$)' 'BUILTIN\Administrators' 'S-1-5-32-544' 'FullControl' $false $false)
            (N 'C:\Program Files\VendorX Agent' 'Service folder (VendorXSvc)' 'BUILTIN\Users' 'S-1-5-32-545' 'Modify' $true $true)
            (N 'C:\Program Files\VendorX Agent' 'Service folder (VendorXSvc)' 'BUILTIN\Administrators' 'S-1-5-32-544' 'FullControl' $false $false)
            (N 'C:\Program Files\TightVNC' 'Service folder (tvnserver)' 'BUILTIN\Users' 'S-1-5-32-545' 'ReadAndExecute' $false $true)
            (N 'C:\Tools' 'System PATH entry' 'NT AUTHORITY\Authenticated Users' 'S-1-5-11' 'Modify' $true $true)
            (N 'C:\Windows\system32' 'System PATH entry' 'BUILTIN\Users' 'S-1-5-32-545' 'ReadAndExecute' $false $true)
            (N 'C:\Program Files' 'Custom / Program Files path' 'BUILTIN\Users' 'S-1-5-32-545' 'ReadAndExecute' $false $true)
            (N 'C:\Program Files (x86)' 'Custom / Program Files path' 'BUILTIN\Users' 'S-1-5-32-545' 'ReadAndExecute' $false $true)
        )
        sharesCollected = $true; servicesCollected = $true
        unquoted = @(
            [pscustomobject][ordered]@{ Service = 'VendorXSvc'; PathName = 'C:\Program Files\VendorX Agent\bin\vx agent.exe -service'; StartName = 'LocalSystem' }
        )
    }
    Function L($n, $kb, $mode, $count, $ageH) {
        return [pscustomobject][ordered]@{ LogName = $n; Enabled = $true; MaxSizeKB = $kb; LogMode = $mode; RecordCount = $count; LastEvent = (Format-HADate $now.AddHours(-$ageH)); LastEventAgeHours = $ageH }
    }
    Function E($log, $id, $count, $newestH, $oldestD) {
        return [pscustomobject][ordered]@{ LogName = $log; EventId = $id; Count = $count; Newest = (Format-HADate $now.AddHours(-$newestH)); Oldest = (Format-HADate $now.AddDays(-$oldestD)) }
    }
    $ps = 'Microsoft-Windows-PowerShell/Operational'; $def = 'Microsoft-Windows-Windows Defender/Operational'; $ts = 'Microsoft-Windows-TaskScheduler/Operational'
    $rcm = 'Microsoft-Windows-TerminalServices-RemoteConnectionManager/Operational'; $lsm = 'Microsoft-Windows-TerminalServices-LocalSessionManager/Operational'; $wmi = 'Microsoft-Windows-WMI-Activity/Operational'
    $logging = [ordered]@{
        eventLogs = @(
            (L 'Security' 20480 'Circular' 31877 0.1)
            (L 'System' 20480 'Circular' 18210 0.4)
            (L 'Application' 20480 'Circular' 9120 1.2)
            (L 'Windows PowerShell' 15360 'Circular' 2210 2.5)
            (L $ps 15360 'Circular' 4410 2.5)
            (L $def 16384 'Circular' 1302 5.0)
            (L $ts 10240 'Circular' 7781 0.2)
            (L $rcm 1028 'Circular' 120 30)
            (L $lsm 1028 'Circular' 410 9)
            (L $wmi 1028 'Circular' 980 3)
        )
        auditRaw = @(
            [pscustomobject]@{ Guid = '{0CCE923F-69AE-11D9-BED3-505054503030}'; Value = '1' }
            [pscustomobject]@{ Guid = '{0CCE9242-69AE-11D9-BED3-505054503030}'; Value = '3' }
            [pscustomobject]@{ Guid = '{0CCE9241-69AE-11D9-BED3-505054503030}'; Value = '1' }
            [pscustomobject]@{ Guid = '{0CCE9239-69AE-11D9-BED3-505054503030}'; Value = '1' }
            [pscustomobject]@{ Guid = '{0CCE9236-69AE-11D9-BED3-505054503030}'; Value = '3' }
            [pscustomobject]@{ Guid = '{0CCE9238-69AE-11D9-BED3-505054503030}'; Value = '3' }
            [pscustomobject]@{ Guid = '{0CCE923A-69AE-11D9-BED3-505054503030}'; Value = '3' }
            [pscustomobject]@{ Guid = '{0CCE9237-69AE-11D9-BED3-505054503030}'; Value = '3' }
            [pscustomobject]@{ Guid = '{0CCE9235-69AE-11D9-BED3-505054503030}'; Value = '3' }
            [pscustomobject]@{ Guid = '{0CCE9217-69AE-11D9-BED3-505054503030}'; Value = '1' }
            [pscustomobject]@{ Guid = '{0CCE9249-69AE-11D9-BED3-505054503030}'; Value = '1' }
            [pscustomobject]@{ Guid = '{0CCE9215-69AE-11D9-BED3-505054503030}'; Value = '3' }
            [pscustomobject]@{ Guid = '{0CCE9244-69AE-11D9-BED3-505054503030}'; Value = '1' }
            [pscustomobject]@{ Guid = '{0CCE9224-69AE-11D9-BED3-505054503030}'; Value = '1' }
            [pscustomobject]@{ Guid = '{0CCE922F-69AE-11D9-BED3-505054503030}'; Value = '1' }
            [pscustomobject]@{ Guid = '{0CCE9230-69AE-11D9-BED3-505054503030}'; Value = '1' }
            [pscustomobject]@{ Guid = '{0CCE9231-69AE-11D9-BED3-505054503030}'; Value = '1' }
            [pscustomobject]@{ Guid = '{0CCE9229-69AE-11D9-BED3-505054503030}'; Value = '3' }
            [pscustomobject]@{ Guid = '{0CCE922A-69AE-11D9-BED3-505054503030}'; Value = '3' }
            [pscustomobject]@{ Guid = '{0CCE9228-69AE-11D9-BED3-505054503030}'; Value = '3' }
            [pscustomobject]@{ Guid = '{0CCE9210-69AE-11D9-BED3-505054503030}'; Value = '1' }
        )
        # Demo: the user's 'Audit_Avancé' GPO applied to a workstation (basic + advanced audit mixed)
        legacyOverride = 1; basicAvailable = $true
        basicAudit = [ordered]@{ AuditSystemEvents = 3; AuditLogonEvents = 3; AuditObjectAccess = 3; AuditPrivilegeUse = 3; AuditPolicyChange = 1
                                 AuditAccountManage = 1; AuditProcessTracking = 3; AuditDSAccess = 0; AuditAccountLogon = 3 }
        auditSources = @{
            Gpos = @('Audit_Avancé', 'Default Domain Policy')
            Basic = @{
                AuditSystemEvents = @{ Gpo = 'Audit_Avancé'; Value = 3; Precedence = 1 }; AuditLogonEvents = @{ Gpo = 'Audit_Avancé'; Value = 3; Precedence = 1 }
                AuditObjectAccess = @{ Gpo = 'Audit_Avancé'; Value = 3; Precedence = 1 }; AuditPrivilegeUse = @{ Gpo = 'Audit_Avancé'; Value = 3; Precedence = 1 }
                AuditPolicyChange = @{ Gpo = 'Audit_Avancé'; Value = 1; Precedence = 1 }; AuditAccountManage = @{ Gpo = 'Audit_Avancé'; Value = 1; Precedence = 1 }
                AuditProcessTracking = @{ Gpo = 'Audit_Avancé'; Value = 3; Precedence = 1 }; AuditAccountLogon = @{ Gpo = 'Audit_Avancé'; Value = 3; Precedence = 1 }
            }
            Advanced = @{
                '{0CCE923F-69AE-11D9-BED3-505054503030}' = @{ Gpo = 'Audit_Avancé'; Value = 1; Precedence = 1 }
                '{0CCE9242-69AE-11D9-BED3-505054503030}' = @{ Gpo = 'Audit_Avancé'; Value = 3; Precedence = 1 }
                '{0CCE9241-69AE-11D9-BED3-505054503030}' = @{ Gpo = 'Audit_Avancé'; Value = 1; Precedence = 1 }
                '{0CCE9239-69AE-11D9-BED3-505054503030}' = @{ Gpo = 'Audit_Avancé'; Value = 1; Precedence = 1 }
                '{0CCE9236-69AE-11D9-BED3-505054503030}' = @{ Gpo = 'Audit_Avancé'; Value = 3; Precedence = 1 }
                '{0CCE9238-69AE-11D9-BED3-505054503030}' = @{ Gpo = 'Audit_Avancé'; Value = 3; Precedence = 1 }
                '{0CCE923A-69AE-11D9-BED3-505054503030}' = @{ Gpo = 'Audit_Avancé'; Value = 3; Precedence = 1 }
                '{0CCE9237-69AE-11D9-BED3-505054503030}' = @{ Gpo = 'Audit_Avancé'; Value = 3; Precedence = 1 }
                '{0CCE9235-69AE-11D9-BED3-505054503030}' = @{ Gpo = 'Audit_Avancé'; Value = 3; Precedence = 1 }
                '{0CCE9217-69AE-11D9-BED3-505054503030}' = @{ Gpo = 'Audit_Avancé'; Value = 1; Precedence = 1 }
                '{0CCE9249-69AE-11D9-BED3-505054503030}' = @{ Gpo = 'Audit_Avancé'; Value = 1; Precedence = 1 }
                '{0CCE9215-69AE-11D9-BED3-505054503030}' = @{ Gpo = 'Audit_Avancé'; Value = 3; Precedence = 1 }
                '{0CCE9244-69AE-11D9-BED3-505054503030}' = @{ Gpo = 'Audit_Avancé'; Value = 1; Precedence = 1 }
                '{0CCE9224-69AE-11D9-BED3-505054503030}' = @{ Gpo = 'Audit_Avancé'; Value = 1; Precedence = 1 }
                '{0CCE922F-69AE-11D9-BED3-505054503030}' = @{ Gpo = 'Audit_Avancé'; Value = 1; Precedence = 1 }
                '{0CCE9230-69AE-11D9-BED3-505054503030}' = @{ Gpo = 'Audit_Avancé'; Value = 1; Precedence = 1 }
                '{0CCE9231-69AE-11D9-BED3-505054503030}' = @{ Gpo = 'Audit_Avancé'; Value = 1; Precedence = 1 }
                '{0CCE9229-69AE-11D9-BED3-505054503030}' = @{ Gpo = 'Audit_Avancé'; Value = 3; Precedence = 1 }
                '{0CCE922A-69AE-11D9-BED3-505054503030}' = @{ Gpo = 'Audit_Avancé'; Value = 3; Precedence = 1 }
                '{0CCE9228-69AE-11D9-BED3-505054503030}' = @{ Gpo = 'Audit_Avancé'; Value = 3; Precedence = 1 }
                '{0CCE9210-69AE-11D9-BED3-505054503030}' = @{ Gpo = 'Audit_Avancé'; Value = 1; Precedence = 1 }
            }
        }
        audit = @(); auditAvailable = $true; cmdLine = $false; sysmonInstalled = $false; agentsCollected = $true
        psLogging = [ordered]@{ ScriptBlock = $false; Module = $false; Transcription = $false }
        wef = [ordered]@{ Configured = $false; Managers = @() }
        agents = @(
            [pscustomobject][ordered]@{ Product = 'Microsoft Defender for Endpoint'; Role = 'EDR / AV'; Service = 'Sense'; DisplayName = 'Windows Defender Advanced Threat Protection Service'; Status = 'Stopped'; StartType = 'Manual' }
            [pscustomobject][ordered]@{ Product = 'Microsoft Defender Antivirus'; Role = 'EDR / AV'; Service = 'WinDefend'; DisplayName = 'Microsoft Defender Antivirus Service'; Status = 'Running'; StartType = 'Auto' }
            [pscustomobject][ordered]@{ Product = 'Elastic Winlogbeat'; Role = 'Log forwarder / SIEM'; Service = 'winlogbeat'; DisplayName = 'winlogbeat'; Status = 'Running'; StartType = 'Auto' }
        )
        forwarders = @(
            [pscustomobject][ordered]@{ Agent = 'Elastic Winlogbeat'; AgentRunning = $true; ConfigFile = 'C:\Program Files\Winlogbeat\winlogbeat.yml'; Status = 'Parsed'
                Channels = @('Application', 'Security', 'System'); AllChannels = $false
                Secrets = @([pscustomobject][ordered]@{ File = 'C:\Program Files\Winlogbeat\winlogbeat.yml'; Key = 'password' }); Note = '' }
        )
        defender = [ordered]@{ Available = $true; RealTime = $true; RunningMode = 'Normal'; SignatureAgeDays = 2; TamperProtected = $true }
        securityCenterAV = @('Microsoft Defender Antivirus')
        cleared = @( [pscustomobject][ordered]@{ Time = (D 12); LogName = 'Security'; EventId = 1102; User = 'USER-01' } )
        eventSampling = @(
            [pscustomobject][ordered]@{ LogName = 'Security'; Scanned = 21400; Truncated = $false; Error = '' }
            [pscustomobject][ordered]@{ LogName = 'System'; Scanned = 1932; Truncated = $false; Error = '' }
            [pscustomobject][ordered]@{ LogName = 'Application'; Scanned = 140; Truncated = $false; Error = '' }
            [pscustomobject][ordered]@{ LogName = 'Windows PowerShell'; Scanned = 540; Truncated = $false; Error = '' }
            [pscustomobject][ordered]@{ LogName = $ps; Scanned = 134; Truncated = $false; Error = '' }
            [pscustomobject][ordered]@{ LogName = $def; Scanned = 17; Truncated = $false; Error = '' }
            [pscustomobject][ordered]@{ LogName = $ts; Scanned = 8215; Truncated = $false; Error = '' }
            [pscustomobject][ordered]@{ LogName = $rcm; Scanned = 0; Truncated = $false; Error = '' }
            [pscustomobject][ordered]@{ LogName = $lsm; Scanned = 38; Truncated = $false; Error = '' }
            [pscustomobject][ordered]@{ LogName = $wmi; Scanned = 320; Truncated = $false; Error = '' }
        )
        eventStats = @(
            (E 'Security' 4624 8210 0.1 7); (E 'Security' 4634 7900 0.1 7); (E 'Security' 4799 600 1 7)
            (E 'Security' 4798 410 2 7); (E 'Security' 5379 220 3 7); (E 'Security' 4648 120 4 7); (E 'Security' 4625 37 20 6)
            (E 'Security' 4616 6 30 6); (E 'Security' 4732 1 290 12); (E 'Security' 1102 1 288 12)
            (E 'System' 7036 1500 0.4 7); (E 'System' 10016 310 1 7); (E 'System' 7040 25 5 7); (E 'System' 6005 9 26 7)
            (E 'System' 6006 8 27 7); (E 'System' 1074 8 27 7); (E 'System' 7045 2 120 5); (E 'System' 1014 70 2 7)
            (E 'Application' 16384 90 1 7); (E 'Application' 8224 30 3 7); (E 'Application' 1001 12 40 6); (E 'Application' 1000 4 41 6); (E 'Application' 999 1 0.05 0)
            (E 'Windows PowerShell' 600 400 2.5 7); (E 'Windows PowerShell' 400 70 2.5 7); (E 'Windows PowerShell' 403 70 2.6 7)
            (E $ps 40961 60 2.5 7); (E $ps 40962 60 2.5 7); (E $ps 4104 14 26 6)
            (E $def 1151 7 5 7); (E $def 5007 6 30 7); (E $def 1116 1 75 3); (E $def 1117 1 75 3); (E $def 2000 2 5 7)
            (E $ts 100 4000 0.2 7); (E $ts 102 3900 0.2 7); (E $ts 140 10 50 7); (E $ts 106 3 120 6)
            (E $lsm 21 15 9 7); (E $lsm 23 12 10 7); (E $lsm 24 11 10 7)
            (E $wmi 5857 300 3 7); (E $wmi 5858 20 4 7)
        )
        summaryLocal = ''
    }
    Function New-DemoHkRow($id, $cat, $name, $res, $rec, $tr, $sev) { return [pscustomobject][ordered]@{ ID = $id; Category = $cat; Name = $name; Severity = $(If ($tr -eq 'Passed') { 'Passed' } Else { $sev }); Result = $res; Recommended = $rec; TestResult = $tr; SeverityFinding = $sev } }
    $hk = [ordered]@{
        available = $true; list = 'finding_list_0x6d69636b_machine.csv (demo extract)'; source = 'hardeningkitty_report_demo.csv'; score = $null; scoreSource = ''; stats = $null
        rows = @(
            (New-DemoHkRow '1100' 'Account Policies' 'Account lockout threshold' '0' '10' 'Failed' 'Medium')
            (New-DemoHkRow '1101' 'Account Policies' 'Account lockout duration' '30' '30' 'Passed' 'Medium')
            (New-DemoHkRow '1103' 'Account Policies' 'Store passwords using reversible encryption' '0' '0' 'Passed' 'Medium')
            (New-DemoHkRow '1200' 'User Rights Assignment' 'Access this computer from the network' 'BUILTIN\Administrators;BUILTIN\Users;Everyone' 'BUILTIN\Administrators' 'Failed' 'Medium')
            (New-DemoHkRow '1638' 'Security Options' 'Network security: LAN Manager authentication level' '3' '5' 'Failed' 'High')
            (New-DemoHkRow '1764' 'Administrative Templates: Printer' 'Point and Print Restrictions: When installing drivers for a new connection (CVE-2021-34527)' '1' '0' 'Failed' 'High')
            (New-DemoHkRow '1902' 'Windows Firewall' 'Domain Profile: Firewall state' '1' '1' 'Passed' 'Medium')
            (New-DemoHkRow '2200' 'MS Security Guide' 'LSA Protection' '' '1' 'Failed' 'Medium')
            (New-DemoHkRow '2201' 'MS Security Guide' 'Lsass.exe audit mode' '' '8' 'Failed' 'Low')
        )
    }
    $sc = Get-HAHardeningKittyScore -Rows $hk.rows
    $hk.score = $sc.Score; $hk.stats = [ordered]@{ Total = $sc.Total; Passed = $sc.Passed; Low = $sc.Low; Medium = $sc.Medium; High = $sc.High }
    $hk.scoreSource = 'Recomputed from the report with the HardeningKitty formula (demo)'
    # ---- System, time, updates, firewall (fictional) ----
    Function I($k, $v) { return [pscustomobject][ordered]@{ Item = $k; Value = $v } }
    $system = [ordered]@{
        overview = @(
            (I 'Computer Name' 'WKS-CLIENT-A-01'); (I 'Domain Name' 'client-a.local'); (I 'Site Name' 'TN-TU01-Site'); (I 'Roles' 'Workstation')
            (I 'Domain role' 'Member workstation'); (I 'Description' ''); (I 'Operating System' 'Microsoft Windows 11 Enterprise 64-bit')
            (I 'Manufacturer' 'VMware, Inc.'); (I 'Model' 'VMware Virtual Platform'); (I 'Serial Number' 'VMware-42 1a 96 a4 22 f6 d1 e0-c9 aa 07 f9 0d 90 31 ed')
            (I 'Asset Tag' 'No Asset Tag'); (I 'Number of Processors' '1 (logical: 4)'); (I 'Processor Description' 'Intel(R) Xeon(R) Silver 4110 CPU @ 2.10GHz')
            (I 'Total Memory' '12288 MB'); (I 'Total Hard Drive' '220.0 GB - C: 120.0 GB (35.1 GB free); D: 100.0 GB (61.4 GB free)')
            (I 'Display' '1524 x 692 pixels, true colour'); (I 'BIOS Version' 'INTEL - 6040000 (2020-12-09 00:00)'); (I 'Secure Boot' 'Disabled')
            (I 'User Account (running the audit)' 'CLIENT-A\auditor-it'); (I 'Logged-on user (console)' 'CLIENT-A\USER-01')
            (I 'Last boot' (D 26)); (I 'System Uptime' '26 Days 13 Hours 42 Minutes'); (I 'Local Time' ((Get-HAStamp 'yyyy-MM-dd HH:mm:ss') + ' ((UTC+01:00) West Central Africa)'))
        )
        os = @(
            (I 'Edition' 'Enterprise'); (I 'Version (feature update)' '24H2'); (I 'Install Date' '2024-11-11 18:22'); (I 'Registered Owner' 'Windows User')
            (I 'Registered Organization' ''); (I 'Product ID' '00329-00000-00003-AA934'); (I 'Major Version Number' '10'); (I 'Minor Version Number' '0')
            (I 'Build Number' '26100'); (I 'Update Build Revision (patch level)' '26100.4652'); (I 'Service Pack' '0.0'); (I 'DirectX Version (registry)' '4.09.00.0904')
            (I 'Windows Directory' 'C:\WINDOWS'); (I 'System Directory' 'C:\WINDOWS\system32'); (I 'Temporary Directory' 'C:\Users\AUDITO~1\AppData\Local\Temp')
            (I 'Operating System Language' 'en-US'); (I 'System Locale' 'fr-FR'); (I 'Number of Bits' '64-bit')
        )
        productType = 1; build = '26100'; ubr = '4652'; caption = 'Microsoft Windows 11 Enterprise'; editionId = 'Enterprise'; displayVersion = '24H2'; registeredOwner = 'Windows User'
    }
    Function T($k, $n, $v) { return [pscustomobject][ordered]@{ Key = $k; Name = $n; Value = $v } }
    $time = [ordered]@{
        settings = @(
            (T 'Parameters' 'NtpServer' 'time.windows.com,0x8'); (T 'Parameters' 'ServiceDll' 'C:\WINDOWS\system32\w32time.dll'); (T 'Parameters' 'ServiceMain' 'SvchostEntry_W32Time')
            (T 'Parameters' 'Type' 'NTP'); (T 'Config' 'AnnounceFlags' '10'); (T 'Config' 'MaxPosPhaseCorrection' '172800'); (T 'Config' 'MaxNegPhaseCorrection' '172800')
            (T 'Config' 'MaxPollInterval' '15'); (T 'Config' 'MinPollInterval' '10'); (T 'TimeProviders\NtpClient' 'Enabled' '1'); (T 'TimeProviders\NtpClient' 'SpecialPollInterval' '604800')
            (T 'TimeProviders\NtpServer' 'Enabled' '0'); (T 'TimeProviders\VMICTimeProvider' 'Enabled' '1')
        )
        service = [ordered]@{ Status = 'Running'; StartType = 'Manual' }
        source = 'Local CMOS Clock'
        status = @('Leap Indicator: 3(not synchronized)', 'Stratum: 0 (unspecified)', 'Last Successful Sync Time: unspecified', 'Source: Local CMOS Clock', 'Poll Interval: 10 (1024s)')
    }
    Function U($daysAgo, $title, $kind, $res) {
        $kb = ''; If ($title -match '(KB\d{6,7})') { $kb = $Matches[1] }
        return [pscustomobject][ordered]@{ Date = (D $daysAgo); Title = $title; KB = $kb; Kind = $kind; Operation = 'Installation'; Result = $res; HResult = $(If ($res -eq 'Failed') { '0x80070643' } Else { '0x00000000' }) }
    }
    $updates = [ordered]@{
        hotfixes = @(
            [pscustomobject][ordered]@{ HotFixID = 'KB5062553'; Description = 'Security Update'; InstalledOn = (D 61); InstalledBy = 'NT AUTHORITY\SYSTEM' }
            [pscustomobject][ordered]@{ HotFixID = 'KB5054156'; Description = 'Update'; InstalledOn = (D 210); InstalledBy = 'NT AUTHORITY\SYSTEM' }
        )
        hotfixesCollected = $true; historyAvailable = $true
        history = @(
            (U 0.4 'Security Intelligence Update for Microsoft Defender Antivirus - KB2267602 (Version 1.441.79.0)' 'Defender definitions / platform' 'Succeeded')
            (U 9 '2026-11 Cumulative Update for Windows 11 Version 24H2 for x64-based Systems (KB5070773)' 'Cumulative update' 'Failed')
            (U 12 'Windows Malicious Software Removal Tool x64 - v5.137 (KB890830)' 'MSRT' 'Succeeded')
            (U 38 '2026-10 Cumulative Update for Windows 11 Version 24H2 for x64-based Systems (KB5068861)' 'Cumulative update' 'Failed')
            (U 61 '2026-09 Cumulative Update for Windows 11 Version 24H2 for x64-based Systems (KB5062553)' 'Cumulative update' 'Succeeded')
            (U 64 'Intel - Display - 31.0.101.5592' 'Driver' 'Succeeded')
            (U 92 '2026-08 Cumulative Update for .NET Framework 3.5 and 4.8.1 for Windows 11, version 24H2 (KB5063877)' '.NET' 'Succeeded')
        )
        rebootPending = @('Component Based Servicing')
        policy = @((T 'WindowsUpdate' 'WUServer' 'http://wsus.client-a.local:8530'); (T 'WindowsUpdate' 'WUStatusServer' 'http://wsus.client-a.local:8530')
                   (T 'WindowsUpdate\AU' 'UseWUServer' '1'); (T 'WindowsUpdate\AU' 'NoAutoUpdate' '0'); (T 'WindowsUpdate\AU' 'AUOptions' '3'))
        wuauserv = [ordered]@{ Status = 'Running'; StartType = 'Manual' }
    }
    Function New-DemoFwRule($name, $act, $prof, $proto, $port, $prog, $svc, $remote, $src) {
        return [pscustomobject][ordered]@{ Name = $name; Action = $act; Profile = $prof; Group = ''; Protocol = $proto; LocalPort = $port; Program = $prog; Service = $svc; RemoteAddress = $remote; Source = $src }
    }
    $firewall = [ordered]@{
        profiles = @(
            [pscustomobject][ordered]@{ Name = 'Domain'; Enabled = 'True'; DefaultInboundAction = 'Block'; DefaultOutboundAction = 'Allow'; LogAllowed = 'False'; LogBlocked = 'False' }
            [pscustomobject][ordered]@{ Name = 'Private'; Enabled = 'True'; DefaultInboundAction = 'Block'; DefaultOutboundAction = 'Allow'; LogAllowed = 'False'; LogBlocked = 'False' }
            [pscustomobject][ordered]@{ Name = 'Public'; Enabled = 'False'; DefaultInboundAction = 'Block'; DefaultOutboundAction = 'Allow'; LogAllowed = 'False'; LogBlocked = 'False' }
        )
        activeProfiles = @('Domain'); collected = $true
        rules = @(
            (New-DemoFwRule 'Remote Desktop - User Mode (TCP-In)' 'Allow' 'Domain, Private' 'TCP' '3389' 'C:\Windows\system32\svchost.exe' 'termservice' 'Any' 'Local')
            (New-DemoFwRule 'File and Printer Sharing (SMB-In)' 'Allow' 'Domain' 'TCP' '445' 'System' 'Any' 'LocalSubnet' 'GroupPolicy')
            (New-DemoFwRule 'TightVNC' 'Allow' 'Any' 'TCP' '5900' 'C:\Program Files\TightVNC\tvnserver.exe' 'Any' 'Any' 'Local')
            (New-DemoFwRule 'AnyDesk' 'Allow' 'Any' 'Any' 'Any' 'C:\Users\USER-01\Downloads\AnyDesk.exe' 'Any' 'Any' 'Local')
            (New-DemoFwRule 'Allow all inbound (temporary)' 'Allow' 'Any' 'Any' 'Any' 'Any' 'Any' 'Any' 'Local')
            (New-DemoFwRule 'Block SNMP' 'Block' 'Any' 'UDP' '161' 'Any' 'Any' 'Any' 'GroupPolicy')
        )
    }
    $nmap = [ordered]@{
        scanArgs = 'nmap -p- -sS -sV -oX wks01.xml 10.20.30.41'
        ports = @(
            [pscustomobject][ordered]@{ Address = '10.20.30.41'; Protocol = 'TCP'; Port = 135; State = 'open'; Service = 'msrpc'; Product = 'Microsoft Windows RPC' }
            [pscustomobject][ordered]@{ Address = '10.20.30.41'; Protocol = 'TCP'; Port = 445; State = 'open'; Service = 'microsoft-ds'; Product = '' }
            [pscustomobject][ordered]@{ Address = '10.20.30.41'; Protocol = 'TCP'; Port = 3389; State = 'open'; Service = 'ms-wbt-server'; Product = 'Microsoft Terminal Services' }
            [pscustomobject][ordered]@{ Address = '10.20.30.41'; Protocol = 'TCP'; Port = 5900; State = 'open'; Service = 'vnc'; Product = 'TightVNC' }
            [pscustomobject][ordered]@{ Address = '10.20.30.41'; Protocol = 'TCP'; Port = 7070; State = 'filtered'; Service = 'realserver'; Product = '' }
            [pscustomobject][ordered]@{ Address = '10.20.30.41'; Protocol = 'TCP'; Port = 8443; State = 'open'; Service = 'https-alt'; Product = '' }
        )
    }
    Function New-DemoProfile($acct, $scope, $path, $days, $loaded) { return [pscustomobject][ordered]@{ Account = $acct; Scope = $scope; ProfilePath = $path; LastUse = (D $days); DaysSinceUse = $days; Loaded = $loaded; SID = '' } }
    Function New-DemoLogon($acct, $scope, $type, $typeId, $res, $count, $firstD, $lastD, $src) {
        return [pscustomobject][ordered]@{ Account = $acct; Scope = $scope; LogonType = $type; LogonTypeId = $typeId; Result = $res; Count = $count; First = (D $firstD); Last = (D $lastD); Sources = $src } }
    $domainHost = [ordered]@{
        profilesCollected = $true; logonsCollected = $true; logonEventsRead = 18342; cachedLogons = '10'
        machinePassword = [ordered]@{ DisablePasswordChange = 0; MaximumPasswordAge = 30 }
        profiles = @(
            (New-DemoProfile 'CLIENT-A\USER-01' 'Domain account' 'C:\Users\USER-01' 0 $true)
            (New-DemoProfile 'CLIENT-A\adm-USER-05' 'Domain account' 'C:\Users\adm-USER-05' 41 $false)
            (New-DemoProfile 'CLIENT-A\USER-07' 'Domain account' 'C:\Users\USER-07' 214 $false)
            (New-DemoProfile 'WKS-CLIENT-A-01\Administrator' 'Local account' 'C:\Users\Administrator' 210 $false)
        )
        logons = @(
            (New-DemoLogon 'CLIENT-A\USER-01' 'Domain account' 'Interactive' 2 'Success' 412 7 0 '')
            (New-DemoLogon 'CLIENT-A\svc-scan' 'Domain account' 'Network' 3 'Success' 96 7 0 '10.20.30.12 / SRV-SCAN-01')
            (New-DemoLogon 'CLIENT-A\adm-USER-05' 'Domain account' 'RemoteInteractive (RDP)' 10 'Success' 3 6 2 '10.20.40.5 / PC-IT-05')
            (New-DemoLogon 'CLIENT-A\svc-intranet' 'Domain account' 'NetworkCleartext' 8 'Success' 22 7 1 '10.20.30.80 / SRV-WEB-02')
            (New-DemoLogon 'WKS-CLIENT-A-01\Administrator' 'Local account' 'Network' 3 'Success' 4 5 5 '10.20.40.9 / PC-IT-09')
            (New-DemoLogon 'CLIENT-A\USER-01' 'Domain account' 'Interactive' 2 'Failure' 3 6 1 '')
            (New-DemoLogon 'CLIENT-A\svc-backup' 'Domain account' 'Network' 3 'Failure' 147 7 0 '10.20.30.15 / SRV-BCK-01')
        )
    }

    # ---- CIS Benchmark demo: HardeningKitty rows generated from the bundled CIS list (fictional results) ----
    Function New-DemoCisRows($file) {
        $p = Find-HAListPath $file
        If (-not $p) { return @() }
        return @(Import-Csv -LiteralPath $p | ForEach-Object {
            $h = 0; foreach ($ch in $_.ID.ToCharArray()) { $h += [int]$ch }
            $fail = (($h + $_.Name.Length) % 5) -lt 2
            [pscustomobject][ordered]@{ ID = $_.ID; Category = $_.Category; Name = $_.Name; Severity = $(If ($fail) { $_.Severity } Else { 'Passed' })
                Result = $(If ($fail) { '(demo) other value' } Else { $_.RecommendedValue }); Recommended = $_.RecommendedValue
                TestResult = $(If ($fail) { 'Failed' } Else { 'Passed' }); SeverityFinding = $_.Severity }
        })
    }
    $cisRows = New-DemoCisRows 'finding_list_cis_microsoft_windows_11_enterprise_24h2_machine.csv'
    If ($cisRows.Count) {
        $hk.rows = $cisRows; $hk.list = 'finding_list_cis_microsoft_windows_11_enterprise_24h2_machine.csv'; $hk.source = 'hardeningkitty_report_demo.csv'
        $sc = Get-HAHardeningKittyScore -Rows $hk.rows
        $hk.score = $sc.Score; $hk.stats = [ordered]@{ Total = $sc.Total; Passed = $sc.Passed; Low = $sc.Low; Medium = $sc.Medium; High = $sc.High }
    }
    $cisUser = New-DemoCisRows 'finding_list_cis_microsoft_windows_11_enterprise_24h2_user.csv'
    $hkUser = [ordered]@{ available = ($cisUser.Count -gt 0); list = 'finding_list_cis_microsoft_windows_11_enterprise_24h2_user.csv'; source = 'hardeningkitty_user_report_demo.csv'; rows = $cisUser }
    $secPol = [ordered]@{
        collected = $true
        systemAccess = [ordered]@{ MinimumPasswordAge = '1'; MaximumPasswordAge = '42'; MinimumPasswordLength = '8'; PasswordComplexity = '1'; PasswordHistorySize = '12'
                                   LockoutBadCount = '10'; ResetLockoutCount = '10'; LockoutDuration = '10'; AllowAdministratorLockout = '1'; RequireLogonToChangePassword = '0'
                                   ForceLogoffWhenHourExpire = '0'; NewAdministratorName = 'Administrator'; NewGuestName = 'Guest'; ClearTextPassword = '0'
                                   LSAAnonymousNameLookup = '0'; EnableAdminAccount = '1'; EnableGuestAccount = '0' }
        privilegeRights = [ordered]@{
            SeNetworkLogonRight = 'Everyone,BUILTIN\Administrators,BUILTIN\Users,BUILTIN\Backup Operators'; SeInteractiveLogonRight = 'BUILTIN\Administrators,BUILTIN\Users,BUILTIN\Backup Operators,Guest'
            SeRemoteInteractiveLogonRight = 'BUILTIN\Administrators,BUILTIN\Remote Desktop Users'; SeDebugPrivilege = 'BUILTIN\Administrators'
            SeBackupPrivilege = 'BUILTIN\Administrators,BUILTIN\Backup Operators'; SeRestorePrivilege = 'BUILTIN\Administrators,BUILTIN\Backup Operators'
            SeShutdownPrivilege = 'BUILTIN\Administrators,BUILTIN\Users,BUILTIN\Backup Operators'; SeChangeNotifyPrivilege = 'Everyone,LOCAL SERVICE,NETWORK SERVICE,BUILTIN\Administrators,BUILTIN\Users,BUILTIN\Backup Operators'
            SeImpersonatePrivilege = 'LOCAL SERVICE,NETWORK SERVICE,BUILTIN\Administrators,SERVICE'; SeCreateGlobalPrivilege = 'LOCAL SERVICE,NETWORK SERVICE,BUILTIN\Administrators,SERVICE'
            SeTakeOwnershipPrivilege = 'BUILTIN\Administrators'; SeLoadDriverPrivilege = 'BUILTIN\Administrators'; SeSecurityPrivilege = 'BUILTIN\Administrators'
            SeSystemtimePrivilege = 'LOCAL SERVICE,BUILTIN\Administrators'; SeTimeZonePrivilege = 'LOCAL SERVICE,BUILTIN\Administrators,BUILTIN\Users'
            SeDenyNetworkLogonRight = 'Guest'; SeDenyInteractiveLogonRight = 'Guest'; SeServiceLogonRight = 'NT SERVICE\ALL SERVICES' }
        registryValues = @(
            [pscustomobject]@{ Path = 'MACHINE\System\CurrentControlSet\Control\Lsa'; Name = 'LimitBlankPasswordUse'; Type = 'REG_DWORD'; Value = '1' }
            [pscustomobject]@{ Path = 'MACHINE\System\CurrentControlSet\Control\Lsa'; Name = 'LmCompatibilityLevel'; Type = 'REG_DWORD'; Value = '3' }
            [pscustomobject]@{ Path = 'MACHINE\System\CurrentControlSet\Control\Lsa'; Name = 'NoLMHash'; Type = 'REG_DWORD'; Value = '1' }
            [pscustomobject]@{ Path = 'MACHINE\System\CurrentControlSet\Control\Lsa'; Name = 'RestrictAnonymous'; Type = 'REG_DWORD'; Value = '0' }
            [pscustomobject]@{ Path = 'MACHINE\System\CurrentControlSet\Control\Lsa'; Name = 'RestrictAnonymousSAM'; Type = 'REG_DWORD'; Value = '1' }
            [pscustomobject]@{ Path = 'MACHINE\System\CurrentControlSet\Control\Lsa'; Name = 'SCENoApplyLegacyAuditPolicy'; Type = 'REG_DWORD'; Value = '1' }
            [pscustomobject]@{ Path = 'MACHINE\Software\Microsoft\Windows\CurrentVersion\Policies\System'; Name = 'EnableLUA'; Type = 'REG_DWORD'; Value = '1' }
            [pscustomobject]@{ Path = 'MACHINE\Software\Microsoft\Windows\CurrentVersion\Policies\System'; Name = 'ConsentPromptBehaviorAdmin'; Type = 'REG_DWORD'; Value = '5' }
            [pscustomobject]@{ Path = 'MACHINE\Software\Microsoft\Windows\CurrentVersion\Policies\System'; Name = 'InactivityTimeoutSecs'; Type = 'REG_DWORD'; Value = '0' }
            [pscustomobject]@{ Path = 'MACHINE\System\CurrentControlSet\Services\LanManServer\Parameters'; Name = 'RequireSecuritySignature'; Type = 'REG_DWORD'; Value = '0' }
            [pscustomobject]@{ Path = 'MACHINE\System\CurrentControlSet\Services\LanmanWorkstation\Parameters'; Name = 'RequireSecuritySignature'; Type = 'REG_DWORD'; Value = '0' }
            [pscustomobject]@{ Path = 'MACHINE\Software\Microsoft\Windows NT\CurrentVersion\Winlogon'; Name = 'CachedLogonsCount'; Type = 'REG_SZ'; Value = '10' }
            [pscustomobject]@{ Path = 'MACHINE\System\CurrentControlSet\Services\Netlogon\Parameters'; Name = 'RequireSignOrSeal'; Type = 'REG_DWORD'; Value = '1' }
        )
    }
    Function New-DemoSvc($n, $d, $st, $sm, $acc = 'LocalSystem') { return [pscustomobject][ordered]@{ Name = $n; DisplayName = $d; State = $st; StartMode = $sm; Account = $acc; Path = '' } }
    $services = @(
        (New-DemoSvc 'BTAGService' 'Bluetooth Audio Gateway Service' 'Stopped' 'Manual' 'NT AUTHORITY\LocalService'); (New-DemoSvc 'bthserv' 'Bluetooth Support Service' 'Stopped' 'Manual' 'NT AUTHORITY\LocalService')
        (New-DemoSvc 'MapsBroker' 'Downloaded Maps Manager' 'Stopped' 'Auto' 'NT AUTHORITY\NetworkService'); (New-DemoSvc 'lfsvc' 'Geolocation Service' 'Stopped' 'Manual')
        (New-DemoSvc 'RemoteRegistry' 'Remote Registry' 'Stopped' 'Disabled' 'NT AUTHORITY\LocalService'); (New-DemoSvc 'RpcLocator' 'Remote Procedure Call (RPC) Locator' 'Stopped' 'Manual' 'NT AUTHORITY\NetworkService')
        (New-DemoSvc 'SSDPSRV' 'SSDP Discovery' 'Running' 'Manual' 'NT AUTHORITY\LocalService'); (New-DemoSvc 'upnphost' 'UPnP Device Host' 'Stopped' 'Manual' 'NT AUTHORITY\LocalService')
        (New-DemoSvc 'Spooler' 'Print Spooler' 'Running' 'Auto'); (New-DemoSvc 'WinRM' 'Windows Remote Management (WS-Management)' 'Running' 'Auto' 'NT AUTHORITY\NetworkService')
        (New-DemoSvc 'XblGameSave' 'Xbox Live Game Save' 'Stopped' 'Manual'); (New-DemoSvc 'XboxNetApiSvc' 'Xbox Live Networking Service' 'Stopped' 'Manual')
        (New-DemoSvc 'TermService' 'Remote Desktop Services' 'Running' 'Manual' 'NT AUTHORITY\NetworkService'); (New-DemoSvc 'W32Time' 'Windows Time' 'Running' 'Manual' 'NT AUTHORITY\LocalService')
        (New-DemoSvc 'WinDefend' 'Microsoft Defender Antivirus Service' 'Running' 'Auto'); (New-DemoSvc 'Sense' 'Windows Defender Advanced Threat Protection Service' 'Stopped' 'Manual')
        (New-DemoSvc 'tvnserver' 'TightVNC Server' 'Running' 'Auto'); (New-DemoSvc 'SNMP' 'SNMP Service' 'Running' 'Auto')
    )
    Function New-DemoPol($k, $n, $v) { return [pscustomobject][ordered]@{ Scope = 'Computer'; Key = $k; Name = $n; Value = $v } }
    $policies = [ordered]@{
        collected = $true
        machine = @(
            (New-DemoPol 'HKLM\SOFTWARE\Policies\Microsoft\Windows\EventLog\Security' 'MaxSize' '20480'); (New-DemoPol 'HKLM\SOFTWARE\Policies\Microsoft\Windows\EventLog\Application' 'MaxSize' '32768')
            (New-DemoPol 'HKLM\SOFTWARE\Policies\Microsoft\Windows\PowerShell\ScriptBlockLogging' 'EnableScriptBlockLogging' '0')
            (New-DemoPol 'HKLM\SOFTWARE\Policies\Microsoft\WindowsFirewall\DomainProfile' 'EnableFirewall' '1'); (New-DemoPol 'HKLM\SOFTWARE\Policies\Microsoft\WindowsFirewall\PublicProfile' 'EnableFirewall' '0')
            (New-DemoPol 'HKLM\SOFTWARE\Policies\Microsoft\WindowsFirewall\DomainProfile\Logging' 'LogFileSize' '4096')
            (New-DemoPol 'HKLM\SOFTWARE\Policies\Microsoft\Windows NT\Terminal Services' 'fDisableCdm' '0'); (New-DemoPol 'HKLM\SOFTWARE\Policies\Microsoft\Windows NT\Terminal Services' 'fPromptForPassword' '1')
            (New-DemoPol 'HKLM\SOFTWARE\Policies\Microsoft\Windows\WindowsUpdate' 'WUServer' 'http://wsus.client-a.local:8530')
            (New-DemoPol 'HKLM\SOFTWARE\Policies\Microsoft\Windows Defender\Spynet' 'SpynetReporting' '0'); (New-DemoPol 'HKLM\SOFTWARE\Policies\Microsoft\Windows\System' 'EnableSmartScreen' '1')
            (New-DemoPol 'HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\Explorer' 'NoDriveTypeAutoRun' '255'); (New-DemoPol 'HKLM\SOFTWARE\Policies\Microsoft\Windows\Personalization' 'NoLockScreenCamera' '1')
            (New-DemoPol 'HKLM\SOFTWARE\Policies\CLIENT-A\InternalApp' 'Environment' 'prod')
        )
        user = @(
            [pscustomobject][ordered]@{ Scope = 'CLIENT-A\USER-01'; Key = 'HKU\S-1-5-21-1-2-3-1105\Software\Policies\Microsoft\Windows\CurrentVersion\PushNotifications'; Name = 'NoToastApplicationNotificationOnLockScreen'; Value = '1' }
            [pscustomobject][ordered]@{ Scope = 'CLIENT-A\USER-01'; Key = 'HKU\S-1-5-21-1-2-3-1105\Software\Policies\Microsoft\Windows\Control Panel\Desktop'; Name = 'ScreenSaveTimeOut'; Value = '900' }
            [pscustomobject][ordered]@{ Scope = 'CLIENT-A\USER-01'; Key = 'HKU\S-1-5-21-1-2-3-1105\Software\Policies\Microsoft\Windows\Control Panel\Desktop'; Name = 'ScreenSaverIsSecure'; Value = '1' }
            [pscustomobject][ordered]@{ Scope = 'CLIENT-A\USER-01'; Key = 'HKU\S-1-5-21-1-2-3-1105\Software\Policies\Microsoft\Windows\Explorer'; Name = 'NoInlineImeKeyboard'; Value = '0' }
        )
        asr = @([pscustomobject][ordered]@{ RuleId = '56a863a9-875e-4185-98a7-b882c64b5ce5'; Action = 'Block' }, [pscustomobject][ordered]@{ RuleId = 'd4f940ab-401b-4efc-aadc-ad5f3c50688a'; Action = 'Audit' })
    }
    # Password policy (same values as the demo security policy) and password state of the demo accounts
    $pwAcc = @(foreach ($a in $accounts.accounts) {
        $st = 'OK'; $exp = 'never'
        If (-not $a.Enabled) { $st = 'Disabled' }
        ElseIf (-not $a.PasswordRequired) { $st = 'Password not required' }
        ElseIf ($a.PasswordNeverExpires) { $st = 'Never expires' }
        ElseIf ($a.PasswordAgeDays -gt 42) { $st = 'Password expired'; $exp = D ($a.PasswordAgeDays - 42) }
        Else { $exp = Format-HADate $now.AddDays(42 - $a.PasswordAgeDays) }
        If (-not $a.PasswordNeverExpires -and $st -eq 'Disabled') { $exp = D ($a.PasswordAgeDays - 42) }
        [pscustomobject][ordered]@{ Account = $a.Name; Enabled = $a.Enabled; Status = $st; PasswordLastSet = $a.PasswordLastSet; AgeDays = $a.PasswordAgeDays; PasswordExpires = $exp
            CanChangeFrom = (D ($a.PasswordAgeDays - 1)); UserMayChangePassword = ($a.Name -ne 'svc_backup'); PasswordRequired = $a.PasswordRequired; AccountExpires = 'never'; LastLogon = $a.LastLogon }
    })
    $passwordPolicy = [ordered]@{
        local    = $secPol.systemAccess
        lsa      = [ordered]@{ NoLMHash = '1'; LimitBlankPasswordUse = '1'; LmCompatibilityLevel = '' }
        domain   = [ordered]@{ collected = $true; name = 'client-a.local'; minPwdLength = '7'; pwdHistoryLength = '24'; maxPwdAgeDays = '42'; minPwdAgeDays = '1'
                               lockoutThreshold = '0'; lockoutDurationMin = '30'; lockoutWindowMin = '30'; complexity = '1'; reversible = '0'; psoCount = $null; note = '' }
        laps     = [ordered]@{ product = 'None detected'; backup = ''; detail = '' }
        accounts = $pwAcc
    }
    # Applications & containers (fictional data)
    $apps = @'
{
  "components": [
    { "Category": "Containers", "Name": "Docker Desktop", "Version": "4.38.0, engine 27.5.1", "State": "com.docker.service (Running)", "Detail": "API over TCP: tcp://localhost:2375 without TLS (Docker Desktop setting, profile USER-01) | docker-users: WKS-CLIENT-A-01\\USER-01, CLIENT-A\\USER-02" },
    { "Category": "Containers", "Name": "Windows Subsystem for Linux (WSL)", "Version": "2.3.26.0", "State": "WSLService (Running)", "Detail": "1 distribution(s) in the loaded user profiles" },
    { "Category": "Virtualisation", "Name": "Hyper-V virtual machine management", "Version": "", "State": "vmms (Running)", "Detail": "Hyper-V role or feature installed" },
    { "Category": "Runtimes", "Name": "PHP", "Version": "7.4.33", "State": "", "Detail": "C:\\PHP74\\php-cgi.exe" },
    { "Category": "Runtimes", "Name": "Python", "Version": "2.7.18", "State": "", "Detail": "Python 2.7.18" },
    { "Category": "Runtimes", "Name": "Node.js", "Version": "20.11.1", "State": "", "Detail": "Node.js" },
    { "Category": "Runtimes", "Name": ".NET", "Version": "6.0.25", "State": "", "Detail": "Microsoft .NET Runtime - 6.0.25 (x64)" },
    { "Category": "Runtimes", "Name": ".NET", "Version": "8.0.11", "State": "", "Detail": "Microsoft ASP.NET Core Runtime - 8.0.11 (x64)" },
    { "Category": "Runtimes", "Name": ".NET Framework", "Version": "4.8", "State": "", "Detail": "Release 528372 (build 4.8.09032)" },
    { "Category": "Databases", "Name": "SQL Server (SQLEXPRESS)", "Version": "12.0.6024.0", "State": "Running, account NT Service\\MSSQL$SQLEXPRESS", "Detail": "all interfaces" },
    { "Category": "Databases", "Name": "Memurai (Redis)", "Version": "4.1.2", "State": "Running", "Detail": "bind 0.0.0.0, protected-mode no" },
    { "Category": "Web servers", "Name": "IIS", "Version": "10.0", "State": "W3SVC (Running)", "Detail": "80, 443, 8080" }
  ],
  "docker": {
    "present": true, "product": "Docker Desktop", "version": "4.38.0, engine 27.5.1", "service": "com.docker.service (Running)",
    "tcp": ["tcp://localhost:2375 without TLS (Docker Desktop setting, profile USER-01)", "listening on 127.0.0.1:2375 (com.docker.backend.exe)"],
    "tcpNoTls": true, "tcpExposed": false, "groupMembers": ["WKS-CLIENT-A-01\\USER-01", "CLIENT-A\\USER-02"], "listed": true, "note": ""
  },
  "containers": [
    { "Engine": "Docker", "Name": "dev-postgres", "Image": "postgres:13", "Status": "Up 3 days", "User": "postgres", "Ports": "0.0.0.0:5432->5432/tcp", "Network": "bridge", "Risk": "", "Mounts": "pgdata>/var/lib/postgresql/data", "Created": "2026-11-12 09:14:03 +0100 CET" },
    { "Engine": "Docker", "Name": "portainer", "Image": "portainer/portainer-ce:2.21.4", "Status": "Up 3 days", "User": "image default", "Ports": "0.0.0.0:9443->9443/tcp", "Network": "bridge", "Risk": "container engine socket mounted", "Mounts": "/var/run/docker.sock>/var/run/docker.sock;portainer_data>/data", "Created": "2026-10-02 16:40:51 +0100 CET" },
    { "Engine": "Docker", "Name": "old-test", "Image": "ubuntu:18.04", "Status": "Exited (0) 5 weeks ago", "User": "image default", "Ports": "", "Network": "host", "Risk": "privileged, host network", "Mounts": "", "Created": "2026-08-21 11:02:17 +0100 CET" }
  ],
  "wsl": [
    { "Owner": "CLIENT-A\\USER-02", "Distribution": "Ubuntu-22.04", "WslVersion": "2", "Path": "C:\\Users\\USER-02\\AppData\\Local\\Packages\\CanonicalGroupLimited.Ubuntu22.04LTS\\LocalState" }
  ],
  "kubelet": [],
  "web": [
    { "Server": "IIS", "Version": "10.0", "State": "W3SVC (Running)", "Ports": "80, 443, 8080", "Disclosure": "Server: Microsoft-IIS; X-Powered-By: ASP.NET", "TlsProtocols": "SCHANNEL (see table)", "LegacyTls": "TLS 1.0 (OS default), TLS 1.1 (OS default)", "DirectoryListing": "on (Intranet-Docs)", "Sites": "Default Web Site, Intranet-Docs", "Config": "C:\\Windows\\System32\\inetsrv\\config\\applicationHost.config" }
  ],
  "iisSites": [
    { "Site": "Default Web Site", "Bindings": "http *:80:", "Https": false, "HttpOnly": true, "PhysicalPath": "%SystemDrive%\\inetpub\\wwwroot", "AppPool": "DefaultAppPool", "DirectoryListing": "off", "BasicAuth": false, "WebDav": false },
    { "Site": "Intranet-Docs", "Bindings": "http *:8080:, https *:443:docs.client-a.local", "Https": true, "HttpOnly": false, "PhysicalPath": "D:\\Web\\Docs", "AppPool": "DocsPool", "DirectoryListing": "on", "BasicAuth": true, "WebDav": false }
  ],
  "iisPools": [
    { "Pool": "DefaultAppPool", "Identity": "ApplicationPoolIdentity", "Runtime": "v4.0", "Sites": "Default Web Site" },
    { "Pool": "DocsPool", "Identity": "LocalSystem", "Runtime": "v4.0", "Sites": "Intranet-Docs" }
  ],
  "schannel": [
    { "Protocol": "SSL 2.0", "State": "OS default", "LegacyActive": false },
    { "Protocol": "SSL 3.0", "State": "OS default", "LegacyActive": false },
    { "Protocol": "TLS 1.0", "State": "OS default", "LegacyActive": true },
    { "Protocol": "TLS 1.1", "State": "OS default", "LegacyActive": true },
    { "Protocol": "TLS 1.2", "State": "OS default", "LegacyActive": false },
    { "Protocol": "TLS 1.3", "State": "OS default", "LegacyActive": false }
  ],
  "databases": [
    { "Name": "SQL Server (SQLEXPRESS)", "Engine": "SQL Server", "Version": "12.0.6024.0", "Edition": "Express Edition (64-bit)", "State": "Running, account NT Service\\MSSQL$SQLEXPRESS", "Ports": "0.0.0.0:1433", "Exposure": "all interfaces", "Authentication": "Mixed mode (SQL logins and Windows)", "Encryption": "Force encryption off", "Risk": "", "RiskSeverity": "" },
    { "Name": "Memurai (Redis)", "Engine": "Redis", "Version": "4.1.2", "Edition": "", "State": "Running", "Ports": "0.0.0.0:6379", "Exposure": "bind 0.0.0.0, protected-mode no", "Authentication": "no password", "Encryption": "", "Risk": "no password and reachable from the network", "RiskSeverity": "High" }
  ],
  "certificates": [
    { "Status": "Expired", "Store": "WebHosting", "Subject": "CN=docs.client-a.local", "Issuer": "CN=CLIENT-A-CA, DC=client-a, DC=local", "NotAfter": "2026-09-30 23:59", "DaysLeft": -70, "Key": "RSA 2048", "Signature": "sha256RSA", "Weakness": "", "UsedBy": "HTTPS 0.0.0.0:443", "Thumbprint": "0F1E2D3C4B5A69788796A5B4C3D2E1F00F1E2D3C" },
    { "Status": "Valid", "Store": "Remote Desktop", "Subject": "CN=WKS-CLIENT-A-01.client-a.local", "Issuer": "CN=WKS-CLIENT-A-01.client-a.local", "NotAfter": "2027-05-02 08:12", "DaysLeft": 144, "Key": "RSA 2048", "Signature": "sha256RSA", "Weakness": "self-signed", "UsedBy": "RDP (default self-signed)", "Thumbprint": "A1B2C3D4E5F60718293A4B5C6D7E8F9001122334" },
    { "Status": "Valid", "Store": "My", "Subject": "CN=WKS-CLIENT-A-01.client-a.local", "Issuer": "CN=CLIENT-A-CA, DC=client-a, DC=local", "NotAfter": "2027-08-14 10:05", "DaysLeft": 248, "Key": "RSA 2048", "Signature": "sha256RSA", "Weakness": "", "UsedBy": "", "Thumbprint": "5566778899AABBCCDDEEFF001122334455667788" },
    { "Status": "Expired", "Store": "My", "Subject": "CN=old-vpn-client", "Issuer": "CN=old-vpn-client", "NotAfter": "2021-03-01 00:00", "DaysLeft": -2109, "Key": "RSA 1024", "Signature": "sha1RSA", "Weakness": "RSA key 1024 bits, sha1RSA signature, self-signed", "UsedBy": "", "Thumbprint": "99887766554433221100FFEEDDCCBBAA99887766" }
  ],
  "php": [
    { "Path": "C:\\PHP74\\php-cgi.exe", "Version": "7.4.33", "ExposePhp": "On", "DisplayErrors": "On", "AllowUrlInclude": "Off", "Ini": "C:\\PHP74\\php.ini" }
  ]
}
'@ | ConvertFrom-Json
    return [ordered]@{ context = $ctx; accounts = $accounts; ports = $ports; software = $software; shares = $shares; logging = $logging; hk = $hk
                       system = $system; time = $time; updates = $updates; firewall = $firewall; nmap = $nmap; domainHost = $domainHost
                       secPol = $secPol; services = $services; policies = $policies; hkUser = $hkUser; passwordPolicy = $passwordPolicy; apps = $apps }
}

# ============================================================================
#  Report generation
# ============================================================================

Function New-HAHtmlReport {
    Param ([string] $DataJson, [string] $OutFile)
    $assets = Join-Path -Path $PSScriptRoot -ChildPath 'assets'
    $tplPath = Join-Path -Path $assets -ChildPath 'report-template.html'
    If (-not (Test-Path -LiteralPath $tplPath)) { throw "Template not found: $tplPath (keep the 'assets' folder next to the script)" }
    $tpl = [System.IO.File]::ReadAllText($tplPath, [System.Text.Encoding]::UTF8)

    # DM Sans (SIL OFL 1.1) is embedded as base64 so the report renders identically offline
    # and never calls an external font service.
    $fonts = @(
        @{ File = 'dm-sans-latin-ext-wght-normal.woff2'; Range = 'U+0100-02BA,U+02BD-02C5,U+02C7-02CC,U+02CE-02D7,U+02DD-02FF,U+0304,U+0308,U+0329,U+1D00-1DBF,U+1E00-1E9F,U+1EF2-1EFF,U+2020,U+20A0-20AB,U+20AD-20C0,U+2113,U+2C60-2C7F,U+A720-A7FF' }
        @{ File = 'dm-sans-latin-wght-normal.woff2';     Range = 'U+0000-00FF,U+0131,U+0152-0153,U+02BB-02BC,U+02C6,U+02DA,U+02DC,U+0304,U+0308,U+0329,U+2000-206F,U+20AC,U+2122,U+2191,U+2193,U+2212,U+2215,U+FEFF,U+FFFD' }
    )
    $css = New-Object System.Text.StringBuilder
    foreach ($f in $fonts) {
        $fp = Join-Path -Path (Join-Path -Path $assets -ChildPath 'fonts') -ChildPath $f.File
        If (Test-Path -LiteralPath $fp) {
            $b64 = [Convert]::ToBase64String([System.IO.File]::ReadAllBytes($fp))
            [void]$css.AppendLine("@font-face { font-family: 'DM Sans'; font-style: normal; font-display: swap; font-weight: 100 1000; src: url(data:font/woff2;base64,$b64) format('woff2'); unicode-range: $($f.Range); }")
        } Else { Write-HAMessage -Text "Font file missing ($($f.File)); the report falls back to system fonts." -Level Warning }
    }
    # SECURITY: '<' is escaped so that host-controlled strings cannot close the <script> block.
    $safeJson = $DataJson.Replace('<', '\u003c')
    $html = $tpl.Replace('/*__FONT_FACE__*/', $css.ToString()).Replace('/*__REPORT_DATA__*/', $safeJson)
    [System.IO.File]::WriteAllText($OutFile, $html, (New-Object System.Text.UTF8Encoding($false)))
}

# ============================================================================
#  Main
# ============================================================================

Function Invoke-HAMain {
    <#
    .SYNOPSIS
        Runs the assessment with the script parameters and returns the output file paths.
    #>
    $Script:Findings.Clear()
    $Script:Errors.Clear()
    $Script:SidCache = @{}
    $Script:CollectorFailed = @{}
    $Script:OsEol = $null

    # Neutral regional settings during the run: with Turkish or Thai settings, comparisons such as
    # "WINLOGON" / "winlogon" or a search for "*" do not give the same result.
    $thread = [System.Threading.Thread]::CurrentThread
    $Script:UserCulture = $thread.CurrentCulture
    $thread.CurrentCulture = [System.Globalization.CultureInfo]::InvariantCulture
    Start-HAUi
    try { return (Invoke-HAAssessment) }
    finally { Stop-HAUi; $thread.CurrentCulture = $Script:UserCulture }
}

Function Invoke-HAAssessment {
    Show-HABanner -Subtitle 'Windows security audit'
    If (-not $Script:Ui) { Write-HAMessage -Text 'Starting HardenAudit' }

    If (-not (Test-Path -LiteralPath $OutputPath)) {
        try { New-Item -Path $OutputPath -ItemType Directory -Force -ErrorAction Stop | Out-Null }
        catch { throw "Cannot create the output folder ${OutputPath}: $($_.Exception.Message). Use -OutputPath to choose another folder." }
    }
    $outDir = Resolve-Path -LiteralPath $OutputPath -ErrorAction SilentlyContinue
    If (-not $outDir) { throw "Cannot create the output folder ${OutputPath}. Use -OutputPath to choose another folder." }
    $outDir = $outDir.Path

    If ($Demo) {
        Write-HAMessage -Text 'DEMO mode: fictional data, nothing is collected on this host' -Level Warning
        If ($Script:Ui) { Show-HAUiSection -Title 'collect'; Start-HAStep -Label 'Demo data (fictional host)' }
        $demoData = Get-HADemoData
        $Script:Context = $demoData.context
        $accountInv = $demoData.accounts; $ports = $demoData.ports; $software = $demoData.software
        $shareInv = $demoData.shares; $loggingInv = $demoData.logging; $hkData = $demoData.hk
        $sysInv = $demoData.system; $timeInv = $demoData.time; $updInv = $demoData.updates; $fwInv = $demoData.firewall; $nmapInv = $demoData.nmap; $domHost = $demoData.domainHost
        $secPol = $demoData.secPol; $svcList = $demoData.services; $polInv = $demoData.policies; $hkUser = $demoData.hkUser
        $pwInv = $demoData.passwordPolicy; $appInv = $demoData.apps
        $eolInv = Get-HAEolInventory -Apps $appInv -Software $software
        Stop-HAStep -Note 'WKS-CLIENT-A-01'
    } Else {
        If (-not (Test-HAIsWindows)) { throw 'HardenAudit collects data on Windows only. Use -Demo on other platforms.' }
        try { $Script:Context = Get-HAContext } catch {
            Add-HAError -Collector 'Context' -Message $_.Exception.Message
            $Script:Context = [ordered]@{
                hostname = [string]$env:COMPUTERNAME; domain = ''; netbiosDomain = ''; partOfDomain = $false; domainRole = 'Unknown'; domainRoleId = -1
                os = 'Unknown'; build = ''; productType = -1; buildNumber = ''; isAdmin = (Test-HAIsAdmin); generated = (Get-HAStamp 'yyyy-MM-dd HH:mm'); toolVersion = $Script:ToolVersion
                staleDays = $StaleDays; pseudonymized = [bool]$Pseudonymize; demo = $false
            }
        }
        If ($Script:Ui) {
            Show-HAUiInfo -Key 'host' -Value ('{0}  {1}  {2}' -f $Script:Context.hostname, $Script:Ui.G.mid, $Script:Context.domainRole) -Role 'strong'
            Show-HAUiInfo -Key 'system' -Value ([string]$Script:Context.os) -Truncate
            Show-HAUiInfo -Key 'rights' -Value $(If ($Script:Context.isAdmin) { 'administrator' } Else { 'standard user (reduced checks)' }) -Role $(If ($Script:Context.isAdmin) { 'text' } Else { 'warn' })
            Show-HAUiInfo -Key 'output' -Value $outDir
        } Else { Write-HAMessage -Text ("Host: {0} | {1} | {2} | admin: {3}" -f $Script:Context.hostname, $Script:Context.domainRole, $Script:Context.os, $Script:Context.isAdmin) }
        If (-not $Script:Context.isAdmin) { Write-HAMessage -Text 'Not running as administrator: Security log, audit policy and some ACLs will be incomplete.' -Level Warning }

        If ($UseCisList -and -not $FileFindingList) {
            $rec = Get-HACisListFile -ProductType $Script:Context.productType -Build $Script:Context.buildNumber
            $path = $null; If ($rec) { $path = Find-HAListPath $rec.Machine }
            If ($path) { $Script:FileFindingList = $path; Write-HAMessage -Text "CIS list selected for this host: $(Split-Path -Path $path -Leaf) $($rec.Note)" }
            Else { Add-HAError -Collector 'HardeningKitty' -Message 'No CIS finding list found for this OS version; the default list is used.' }
        }
        If ($Script:Ui) { Show-HAUiSection -Title 'collect' }
        $hkData     = Get-HAHardeningKittyData -OutDir $outDir
        If ($hkData.available) { Stop-HAStep -NoteSegs @(@(('{0} checks' -f @($hkData.rows).Count), 'text'), @(('  {0} failed' -f @($hkData.rows | Where-Object { $_.TestResult -eq 'Failed' }).Count), 'dim')) }
        Else { Stop-HAStep -Status fail -Note 'not available (see collection errors)' }
        $hkUser     = Get-HAHardeningKittyUserData -Csv $HardeningKittyUserReport
        $accountInv = Invoke-HACollector -Name 'Accounts'             -Collector { Get-HAAccountInventory }  -Default ([ordered]@{ accounts = @(); admins = @(); skipped = 'Collection failed (see collection errors)' })
        $ports      = @(Invoke-HACollector -Name 'Network listeners'  -Collector { Get-HAListenerInventory } -Default @())
        $software   = @(Invoke-HACollector -Name 'Installed software' -Collector { Get-HASoftwareInventory } -Default @())
        $shareInv   = Invoke-HACollector -Name 'Shares & NTFS'        -Collector { Get-HAShareInventory }    -Default ([ordered]@{ shares = @(); shareAccess = @(); ntfs = @(); unquoted = @(); sharesCollected = $false })
        $loggingInv = Invoke-HACollector -Name 'Logging & detection'  -Collector { Get-HALoggingInventory }  -Default $null
        $sysInv     = Invoke-HACollector -Name 'System information'   -Collector { Get-HASystemInventory }   -Default $null
        $timeInv    = Invoke-HACollector -Name 'Time synchronization' -Collector { Get-HATimeInventory }     -Default $null
        $updInv     = Invoke-HACollector -Name 'Updates'              -Collector { Get-HAUpdateInventory }   -Default $null
        $fwInv      = Invoke-HACollector -Name 'Windows Firewall'     -Collector { Get-HAFirewallInventory } -Default $null
        $secPol     = Invoke-HACollector -Name 'Security policy'      -Collector { Get-HASecurityPolicyInventory } -Default $null
        $svcList    = @(Invoke-HACollector -Name 'Services'           -Collector { Get-HAServicesInventory }  -Default @())
        $polInv     = Invoke-HACollector -Name 'Policy registry'      -Collector { Get-HAPolicyInventory }    -Default $null
        $pwInv      = Invoke-HACollector -Name 'Password policy'      -Collector { Get-HAPasswordPolicyInventory -SecPol $secPol } -Default $null
        $appInv     = Invoke-HACollector -Name 'Applications & containers' -Collector { Get-HAApplicationInventory -Ports $ports -Software $software } -Default $null
        $eolInv     = Invoke-HACollector -Name 'End of life'          -Collector { Get-HAEolInventory -Apps $appInv -Software $software } -Default $null
        $domHost = $null
        If ($Script:Context.partOfDomain) { $domHost = Invoke-HACollector -Name 'Domain accounts on this host' -Collector { Get-HADomainHostInventory } -Default $null }
        $nmapInv = $null
        If ($NmapXml) {
            $nmapInv = Invoke-HACollector -Name 'nmap import' -Collector { ConvertFrom-HANmapXml -XmlText ([System.IO.File]::ReadAllText((Resolve-Path -LiteralPath $NmapXml).Path)) } -Default $null
        }
    }

    If ($Script:Ui) { Show-HAUiSection -Title 'analyse' }
    Invoke-HACategory -Label 'Accounts' -Checks {
        Test-HAAccounts -Inv $accountInv
        Test-HAPasswordPolicy -Inv $pwInv
        If ($Script:Context.partOfDomain -and $null -ne $domHost) { Test-HADomainHost -Inv $domHost }
    }
    Invoke-HACategory -Label 'Network listeners'         -Checks { Test-HAListeners -Ports $ports -Firewall $fwInv -Nmap $nmapInv }
    Invoke-HACategory -Label 'Updates & lifecycle'       -Checks { Test-HAUpdates -Inv $updInv -Sys $sysInv -Esu @(If ($eolInv) { @(Get-HAVal $eolInv 'esu') }) }
    Invoke-HACategory -Label 'Time synchronization'      -Checks { Test-HATimeSync -Inv $timeInv }
    Invoke-HACategory -Label 'Installed software'        -Checks { Test-HASoftware -Software $software; Test-HAEndOfLife -Inv $eolInv }
    Invoke-HACategory -Label 'Applications & containers' -Checks { Test-HAApplications -Inv $appInv }
    Invoke-HACategory -Label 'Shares & NTFS'             -Checks { Test-HAShares -Inv $shareInv }
    Invoke-HACategory -Label 'Logging & detection'       -Checks {
        If ($null -ne $loggingInv) { Test-HALogging -Inv $loggingInv }
        Else { Add-HAFinding -ID 'HA-5000' -Category 'Logging & detection' -Name 'Logging and detection not collected' -Severity Info -Result 'Collection failed (see collection errors)' -Reference 'ISO 27002:2022 8.15, 8.16' }
    }

    # CIS Benchmark view (HardeningKitty results per section + detected configuration)
    If ($Script:Ui) { Start-HAStep -Label 'CIS Benchmark view' } Else { Write-HAMessage -Text 'Building the CIS Benchmark view' }
    $cisView = $null
    try { $cisView = Build-HACisView -Hk $hkData -HkUser $hkUser -SecPol $secPol -Services $svcList -Policies $polInv -Firewall $fwInv -Logging $loggingInv -IsDc ($Script:Context.domainRoleId -ge 4) }
    catch { Add-HAError -Collector 'CIS Benchmark' -Message $_.Exception.Message }
    If ($cisView -and $null -ne (Get-HAVal $cisView 'compliance')) { Stop-HAStep -Note ('{0} % compliant (applicable checks)' -f (Get-HAVal $cisView 'compliance')) } Else { Stop-HAStep }

    # Optional SIEM canary (the only write action of the tool, opt-in).
    $canary = $null
    If ($EmitCanaryEvent -and -not $Demo) {
        $token = 'HA-' + [guid]::NewGuid().ToString('N').Substring(0, 12).ToUpper()
        try {
            & eventcreate.exe /ID 999 /L APPLICATION /T WARNING /SO HardenAudit /D "HardenAudit SIEM canary $token - authorized audit test, no action required" | Out-Null
            If ($LASTEXITCODE -ne 0) { throw "eventcreate exit code $LASTEXITCODE" }
            $canary = [ordered]@{ token = $token; time = (Get-HAStamp 'yyyy-MM-dd HH:mm:ss') }
            Write-HAMessage -Text "Canary event written (Application log, ID 999). Search '$token' in the SIEM." -Level Warning
        } catch { Add-HAError -Collector 'Canary' -Message $_.Exception.Message }
    } ElseIf ($Demo) {
        $canary = [ordered]@{ token = 'HA-DEMO0000TKN'; time = (Get-HAStamp 'yyyy-MM-dd HH:mm:ss') }
    }

    # ---- Score (same formula as HardeningKitty) ----
    $scored = @($Script:Findings | Where-Object { $_.Severity -ne 'Info' })
    $points = @{ Passed = 4; Low = 2; Medium = 1; High = 0; Critical = 0 }
    $earned = 0; foreach ($f in $scored) { $earned += $points[$f.Severity] }
    $score = 0; If ($scored.Count -gt 0) { $score = [Math]::Round(($earned / ($scored.Count * 4)) * 5 + 1, 2) }
    $count = @{}; foreach ($s in 'Passed', 'Low', 'Medium', 'High', 'Critical', 'Info') { $count[$s] = @($Script:Findings | Where-Object { $_.Severity -eq $s }).Count }

    # ---- Build data model ----
    $meta = $Script:Context
    $meta.pseudonymized = [bool]$Pseudonymize
    $meta['eventWindowDays'] = $EventWindowDays
    $meta['eventSampleMax'] = $EventSampleMax
    $meta['osEol'] = $Script:OsEol
    $eolRows = @(); If ($eolInv) { $eolRows = @(Get-HAVal $eolInv 'components') }
    $meta['eolSoftware'] = @($eolRows | Where-Object { $_.Status -eq 'End of life' } | ForEach-Object { [ordered]@{ Component = $_.Component; Version = $_.Version; EndOfLife = $_.EndOfLife } })
    $pwReport = $null
    If ($pwInv) {
        $pwReport = [ordered]@{ settings = @(ConvertTo-HAPasswordSettings -Inv $pwInv); accounts = @(Get-HAVal $pwInv 'accounts'); laps = (Get-HAVal $pwInv 'laps'); domain = (Get-HAVal $pwInv 'domain') }
    }
    $report = [ordered]@{
        meta      = $meta
        findings  = $Script:Findings.ToArray()
        hk        = $hkData
        inventory = [ordered]@{
            accounts    = @($accountInv.accounts)
            admins      = @($accountInv.admins)
            ports       = @($ports)
            software    = @($software)
            shares      = @($shareInv.shares)
            shareAccess = @($shareInv.shareAccess)
            ntfs        = @($shareInv.ntfs)
            unquoted    = @($shareInv.unquoted)
            logging     = $loggingInv
            system      = $sysInv
            time        = $timeInv
            updates     = $updInv
            firewall    = $fwInv
            nmap        = $nmapInv
            domainHost  = $(If ($Script:Context.partOfDomain) { $domHost } Else { $null })
            cis         = $cisView
            passwordPolicy = $pwReport
            apps        = $appInv
            eol         = $eolRows
        }
        errors    = $Script:Errors.ToArray()
        canary    = $canary
    }

    If ($Script:Ui) { Start-HAStep -Label 'Writing the report' }
    $stamp = Get-HAStamp 'yyyyMMdd-HHmmss'
    $hostLabel = $Script:Context.hostname
    If ($Pseudonymize) {
        If ($Demo) { $map = @{ 'WKS-CLIENT-A-01' = 'HOST-01'; 'client-a.local' = 'CLIENT-A'; 'svc_backup' = 'USER-04' } }
        Else { $map = New-HAPseudonymMap -Context $Script:Context -AccountInv $accountInv -ShareInv $shareInv; Add-HAPseudonymExtra -Map $map -Sys $sysInv -Upd $updInv -Dom $domHost -Cis $cisView -Apps $appInv }
        # Only collected values are pseudonymized; the audit texts (risk, recommendation...) are left intact.
        $report.inventory = Protect-HAValue -Value $report.inventory -Map $map
        foreach ($f in $report.findings) { $f.Result = Invoke-HAPseudonymize -Text $f.Result -Map $map; $f.Details = Invoke-HAPseudonymize -Text $f.Details -Map $map }
        foreach ($r in @($report.hk.rows)) { $r.Result = Invoke-HAPseudonymize -Text $r.Result -Map $map; $r.Recommended = Invoke-HAPseudonymize -Text $r.Recommended -Map $map }
        foreach ($e in $report.errors) { $e.Message = Invoke-HAPseudonymize -Text $e.Message -Map $map }
        foreach ($k in @('hostname', 'domain', 'netbiosDomain')) { If ($meta.Contains($k) -and $meta[$k]) { $meta[$k] = Invoke-HAPseudonymize -Text ([string]$meta[$k]) -Map $map } }
        $hostLabel = 'HOST-01'
        # The mapping allows re-identification: it is kept in a separate folder that must stay with the client.
        $mapDir = Join-Path -Path $outDir -ChildPath '_mapping_KEEP_ON_SITE'
        New-Item -Path $mapDir -ItemType Directory -Force | Out-Null
        $map.GetEnumerator() | Sort-Object -Property Value | ForEach-Object { [pscustomobject]@{ Pseudonym = $_.Value; Original = $_.Key } } |
            Export-Csv -LiteralPath (Join-Path -Path $mapDir -ChildPath "pseudonym_mapping_$stamp.csv") -NoTypeInformation -Encoding UTF8
        # HardeningKitty's own report and log hold the real names (user rights, legal notice, log header):
        # they are kept with the mapping, their rows are in the report with the names replaced.
        foreach ($f in @($Script:HkRawFiles)) {
            If (-not $f -or -not (Test-Path -LiteralPath $f)) { continue }
            try { Move-Item -LiteralPath $f -Destination $mapDir -Force -ErrorAction Stop }
            catch { Write-HAMessage -Text "$(Split-Path -Path $f -Leaf) could not be moved to _mapping_KEEP_ON_SITE: it holds real names, do NOT take it off site." -Level Error }
        }
        Write-HAMessage -Text "Pseudonym mapping written to $mapDir - do NOT take it off site." -Level Warning
    }

    # Windows PowerShell 5.1 serializes some arrays as {"value":[...],"Count":n} because of the
    # System.Array type data; removing it for this session gives plain JSON arrays.
    If ($PSVersionTable.PSVersion.Major -lt 6) { Remove-TypeData -TypeName System.Array -ErrorAction SilentlyContinue }
    $json = $report | ConvertTo-Json -Depth 12 -Compress
    # A value collected on the host that starts with = + - @ must not become a formula in a spreadsheet
    $csvText = ($report.findings | Select-Object ID, Category, Name, Severity, TestResult, @{ Name = 'Result'; Expression = { If ("$($_.Result)" -match '^[=+@\t\r-]') { "'" + $_.Result } Else { $_.Result } } }, Recommended, Risk, Recommendation, Reference, Evidence | ConvertTo-Csv -NoTypeInformation) -join "`r`n"

    $base = "hardenaudit_{0}_{1}" -f $hostLabel, $stamp
    $htmlFile = Join-Path -Path $outDir -ChildPath "$base.html"
    $csvFile  = Join-Path -Path $outDir -ChildPath "${base}_findings.csv"
    $jsonFile = Join-Path -Path $outDir -ChildPath "${base}_data.json"

    try {
        New-HAHtmlReport -DataJson $json -OutFile $htmlFile
        [System.IO.File]::WriteAllText($csvFile, $csvText, (New-Object System.Text.UTF8Encoding($true)))   # BOM for Excel
        [System.IO.File]::WriteAllText($jsonFile, $json, (New-Object System.Text.UTF8Encoding($false)))
    } catch {
        # never leave a half-written report behind (disk full, folder removed...)
        foreach ($f in @($htmlFile, $csvFile, $jsonFile)) { If (Test-Path -LiteralPath $f) { Remove-Item -LiteralPath $f -Force -ErrorAction SilentlyContinue } }
        throw "The report could not be written to ${outDir}: $($_.Exception.Message) No report written. Free some space or use -OutputPath."
    }

    If ($Script:Ui) {
        Stop-HAStep -Note ('HTML, CSV, JSON  {0} KB' -f [int]((New-Object System.IO.FileInfo($htmlFile)).Length / 1KB))
        If ($Script:OsEol -and $Script:OsEol.status -eq 'eol') { Write-HAMessage -Text ("END OF LIFE OS: {0} - security updates ended on {1}" -f $Script:OsEol.label, $Script:OsEol.date) -Level Error }
        If (@($meta['eolSoftware']).Count) { Write-HAMessage -Text ("End-of-life software: " + ((@($meta['eolSoftware']) | ForEach-Object { "$($_.Component) $($_.Version)" }) -join ', ')) -Level Warning }
        Show-HASummary -Score $score -Counts $count -Scored $scored.Count -Html $htmlFile -Csv $csvFile -Json $jsonFile -HkData $hkData
        If (Open-HAReport -Path $htmlFile) { Write-HAUi -Segs @(@('  ', 'text'), @($Script:Ui.G.done, 'accent'), @(' Opening the report in the browser...', 'dim')) }
        ElseIf (-not $NoOpen -and (Test-HAIsWindows) -and -not $env:HA_NO_OPEN -and -not $env:CI) { Write-HAUi -Segs @(, @('  No browser available here (Server Core?): copy the HTML report to a workstation.', 'dim')) }
        Write-HAUi -Segs @(, @('', 'text'))
        return [pscustomobject]@{ Html = $htmlFile; Csv = $csvFile; Json = $jsonFile; Score = $score; Counts = $count }
    }
    Write-Host ''
    Write-HAMessage -Text 'HardenAudit is done'
    Write-HAMessage -Text ("Your HardenAudit score (extended checks) is: {0}. Statistics: Total checks: {1} - Passed: {2}, Low: {3}, Medium: {4}, High: {5}, Critical: {6} (+{7} informational)" -f `
        $score, $scored.Count, $count.Passed, $count.Low, $count.Medium, $count.High, $count.Critical, $count.Info)
    If ($Script:OsEol -and $Script:OsEol.status -eq 'eol') { Write-HAMessage -Text ("END OF LIFE OS: {0} - security updates ended on {1}{2}" -f $Script:OsEol.label, $Script:OsEol.date, $(If ($Script:OsEol.extended) { " (ESU licence: $($Script:OsEol.extended))" } Else { '' })) -Level Error }
    ElseIf ($Script:OsEol -and $Script:OsEol.status -eq 'soon') { Write-HAMessage -Text "OS support ends on $($Script:OsEol.date) ($($Script:OsEol.daysLeft) days)" -Level Warning }
    If (@($meta['eolSoftware']).Count) { Write-HAMessage -Text ("End-of-life software: " + ((@($meta['eolSoftware']) | ForEach-Object { "$($_.Component) $($_.Version)" }) -join ', ')) -Level Warning }
    Write-HAMessage -Text "HTML report : $htmlFile"
    Write-HAMessage -Text "Findings CSV: $csvFile"
    Write-HAMessage -Text "Data (JSON) : $jsonFile"
    Write-HAMessage -Text 'These files are CONFIDENTIAL (security weaknesses of the host).' -Level Warning
    If (Open-HAReport -Path $htmlFile) { Write-HAMessage -Text 'Opening the report in the default browser' }

    return [pscustomobject]@{ Html = $htmlFile; Csv = $csvFile; Json = $jsonFile; Score = $score; Counts = $count }
}

# Run unless the script is dot-sourced (the test suite dot-sources it to load the functions).
If ($MyInvocation.InvocationName -ne '.') { $null = Invoke-HAMain }
