<#
.SYNOPSIS
    Easy launcher: runs ALL checks (HardeningKitty + extended checks) and opens the report.
    Normally started by double-clicking Run-HardenAudit.cmd.

.EXAMPLE
    .\Start-HardenAudit.ps1
    .\Start-HardenAudit.ps1 -Pseudonymize
    .\Start-HardenAudit.ps1 -Cis                  # HardeningKitty with the CIS list matching this OS
    .\Start-HardenAudit.ps1 -NmapXml .\scan.xml
    .\Start-HardenAudit.ps1 -FindingList finding_list_cis_microsoft_windows_11_enterprise_24h2_machine.csv -NtfsPaths D:\Shares
    .\Start-HardenAudit.ps1 -OutputPath D:\Audit\HOST-01   # custom output folder
    .\Start-HardenAudit.ps1 -Plain                         # plain console lines instead of the animated console

.NOTES
    Results (HTML report, findings CSV, JSON data) are written to the folder the analysis is run
    from: <this folder>\HardenAudit_results. If that folder is not writable (read-only media, protected
    location), the launcher falls back to Desktop\HardenAudit_results and says so.
#>
[CmdletBinding()]
Param (
    [switch]   $Pseudonymize,
    [switch]   $EmitCanaryEvent,
    [string[]] $NtfsPaths = @(),
    [string]   $FindingList,
    [string]   $NmapXml,
    [switch]   $Cis,
    [string]   $OutputPath,
    [switch]   $Plain,
    [switch]   $NoOpen
)
$ErrorActionPreference = 'Stop'
$here = $PSScriptRoot

$isAdmin = (New-Object System.Security.Principal.WindowsPrincipal([System.Security.Principal.WindowsIdentity]::GetCurrent())).IsInRole([System.Security.Principal.WindowsBuiltInRole]::Administrator)
If (-not $isAdmin) { Write-Host 'Please run as Administrator (use Run-HardenAudit.cmd, it asks for elevation).' -ForegroundColor Red; exit 1 }

# Files extracted from a downloaded zip are blocked by Windows: unblock this package only.
Get-ChildItem -LiteralPath $here -Recurse -File | Unblock-File -ErrorAction SilentlyContinue

# Output folder: by default, inside the folder where the analysis is run (next to this script).
# A write test is done first; if the location is read-only, fall back to the Desktop.
If (-not $OutputPath) {
    $OutputPath = Join-Path -Path $here -ChildPath 'HardenAudit_results'
    $probe = Join-Path -Path $OutputPath -ChildPath ('.hardenaudit_write_test_{0}' -f [guid]::NewGuid().ToString('N'))
    Try {
        If (-not (Test-Path -LiteralPath $OutputPath)) { New-Item -Path $OutputPath -ItemType Directory -Force | Out-Null }
        [System.IO.File]::WriteAllText($probe, '')
        Remove-Item -LiteralPath $probe -Force -ErrorAction SilentlyContinue
    } Catch {
        $fallback = Join-Path -Path ([Environment]::GetFolderPath('Desktop')) -ChildPath 'HardenAudit_results'
        Write-Host "Cannot write to $OutputPath ($($_.Exception.Message)); using $fallback instead." -ForegroundColor Yellow
        $OutputPath = $fallback
    }
}

$params = @{ OutputPath = $OutputPath }
$hk = Join-Path -Path $here -ChildPath 'HardeningKitty\HardeningKitty.psm1'
If (Test-Path -LiteralPath $hk) { $params.RunHardeningKitty = $true; $params.HardeningKittyPath = $hk }
Else { Write-Host 'HardeningKitty folder not found next to the script: only the extended checks will run.' -ForegroundColor Yellow }

If ($FindingList) {
    $list = $FindingList
    If (-not (Test-Path -LiteralPath $list)) { $list = Join-Path -Path $here -ChildPath "HardeningKitty\lists\$FindingList" }
    If (-not (Test-Path -LiteralPath $list)) { Write-Host "Finding list not found: $FindingList (see the HardeningKitty\lists folder)" -ForegroundColor Red; exit 1 }
    $params.FileFindingList = $list
}
If ($Pseudonymize)    { $params.Pseudonymize = $true }
If ($EmitCanaryEvent) { $params.EmitCanaryEvent = $true }
# Started from Run-HardenAudit.cmd, "D:\A,D:\B" arrives as one string: split it, unless that folder exists.
If ($NtfsPaths.Count) { $params.NtfsPaths = @($NtfsPaths | ForEach-Object { If ($_ -match ',' -and -not (Test-Path -LiteralPath $_)) { $_ -split ',' } Else { $_ } } | ForEach-Object { $_.Trim().Trim('"') } | Where-Object { $_ }) }
If ($NmapXml) {
    If (-not (Test-Path -LiteralPath $NmapXml -PathType Leaf)) { Write-Host "nmap XML file not found: $NmapXml" -ForegroundColor Red; exit 1 }
    $params.NmapXml = (Resolve-Path -LiteralPath $NmapXml).Path
}
If ($Plain)           { $params.Plain = $true }
If ($NoOpen)          { $params.NoOpen = $true }
If ($Cis -and -not $FindingList) { $params.UseCisList = $true }

Write-Host "Results folder: $OutputPath" -ForegroundColor DarkGray
$started = Get-Date
& (Join-Path -Path $here -ChildPath 'Invoke-HardenAudit.ps1') @params

# Only a report written by THIS run is opened (an older report in the folder must not be shown
# as the result of a run that failed). The summary itself is printed by Invoke-HardenAudit.ps1.
$report = Get-ChildItem -LiteralPath $OutputPath -Filter 'hardenaudit_*.html' -ErrorAction SilentlyContinue |
    Where-Object { $_.LastWriteTime -ge $started.AddSeconds(-2) } | Sort-Object -Property LastWriteTime | Select-Object -Last 1
If ($report) {
    # The report itself is opened by Invoke-HardenAudit.ps1; the folder is shown here.
    # Server Core has no explorer.exe: the path is enough there.
    If (-not $NoOpen) { try { Start-Process -FilePath explorer.exe -ArgumentList "`"$($report.DirectoryName)`"" -ErrorAction Stop } catch { } }
} Else { Write-Host 'No report was produced by this run, see the messages above.' -ForegroundColor Red; exit 1 }
