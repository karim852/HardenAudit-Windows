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
    [string]   $OutputPath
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
If ($NtfsPaths.Count) { $params.NtfsPaths = $NtfsPaths }
If ($NmapXml)         { $params.NmapXml = (Resolve-Path -LiteralPath $NmapXml).Path }
If ($Cis -and -not $FindingList) { $params.UseCisList = $true }

Write-Host "Running all checks. Results: $OutputPath`n" -ForegroundColor Cyan
& (Join-Path -Path $here -ChildPath 'Invoke-HardenAudit.ps1') @params

$report = Get-ChildItem -LiteralPath $OutputPath -Filter 'hardenaudit_*.html' -ErrorAction SilentlyContinue | Sort-Object -Property LastWriteTime | Select-Object -Last 1
If ($report) {
    $stem = [System.IO.Path]::GetFileNameWithoutExtension($report.Name)
    $line = '=' * 72
    Write-Host ''
    Write-Host $line -ForegroundColor Green
    Write-Host '  HardenAudit - analysis complete' -ForegroundColor Green
    Write-Host $line -ForegroundColor Green
    Write-Host ("  Results folder : {0}" -f $report.DirectoryName)
    Write-Host ("  HTML report    : {0}" -f $report.Name)
    foreach ($item in @(@('Findings CSV', '_findings.csv'), @('Data (JSON)', '_data.json'))) {
        $f = Join-Path -Path $report.DirectoryName -ChildPath ($stem + $item[1])
        If (Test-Path -LiteralPath $f) { Write-Host ("  {0,-15}: {1}" -f $item[0], (Split-Path -Path $f -Leaf)) }
    }
    Write-Host '  CONFIDENTIAL: these files describe security weaknesses of the host.' -ForegroundColor Yellow
    Write-Host $line -ForegroundColor Green
    Write-Host "`nOpening the report..." -ForegroundColor Green
    Start-Process -FilePath $report.FullName
    Start-Process -FilePath explorer.exe -ArgumentList "`"$($report.DirectoryName)`""
} Else { Write-Host 'No report was produced, see the messages above.' -ForegroundColor Red; exit 1 }
