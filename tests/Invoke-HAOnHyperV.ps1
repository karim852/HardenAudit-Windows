#Requires -Version 5.1
#Requires -RunAsAdministrator
<#
.SYNOPSIS
    Runs the HardenAudit test suites on several Hyper-V VMs (different Windows
    versions) and restores each VM to its previous state afterwards.

.DESCRIPTION
    For each VM:
      1. creates a checkpoint (so that seeded weaknesses never survive the test),
      2. copies the package over PowerShell Direct (no network needed),
      3. runs the mock suite and the real integration test with Windows PowerShell 5.1,
         and again with PowerShell 7 when pwsh is installed in the VM,
      4. copies the results back to -ResultsPath\<VM>,
      5. restores and deletes the checkpoint.
    Prints a matrix of results and returns the number of failed runs.

    Requirements: Hyper-V host on Windows 10/11 or Server 2016+, guests Windows 10/11 or
    Server 2016+ (PowerShell Direct), a local administrator account in each guest.
    Free evaluation images: Windows Server 2016/2019/2022/2025 evaluation ISOs and the
    Windows 11 developer VM from Microsoft.

.EXAMPLE
    $cred = Get-Credential .\Administrator
    .\tests\Invoke-HAOnHyperV.ps1 -VMName 'WS2016-lab','WS2019-lab','WS2022-lab','WS2025-lab','W11-24H2-lab' -Credential $cred -SeedWeaknesses
#>
[CmdletBinding()]
Param (
    [Parameter(Mandatory = $true)] [string[]] $VMName,
    [Parameter(Mandatory = $true)] [pscredential] $Credential,
    [string] $ResultsPath = (Join-Path -Path (Get-Location).Path -ChildPath 'hardenaudit-vm-results'),
    [string] $HardeningKittyFolder,
    [switch] $SeedWeaknesses,
    [switch] $KeepCheckpoint
)

$ErrorActionPreference = 'Stop'
$package = Split-Path -Path $PSScriptRoot -Parent
New-Item -Path $ResultsPath -ItemType Directory -Force | Out-Null
$matrix = New-Object System.Collections.Generic.List[object]

foreach ($vm in $VMName) {
    Write-Host "`n=== $vm ===" -ForegroundColor White
    $cp = 'HardenAudit-before-test-' + (Get-Date -Format 'yyyyMMdd-HHmmss')
    $session = $null
    try {
        If ((Get-VM -Name $vm).State -ne 'Running') { Start-VM -Name $vm; Start-Sleep -Seconds 60 }
        Checkpoint-VM -Name $vm -SnapshotName $cp
        $session = New-PSSession -VMName $vm -Credential $Credential
        $guest = Invoke-Command -Session $session -ScriptBlock {
            $os = Get-CimInstance Win32_OperatingSystem
            [pscustomobject]@{ OS = "$($os.Caption) $($os.BuildNumber)"; Pwsh = [bool](Get-Command pwsh.exe -ErrorAction SilentlyContinue) }
        }
        Write-Host "Guest: $($guest.OS) - pwsh installed: $($guest.Pwsh)"
        Invoke-Command -Session $session -ScriptBlock { Remove-Item C:\HardenAudit -Recurse -Force -ErrorAction SilentlyContinue; New-Item C:\HardenAudit\results -ItemType Directory -Force | Out-Null }
        foreach ($item in @('Invoke-HardenAudit.ps1', 'assets', 'tests')) { Copy-Item -ToSession $session -Path (Join-Path $package $item) -Destination 'C:\HardenAudit\' -Recurse -Force }
        $hkArg = ''
        If ($HardeningKittyFolder) {
            Copy-Item -ToSession $session -Path $HardeningKittyFolder -Destination 'C:\HardenAudit\HardeningKitty' -Recurse -Force
            $hkArg = '-HardeningKittyPath C:\HardenAudit\HardeningKitty\HardeningKitty.psm1'
        }
        $shells = @('powershell.exe')
        If ($guest.Pwsh) { $shells += 'pwsh.exe' }
        foreach ($shell in $shells) {
            $tag = $shell -replace '\.exe$', ''
            $seedArg = ''; If ($SeedWeaknesses) { $seedArg = '-SeedWeaknesses -ConfirmDisposableMachine' }
            $res = Invoke-Command -Session $session -ScriptBlock {
                Param ($Shell, $Tag, $SeedArg, $HkArg)
                & $Shell -NoProfile -ExecutionPolicy Bypass -File C:\HardenAudit\tests\Invoke-HATests.ps1 *> "C:\HardenAudit\results\unit_$Tag.log"
                $unit = $LASTEXITCODE
                $cmd = "& C:\HardenAudit\tests\Invoke-HAIntegration.ps1 -OutputPath C:\HardenAudit\results\integration_$Tag $SeedArg $HkArg"
                & $Shell -NoProfile -ExecutionPolicy Bypass -Command $cmd *> "C:\HardenAudit\results\integration_$Tag.log"
                [pscustomobject]@{ Unit = $unit; Integration = $LASTEXITCODE }
            } -ArgumentList $shell, $tag, $seedArg, $hkArg
            $matrix.Add([pscustomobject]@{ VM = $vm; OS = $guest.OS; Shell = $tag; UnitFailures = $res.Unit; IntegrationFailures = $res.Integration })
            Write-Host ("{0}: unit failures {1}, integration failures {2}" -f $tag, $res.Unit, $res.Integration) -ForegroundColor $(If ($res.Unit -or $res.Integration) { 'Red' } Else { 'Green' })
        }
        Copy-Item -FromSession $session -Path 'C:\HardenAudit\results' -Destination (Join-Path $ResultsPath $vm) -Recurse -Force
    } catch {
        Write-Host "ERROR on ${vm}: $($_.Exception.Message)" -ForegroundColor Red
        $matrix.Add([pscustomobject]@{ VM = $vm; OS = '?'; Shell = '?'; UnitFailures = 'error'; IntegrationFailures = $_.Exception.Message })
    } finally {
        If ($session) { Remove-PSSession $session }
        If (-not $KeepCheckpoint -and (Get-VMSnapshot -VMName $vm -Name $cp -ErrorAction SilentlyContinue)) {
            Restore-VMSnapshot -VMName $vm -Name $cp -Confirm:$false
            Remove-VMSnapshot -VMName $vm -Name $cp
            Write-Host "Checkpoint restored: $vm is back to its state before the test"
        }
    }
}

Write-Host "`nResults matrix" -ForegroundColor White
$matrix | Format-Table -AutoSize
$matrix | Export-Csv -LiteralPath (Join-Path $ResultsPath 'matrix.csv') -NoTypeInformation -Encoding UTF8
$failed = @($matrix | Where-Object { "$($_.UnitFailures)" -ne '0' -or "$($_.IntegrationFailures)" -ne '0' }).Count
exit $failed
