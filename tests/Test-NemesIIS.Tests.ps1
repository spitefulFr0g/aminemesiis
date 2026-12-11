# Plain-PowerShell tests for the NemesIIS verdict logic (no Pester needed).
# Run: powershell -NoProfile -File tests\Test-NemesIIS.Tests.ps1
$ErrorActionPreference = 'Stop'
. (Join-Path $PSScriptRoot '..\Test-NemesIIS.ps1')

$script:failures = 0
function Assert-Verdict {
    param([string]$Name, [hashtable]$Facts, [string]$Status, [int]$Exit)
    $v = Get-NemesIISVerdict $Facts
    if ($v.Status -eq $Status -and $v.ExitCode -eq $Exit) {
        Write-Output "PASS  $Name -> $($v.Status)/$($v.ExitCode)"
    } else {
        $script:failures++
        Write-Output "FAIL  $Name -> got $($v.Status)/$($v.ExitCode), want $Status/$Exit"
        $v.Details | ForEach-Object { Write-Output "        $_" }
    }
}
function C([string]$Branch, [string]$Version) { @{ Branch = $Branch; Version = [version]$Version } }
function F([int]$Build, [bool]$Iis, $Components, [bool]$Reboot = $false, [string[]]$KBs = @()) {
    @{ OSBuild = $Build; IISAspNet = $Iis; Components = @($Components); RebootPending = $Reboot; InstalledKBs = $KBs }
}

# Server 2022 + 4.8
Assert-Verdict '2022 4.8 unpatched + IIS'      (F 20348 $true  @((C '4.8' '4.8.4800.0'), (C '3.5' '2.0.50727.9192'))) 'VULNERABLE' 1
Assert-Verdict '2022 4.8 at fixed build'       (F 20348 $true  @((C '4.8' '4.8.4813.0'), (C '3.5' '2.0.50727.9192')) $false @('KB5137287')) 'PATCHED' 0
Assert-Verdict '2022 4.8 later CU'             (F 20348 $true  @((C '4.8' '4.8.4900.0'))) 'PATCHED' 0
Assert-Verdict '2022 3.5 still unpatched'      (F 20348 $true  @((C '4.8' '4.8.4813.0'), (C '3.5' '2.0.50727.9183'))) 'VULNERABLE' 1
Assert-Verdict '2022 4.8.1 unpatched'          (F 20348 $true  @((C '4.8.1' '4.8.9300.0'))) 'VULNERABLE' 1
Assert-Verdict '2022 4.8.1 patched'            (F 20348 $true  @((C '4.8.1' '4.8.9366.0'))) 'PATCHED' 0
# Server 2019 / 2016 branches
Assert-Verdict '2019 4.7.2 unpatched'          (F 17763 $true  @((C '4.7' '4.7.4100.0'))) 'VULNERABLE' 1
Assert-Verdict '2019 4.7.2 patched'            (F 17763 $true  @((C '4.7' '4.7.4152.0'), (C '3.5' '2.0.50727.9077'))) 'PATCHED' 0
Assert-Verdict '2016 4.8 patched, 3.5 8990'    (F 14393 $true  @((C '4.8' '4.8.4813.0'), (C '3.5' '2.0.50727.8990'))) 'PATCHED' 0
# Server 2025
Assert-Verdict '2025 4.8.1 unpatched + reboot' (F 26100 $true  @((C '4.8.1' '4.8.9300.0')) $true @('KB5137282')) 'REBOOT_REQUIRED' 1
Assert-Verdict '2025 reboot pending, no KB'    (F 26100 $true  @((C '4.8.1' '4.8.9300.0')) $true) 'VULNERABLE' 1
Assert-Verdict '2016 4.6.2 inbox unpatched'    (F 14393 $true  @((C '4.7' '4.6.1590.0'))) 'VULNERABLE' 1
Assert-Verdict '2016 4.6.2 patched to 4152'    (F 14393 $true  @((C '4.7' '4.7.4152.0'), (C '3.5' '2.0.50727.8990'))) 'PATCHED' 0
Assert-Verdict 'IIS ASP.NET but no System.Web' (F 20348 $true  @()) 'UNKNOWN' 1
Assert-Verdict '2025 4.8.1 patched'            (F 26100 $true  @((C '4.8.1' '4.8.9366.0'))) 'PATCHED' 0
# Win11 26H2 has a higher 4.8.1 threshold
Assert-Verdict '26H2 4.8.1 9366 is not enough' (F 26300 $true  @((C '4.8.1' '4.8.10002.0'))) 'VULNERABLE' 1
Assert-Verdict '26H2 4.8.1 10011 patched'      (F 26300 $true  @((C '4.8.1' '4.8.10011.0'))) 'PATCHED' 0
# Exposure: an unpatched framework without IIS still needs action (exit 1)
Assert-Verdict 'No IIS, unpatched framework'   (F 20348 $false @((C '4.8' '4.8.4800.0'))) 'PATCH_REQUIRED (NOT_EXPOSED)' 1
Assert-Verdict 'No IIS, KB staged + reboot'    (F 26100 $false @((C '4.8.1' '4.8.9300.0')) $true @('KB5137282')) 'PATCH_REQUIRED (NOT_EXPOSED)' 1
Assert-Verdict 'No IIS, patched framework'     (F 20348 $false @((C '4.8' '4.8.4813.0'))) 'PATCHED' 0
Assert-Verdict 'No ASP.NET at all'             (F 20348 $false @()) 'ASPNET_NOT_INSTALLED' 0
# Branch with no fix listed for this Windows build: compared with the highest fixed build for the branch
Assert-Verdict '2025 4.8 (unlisted) at fix, IIS'    (F 26100 $true  @((C '4.8' '4.8.4813.0'))) 'PATCHED' 0
Assert-Verdict '2025 4.8 (unlisted) below, IIS'     (F 26100 $true  @((C '4.8' '4.8.4800.0'))) 'VULNERABLE' 1
Assert-Verdict '2025 4.8 (unlisted) at fix, no IIS' (F 26100 $false @((C '4.8' '4.8.4813.0'))) 'PATCHED' 0
Assert-Verdict '2025 4.8 (unlisted) below, no IIS'  (F 26100 $false @((C '4.8' '4.8.4800.0'))) 'PATCH_REQUIRED (NOT_EXPOSED)' 1
Assert-Verdict '2016 4.8.1 (unlisted) uses highest' (F 14393 $true  @((C '4.8.1' '4.8.9366.0'))) 'VULNERABLE' 1
Assert-Verdict '2025 4.8 (unlisted) KB + reboot, IIS' (F 26100 $true @((C '4.8' '4.8.4800.0')) $true @('KB5137282')) 'VULNERABLE' 1
$d = (Get-NemesIISVerdict (F 26100 $false @((C '4.8' '4.8.4800.0')))).Details -join "`n"
if ($d -match '\(4\.8\.1\) and install' -and $d -notmatch 'Install KB') { Write-Output 'PASS  unlisted branch: move-to advice, no KB advice' }
else { $script:failures++; Write-Output "FAIL  unlisted branch advice:`n$d" }
# Unsupported OS / branches
Assert-Verdict '2012 R2 with IIS'              (F 9600  $true  @((C '4.8' '4.8.4813.0'))) 'NO_PATCH_AVAILABLE' 1
Assert-Verdict '2012 R2 without IIS'           (F 9600  $false @((C '4.8' '4.8.4813.0'))) 'NO_PATCH_AVAILABLE (NOT_EXPOSED)' 1
Assert-Verdict '2022 .NET 4.5 (pre-4.6.2)'     (F 20348 $true  @((C 'pre-4.6.2' '4.0.30319.42000'))) 'VULNERABLE' 1

# Full STATUS line text (what lands in the monitor alert and the UDF)
$cases = @(
    @{ F = (F 20348 $false @((C '4.8' '4.8.4805.0'))); Want = 'PATCH_REQUIRED (NOT_EXPOSED) | 4.8=4.8.4805.0 | NemesIIS CVE-2026-142748' },
    @{ F = (F 20348 $false @());                       Want = 'ASPNET_NOT_INSTALLED | NemesIIS CVE-2026-142748' }
)
foreach ($t in $cases) {
    $got = Format-NemesIISSummary (Get-NemesIISVerdict $t.F) $t.F
    if ($got -eq $t.Want) { Write-Output "PASS  summary '$got'" } else { $script:failures++; Write-Output "FAIL  summary '$got', want '$($t.Want)'" }
}

# System.Web file version -> branch mapping (an unpatched 4.8.1 file must never map to the 4.8 branch)
$map = @{ '4.8.9300.0' = '4.8.1'; '4.8.10002.0' = '4.8.1'; '4.8.9366.0' = '4.8.1'; '4.8.4813.0' = '4.8'; '4.8.4700.0' = '4.8'
          '4.7.4152.0' = '4.7'; '4.6.1590.0' = '4.7'; '4.0.30319.42000' = 'pre-4.6.2' }
foreach ($k in $map.Keys) {
    $got = Get-SystemWebBranch ([version]$k)
    if ($got -eq $map[$k]) { Write-Output "PASS  System.Web $k -> $got" } else { $script:failures++; Write-Output "FAIL  System.Web $k -> $got, want $($map[$k])" }
}

if ($script:failures) { Write-Output "$script:failures test(s) failed"; exit 1 }
Write-Output 'All tests passed'
