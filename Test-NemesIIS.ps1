<#
.SYNOPSIS
    Checks whether this Windows host is vulnerable to NemesIIS (CVE-2026-142748)
    or has the December 2026 .NET Framework fix installed. Built for Datto RMM.

.DESCRIPTION
    NemesIIS is an unauthenticated RCE in classic ASP.NET (.NET Framework 3.5 and
    4.6.2 - 4.8.1) reachable through IIS. Microsoft fixed it on 2026-12-08.

    The script compares the file version of the System.Web.dll that IIS loads
    (the GAC copy) with the fixed build numbers Microsoft publishes for this
    CVE in the Security Update Guide, per Windows build and .NET branch. The
    file version is the source of truth: it is still correct after later
    cumulative updates supersede the December KBs. Installed KBs and a pending
    reboot are reported as supporting evidence.

    Statuses (exit code in brackets):
      PATCHED              [0] Every installed .NET Framework branch is at or above the fixed
                               build. Where Microsoft lists no fix for a branch on this Windows
                               build, the highest fixed build it lists for that branch is used.
      ASPNET_NOT_INSTALLED [0] No System.Web.dll: ASP.NET is not installed, nothing to patch.
      PATCH_REQUIRED (NOT_EXPOSED)
                           [1] IIS with ASP.NET is not installed, but the framework is unpatched.
                               Patch now: it is exposed as soon as IIS is added, and ASP.NET
                               hosted outside IIS (e.g. SSRS on HTTP.sys) may already be reachable.
      NO_PATCH_AVAILABLE (NOT_EXPOSED)
                           [1] IIS with ASP.NET is not installed, and Microsoft lists no fix for
                               this Windows build. Plan an OS upgrade; do not add IIS.
      VULNERABLE           [1] IIS with ASP.NET is installed and a .NET branch is below the fixed build.
      REBOOT_REQUIRED      [1] A December 2026 KB is installed but the files are still old and a
                               reboot is pending. Still vulnerable until the reboot.
      NO_PATCH_AVAILABLE   [1] IIS with ASP.NET on a Windows build Microsoft lists no fix for
                               (for example Server 2012 R2). Upgrade, isolate or block access.
      UNKNOWN              [1] The script could not decide. Read the detail lines.

    Datto RMM:
      * Works as a Component (job) or a Monitor component. Output is wrapped in
        <-Start Result->/<-End Result-> so a monitor shows the status line, and
        the full detail goes between <-Start Diagnostic->/<-End Diagnostic->.
      * Optional component variable "UDF" (1-300): writes the status line to that
        Datto user-defined field.
    Runs as SYSTEM in 32-bit or 64-bit Windows PowerShell 3.0+.

.NOTES
    Fixed builds: MSRC Security Update Guide, CVE-2026-142748, release 2026-Dec.
#>
[CmdletBinding()]
param()

Set-StrictMode -Version 2

# --- Fixed builds per Windows build number (MSRC, CVE-2026-142748) ------------
# Branch keys: '3.5' = CLR 2.0 System.Web (2.0.50727.x), '4.7' = .NET 4.6.2-4.7.2,
# '4.8' = .NET 4.8, '4.8.1' = .NET 4.8.1.
$script:NemesIISFixes = @{
    14393 = @{ Name = 'Windows Server 2016 / Windows 10 1607'
               Fixed = @{ '3.5' = '2.0.50727.8990'; '4.7' = '4.7.4152.0'; '4.8' = '4.8.4813.0' }
               KBs = @('KB5134786', 'KB5137295') }
    17763 = @{ Name = 'Windows Server 2019 / Windows 10 1809'
               Fixed = @{ '3.5' = '2.0.50727.9077'; '4.7' = '4.7.4152.0'; '4.8' = '4.8.4813.0' }
               KBs = @('KB5137290', 'KB5137289') }
    19044 = @{ Name = 'Windows 10 21H2'
               Fixed = @{ '3.5' = '2.0.50727.9192'; '4.8' = '4.8.4813.0'; '4.8.1' = '4.8.9366.0' }
               KBs = @('KB5137288', 'KB5137285') }
    19045 = @{ Name = 'Windows 10 22H2'
               Fixed = @{ '3.5' = '2.0.50727.9192'; '4.8' = '4.8.4813.0'; '4.8.1' = '4.8.9366.0' }
               KBs = @('KB5137288', 'KB5137285') }
    20348 = @{ Name = 'Windows Server 2022'
               Fixed = @{ '3.5' = '2.0.50727.9192'; '4.8' = '4.8.4813.0'; '4.8.1' = '4.8.9366.0' }
               KBs = @('KB5137287', 'KB5137284') }
    26100 = @{ Name = 'Windows Server 2025 / Windows 11 24H2'
               Fixed = @{ '3.5' = '2.0.50727.9192'; '4.8.1' = '4.8.9366.0' }
               KBs = @('KB5137282') }
    26200 = @{ Name = 'Windows 11 25H2'
               Fixed = @{ '3.5' = '2.0.50727.9192'; '4.8.1' = '4.8.9366.0' }
               KBs = @('KB5137282') }
    26300 = @{ Name = 'Windows 11 26H2'
               Fixed = @{ '3.5' = '2.0.50727.9192'; '4.8.1' = '4.8.10011.0' }
               KBs = @('KB5137299') }
    28000 = @{ Name = 'Windows 11 26H1'
               Fixed = @{ '3.5' = '2.0.50727.9192'; '4.8.1' = '4.8.9366.0' }
               KBs = @('KB5137297', 'KB5138063') }
}

function Get-SystemWebBranch {
    # Maps a v4 System.Web.dll file version to the branch Microsoft services. The file
    # version is used, not the NDP Release value, so a stale Release value cannot
    # pair a file with the wrong (lower) fixed build.
    param([version]$Version)
    if ($Version.Minor -ge 8 -and $Version.Build -ge 9000) { return '4.8.1' }
    if ($Version.Minor -ge 8) { return '4.8' }
    # 4.6.2 - 4.7.2 share one servicing branch; the fix lifts 4.6.2 to 4.7.4152 (KB5134786).
    if ($Version.Minor -ge 6) { return '4.7' }
    return 'pre-4.6.2'   # 4.5.x ships System.Web 4.0.30319.x
}

function Get-NemesIISVerdict {
    <#
        Pure decision logic. $Facts is a hashtable:
          OSBuild         [int]       Windows build number
          IISAspNet       [bool]      IIS (W3SVC) present with ASP.NET registered
          Components      [object[]]  @{ Branch; Version = [version] } per installed System.Web branch
          RebootPending   [bool]
          InstalledKBs    [string[]]
        Returns @{ Status; ExitCode; Details = string[] }.
    #>
    param([hashtable]$Facts)

    $details = New-Object System.Collections.Generic.List[string]
    $os = $script:NemesIISFixes[[int]$Facts.OSBuild]

    if (-not $Facts.Components -or @($Facts.Components).Count -eq 0) {
        if ($Facts.IISAspNet) {
            $details.Add('ASP.NET is registered in IIS but no System.Web.dll was found in the GAC. Check manually.')
            return @{ Status = 'UNKNOWN'; ExitCode = 1; Details = $details.ToArray() }
        }
        $details.Add('No .NET Framework System.Web.dll found: ASP.NET is not installed.')
        return @{ Status = 'ASPNET_NOT_INSTALLED'; ExitCode = 0; Details = $details.ToArray() }
    }

    $unpatched = @()
    $unknown = @()
    $kbFixes = $false   # at least one unpatched branch is fixed by this build's December KB
    foreach ($c in @($Facts.Components)) {
        if ($null -eq $os) {
            $details.Add(("{0} System.Web {1}: no Microsoft fix listed for Windows build {2}." -f $c.Branch, $c.Version, $Facts.OSBuild))
            $unpatched += $c
            continue
        }
        if ($c.Branch -eq 'pre-4.6.2') {
            $details.Add(("4.x System.Web {0}: .NET Framework older than 4.6.2 is out of support; install 4.8/4.8.1 and the December 2026 update." -f $c.Version))
            $unpatched += $c
            continue
        }
        $fixedStr = $os.Fixed[$c.Branch]
        $borrowed = $false
        if (-not $fixedStr) {
            # Microsoft lists no fix for this branch on this Windows build. Compare with the
            # highest fixed build it lists for the branch on any build, so this can only err
            # toward reporting unpatched.
            $highest = $null
            foreach ($entry in $script:NemesIISFixes.Values) {
                $f = $entry.Fixed[$c.Branch]
                if ($f -and ($null -eq $highest -or [version]$f -gt $highest)) { $highest = [version]$f }
            }
            if ($null -eq $highest) {
                $details.Add(("{0} System.Web {1}: no fixed build published for branch {0} on any Windows build." -f $c.Branch, $c.Version))
                $unknown += $c
                continue
            }
            $fixedStr = "$highest"
            $borrowed = $true
        }
        $fixed = [version]$fixedStr
        $note = $(if ($borrowed) { " (no fix listed for $($c.Branch) on $($os.Name); highest fixed build for $($c.Branch) on any Windows build)" } else { '' })
        if ($c.Version -ge $fixed) {
            $details.Add(("{0} System.Web {1} >= fixed {2}{3}: patched." -f $c.Branch, $c.Version, $fixed, $note))
        } else {
            $details.Add(("{0} System.Web {1} <  fixed {2}{3}: NOT patched." -f $c.Branch, $c.Version, $fixed, $note))
            $unpatched += $c
            if ($borrowed) {
                $targets = @($os.Fixed.Keys | Where-Object { $_ -ne '3.5' } | Sort-Object) -join ', '
                $details.Add(("No update fixes {0} on {1}: move to a branch Microsoft lists for it ({2}) and install its update." -f $c.Branch, $os.Name, $targets))
            } else { $kbFixes = $true }
        }
    }

    $present = @()
    if ($os) {
        $present = @($os.KBs | Where-Object { @($Facts.InstalledKBs) -contains $_ })
        if ($present.Count -gt 0) { $details.Add("December 2026 KB(s) installed: $($present -join ', ').") }
        else { $details.Add("None of the December 2026 KBs ($($os.KBs -join ', ')) are listed as installed (a later cumulative update also counts if the build check passes).") }
    }
    if ($Facts.RebootPending) { $details.Add('A reboot is pending.') }
    $details.Add($(if ($Facts.IISAspNet) { 'IIS with ASP.NET is installed: exposed over HTTP.' } else { 'IIS with ASP.NET is not installed: not reachable through IIS today.' }))

    if ($unpatched.Count -eq 0 -and $unknown.Count -eq 0) {
        return @{ Status = 'PATCHED'; ExitCode = 0; Details = $details.ToArray() }
    }
    if ($unpatched.Count -eq 0) {
        return @{ Status = 'UNKNOWN'; ExitCode = 1; Details = $details.ToArray() }
    }
    if ($null -eq $os) {
        if (-not $Facts.IISAspNet) {
            $details.Add('This Windows build has no fix. Plan an OS upgrade and do not add IIS. ASP.NET hosted outside IIS (e.g. SSRS on HTTP.sys) may already be reachable.')
            return @{ Status = 'NO_PATCH_AVAILABLE (NOT_EXPOSED)'; ExitCode = 1; Details = $details.ToArray() }
        }
        $details.Add('Upgrade the OS, or isolate the server / restrict HTTP access to trusted IPs.')
        return @{ Status = 'NO_PATCH_AVAILABLE'; ExitCode = 1; Details = $details.ToArray() }
    }
    $rebootFinishes = $Facts.RebootPending -and $present.Count -gt 0 -and $kbFixes
    $action = $(if ($rebootFinishes) { 'Reboot to finish installing the update, then run this check again.' }
                elseif ($kbFixes) { "Install $($os.KBs -join ' / ') (or a later .NET Framework cumulative update) and reboot." }
                else { 'No update for this Windows build fixes the installed .NET version: follow the step above.' })
    if (-not $Facts.IISAspNet) {
        $details.Add('The .NET Framework is unpatched. Patch now: the server becomes exposed as soon as IIS is added, and ASP.NET hosted outside IIS (e.g. SSRS on HTTP.sys) may already be reachable.')
        $details.Add($action)
        return @{ Status = 'PATCH_REQUIRED (NOT_EXPOSED)'; ExitCode = 1; Details = $details.ToArray() }
    }
    $details.Add($action)
    if ($rebootFinishes) { return @{ Status = 'REBOOT_REQUIRED'; ExitCode = 1; Details = $details.ToArray() } }
    return @{ Status = 'VULNERABLE'; ExitCode = 1; Details = $details.ToArray() }
}

# --- Fact collection ---------------------------------------------------------

function Get-RegValue64 {
    # Reads HKLM from the 64-bit registry view even when the Datto agent runs 32-bit PowerShell.
    # With -KeyOnly, returns $true when the key exists.
    param([string]$Path, [string]$Name, [switch]$KeyOnly)
    try {
        $view = $(if ([Environment]::Is64BitOperatingSystem) { [Microsoft.Win32.RegistryView]::Registry64 } else { [Microsoft.Win32.RegistryView]::Default })
        $base = [Microsoft.Win32.RegistryKey]::OpenBaseKey([Microsoft.Win32.RegistryHive]::LocalMachine, $view)
        $key = $base.OpenSubKey($Path)
        if ($null -eq $key) { return $null }
        try {
            if ($KeyOnly) { return $true }
            return $key.GetValue($Name)
        } finally { $key.Close() }
    } catch { return $null }
}

function Get-FileVersionObject {
    param([string]$Path)
    if (-not (Test-Path -LiteralPath $Path)) { return $null }
    $vi = (Get-Item -LiteralPath $Path).VersionInfo
    return New-Object Version $vi.FileMajorPart, $vi.FileMinorPart, $vi.FileBuildPart, $vi.FilePrivatePart
}

function Get-LowestSystemWebVersion {
    # IIS loads System.Web from the GAC; check both bitnesses and keep the lowest version.
    param([string[]]$Paths)
    $lowest = $null
    foreach ($p in $Paths) {
        $v = Get-FileVersionObject $p
        if ($v -and ($null -eq $lowest -or $v -lt $lowest)) { $lowest = $v }
    }
    return $lowest
}

function Get-NemesIISFacts {
    $win = $env:windir
    $osBuild = [int](Get-RegValue64 'SOFTWARE\Microsoft\Windows NT\CurrentVersion' 'CurrentBuildNumber')
    if (-not $osBuild) { $osBuild = [Environment]::OSVersion.Version.Build }

    $components = @()

    $v4 = Get-LowestSystemWebVersion @(
        "$win\Microsoft.NET\assembly\GAC_64\System.Web\v4.0_4.0.0.0__b03f5f7f11d50a3a\System.Web.dll",
        "$win\Microsoft.NET\assembly\GAC_32\System.Web\v4.0_4.0.0.0__b03f5f7f11d50a3a\System.Web.dll")
    $release = Get-RegValue64 'SOFTWARE\Microsoft\NET Framework Setup\NDP\v4\Full' 'Release'
    if ($v4) { $components += @{ Branch = (Get-SystemWebBranch $v4); Version = $v4 } }

    $v2 = Get-LowestSystemWebVersion @(
        "$win\assembly\GAC_64\System.Web\2.0.0.0__b03f5f7f11d50a3a\System.Web.dll",
        "$win\assembly\GAC_32\System.Web\2.0.0.0__b03f5f7f11d50a3a\System.Web.dll")
    if ($v2) { $components += @{ Branch = '3.5'; Version = $v2 } }

    # IIS + ASP.NET: W3SVC present and ASP.NET registered with IIS.
    $iis = $null -ne (Get-Service -Name W3SVC -ErrorAction SilentlyContinue)
    $aspnetInIis = $false
    if ($iis) {
        foreach ($n in @('ASPNET45', 'ASPNET')) {
            if ((Get-RegValue64 'SOFTWARE\Microsoft\InetStp\Components' $n) -eq 1) { $aspnetInIis = $true }
        }
        $sys32 = $(if ([Environment]::Is64BitOperatingSystem -and -not [Environment]::Is64BitProcess) { "$win\Sysnative" } else { "$win\System32" })
        $appHost = "$sys32\inetsrv\config\applicationHost.config"
        if (-not $aspnetInIis -and (Test-Path -LiteralPath $appHost)) {
            try {
                if (Select-String -LiteralPath $appHost -Pattern 'aspnet_isapi\.dll|aspnet_filter\.dll|webengine4\.dll|ManagedEngine|ManagedPipelineHandler' -Quiet) { $aspnetInIis = $true }
            } catch { }
        }
    }

    $reboot = $false
    if (Get-RegValue64 'SOFTWARE\Microsoft\Windows\CurrentVersion\Component Based Servicing\RebootPending' -KeyOnly) { $reboot = $true }
    if (Get-RegValue64 'SOFTWARE\Microsoft\Windows\CurrentVersion\WindowsUpdate\Auto Update\RebootRequired' -KeyOnly) { $reboot = $true }
    if (Get-RegValue64 'SYSTEM\CurrentControlSet\Control\Session Manager' 'PendingFileRenameOperations') { $reboot = $true }

    $kbs = @()
    try { $kbs = @(Get-HotFix -ErrorAction Stop | ForEach-Object { $_.HotFixID }) } catch { }

    return @{
        OSBuild       = $osBuild
        OSCaption     = (Get-RegValue64 'SOFTWARE\Microsoft\Windows NT\CurrentVersion' 'ProductName')
        NetFxRelease  = $release
        IIS           = $iis
        IISAspNet     = ($iis -and $aspnetInIis)
        Components    = $components
        RebootPending = $reboot
        InstalledKBs  = $kbs
    }
}

function Format-NemesIISSummary {
    # Status first, so the UDF column sorts and reads by status; the CVE label goes last.
    param([hashtable]$Verdict, $Facts)
    $summary = "$($Verdict.Status)"
    if ($Facts -and $Facts.Components) {
        $summary += " | " + (($Facts.Components | ForEach-Object { "$($_.Branch)=$($_.Version)" }) -join ' ')
    }
    return $summary + " | NemesIIS CVE-2026-142748"
}

function Invoke-NemesIISCheck {
    try {
        $facts = Get-NemesIISFacts
        $verdict = Get-NemesIISVerdict $facts
    } catch {
        $facts = $null
        $verdict = @{ Status = 'UNKNOWN'; ExitCode = 1; Details = @("Check failed: $($_.Exception.Message)") }
    }

    $exit = $verdict.ExitCode
    $summary = Format-NemesIISSummary $verdict $facts

    Write-Output '<-Start Result->'
    Write-Output "STATUS=$summary"
    Write-Output '<-End Result->'
    Write-Output '<-Start Diagnostic->'
    if ($facts) {
        Write-Output ("Host: {0} | {1} (build {2}) | .NET 4 Release {3}" -f $env:COMPUTERNAME, $facts.OSCaption, $facts.OSBuild, $facts.NetFxRelease)
        Write-Output ("IIS (W3SVC) present: {0} | ASP.NET registered in IIS: {1}" -f $facts.IIS, $facts.IISAspNet)
    }
    foreach ($d in $verdict.Details) { Write-Output " - $d" }
    Write-Output '<-End Diagnostic->'

    if ($env:UDF -match '^\d+$' -and [int]$env:UDF -ge 1 -and [int]$env:UDF -le 300) {
        try {
            # Written in the process's own registry view on purpose (unlike the 64-bit reads
            # above): intended to match the view Datto's REG ADD examples write to (not verified live).
            $udfValue = $(if ($summary.Length -gt 255) { $summary.Substring(0, 255) } else { $summary })
            if (-not (Test-Path 'HKLM:\SOFTWARE\CentraStage')) { New-Item -Path 'HKLM:\SOFTWARE\CentraStage' | Out-Null }
            Set-ItemProperty -Path 'HKLM:\SOFTWARE\CentraStage' -Name ("Custom" + [int]$env:UDF) -Value $udfValue -ErrorAction Stop
        } catch {
            Write-Output "Could not write UDF $($env:UDF): $($_.Exception.Message)"
        }
    }

    $script:NemesIISExitCode = $exit
}

# Run unless dot-sourced (the tests dot-source this file to reach the functions).
if ($MyInvocation.InvocationName -ne '.') {
    $script:NemesIISExitCode = 1
    Invoke-NemesIISCheck
    exit $script:NemesIISExitCode
}
