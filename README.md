<img src="assets/icon.svg" width="64" height="64" alt="">

# AmINemesIIS

A Datto RMM check that tells you, per Windows server, whether it is vulnerable to
**NemesIIS (CVE-2026-142748)** or patched.

NemesIIS is an unauthenticated remote code execution flaw in classic ASP.NET on .NET
Framework 3.5 and 4.6.2 to 4.8.1, reachable through IIS. Microsoft fixed it on
8 December 2026, and CISA added it to the Known Exploited Vulnerabilities list on
9 December 2026.

- Script: [`Test-NemesIIS.ps1`](Test-NemesIIS.ps1)
- Visual explainer: [`docs/datto-rmm-flow.html`](docs/datto-rmm-flow.html)
- This guide as a page: [`docs/setup-guide.html`](docs/setup-guide.html)
- How the script works, for IT techs: [`docs/how-it-works.html`](docs/how-it-works.html)

## How the check works

1. Reads the Windows build number, for example 20348 for Server 2022.
2. Reads the version of `System.Web.dll` in the GAC, which is the copy IIS loads. It reads
   both the .NET 4.x copy and, if .NET 3.5 is installed, the 2.0 copy.
3. Compares each version with Microsoft's fixed build for that Windows build and .NET
   version, taken from the MSRC Security Update Guide entry for CVE-2026-142748. If
   Microsoft lists no fix for that .NET version on that Windows build, it compares with the
   highest fixed build Microsoft lists for that .NET version on any Windows build.
4. Checks whether IIS is installed with ASP.NET, which decides whether the server is exposed
   now. An unpatched server without IIS still needs patching.
5. Reports the December KBs and any pending reboot as supporting evidence.

It checks the file version, not the KB, because later monthly updates replace the
December KBs. The file version only goes up, so the result stays correct after any
later update.

## Statuses

| Status | Exit | Meaning | What to do |
| --- | --- | --- | --- |
| `PATCHED` | 0 | Every installed .NET version is at or above the fixed build | Nothing |
| `ASPNET_NOT_INSTALLED` | 0 | ASP.NET isn't installed (no `System.Web.dll`), so nothing on the server can be vulnerable | Nothing |
| `PATCH_REQUIRED (NOT_EXPOSED)` | 1 | .NET is below the fixed build, but IIS with ASP.NET isn't installed, so it can't be reached through IIS today. It is exposed as soon as IIS is added, and ASP.NET hosted another way (such as SSRS on HTTP.sys) may be reachable now | Patch now: do what the last diagnostic line says. Usually that is installing the KB named there (or any later .NET update) and rebooting. It may say to reboot only, or to move to a supported .NET version first |
| `NO_PATCH_AVAILABLE (NOT_EXPOSED)` | 1 | IIS with ASP.NET isn't installed, and the Windows version has no fix (Server 2012 / 2012 R2) | Plan an OS upgrade. Don't add IIS to this server |
| `VULNERABLE` | 1 | IIS with ASP.NET is installed and a .NET version is below the fixed build | Install the KB named in the output, or any later .NET update, then reboot |
| `REBOOT_REQUIRED` | 1 | The December KB is installed but the old files are still in place until a reboot | Reboot now |
| `NO_PATCH_AVAILABLE` | 1 | IIS with ASP.NET on a Windows version with no fix (Server 2012 / 2012 R2) | Upgrade, isolate the server, or restrict HTTP access to trusted IPs |
| `UNKNOWN` | 1 | The script couldn't decide | Read the diagnostic lines and check by hand |

Every status with exit 1 needs action. `(NOT_EXPOSED)` only says the server can't be
reached through IIS today. It doesn't make the server safe.

**Upgrading from an earlier version of this script:** `NOT_EXPOSED` is gone. Servers
without ASP.NET now read `ASPNET_NOT_INSTALLED`, and servers without IIS but with an
unpatched framework now read `PATCH_REQUIRED (NOT_EXPOSED)` or
`NO_PATCH_AVAILABLE (NOT_EXPOSED)` and alert. Update any Datto filters or reports that
match `NOT_EXPOSED`. The `AlertWhenNotExposed` variable is no longer used: delete it from
your components.

## Requirements

- Datto RMM with permission to create components and jobs, and to edit monitoring policies
  if you use the monitor.
- Windows PowerShell 3.0 or later on the target. That is every Windows version Microsoft
  patched. On PowerShell 2.0 the script reports `UNKNOWN`.
- Nothing to install. The script only reads files and the registry. The only thing it
  writes is the UDF value, and only if you set the `UDF` variable.

## Setup

### Step 1: Test it on one server outside Datto (optional, 2 minutes)

On one Windows server, open an elevated PowerShell window in the folder that holds the
script and run:

```powershell
powershell -NoProfile -ExecutionPolicy Bypass -File .\Test-NemesIIS.ps1
echo "exit code: $LASTEXITCODE"
```

You should see a `STATUS=` line between `<-Start Result->` and `<-End Result->`, followed by
the detail lines. The line starts with the status, then each .NET version found, then the
CVE label:

```text
STATUS=PATCH_REQUIRED (NOT_EXPOSED) | 4.8=4.8.4805.0 | NemesIIS CVE-2026-142748
```

The same text, without `STATUS=`, goes to the UDF and to monitor alerts. Datto runs components as `NT AUTHORITY\SYSTEM`. To check the result as
SYSTEM too, use `psexec -s -i powershell.exe` and run the same command.

### Step 2: Pick and name a UDF (optional, but recommended)

A UDF puts the status in a column of the device list, so you can sort and filter every
server at once.

1. Go to **Setup > Global Settings > User-Defined Fields**.
2. Pick an unused UDF number, for example **12**. Datto supports UDFs 1 to 300.
3. Give it a label such as `NemesIIS`. Labels can be at most 22 characters.
4. If your account has typed UDFs, set this one to **Text**.

The script writes at most 255 characters, which is Datto's UDF limit.

### Step 3: Create the job component

1. Go to **Automation > Components > Create Component**.
2. Fill in the fields:
   - **Name:** `NemesIIS check (CVE-2026-142748)`
   - **Category:** **Scripts**
   - **Description:** `Reports NemesIIS patch status (PATCHED, VULNERABLE, PATCH_REQUIRED...). Exit 1 = action needed.`
   - **Script type:** **PowerShell**
   - **Script:** paste the whole of `Test-NemesIIS.ps1`. It is plain ASCII. Datto refuses to
     save a script that contains emojis or icons.
   - **Timeout this script if not completed within (seconds):** `300`
3. Under **Variables: Component**, click **Add Variable**:

   | Name | Type | Default | Purpose |
   | --- | --- | --- | --- |
   | `UDF` | String | `12` (your number from step 2) | Writes the status line to that UDF. Leave it empty to skip |

   Enter the variable name exactly as shown: no `$env:`, no `%`, no spaces. Datto passes it
   to the script as an environment variable.
4. Click **Create Component**.

### Step 4: Run it once on one IIS server

1. Open a Windows server that runs IIS and run the component on it as a **quick job**.
2. When the job finishes, open its result and read the **StdOut**:
   - The `STATUS=` line is the answer.
   - The lines under `<-Start Diagnostic->` explain it: the versions found, the fixed
     builds, the KBs, any pending reboot, and IIS.
   - The job shows as **failed** when the exit code is 1. Here that means **action
     needed**, not that the script broke.
3. If you set `UDF`, check the device's UDF field after the agent's next check-in. The
   agent sends the value and then removes it from the registry.

This is the step to do first, because IIS detection and the UDF write have not yet been
tested on a real IIS server.

### Step 5: Roll it out with a scheduled job

1. Create a **scheduled job** for the same component.
2. Target a filter or group that holds your Windows servers.
3. Schedule it **daily**. While NemesIIS is being actively exploited, you might run it
   every few hours on servers that face the internet.
4. Set the same `UDF` variable as in step 3.

### Step 6 (optional): Add it as a monitor for automatic alerts

Use this when you want an alert to open automatically and clear when the server is fixed.

1. Go to **Automation > Components > Create Component** again and paste the same script,
   but choose **Category: Monitors**. You can't change this category later.
2. Add the same `UDF` variable. You can leave it empty here, because the job already
   fills it in.
3. Open your Windows server monitoring policy from **Policies > All**, or from a site's
   **Policies** page.
4. Add a monitor, choose the type **Component**, select the NemesIIS monitor component,
   and set the alert priority and how often it runs.
5. Save the policy and **push** it. Whenever you change the component later, push the
   policy again so devices get the new version.

The monitor reads the `STATUS=` line as the alert message. On exit 1 it raises an alert
and attaches the diagnostic lines, and on exit 0 it shows the status as the last result.

### Step 7: Use the results

- **Device list:** add your UDF column, for example `NemesIIS`. The value starts with the
  status, so the status stays visible in a narrow column and sorting groups servers by
  status. Filter on `VULNERABLE`, `REBOOT_REQUIRED`, `PATCH_REQUIRED` or
  `NO_PATCH_AVAILABLE` to get your work list. Do `VULNERABLE` and `REBOOT_REQUIRED` first,
  then `PATCH_REQUIRED (NOT_EXPOSED)` straight after.
- **Patching:** approve the KB named in each server's output in your patch policy, or run
  Windows Update. Microsoft lists one per Windows and .NET version:
  - Server 2016: `KB5137295` (4.8) or `KB5134786` (4.6.2 to 4.7.2)
  - Server 2019: `KB5137289` (4.8) or `KB5137290` (4.7.2)
  - Server 2022: `KB5137287` (4.8) or `KB5137284` (4.8.1)
  - Server 2025: `KB5137282`

  Then **reboot**: Microsoft says the fix needs a restart.
- **Confirm:** run the job again after the reboot. The server should read `PATCHED`.

## Troubleshooting

| Symptom | Cause and fix |
| --- | --- |
| UDF stays empty | Monitoring is suspended on the device (the agent sends no UDF data then), `UDF` isn't set or isn't a number from 1 to 300, or the agent hasn't checked in yet |
| UDF shows "invalid" | The UDF is typed as something other than Text. Change it to Text |
| UDF still starts with `NemesIIS CVE-2026-142748:` | The component has the old script. Paste the current `Test-NemesIIS.ps1` into the job and monitor components, push the monitor policy again, and re-run |
| `UNKNOWN` with "no System.Web.dll found" | ASP.NET is registered in IIS but its files are missing. Repair .NET Framework, then check by hand |
| `UNKNOWN` on an old server | PowerShell 2.0 (Server 2008 R2). That OS is unsupported and has no fix |
| `NO_PATCH_AVAILABLE` | Server 2012 / 2012 R2, or a Windows build Microsoft lists no fix for. Upgrade, or isolate the server |
| `PATCH_REQUIRED (NOT_EXPOSED)` on a server that never runs web apps | Still patch it. The .NET Framework is vulnerable, and adding IIS later would expose it at once |
| "No update fixes 4.8 on ..." in the detail lines | That .NET version isn't one Microsoft patches on this Windows version. Move to a version Microsoft lists (named in the line), then update |
| `REBOOT_REQUIRED` keeps coming back | The update is staged but the server hasn't rebooted. Schedule the reboot |
| Monitor shows "no data" | The component category isn't **Monitors**, or the policy wasn't pushed again after an edit |

## Coverage and limits

- **Covered:** Windows Server 2016, 2019, 2022 and 2025, and Windows 10 1607, 1809, 21H2 and
  22H2, and Windows 11 24H2, 25H2, 26H1 and 26H2. All .NET versions Microsoft lists.
- **Not covered:** working out whether ASP.NET apps hosted outside IIS, such as SSRS on
  HTTP.sys, are reachable. Their servers still alert if the framework is unpatched, as
  `PATCH_REQUIRED (NOT_EXPOSED)`.
- **Not done by this check:** patching, rebooting, or any other change to the server, and
  hunting for signs that a server was already
  compromised. On servers that were exposed, look for `w3wp.exe` starting `cmd.exe` or
  `powershell.exe`, and for new files in web folders. Rotate ASP.NET machine keys after
  patching.
- **Updating:** if Microsoft revises the fixed builds, edit the `$script:NemesIISFixes`
  table at the top of the script.

## Development

```powershell
# Unit tests for the decision logic (no Pester needed)
powershell -NoProfile -ExecutionPolicy Bypass -File tests\Test-NemesIIS.Tests.ps1
```

## Sources

- [MSRC: CVE-2026-142748](https://msrc.microsoft.com/update-guide/vulnerability/CVE-2026-142748)
- [Microsoft upgrade guidance](https://techcommunity.microsoft.com/blog/azurenetworksecurityblog/addressing-nemesiis-cve-2026-142748-upgrade-guidance-and-azure-waf-mitigations/4580359)
- [Datto RMM: Creating a component](https://rmm.datto.com/help/en/Content/3NEWUI/Automation/Components/CreateAComponent.htm)
- [Datto RMM: Input variables](https://rmm.datto.com/help/en/Content/3NEWUI/Automation/Components/InputVariables.htm)
- [Datto RMM: Custom component monitor](https://rmm.datto.com/help/en/Content/3NEWUI/Monitors/CustomComponentMonitor.htm)
- [Datto RMM: User-defined fields](https://rmm.datto.com/help/en/Content/3NEWUI/Devices/UserDefinedFields.htm)
- [Datto RMM: Scripting](https://rmm.datto.com/help/en/Content/3NEWUI/Automation/Components/Scripting.htm)
