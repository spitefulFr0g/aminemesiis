<img src="assets/icon.svg" width="64" height="64" alt="">

# AmINemesIIS

Created in [T3 Code](https://t3.codes).

## NemesIIS check (CVE-2026-142748)

`Test-NemesIIS.ps1` reports whether a Windows host is vulnerable to NemesIIS or patched.
It compares the GAC `System.Web.dll` version with Microsoft's fixed build for the OS
and .NET branch (MSRC, December 2026 release). The result stays correct after later
cumulative updates.

**Datto RMM:** create a PowerShell Component (or Monitor) with the script body.
Optional variables: `UDF` (1-30, writes the status line to that UDF) and
`AlertWhenNotExposed` (true/false). Exit code 1 means alert:
`VULNERABLE`, `REBOOT_REQUIRED`, `NO_PATCH_AVAILABLE`, `UNKNOWN`.
Exit 0: `PATCHED`, `NOT_EXPOSED`.

Tests: `powershell -NoProfile -ExecutionPolicy Bypass -File tests\Test-NemesIIS.Tests.ps1`
