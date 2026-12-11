# Builds docs/setup-guide.html from README.md so both carry the same text.
# Run: pwsh -NoProfile -File tools/Build-SetupGuide.ps1   (needs PowerShell 7 for ConvertFrom-Markdown)
$root = Split-Path $PSScriptRoot -Parent
$md = Get-Content -Raw (Join-Path $root 'README.md')
$md = $md -replace '(?m)^<img [^>]*>\s*$', ''                 # drop the repo icon line
$md = $md -replace '\]\((Test-NemesIIS\.ps1|tests/)', '](../$1'  # links are relative to docs/
$md = $md -replace '\]\(docs/', ']('
$body = (ConvertFrom-Markdown -InputObject $md).Html
$body = $body -replace '<a href="http', '<a target="_blank" rel="noopener" href="http'
$html = @"
<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>NemesIIS setup guide</title>
<meta name="claude:search" content="Step-by-step setup guide for a Datto RMM PowerShell component that checks Windows servers for the NemesIIS IIS/ASP.NET vulnerability (CVE-2026-142748). Covers statuses, component and variable setup, quick and scheduled jobs, monitor policy, UDF reporting and troubleshooting. A plain, well-set runbook document.">
<style>
/* VOICE: plain runbook memo. IDEA: a well-set operations document. PICTURE: the status table.
   COLOUR and TYPE: black on white, brick accent for code borders; system sans. LAYOUT: one 760px column. */
:root{color-scheme:light dark;--bg:light-dark(#ffffff,#161514);--ink:light-dark(#151412,#ebe7e1);--mute:light-dark(#5d5750,#a59d93);
 --rule:light-dark(#d9d4cc,#34302b);--accent:light-dark(#c8371e,#ff6a4d);--code:light-dark(#f3f1ed,#211f1c)}
:root[data-theme=light]{color-scheme:light}:root[data-theme=dark]{color-scheme:dark}
*{box-sizing:border-box;min-width:0}
body{margin:0;background:var(--bg);color:var(--ink);font:16px/1.6 system-ui,"Segoe UI",sans-serif;overflow-x:clip}
main{max-width:800px;margin:0 auto;padding:clamp(24px,4vw,56px) max(5vw,16px)}
h1{font-size:clamp(32px,5vw,44px);line-height:1.05;margin:0 0 12px;text-wrap:balance}
h2{font-size:26px;line-height:1.2;margin:44px 0 12px;padding-top:16px;border-top:2px solid var(--ink)}
h3{font-size:19px;margin:30px 0 8px}
p,li{max-width:70ch}a{color:var(--accent)}
code{font:14px ui-monospace,Consolas,monospace;background:var(--code);padding:1px 4px;overflow-wrap:anywhere}
pre{background:var(--code);border-left:3px solid var(--accent);padding:14px 16px;overflow-x:auto}pre code{background:none;padding:0}
table{width:100%;border-collapse:collapse;font-size:15px;margin:12px 0 20px;display:block;overflow-x:auto}
th,td{text-align:left;padding:9px 8px;border-bottom:1px solid var(--rule);vertical-align:top}
th{font-weight:600;border-bottom:2px solid var(--ink)}
td:nth-child(2){white-space:nowrap}td:first-child code{white-space:nowrap;overflow-wrap:normal}
@media(max-width:600px){table{font-size:13px}}
</style>
</head>
<body><main>
$body
</main></body>
</html>
"@
Set-Content -Path (Join-Path $root 'docs/setup-guide.html') -Value $html -Encoding utf8
"Wrote docs/setup-guide.html"
