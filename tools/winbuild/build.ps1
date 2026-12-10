# eGuard Windows agent build on the Win11 build host (replaces GitHub CI for the ztna/pam line).
# Usage (PowerShell as Administrator):
#   E:\build\build.ps1 -Version 15.1.5 [-Branch ztna/pam] [-Upload] [-SkipTests]
param(
  [Parameter(Mandatory=$true)][string]$Version,
  [string]$Branch = 'ztna/pam',
  [string]$Repo   = 'https://github.com/wwicak/eguard-agent.git',
  [switch]$Upload,
  [switch]$SkipTests
)
$ErrorActionPreference = 'Stop'
$PSNativeCommandUseErrorActionPreference = $false
function Run {
  param([string]$Label, [scriptblock]$Cmd)
  Step $Label
  # Native tools (cargo/git/zig) write progress to stderr; under EAP=Stop PS5 turns that into a terminating error.
  $prev = $ErrorActionPreference; $ErrorActionPreference = 'Continue'; $global:LASTEXITCODE = 0
  try { & $Cmd 2>&1 | ForEach-Object { if ($_ -is [System.Management.Automation.ErrorRecord]) { $_.Exception.Message } else { "$_" } } }
  finally { $ErrorActionPreference = $prev }
  if ($LASTEXITCODE -ne 0) { throw "$Label failed (exit $LASTEXITCODE)" }
}
$BR = 'E:\build'
$SRC = "$BR\src\eguard-agent"
$OUT = "$BR\out\$Version"
$env:RUSTUP_HOME = "$BR\rustup"; $env:CARGO_HOME = "$BR\cargo"; $env:CARGO_TARGET_DIR = "$BR\target"
$env:DOTNET_CLI_HOME = "$BR\dotnet-home"
$env:Path = "$env:CARGO_HOME\bin;$BR\zig;$BR\dotnet-tools;C:\Program Files\dotnet;C:\Program Files\Git\cmd;$env:Path"
$env:EGUARD_AGENT_VERSION = $Version
function Step($m){ Write-Host ("[{0}] {1}" -f (Get-Date -f HH:mm:ss), $m) -ForegroundColor Cyan }

# MSVC environment (vcvars) — needed by the msvc target linker
$vswhere = "${env:ProgramFiles(x86)}\Microsoft Visual Studio\Installer\vswhere.exe"
$vsPath = & $vswhere -products * -requires Microsoft.VisualStudio.Component.VC.Tools.x86.x64 -property installationPath | Select-Object -First 1
if (-not $vsPath) { throw 'VS Build Tools (VC.Tools.x86.x64) not found' }
$vcvars = Join-Path $vsPath 'VC\Auxiliary\Build\vcvars64.bat'
cmd /c "`"$vcvars`" >nul 2>&1 && set" | ForEach-Object { if ($_ -match '^([^=]+)=(.*)$') { [Environment]::SetEnvironmentVariable($matches[1], $matches[2], 'Process') } }

# source
New-Item -ItemType Directory "$BR\src",$OUT -Force | Out-Null
if (-not (Test-Path "$SRC\.git")) { Run "clone $Repo" { git clone --filter=blob:none $Repo $SRC } }
Push-Location $SRC
Run 'git fetch'    { git fetch -q origin }
Run 'git checkout' { git checkout -q $Branch }
Run 'git reset'    { git reset -q --hard "origin/$Branch" }
$sha = (git rev-parse --short HEAD)
Step "source $Branch @ $sha"

# build (mirrors .github/workflows/release-agent.yml windows job)
Run 'zig build asm-artifacts' { zig build asm-artifacts }
if (-not $SkipTests) { Run 'cargo test -p platform-windows' { cargo test -p platform-windows } }
Run 'cargo build --release (agent-core, eguard-tray, windows-bootstrap)' { cargo build --release --target x86_64-pc-windows-msvc -p agent-core -p eguard-tray -p windows-bootstrap }
$rel = "$env:CARGO_TARGET_DIR\x86_64-pc-windows-msvc\release"

Run 'wix build MSI' { wix build installer/windows/eguard-agent.wxs -arch x64 -d AgentExePath="$rel\agent-core.exe" -d TrayExePath="$rel\eguard-tray.exe" -d AgentVersion=$Version -o "$OUT\eguard-agent-$Version-x64.msi" }

Copy-Item "$rel\agent-core.exe"        "$OUT\eguard-agent-$Version-x64.exe" -Force
Copy-Item "$rel\eguard-tray.exe"       "$OUT\eguard-tray-$Version-x64.exe" -Force
Copy-Item "$rel\windows-bootstrap.exe" "$OUT\eguard-setup-$Version-x64.exe" -Force
Copy-Item "installer\windows\install.ps1" "$OUT\install.ps1" -Force
Pop-Location
Push-Location $OUT
Get-ChildItem -File | Where-Object Name -ne 'SHA256SUMS' | ForEach-Object { "{0}  {1}" -f (Get-FileHash $_ -Algorithm SHA256).Hash.ToLower(), $_.Name } | Set-Content SHA256SUMS -Encoding ASCII
"$sha" | Set-Content GIT_SHA -Encoding ASCII
Pop-Location
Step "artifacts in $OUT"; Get-ChildItem $OUT | Select-Object Name,Length | Format-Table -AutoSize

if ($Upload) {
  # ship to BSSB agent-server package dir via scp (key: E:\build\keys\bssb_ed25519, user egdeploy)
  $key = "$BR\keys\bssb_ed25519"
  if (-not (Test-Path $key)) { throw "upload key $key missing" }
  Run 'upload to BSSB'  { scp -i $key -o StrictHostKeyChecking=accept-new -r $OUT "egdeploy@172.16.2.74:/srv/agent-upload/windows-$Version" }
  Run 'publish on BSSB' { ssh -i $key egdeploy@172.16.2.74 "sudo /usr/local/sbin/eg-agent-package-publish windows-$Version" }
}
Step 'DONE'
