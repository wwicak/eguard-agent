$BR='E:\build'
$env:RUSTUP_HOME="$BR\rustup"; $env:CARGO_HOME="$BR\cargo"; $env:CARGO_TARGET_DIR="$BR\target"
$env:Path="$env:CARGO_HOME\bin;$BR\zig;$BR\dotnet-tools;C:\Program Files\dotnet;C:\Program Files\Git\cmd;$env:Path"
$vswhere="${env:ProgramFiles(x86)}\Microsoft Visual Studio\Installer\vswhere.exe"
$vsPath = & $vswhere -products * -requires Microsoft.VisualStudio.Component.VC.Tools.x86.x64 -property installationPath | Select-Object -First 1
"vsPath=$vsPath"
$vcvars = Join-Path $vsPath 'VC\Auxiliary\Build\vcvars64.bat'
cmd /c "`"$vcvars`" >nul 2>&1 && set" | ForEach-Object { if ($_ -match '^([^=]+)=(.*)$') { [Environment]::SetEnvironmentVariable($matches[1], $matches[2], 'Process') } }
"link=" + (Get-Command link.exe -EA SilentlyContinue).Source
Set-Location E:\build\src\eguard-agent
cargo --version; rustc --version
cargo test -p platform-windows 2>&1 | Select-Object -Last 25
"EXIT=$LASTEXITCODE"
