$ErrorActionPreference='Continue'
# Run build.ps1 as the logged-on user (gh credentials live in their profile), log to E:\build\logs
New-Item -ItemType Directory E:\build\logs -Force | Out-Null
icacls E:\build /grant '*S-1-5-32-545:(OI)(CI)M' /T /C /Q | Out-Null
$ver = $args[0]; if (-not $ver) { $ver = '15.1.5' }
$cmd = "-NoProfile -ExecutionPolicy Bypass -Command `"& E:\build\build.ps1 -Version $ver -Upload *>&1 | Tee-Object E:\build\logs\build-$ver.log`""
$a=New-ScheduledTaskAction -Execute 'powershell.exe' -Argument $cmd
$p=New-ScheduledTaskPrincipal -UserId 'vm-win11' -LogonType Interactive -RunLevel Highest
Register-ScheduledTask -TaskName eGuardBuild -Action $a -Principal $p -Force | Out-Null
Start-ScheduledTask eGuardBuild
"build $ver started as vm-win11; log E:\build\logs\build-$ver.log"
