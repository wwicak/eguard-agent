param(
    [string]$UninstallToken = '',
    [switch]$Quiet,
    [switch]$KeepData,
    [switch]$KeepProgramFiles
)

# Token-gated uninstall of the eGuard Windows agent.
#
# This script does not validate the token itself. It runs
#   msiexec /x {ProductCode} EGUARD_UNINSTALL_TOKEN="<token>"
# and the MSI's deferred CaAuthorizeUninstall custom action consumes the
# one-time token with the eGuard server before anything is removed. A rejected
# token rolls the uninstall back (msiexec exit 1603). Leftover cleanup only
# runs after msiexec succeeded. The token is never written to output or logs.

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

$upgradeCode = '{6D7F74EE-4F2E-4B90-BB77-9D1B8E4E8A11}'
$displayName = 'eGuard Endpoint Security Agent'
$serviceName = 'eGuardAgent'
$programDataRoot = 'C:\ProgramData\eGuard'
$installRoot = 'C:\Program Files\eGuard'
$trayProcessName = 'eguard-tray'
$trayRunKeyPath = 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Run'
$trayProtocolKeyPath = 'HKCU:\Software\Classes\eguard-ztna'
$trayShortcutPath = 'C:\ProgramData\Microsoft\Windows\Start Menu\Programs\Eguard ZTNA.lnk'
$logPath = Join-Path $env:TEMP 'eguard-uninstall.log'

function Write-Step([string]$Message) {
    Write-Host "[eGuard-uninstall] $Message"
}

function Get-NormalizedToken([string]$Raw) {
    $token = $Raw.Trim().Trim('"', "'").Trim()
    if ([string]::IsNullOrEmpty($token)) {
        throw 'UninstallToken is required. Enter the one-time uninstall token from your administrator.'
    }
    # The token is double-quoted on the msiexec command line.
    if ($token.Length -gt 256 -or $token -notmatch '^[\x21-\x7E]+$' -or $token.Contains('"') -or $token.Contains('\')) {
        throw 'UninstallToken contains invalid characters.'
    }
    return $token
}

function Get-ProductCode {
    try {
        $installer = New-Object -ComObject WindowsInstaller.Installer
        foreach ($code in $installer.RelatedProducts($upgradeCode)) {
            if ($code -match '^\{[0-9A-Fa-f-]{36}\}$') { return $code }
        }
    } catch {
        Write-Step "Windows Installer lookup failed ($($_.Exception.Message)); scanning registry"
    }
    foreach ($root in @(
            'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall',
            'HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall')) {
        $match = Get-ChildItem -LiteralPath $root -ErrorAction SilentlyContinue |
            Where-Object { $_.PSChildName -match '^\{[0-9A-Fa-f-]{36}\}$' } |
            Where-Object { [string]($_.GetValue('DisplayName')) -eq $displayName } |
            Select-Object -First 1
        if ($null -ne $match) { return $match.PSChildName }
    }
    return $null
}

function Remove-PathIfExists([string]$Path, [string]$Description) {
    if (-not (Test-Path -LiteralPath $Path)) {
        Write-Step "Already absent: ${Path}"
        return
    }
    try {
        Remove-Item -LiteralPath $Path -Recurse -Force -ErrorAction Stop
        Write-Step "Removed ${Description}: ${Path}"
    } catch {
        Write-Step "Failed to remove ${Description}: $($_.Exception.Message)"
    }
}

function Remove-RegistryValueIfExists([string]$Path, [string]$Name, [string]$Description) {
    if ((Test-Path -LiteralPath $Path) -and
        $null -ne (Get-ItemProperty -LiteralPath $Path -Name $Name -ErrorAction SilentlyContinue)) {
        try {
            Remove-ItemProperty -LiteralPath $Path -Name $Name -ErrorAction Stop
            Write-Step "Removed ${Description}: ${Path}\${Name}"
        } catch {
            Write-Step "Failed to remove ${Description}: $($_.Exception.Message)"
        }
        return
    }
    Write-Step "Already absent: ${Path}\${Name}"
}

$principal = New-Object Security.Principal.WindowsPrincipal([Security.Principal.WindowsIdentity]::GetCurrent())
if (-not $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
    throw 'Administrator privileges are required to uninstall eGuard Agent.'
}

if ([string]::IsNullOrWhiteSpace($UninstallToken) -and -not $Quiet.IsPresent -and [Environment]::UserInteractive) {
    $secure = Read-Host -Prompt 'One-time uninstall token' -AsSecureString
    $UninstallToken = [Runtime.InteropServices.Marshal]::PtrToStringAuto(
        [Runtime.InteropServices.Marshal]::SecureStringToBSTR($secure))
}
$token = Get-NormalizedToken $UninstallToken

Write-Step 'Discovering installed eGuard Agent package'
$productCode = Get-ProductCode
if ([string]::IsNullOrWhiteSpace($productCode)) {
    throw 'eGuard Agent MSI product not found; nothing was uninstalled.'
}

$uiLevel = if ($Quiet.IsPresent -or -not [Environment]::UserInteractive) { '/qn' } else { '/qb' }
$msiArgs = "/x $productCode EGUARD_UNINSTALL_TOKEN=`"$token`" $uiLevel /norestart /l*v `"$logPath`""
Write-Step "Running: msiexec.exe /x $productCode EGUARD_UNINSTALL_TOKEN=<redacted> $uiLevel /norestart /l*v `"$logPath`""
$process = Start-Process -FilePath "$env:SystemRoot\System32\msiexec.exe" -ArgumentList $msiArgs -Wait -PassThru
$token = $null
$UninstallToken = $null

switch ($process.ExitCode) {
    0 { Write-Step 'MSI uninstall completed' }
    3010 { Write-Step 'MSI uninstall completed; restart required to finish removal' }
    1641 { Write-Step 'MSI uninstall completed; restart initiated' }
    1603 { throw "Uninstall was refused: token invalid, expired or already used (or server unreachable). See $logPath" }
    1602 { throw 'Uninstall was cancelled.' }
    1618 { throw 'Another installation is in progress. Try again when it finishes.' }
    default { throw "msiexec uninstall failed with exit code $($process.ExitCode). See $logPath" }
}

Write-Step 'Cleaning up leftovers'
$service = Get-Service -Name $serviceName -ErrorAction SilentlyContinue
if ($null -ne $service) {
    Stop-Service -Name $serviceName -Force -ErrorAction SilentlyContinue
    & "$env:SystemRoot\System32\sc.exe" delete $serviceName | Out-Null
    Write-Step "Deleted leftover service: $serviceName"
}

Get-Process -Name $trayProcessName -ErrorAction SilentlyContinue | Stop-Process -Force -ErrorAction SilentlyContinue
Remove-RegistryValueIfExists -Path $trayRunKeyPath -Name 'eGuardTray' -Description 'tray startup entry'
Remove-PathIfExists -Path $trayShortcutPath -Description 'eGuard ZTNA Start Menu shortcut'
Get-ChildItem -Path 'C:\Users' -Directory -ErrorAction SilentlyContinue | ForEach-Object {
    Remove-PathIfExists -Path (Join-Path $_.FullName 'AppData\Roaming\Microsoft\Windows\Start Menu\Programs\Eguard ZTNA.lnk') -Description "eGuard ZTNA shortcut ($($_.Name))"
}
Remove-PathIfExists -Path $trayProtocolKeyPath -Description 'tray protocol registration'

if (-not $KeepProgramFiles.IsPresent) {
    Remove-PathIfExists -Path $installRoot -Description 'program files directory'
} else {
    Write-Step "Keeping program files directory: $installRoot"
}

if (-not $KeepData.IsPresent) {
    Remove-PathIfExists -Path $programDataRoot -Description 'program data directory'
} else {
    Write-Step "Keeping program data directory: $programDataRoot"
}

Write-Step 'Windows agent uninstall completed'
