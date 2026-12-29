<#
.SYNOPSIS
    Sentinel ajanini kurar ve sistem acilisinda calisan bir zamanlanmis gorev olarak kaydeder.

.EXAMPLE
    powershell -ExecutionPolicy Bypass -File install-windows.ps1 -Server "https://sentinel.kurum.local" -EnrollmentKey "ANAHTAR"
#>
param(
    [Parameter(Mandatory = $true)][string]$Server,
    [Parameter(Mandatory = $true)][string]$EnrollmentKey,
    [string]$InstallDir = "$env:ProgramFiles\Sentinel Agent",
    [string]$TaskName = "SentinelAgent"
)

$ErrorActionPreference = "Stop"

$identity = [Security.Principal.WindowsIdentity]::GetCurrent()
$principal = New-Object Security.Principal.WindowsPrincipal($identity)
if (-not $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
    throw "Bu betik yonetici yetkisiyle calistirilmalidir."
}

$python = Get-Command python.exe -ErrorAction SilentlyContinue
if (-not $python) {
    throw "Python bulunamadi. Python 3.11 veya uzeri bir surumu kurup PATH degiskenine ekleyin."
}

Write-Host "Ajan dosyalari kopyalaniyor: $InstallDir"
New-Item -ItemType Directory -Force -Path $InstallDir | Out-Null
Copy-Item -Recurse -Force "$PSScriptRoot\sentinel_agent" $InstallDir
Copy-Item -Force "$PSScriptRoot\requirements.txt" $InstallDir

Write-Host "Sanal ortam olusturuluyor"
& $python.Source -m venv "$InstallDir\venv"
& "$InstallDir\venv\Scripts\python.exe" -m pip install --quiet --upgrade pip
& "$InstallDir\venv\Scripts\python.exe" -m pip install --quiet -r "$InstallDir\requirements.txt"

$config = @"
server_url = "$Server"
enrollment_key = "$EnrollmentKey"
"@
# The configuration holds the enrollment key, so only SYSTEM and administrators may read it. The access is
# limited before the key is written. Well-known identifiers are used: group names differ between Windows languages.
$configPath = "$InstallDir\agent.toml"
if (-not (Test-Path $configPath)) { New-Item -ItemType File -Path $configPath | Out-Null }
icacls $configPath /inheritance:r /grant:r "*S-1-5-18:F" "*S-1-5-32-544:F" | Out-Null
if ($LASTEXITCODE -ne 0) { throw "agent.toml dosyasinin erisim izinleri ayarlanamadi." }
Set-Content -Path $configPath -Value $config -Encoding ASCII

$action = New-ScheduledTaskAction -Execute "$InstallDir\venv\Scripts\pythonw.exe" `
    -Argument "-m sentinel_agent -c `"$InstallDir\agent.toml`"" -WorkingDirectory $InstallDir
$trigger = New-ScheduledTaskTrigger -AtStartup
$settings = New-ScheduledTaskSettingsSet -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries `
    -RestartCount 999 -RestartInterval (New-TimeSpan -Minutes 1) -ExecutionTimeLimit ([TimeSpan]::Zero)
$taskPrincipal = New-ScheduledTaskPrincipal -UserId "SYSTEM" -LogonType ServiceAccount -RunLevel Highest

Register-ScheduledTask -TaskName $TaskName -Action $action -Trigger $trigger -Settings $settings `
    -Principal $taskPrincipal -Force | Out-Null
Start-ScheduledTask -TaskName $TaskName

Write-Host "Kurulum tamamlandi. Ajan '$TaskName' gorevi olarak calisiyor."
Write-Host "Kaldirmak icin: Unregister-ScheduledTask -TaskName $TaskName -Confirm:`$false"
