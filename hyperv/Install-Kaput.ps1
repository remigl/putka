#Requires -Version 5.1
<#
.SYNOPSIS
    Installe Kaput (édition Hyper-V) sur Windows 10/11 Pro, Entreprise ou Éducation.

.DESCRIPTION
    1. Vérifie l'édition de Windows et la virtualisation matérielle.
    2. Active Hyper-V si nécessaire (redémarrage requis, puis relancer ce script).
    3. Copie Kaput dans C:\Program Files\Kaput (modifiable uniquement par un administrateur).
    4. Crée le réseau isolé : commutateur interne, NAT, interface hôte réduite, règle de pare-feu.
    5. Construit l'image de base (Debian 13 + Firefox).
    6. Crée le raccourci « Kaput » sur le Bureau.
#>
[CmdletBinding()]
param([switch]$SkipBaseBuild, [switch]$FromInstaller)

# Hyper-V n'est accessible qu'en PowerShell 64 bits : relance automatique si besoin (ISE x86, etc.).
if (-not [Environment]::Is64BitProcess -and [Environment]::Is64BitOperatingSystem) {
    $ps64 = Join-Path $env:WINDIR 'Sysnative\WindowsPowerShell\v1.0\powershell.exe'
    $relaunch = @('-NoProfile', '-ExecutionPolicy', 'Bypass', '-File', "`"$PSCommandPath`"") + @($args)
    foreach ($k in $PSBoundParameters.Keys) {
        $v = $PSBoundParameters[$k]
        if ($v -is [switch]) { if ($v.IsPresent) { $relaunch += "-$k" } } else { $relaunch += "-$k"; $relaunch += "$v" }
    }
    $p = Start-Process -FilePath $ps64 -ArgumentList $relaunch -Wait -PassThru -NoNewWindow
    exit $p.ExitCode
}
$ErrorActionPreference = 'Stop'
$env:PSModulePath = "$env:WINDIR\System32\WindowsPowerShell\v1.0\Modules"
$principal = New-Object Security.Principal.WindowsPrincipal([Security.Principal.WindowsIdentity]::GetCurrent())
if (-not $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
    throw 'Lancez ce script dans un PowerShell « Exécuter en tant qu''administrateur ».'
}

Write-Host 'Installation de Kaput (édition Hyper-V)' -ForegroundColor DarkRed
$Host.UI.RawUI.WindowTitle = 'Installation de Kaput'
$code = 0
try {

# --- 1. Prérequis ---------------------------------------------------------------
$os = Get-CimInstance Win32_OperatingSystem
if ([int]$os.BuildNumber -lt 19045) { throw "Windows trop ancien (build $($os.BuildNumber)). Windows 10 22H2 ou Windows 11 requis." }
# Hyper-V complet : hyperviseur, services ET module PowerShell. Une activation partielle (par exemple
# par un autre logiciel) laisse l'hyperviseur sans les outils dont Kaput a besoin.
$parts = 'Microsoft-Hyper-V-All', 'Microsoft-Hyper-V', 'Microsoft-Hyper-V-Hypervisor', 'Microsoft-Hyper-V-Services',
         'Microsoft-Hyper-V-Management-PowerShell', 'Microsoft-Hyper-V-Tools-All'
$states = @{}
foreach ($p in $parts) {
    $f = Get-WindowsOptionalFeature -Online -FeatureName $p -ErrorAction SilentlyContinue
    $states[$p] = if ($f) { [string]$f.State } else { 'Absent' }
}
if ($states['Microsoft-Hyper-V-All'] -eq 'Absent') {
    throw 'Hyper-V n''existe pas sur cette édition de Windows. Kaput exige Windows 10/11 Pro, Entreprise ou Éducation (Windows Famille non pris en charge).'
}
$missing = @($parts | Where-Object { $states[$_] -ne 'Enabled' })
$cs = Get-CimInstance Win32_ComputerSystem
$proc = Get-CimInstance Win32_Processor | Select-Object -First 1
if ($missing.Count -gt 0) {
    if (-not $cs.HypervisorPresent -and -not $proc.VirtualizationFirmwareEnabled) {
        throw 'La virtualisation matérielle (Intel VT-x / AMD-V) est désactivée dans le BIOS/UEFI. Activez-la puis relancez.'
    }
    Write-Host ("Activation des composants Hyper-V manquants : {0}" -f ($missing -join ', ')) -ForegroundColor Yellow
    $res = Enable-WindowsOptionalFeature -Online -FeatureName Microsoft-Hyper-V-All -All -NoRestart
    if ($res.RestartNeeded) {
        Write-Host 'Hyper-V est activé. Windows doit redémarrer, puis relancez l''installation.' -ForegroundColor Yellow
        Write-Host 'Remarque : VirtualBox et VMware fonctionneront ensuite au-dessus de Hyper-V (plus lentement).' -ForegroundColor Gray
        $code = 3010
        exit 3010
    }
}

# L'hyperviseur doit réellement tourner. Un logiciel (VirtualBox, ancien émulateur Android…) a pu le
# désactiver au démarrage avec « bcdedit /set hypervisorlaunchtype off ».
$cs = Get-CimInstance Win32_ComputerSystem
if (-not $cs.HypervisorPresent) {
    $bcd = (& bcdedit.exe /enum '{current}') -join "`n"
    if ($bcd -match 'hypervisorlaunchtype\s+Off') {
        Write-Host 'L''hyperviseur Windows est désactivé au démarrage (hypervisorlaunchtype = Off). Réactivation…' -ForegroundColor Yellow
        & bcdedit.exe /set '{current}' hypervisorlaunchtype auto | Out-Null
        Write-Host 'Windows doit redémarrer, puis relancez l''installation.' -ForegroundColor Yellow
        $code = 3010
        exit 3010
    }
    if (-not $proc.VirtualizationFirmwareEnabled) {
        throw 'La virtualisation matérielle (Intel VT-x / AMD-V) est désactivée dans le BIOS/UEFI. Activez-la, puis relancez.'
    }
    Write-Host 'Hyper-V est installé mais pas encore actif : redémarrez Windows, puis relancez l''installation.' -ForegroundColor Yellow
    $code = 3010
    exit 3010
}

# --- 2. Copie dans Program Files -------------------------------------------------
$target = Join-Path $env:ProgramFiles 'Kaput'
$source = $PSScriptRoot
if ((Resolve-Path $source).Path.TrimEnd('\') -ne $target.TrimEnd('\')) {
    if (Test-Path -LiteralPath $target) { Remove-Item -LiteralPath $target -Recurse -Force }
    New-Item -ItemType Directory -Path $target -Force | Out-Null
    Copy-Item -Path (Join-Path $source '*') -Destination $target -Recurse -Force
}
Get-ChildItem -LiteralPath $target -Recurse -File | Unblock-File
# Seuls SYSTEM et les administrateurs peuvent modifier les scripts exécutés avec élévation.
& icacls.exe $target '/inheritance:r' '/grant:r' '*S-1-5-18:(OI)(CI)F' '*S-1-5-32-544:(OI)(CI)F' '*S-1-5-32-545:(OI)(CI)RX' | Out-Null
if ($LASTEXITCODE -ne 0) { throw 'Impossible de protéger le dossier d''installation.' }

Import-Module (Join-Path $target 'lib\Kaput.psm1') -Force
Assert-KaputHyperV

# --- 3. Réseau isolé et dossiers ----------------------------------------------------
Initialize-KaputDirectories
Initialize-KaputNetwork
Set-VMHost -EnableEnhancedSessionMode $true
Write-KaputLog 'Réseau isolé Kaput configuré' 'OK'

# Nettoyage automatique au démarrage de Windows (session interrompue par une coupure ou un plantage).
$action = New-ScheduledTaskAction -Execute "$env:WINDIR\System32\WindowsPowerShell\v1.0\powershell.exe" `
    -Argument "-NoProfile -ExecutionPolicy Bypass -File `"$target\Start-Kaput.ps1`" -CleanupOnly"
$trigger = New-ScheduledTaskTrigger -AtStartup
$principalTask = New-ScheduledTaskPrincipal -UserId 'SYSTEM' -LogonType ServiceAccount -RunLevel Highest
Register-ScheduledTask -TaskName 'Kaput-Cleanup' -Action $action -Trigger $trigger -Principal $principalTask -Force | Out-Null

# Mises à jour automatiques du navigateur et de Linux : chaque jour à 3 h (ou dès que le PC est allumé
# si l'heure a été manquée), l'image est reconstruite si elle a plus de 6 jours. Rien à faire à la main.
$updAction = New-ScheduledTaskAction -Execute "$env:WINDIR\System32\WindowsPowerShell\v1.0\powershell.exe" `
    -Argument "-NoProfile -ExecutionPolicy Bypass -File `"$target\Build-KaputBase.ps1`" -IfOlderThanDays $((Get-KaputConfig).UpdateIntervalDays)"
$updTriggers = @(
    (New-ScheduledTaskTrigger -Daily -At 3am),
    (New-ScheduledTaskTrigger -AtStartup)
)
$updTriggers[1].Delay = 'PT10M'
$updSettings = New-ScheduledTaskSettingsSet -StartWhenAvailable -RunOnlyIfNetworkAvailable -AllowStartIfOnBatteries `
    -DontStopIfGoingOnBatteries -MultipleInstances IgnoreNew -ExecutionTimeLimit (New-TimeSpan -Hours 2)
Register-ScheduledTask -TaskName 'Kaput-Update' -Action $updAction -Trigger $updTriggers -Principal $principalTask `
    -Settings $updSettings -Description 'Met à jour automatiquement le navigateur isolé de Kaput.' -Force | Out-Null

# --- 4. Image de base -------------------------------------------------------------
# Ne reconstruit pas une image encore fraîche (réinstallation, nouvelle version de Kaput).
if (-not $SkipBaseBuild) { & (Join-Path $target 'Build-KaputBase.ps1') -IfOlderThanDays (Get-KaputConfig).UpdateIntervalDays }

# --- 5. Raccourci (l'installateur .exe crée les siens) --------------------------
if (-not $FromInstaller) {
$desktop = [Environment]::GetFolderPath('CommonDesktopDirectory')
$lnkPath = Join-Path $desktop 'Kaput.lnk'
$shell = New-Object -ComObject WScript.Shell
$lnk = $shell.CreateShortcut($lnkPath)
$lnk.TargetPath = "$env:WINDIR\System32\WindowsPowerShell\v1.0\powershell.exe"
$lnk.Arguments = "-NoProfile -ExecutionPolicy Bypass -File `"$target\Start-Kaput.ps1`""
$lnk.WorkingDirectory = $target
$icon = Join-Path $target 'assets\kaput.ico'
if (Test-Path -LiteralPath $icon) { $lnk.IconLocation = $icon }
$lnk.Description = 'Kaput — naviguer en sécurité'
$lnk.Save()
# Coche « Exécuter en tant qu'administrateur » dans le raccourci.
$bytes = [IO.File]::ReadAllBytes($lnkPath); $bytes[0x15] = $bytes[0x15] -bor 0x20; [IO.File]::WriteAllBytes($lnkPath, $bytes)
}

Write-Host ''
Test-KaputHostCompliance | Format-Table Test, Resultat, Detail -AutoSize
Write-KaputLog 'Installation terminée. Double-cliquez sur « Kaput » sur le Bureau.' 'OK'
}
catch {
    $code = 1
    Write-Host ''
    Write-Host "ERREUR : $($_.Exception.Message)" -ForegroundColor Red
    Write-Host 'Corrigez le problème puis relancez l''installation. Aucune session n''a été créée.' -ForegroundColor Gray
}
finally {
    if ($FromInstaller -and $code -ne 3010) {
        Write-Host ''
        if ($code -eq 0) { Start-Sleep -Seconds 5 } else { Read-Host 'Appuyez sur Entrée pour fermer' | Out-Null }
    }
}
exit $code
