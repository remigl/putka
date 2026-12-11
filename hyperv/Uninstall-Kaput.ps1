#Requires -Version 5.1
<#
.SYNOPSIS
    Désinstalle Kaput : sessions, image de base, réseau isolé, règle de pare-feu, raccourci, fichiers.
    Hyper-V reste activé (il peut servir à d'autres usages) ; désactivez-le dans « Fonctionnalités Windows » si besoin.
#>
[CmdletBinding()]
param()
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
Import-Module (Join-Path $PSScriptRoot 'lib\Kaput.psm1') -Force
Assert-KaputAdmin
Assert-KaputHyperV
$cfg = Get-KaputConfig

Remove-KaputOrphans | Out-Null
Remove-KaputNetwork
Unregister-ScheduledTask -TaskName 'Kaput-Cleanup' -Confirm:$false -ErrorAction SilentlyContinue
Unregister-ScheduledTask -TaskName 'Kaput-Update' -Confirm:$false -ErrorAction SilentlyContinue
if (Test-Path -LiteralPath $cfg.RootDir) {
    Get-ChildItem -LiteralPath $cfg.RootDir -Recurse -File | ForEach-Object { $_.IsReadOnly = $false }
    Remove-Item -LiteralPath $cfg.RootDir -Recurse -Force
}
$lnk = Join-Path ([Environment]::GetFolderPath('CommonDesktopDirectory')) 'Kaput.lnk'
Remove-Item -LiteralPath $lnk -Force -ErrorAction SilentlyContinue
$target = Join-Path $env:ProgramFiles 'Kaput'
Write-Host 'Kaput est désinstallé.' -ForegroundColor Green
if (Test-Path -LiteralPath $target) {
    Write-Host "Supprimez enfin le dossier $target (il contient ce script en cours d'exécution)." -ForegroundColor Gray
}
