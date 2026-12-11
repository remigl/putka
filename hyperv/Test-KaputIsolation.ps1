#Requires -Version 5.1
<#
.SYNOPSIS
    Vérifie, côté Windows, que la configuration de Kaput est conforme.

.DESCRIPTION
    Sans paramètre : contrôle de Windows (réseau isolé, pare-feu, image, résidus) et, si une session
    tourne, de la VM (périphériques, services d'intégration, règles réseau, réglages VMConnect).

    -Listener : à lancer PENDANT une session. Ouvre un port d'écoute sur toutes les adresses de Windows
    et affiche ces adresses. Dans la VM, tapez http://<adresse>:47800 dans Firefox : la page doit
    échouer et ce script ne doit voir AUCUNE connexion venant de la VM.

    -AfterSession : à lancer APRÈS une session. Cherche toute trace résiduelle sur Windows.
#>
[CmdletBinding()]
param([switch]$Listener, [int]$ListenSeconds = 120, [switch]$AfterSession)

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

if ($Listener) {
    $port = 47800
    $ips = Get-NetIPAddress -AddressFamily IPv4 | Where-Object { $_.IPAddress -ne '127.0.0.1' } | Select-Object -ExpandProperty IPAddress
    Write-Host "Écoute TCP sur le port $port pendant $ListenSeconds s. Dans Firefox (VM), essayez :" -ForegroundColor Cyan
    $ips | ForEach-Object { Write-Host "   http://$($_):$port" }
    Write-Host 'Si Windows affiche une alerte de pare-feu pour PowerShell, choisissez « Annuler » : le test reste valable.' -ForegroundColor Gray
    $l = New-Object Net.Sockets.TcpListener([Net.IPAddress]::Any, $port)
    $l.Start()
    $seen = @()
    $deadline = (Get-Date).AddSeconds($ListenSeconds)
    try {
        while ((Get-Date) -lt $deadline) {
            if ($l.Pending()) {
                $c = $l.AcceptTcpClient()
                $remote = $c.Client.RemoteEndPoint.ToString()
                $c.Close()
                $seen += $remote
                $from = $remote.Split(':')[0]
                if ($from -eq $cfg.GuestIp -or (Test-IPv4InPrefix -Ip $from -Prefix $cfg.SubnetPrefix -Length $cfg.PrefixLength)) {
                    Write-Host "ÉCHEC : connexion reçue depuis la VM ($remote)" -ForegroundColor Red
                } else {
                    Write-Host "Connexion reçue depuis $remote (hors VM, ignorée)" -ForegroundColor Gray
                }
            }
            Start-Sleep -Milliseconds 200
        }
    } finally { $l.Stop() }
    $fromVm = @($seen | Where-Object { Test-IPv4InPrefix -Ip $_.Split(':')[0] -Prefix $cfg.SubnetPrefix -Length $cfg.PrefixLength })
    if ($fromVm.Count -eq 0) { Write-Host 'OK : aucune connexion de la VM n''a atteint Windows.' -ForegroundColor Green; exit 0 }
    Write-Host 'ÉCHEC : la VM a atteint Windows.' -ForegroundColor Red; exit 1
}

if ($AfterSession) {
    $r = @()
    $vms = @(Get-VM | Where-Object { $_.Name -like 'Kaput-*' })
    $r += New-KaputCheck 'Aucune VM Kaput restante' ($vms.Count -eq 0) (($vms | ForEach-Object Name) -join ', ')
    $sessions = @(Get-ChildItem -LiteralPath $cfg.SessionsDir -Force -ErrorAction SilentlyContinue)
    $r += New-KaputCheck 'Dossier des sessions vide (aucun disque, état ou config résiduels)' ($sessions.Count -eq 0) (($sessions | ForEach-Object Name) -join ', ')
    $vhds = @(Get-ChildItem -Path $cfg.RootDir -Recurse -Include *.avhdx, *.vmrs, *.vmgs, *.vmcx, *.bin, *.vsv -Force -ErrorAction SilentlyContinue)
    $r += New-KaputCheck 'Aucun fichier d''état de VM (mémoire, snapshot) sous Kaput' ($vhds.Count -eq 0) (($vhds | ForEach-Object FullName) -join ', ')
    $dir = Join-Path $env:APPDATA 'Microsoft\Windows\Hyper-V\Client\1.0'
    $cfgFiles = @(Get-ChildItem -LiteralPath $dir -Filter 'vmconnect.rdp.*.config' -ErrorAction SilentlyContinue | Where-Object { (Get-Content -LiteralPath $_.FullName -Raw) -match 'Kaput-Session-' })
    $r += New-KaputCheck 'Aucun réglage VMConnect de session restant' ($cfgFiles.Count -eq 0)
    $defaultVhd = (Get-VMHost).VirtualHardDiskPath
    $stray = @(Get-ChildItem -LiteralPath $defaultVhd -Filter '*Kaput*' -ErrorAction SilentlyContinue)
    $r += New-KaputCheck 'Aucun disque Kaput dans le dossier Hyper-V par défaut' ($stray.Count -eq 0)
    $dumps = @(Get-ChildItem -Path "$env:ProgramData\Microsoft\Windows\WER\ReportArchive", "$env:ProgramData\Microsoft\Windows\WER\ReportQueue" -Directory -ErrorAction SilentlyContinue |
        Where-Object { $_.Name -match 'vmwp|vmconnect' -and $_.LastWriteTime -gt (Get-Date).AddDays(-1) })
    $r += New-KaputCheck 'Aucun rapport de plantage Hyper-V récent (peut contenir de la mémoire)' ($dumps.Count -eq 0) (($dumps | ForEach-Object Name) -join ', ')
    $r | Format-Table Test, Resultat, Detail -AutoSize -Wrap
    if ($r | Where-Object { -not $_.Pass }) { exit 1 } else { exit 0 }
}

Write-Host 'Contrôle de Windows' -ForegroundColor Cyan
$hostChecks = Test-KaputHostCompliance
$hostChecks | Format-Table Test, Resultat, Detail -AutoSize -Wrap
$all = @($hostChecks)

$running = @(Get-VM | Where-Object { $_.Name -like 'Kaput-Session-*' })
foreach ($vm in $running) {
    Write-Host "Contrôle de la session $($vm.Name)" -ForegroundColor Cyan
    $c = Test-KaputVmCompliance -VMName $vm.Name
    $c | Format-Table Test, Resultat, Detail -AutoSize -Wrap
    $all += $c
    Write-Host 'Règles réseau appliquées par Hyper-V :' -ForegroundColor Cyan
    Get-VMNetworkAdapterExtendedAcl -VMName $vm.Name | Sort-Object Direction, Weight -Descending |
        Format-Table Direction, Action, RemoteIPAddress, Protocol, Weight, Stateful -AutoSize
}
if (-not $running) { Write-Host 'Aucune session en cours : lancez Kaput puis relancez ce script pour contrôler la VM.' -ForegroundColor Gray }
$hard = @($all | Where-Object { -not $_.Pass -and $_.Test -notlike '*recommandé*' })
if ($hard.Count -gt 0) { exit 1 } else { exit 0 }
