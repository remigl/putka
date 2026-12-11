#Requires -Version 5.1
<#
.SYNOPSIS
    Lance une session Kaput : une VM Linux neuve et isolée, avec Firefox, détruite à la fermeture.

.DESCRIPTION
    Vérifications → disque de session jetable → VM durcie → règles réseau Hyper-V → contrôle de conformité
    (refus en cas d'échec) → fenêtre VMConnect (écran, clavier, souris, son) → attente de la fermeture
    → destruction complète et vérification.

    Fermer la fenêtre OU fermer Firefox termine et détruit la session.
#>
[CmdletBinding()]
param([switch]$SkipAgeCheck, [switch]$CleanupOnly)

# Nettoyage seul (tâche planifiée SYSTEM au démarrage de Windows) : détruit toute session résiduelle.
if ($CleanupOnly) {
    Import-Module (Join-Path $PSScriptRoot 'lib\Kaput.psm1') -Force
    Assert-KaputAdmin; Assert-KaputHyperV
    $n = Remove-KaputOrphans
    Write-KaputLog "Nettoyage au démarrage : $n élément(s) détruit(s)."
    exit 0
}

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
# Élévation automatique : Hyper-V exige les droits administrateur.
$principal = New-Object Security.Principal.WindowsPrincipal([Security.Principal.WindowsIdentity]::GetCurrent())
if (-not $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
    $argList = @('-NoProfile', '-ExecutionPolicy', 'Bypass', '-File', "`"$PSCommandPath`"")
    if ($SkipAgeCheck) { $argList += '-SkipAgeCheck' }
    Start-Process -FilePath (Join-Path $env:WINDIR 'System32\WindowsPowerShell\v1.0\powershell.exe') -Verb RunAs -ArgumentList $argList
    exit
}

$ErrorActionPreference = 'Stop'
$env:PSModulePath = "$env:WINDIR\System32\WindowsPowerShell\v1.0\Modules"
$Host.UI.RawUI.WindowTitle = 'Kaput'
Import-Module (Join-Path $PSScriptRoot 'lib\Kaput.psm1') -Force

Write-Host ''
Write-Host '  K A P U T' -ForegroundColor DarkRed
Write-Host '  Naviguer en sécurité.' -ForegroundColor Gray
Write-Host ''

$vmName = $null
$sessionDir = $null
$viewer = $null
$exitCode = 0
$mutex = New-Object System.Threading.Mutex($false, 'Global\Kaput-Session')
$owned = $false
try { $owned = $mutex.WaitOne(0) } catch [System.Threading.AbandonedMutexException] { $owned = $true }
if (-not $owned) {
    Write-KaputLog 'Une session Kaput est déjà en cours. Fermez-la avant d''en ouvrir une autre.' 'WARN'
    Read-Host 'Appuyez sur Entrée pour fermer' | Out-Null
    exit 4
}
try {
    # 1. Vérification de l'environnement
    Write-KaputLog '1/7 Vérification de l''environnement'
    Assert-KaputAdmin
    Assert-KaputHyperV
    $cfg = Get-KaputConfig
    $orphans = Remove-KaputOrphans
    if ($orphans -gt 0) { Write-KaputLog "$orphans élément(s) d'une session précédente détruit(s)." 'WARN' }
    $hostChecks = Test-KaputHostCompliance
    $blocking = $hostChecks | Where-Object { -not $_.Pass -and $_.Test -notlike '*recommandé*' -and $_.Test -notlike 'Image de base*' }
    if ($blocking) { $blocking | Format-Table Test, Resultat, Detail -AutoSize | Out-Host; throw 'Configuration de Windows non conforme : relancez Install-Kaput.ps1.' }
    $hostChecks | Where-Object { -not $_.Pass } | ForEach-Object { Write-KaputLog "$($_.Test) : $($_.Detail)" 'WARN' }

    # 2. Mises à jour
    Write-KaputLog '2/7 Vérification des mises à jour de l''image'
    # Les mises à jour sont automatiques (tâche « Kaput-Update »). Ce bloc ne fait que rattraper un retard.
    $getAge = {
        $i = $null; try { $i = Get-KaputBaseInfo } catch { }
        if ($i -and (Test-Path -LiteralPath $i.Path)) { ((Get-Date) - [DateTime]$i.Created).TotalDays } else { [double]::MaxValue }
    }
    $age = & $getAge
    $status = Get-KaputUpdateStatus
    if ($status -and -not $status.Succeeded) {
        Write-KaputLog "La dernière mise à jour automatique a échoué ($($status.Error)). Elle sera retentée." 'WARN'
    }
    if ($age -ge $cfg.BaseHardMaxAgeDays -and -not $SkipAgeCheck) {
        if (Test-KaputMutexHeld -Name 'Global\Kaput-Build') {
            Write-KaputLog 'Une mise à jour du navigateur est en cours : Kaput attend qu''elle se termine…'
            while (Test-KaputMutexHeld -Name 'Global\Kaput-Build') { Start-Sleep -Seconds 5; Write-Host '.' -NoNewline }
            Write-Host ''
        } else {
            Write-KaputLog 'Le navigateur doit être mis à jour avant de naviguer. C''est automatique : 10 à 30 minutes.' 'WARN'
            & (Join-Path $PSScriptRoot 'Build-KaputBase.ps1')
        }
        $age = & $getAge
        if ($age -ge $cfg.BaseHardMaxAgeDays) { throw 'La mise à jour du navigateur n''a pas abouti. Vérifiez la connexion Internet puis relancez Kaput.' }
    } elseif ($age -ge $cfg.BaseMaxAgeDays) {
        Write-KaputLog ('Navigateur mis à jour il y a {0:N0} jours : une mise à jour démarre en arrière-plan pour les prochaines sessions.' -f $age) 'WARN'
        try { Start-ScheduledTask -TaskName 'Kaput-Update' -ErrorAction Stop } catch { }
    } else {
        Write-KaputLog ('Navigateur à jour (image de {0:N0} jour(s))' -f [Math]::Floor($age)) 'OK'
    }

    # 3. Intégrité
    Write-KaputLog '3/7 Vérification de l''intégrité de l''image (SHA-256)'
    $info = Test-KaputBaseIntegrity
    Write-KaputLog 'Image intacte' 'OK'

    # 4. Préparation : disque de différenciation jetable, VM durcie, règles réseau
    Write-KaputLog '4/7 Préparation de l''environnement jetable'
    $id = Get-Date -Format 'yyyyMMdd-HHmmss'
    $vmName = "Kaput-Session-$id"
    $sessionDir = Join-Path $cfg.SessionsDir $id
    New-Item -ItemType Directory -Path $sessionDir -Force | Out-Null
    $child = Join-Path $sessionDir 'session.vhdx'
    New-VHD -Path $child -ParentPath $info.Path -Differencing | Out-Null
    New-VM -Name $vmName -Generation 2 -MemoryStartupBytes ([int64]$cfg.MemoryGB * 1GB) -VHDPath $child -SwitchName $cfg.SwitchName -Path $sessionDir | Out-Null
    Set-KaputVmHardening -VMName $vmName -SessionDir $sessionDir
    $aclCount = Set-KaputNetworkAcl -VMName $vmName
    Set-KaputVmConnectConfig -VMName $vmName | Out-Null

    $checks = Test-KaputVmCompliance -VMName $vmName -ExpectedAclCount $aclCount
    $failed = @($checks | Where-Object { -not $_.Pass })
    if ($failed.Count -gt 0) {
        $failed | Format-Table Test, Resultat, Detail -AutoSize | Out-Host
        throw 'La VM ne respecte pas la politique d''isolation : session refusée.'
    }
    Write-KaputLog "Contrôle d'isolation de la VM : $($checks.Count)/$($checks.Count) réussis" 'OK'

    # 5. Démarrage
    Write-KaputLog '5/7 Démarrage de l''environnement isolé'
    Set-KaputKeepAwake -Enabled $true
    Start-VM -Name $vmName
    $vmId = (Get-VM -Name $vmName).Id
    $initialIps = @(Get-NetIPAddress -AddressFamily IPv4 -ErrorAction SilentlyContinue | ForEach-Object IPAddress)

    # 6-7. Fenêtre : écran, clavier, souris et son uniquement
    Write-KaputLog '6/7 Lancement du navigateur'
    Write-KaputLog '7/7 Affichage. Cliquez sur « OK » dans l''écran de connexion de la VM. Fermer la fenêtre détruit la session.'
    $viewer = Start-Process -FilePath "$env:WINDIR\System32\vmconnect.exe" -ArgumentList 'localhost', $vmName -PassThru

    $alerted = $false
    while ($true) {
        Start-Sleep -Seconds 2
        $vm = Get-VM -Name $vmName -ErrorAction SilentlyContinue
        if (-not $vm -or $vm.State -eq 'Off') { Write-KaputLog 'La VM s''est éteinte (navigateur fermé).'; break }
        if ($viewer.HasExited) { Write-KaputLog 'Fenêtre fermée.'; break }
        # VMConnect réécrit ses réglages : s'assurer qu'aucune redirection n'a été activée pendant la session.
        # Nouvelle adresse publique sur Windows (VPN, autre réseau) non couverte par les règles : on arrête.
        $newPublic = @(Get-NetIPAddress -AddressFamily IPv4 -ErrorAction SilentlyContinue | ForEach-Object IPAddress |
            Where-Object { $initialIps -notcontains $_ -and -not (Test-KaputPrivateIPv4 -Ip $_) })
        if ($newPublic.Count -gt 0) { Write-KaputLog 'Le réseau de Windows a changé (nouvelle adresse publique) : session arrêtée par sécurité.' 'WARN'; break }
        $bad = @(Test-KaputVmConnectConfigSafe -VMId $vmId)
        if ($bad.Count -gt 0 -and $bad[0] -ne 'fichier de configuration absent' -and -not $alerted) {
            $alerted = $true
            Write-KaputLog "Une redirection a été activée dans VMConnect ($($bad -join ', ')) : session interrompue par sécurité." 'ERROR'
            break
        }
    }
}
catch {
    $exitCode = 1
    Write-KaputLog $_.Exception.Message 'ERROR'
}
finally {
    try { Set-KaputKeepAwake -Enabled $false } catch { }
    if ($viewer -and -not $viewer.HasExited) { Stop-Process -Id $viewer.Id -Force -ErrorAction SilentlyContinue }
    if ($vmName) {
        Write-Host ''
        Write-KaputLog 'Fermeture : arrêt du navigateur, de la VM et destruction de la session'
        try {
            $report = Remove-KaputSession -VMName $vmName -SessionDir $sessionDir -GracefulSeconds 10
            $allOk = $true
            foreach ($k in $report.Keys) {
                $ok = [bool]$report[$k]
                if (-not $ok) { $allOk = $false }
                Write-KaputLog ("{0} : {1}" -f $k, $(if ($ok) { 'oui' } else { 'NON' })) $(if ($ok) { 'OK' } else { 'ERROR' })
            }
            $cfg = Get-KaputConfig
            if ($cfg.RetrimAfterSession) {
                try { Optimize-Volume -DriveLetter $env:SystemDrive.TrimEnd(':') -ReTrim -ErrorAction Stop | Out-Null; Write-KaputLog 'TRIM demandé au SSD pour les blocs libérés' 'OK' } catch { }
            }
            if ($allOk) {
                Write-Host ''
                Write-KaputLog 'Session détruite. Aucune donnée de navigation n''a été conservée par Kaput.' 'OK'
            } else {
                $exitCode = 2
                Write-KaputLog 'La destruction est incomplète. Elle sera reprise automatiquement au prochain lancement.' 'ERROR'
            }
        } catch {
            $exitCode = 2
            Write-KaputLog "Erreur pendant la destruction : $($_.Exception.Message). Elle sera reprise au prochain lancement." 'ERROR'
        }
    }
    if ($owned) { $mutex.ReleaseMutex() }
    $mutex.Dispose()
    Write-Host ''
    Read-Host 'Appuyez sur Entrée pour fermer' | Out-Null
}
exit $exitCode
