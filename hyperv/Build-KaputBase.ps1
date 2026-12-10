#Requires -Version 5.1
<#
.SYNOPSIS
    Construit (ou reconstruit) l'image de base de Kaput : Debian 13 minimale + Firefox, figée et en lecture seule.

.DESCRIPTION
    1. Télécharge l'image cloud officielle Debian 13 en HTTPS et vérifie son empreinte SHA-512.
    2. La convertit en disque Hyper-V (VHDX).
    3. Démarre une VM de construction isolée (mêmes règles réseau que les sessions) avec un petit disque
       de configuration cloud-init : mises à jour, installation de Firefox, durcissement.
    4. La VM s'éteint d'elle-même quand tout est prêt ; son disque devient l'image de base, en lecture seule,
       et son empreinte SHA-256 est enregistrée. Chaque session vérifie cette empreinte avant de démarrer.

    À relancer au moins chaque semaine : c'est ainsi que Firefox et Linux reçoivent leurs correctifs de sécurité.

.PARAMETER Watch
    Ouvre la console de la VM de construction pour suivre la progression.
#>
[CmdletBinding()]
param([switch]$Watch)

$ErrorActionPreference = 'Stop'
$env:PSModulePath = "$env:WINDIR\System32\WindowsPowerShell\v1.0\Modules"
Import-Module (Join-Path $PSScriptRoot 'lib\Kaput.psm1') -Force
Assert-KaputAdmin
Assert-KaputHyperV
$cfg = Get-KaputConfig
Initialize-KaputDirectories
Initialize-KaputNetwork
Remove-KaputOrphans | Out-Null

$stamp = Get-Date -Format 'yyyyMMdd-HHmm'
$work = Join-Path $cfg.BuildDir $stamp
New-Item -ItemType Directory -Path $work -Force | Out-Null

try {
    # --- 1. Téléchargement et vérification ---------------------------------------------
    [Net.ServicePointManager]::SecurityProtocol = [Net.ServicePointManager]::SecurityProtocol -bor [Net.SecurityProtocolType]::Tls12
    $ProgressPreference = 'SilentlyContinue'
    $sumsPath = Join-Path $work $cfg.ChecksumFile
    $rawPath = Join-Path $work $cfg.ImageFileName
    if (-not $cfg.ImageBaseUrl.StartsWith('https://')) { throw 'L''URL de l''image doit être en HTTPS.' }

    Write-KaputLog "Téléchargement de la liste d'empreintes Debian"
    Invoke-WebRequest -UseBasicParsing -Uri ($cfg.ImageBaseUrl + $cfg.ChecksumFile) -OutFile $sumsPath
    $line = Get-Content -LiteralPath $sumsPath | Where-Object { $_ -match ('^([0-9a-f]{128})\s+\*?' + [regex]::Escape($cfg.ImageFileName) + '$') } | Select-Object -First 1
    if (-not $line) { throw "Empreinte de $($cfg.ImageFileName) introuvable dans $($cfg.ChecksumFile)." }
    $expected = ($line -split '\s+')[0].ToUpperInvariant()
    if ($cfg.ContainsKey('ImageSha512') -and $cfg.ImageSha512) {
        if ($expected -ne $cfg.ImageSha512.ToUpperInvariant()) { throw 'L''empreinte publiée ne correspond pas à l''empreinte épinglée dans kaput.psd1 : image rejetée.' }
    }

    Write-KaputLog "Téléchargement de l'image Debian ($($cfg.ImageFileName), environ 3 Go)"
    Invoke-WebRequest -UseBasicParsing -Uri ($cfg.ImageBaseUrl + $cfg.ImageFileName) -OutFile $rawPath
    $actual = (Get-FileHash -LiteralPath $rawPath -Algorithm SHA512).Hash
    if ($actual -ne $expected) { throw 'Empreinte SHA-512 de l''image incorrecte : image rejetée.' }
    Write-KaputLog 'Empreinte SHA-512 de l''image vérifiée' 'OK'

    # --- 2. Conversion en VHDX --------------------------------------------------------
    Add-KaputVhdFooter -Path $rawPath
    $vhdPath = [IO.Path]::ChangeExtension($rawPath, '.vhd')
    Move-Item -LiteralPath $rawPath -Destination $vhdPath
    $buildDisk = Join-Path $work 'kaput-base.vhdx'
    Convert-VHD -Path $vhdPath -DestinationPath $buildDisk -VHDType Dynamic
    Remove-Item -LiteralPath $vhdPath -Force
    Resize-VHD -Path $buildDisk -SizeBytes ([int64]$cfg.DiskGB * 1GB)

    # --- 3. Disque de configuration cloud-init (volume FAT nommé CIDATA) ------------
    $guestDir = Join-Path $PSScriptRoot 'guest'
    $rootfs = Join-Path $guestDir 'rootfs'
    $writeFiles = New-Object System.Text.StringBuilder
    function Add-WriteFile([string]$target, [string]$content, [string]$perm) {
        $bytes = [Text.Encoding]::UTF8.GetBytes(($content -replace "`r`n", "`n"))
        [void]$writeFiles.AppendLine("  - path: $target")
        [void]$writeFiles.AppendLine('    encoding: b64')
        [void]$writeFiles.AppendLine("    permissions: '$perm'")
        [void]$writeFiles.AppendLine('    owner: root:root')
        [void]$writeFiles.AppendLine("    content: $([Convert]::ToBase64String($bytes))")
    }
    foreach ($f in Get-ChildItem -LiteralPath $rootfs -Recurse -File) {
        $rel = $f.FullName.Substring($rootfs.Length).Replace('\', '/')
        $perm = if ($rel -like '/usr/local/*bin/*' -or $rel -like '*.sh') { '0755' } else { '0644' }
        $text = [IO.File]::ReadAllText($f.FullName, [Text.Encoding]::UTF8)
        Add-WriteFile ('/opt/kaput/rootfs' + $rel) $text $perm
    }
    Add-WriteFile '/opt/kaput/provision.sh' ([IO.File]::ReadAllText((Join-Path $guestDir 'provision.sh'), [Text.Encoding]::UTF8)) '0700'
    $envText = @(
        "KAPUT_GUEST_IP='$($cfg.GuestIp)'",
        "KAPUT_HOST_IP='$($cfg.HostIp)'",
        "KAPUT_PREFIX='$($cfg.PrefixLength)'",
        "KAPUT_DNS='$($cfg.DnsServers -join ' ')'",
        "KAPUT_DNS_TLS_NAME='$($cfg.DnsTlsName)'",
        "KAPUT_XKB='$($cfg.KeyboardLayout)'",
        "KAPUT_LOCALE='$($cfg.Locale)'"
    ) -join "`n"
    foreach ($v in $cfg.GuestIp, $cfg.HostIp, $cfg.DnsTlsName, $cfg.KeyboardLayout, $cfg.Locale) {
        if ($v -notmatch '^[A-Za-z0-9._:-]+$') { throw "Valeur de configuration invalide : $v" }
    }
    Add-WriteFile '/opt/kaput/kaput.env' ($envText + "`n") '0600'

    $userData = @"
#cloud-config
hostname: kaput
preserve_hostname: false
users:
  - name: kaput
    shell: /bin/bash
    lock_passwd: true
ssh_pwauth: false
disable_root: true
package_update: false
write_files:
$($writeFiles.ToString().TrimEnd())
runcmd:
  - [bash, /opt/kaput/provision.sh]
power_state:
  mode: poweroff
  message: Kaput provisioning complete
  timeout: 30
  condition: test -f /var/lib/kaput/provisioned
"@
    $dnsYaml = ($cfg.DnsServers | ForEach-Object { "'$_'" }) -join ', '
    $networkConfig = @"
version: 2
ethernets:
  kaput0:
    match:
      driver: hv_netvsc
    dhcp4: false
    dhcp6: false
    addresses: ['$($cfg.GuestIp)/$($cfg.PrefixLength)']
    routes:
      - to: 0.0.0.0/0
        via: '$($cfg.HostIp)'
    nameservers:
      addresses: [$dnsYaml]
"@
    $metaData = "instance-id: kaput-base-$stamp`nlocal-hostname: kaput`n"

    $seedPath = Join-Path $work 'seed.vhdx'
    New-VHD -Path $seedPath -SizeBytes 128MB -Dynamic | Out-Null
    $mounted = Mount-VHD -Path $seedPath -Passthru
    try {
        $disk = $mounted | Get-Disk
        Initialize-Disk -Number $disk.Number -PartitionStyle MBR
        $part = New-Partition -DiskNumber $disk.Number -UseMaximumSize -AssignDriveLetter
        Format-Volume -Partition $part -FileSystem FAT32 -NewFileSystemLabel 'CIDATA' -Confirm:$false | Out-Null
        $letter = (Get-Partition -DiskNumber $disk.Number -PartitionNumber $part.PartitionNumber).DriveLetter
        $root = "$($letter):\"
        Write-KaputTextFile -Path (Join-Path $root 'user-data') -Content $userData
        Write-KaputTextFile -Path (Join-Path $root 'meta-data') -Content $metaData
        Write-KaputTextFile -Path (Join-Path $root 'network-config') -Content $networkConfig
    } finally {
        Dismount-VHD -Path $seedPath
    }

    # --- 4. VM de construction isolée ----------------------------------------------
    $vmName = 'Kaput-Build'
    New-VM -Name $vmName -Generation 2 -MemoryStartupBytes ([int64]$cfg.MemoryGB * 1GB) -VHDPath $buildDisk -SwitchName $cfg.SwitchName -Path $work | Out-Null
    Add-VMHardDiskDrive -VMName $vmName -Path $seedPath
    Set-KaputVmHardening -VMName $vmName -SessionDir $work
    $aclCount = Set-KaputNetworkAcl -VMName $vmName
    Write-KaputLog "Provisionnement de l'image (mises à jour, Firefox, durcissement) : 10 à 30 minutes"
    Start-VM -Name $vmName
    if ($Watch) { Set-KaputVmConnectConfig -VMName $vmName | Out-Null; Start-Process -FilePath "$env:WINDIR\System32\vmconnect.exe" -ArgumentList 'localhost', $vmName }

    $deadline = (Get-Date).AddMinutes($cfg.ProvisionTimeoutMinutes)
    while ((Get-VM -Name $vmName).State -ne 'Off') {
        if ((Get-Date) -gt $deadline) { throw "Le provisionnement n'a pas abouti en $($cfg.ProvisionTimeoutMinutes) minutes. Relancez avec -Watch pour voir la console." }
        Start-Sleep -Seconds 10
        Write-Host '.' -NoNewline
    }
    Write-Host ''
    Remove-VM -Name $vmName -Force
    Get-Process -Name vmconnect -ErrorAction SilentlyContinue | Stop-Process -Force -ErrorAction SilentlyContinue

    # --- 5. Publication de l'image de base ------------------------------------------
    $finalName = "kaput-base-$stamp.vhdx"
    $finalPath = Join-Path $cfg.BaseDir $finalName
    Move-Item -LiteralPath $buildDisk -Destination $finalPath
    & icacls.exe $finalPath '/reset' | Out-Null
    (Get-Item -LiteralPath $finalPath).IsReadOnly = $true
    $sha = (Get-FileHash -LiteralPath $finalPath -Algorithm SHA256).Hash
    $previous = Get-KaputBaseInfo
    [pscustomobject]@{
        File             = $finalName
        Sha256           = $sha
        Created          = (Get-Date).ToString('o')
        SourceImage      = $cfg.ImageBaseUrl + $cfg.ImageFileName
        SourceSha512     = $expected
    } | ConvertTo-Json | Set-Content -LiteralPath (Join-Path $cfg.BaseDir 'base.json') -Encoding UTF8
    if ($previous -and $previous.File -ne $finalName -and (Test-Path -LiteralPath $previous.Path)) {
        (Get-Item -LiteralPath $previous.Path).IsReadOnly = $false
        Remove-Item -LiteralPath $previous.Path -Force
    }
    Write-KaputLog "Image de base prête : $finalName" 'OK'
}
finally {
    if (Get-VM -Name 'Kaput-Build' -ErrorAction SilentlyContinue) { Remove-KaputSession -VMName 'Kaput-Build' -SessionDir $work -GracefulSeconds 0 | Out-Null }
    if (Test-Path -LiteralPath $work) { Remove-Item -LiteralPath $work -Recurse -Force -ErrorAction SilentlyContinue }
}
