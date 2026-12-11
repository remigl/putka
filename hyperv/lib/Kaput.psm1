# Kaput — édition Hyper-V : fonctions communes.
# Compatible Windows PowerShell 5.1 (module Hyper-V natif). Toutes les fonctions supposent
# une session administrateur (vérifiée par Assert-KaputAdmin).
Set-StrictMode -Version 2.0
$ErrorActionPreference = 'Stop'

# Les scripts tournent en administrateur : ne charger des modules que depuis le dossier système.
$env:PSModulePath = "$env:WINDIR\System32\WindowsPowerShell\v1.0\Modules"
$script:KaputHome = Split-Path -Parent $PSScriptRoot
$script:Utf8NoBom = New-Object System.Text.UTF8Encoding($false)

# Identifiants (côté hôte) des services d'intégration Hyper-V. Seul « Arrêt » reste actif.
$script:ShutdownServiceGuid = '9F8233AC-BE49-4C79-8EE3-E7E1985B2077'
$script:VmNamePrefix = 'Kaput-Session-'
$script:BuildVmName = 'Kaput-Build'

# ---------------------------------------------------------------------------
# Utilitaires
# ---------------------------------------------------------------------------
function Get-KaputConfig {
    $path = Join-Path $script:KaputHome 'config\kaput.psd1'
    $cfg = Import-PowerShellDataFile -Path $path
    $cfg.SessionsDir = Join-Path $cfg.RootDir 'Sessions'
    $cfg.BaseDir     = Join-Path $cfg.RootDir 'Base'
    $cfg.BuildDir    = Join-Path $cfg.RootDir 'Build'
    $cfg.LogDir      = Join-Path $cfg.RootDir 'Logs'
    $cfg.SubnetCidr  = '{0}/{1}' -f $cfg.SubnetPrefix, $cfg.PrefixLength
    $cfg.HostAlias   = 'vEthernet ({0})' -f $cfg.SwitchName
    return $cfg
}

function Write-KaputLog {
    # Journal minimal : événements de cycle de vie uniquement. Kaput ne voit jamais d'URL ni de contenu.
    param([Parameter(Mandatory)][string]$Message, [ValidateSet('INFO','WARN','ERROR','OK')][string]$Level = 'INFO')
    $color = @{ INFO = 'Gray'; WARN = 'Yellow'; ERROR = 'Red'; OK = 'Green' }[$Level]
    Write-Host ('[{0}] {1}' -f $Level, $Message) -ForegroundColor $color
    try {
        $cfg = Get-KaputConfig
        if (-not (Test-Path -LiteralPath $cfg.LogDir)) { New-Item -ItemType Directory -Path $cfg.LogDir -Force | Out-Null }
        $line = '{0:yyyy-MM-ddTHH:mm:ss} {1} {2}' -f (Get-Date), $Level, $Message
        $log = Join-Path $cfg.LogDir 'kaput.log'
        if ((Test-Path -LiteralPath $log) -and ((Get-Item -LiteralPath $log).Length -gt 1MB)) {
            Move-Item -LiteralPath $log -Destination ($log + '.1') -Force
        }
        [System.IO.File]::AppendAllText($log, $line + "`r`n", $script:Utf8NoBom)
    } catch { }
}

function Assert-KaputAdmin {
    $id = [Security.Principal.WindowsIdentity]::GetCurrent()
    $p = New-Object Security.Principal.WindowsPrincipal($id)
    if (-not $p.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
        throw 'Kaput doit être lancé en administrateur (Hyper-V l''exige).'
    }
}

function Assert-KaputHyperV {
    if (-not [Environment]::Is64BitProcess) {
        throw 'PowerShell 32 bits détecté (par exemple « PowerShell ISE (x86) ») : le module Hyper-V n''y est pas visible. Utilisez Windows PowerShell 64 bits ou l''installateur Kaput-Setup.exe.'
    }
    if (-not (Get-Module -ListAvailable -Name Hyper-V)) {
        throw 'Le module PowerShell Hyper-V est absent (composant « Module Hyper-V pour Windows PowerShell » non activé). Relancez l''installation : elle active les composants manquants.'
    }
    Import-Module Hyper-V -ErrorAction Stop | Out-Null
    $svc = Get-Service -Name vmms -ErrorAction SilentlyContinue
    if (-not $svc -or $svc.Status -ne 'Running') { throw 'Le service Hyper-V (vmms) ne tourne pas. Redémarrez Windows après l''installation de Hyper-V.' }
}

function Write-KaputTextFile {
    # UTF-8 sans BOM, fins de ligne LF (fichiers destinés à Linux).
    param([Parameter(Mandatory)][string]$Path, [Parameter(Mandatory)][AllowEmptyString()][string]$Content)
    $normalized = $Content -replace "`r`n", "`n"
    [System.IO.File]::WriteAllText($Path, $normalized, $script:Utf8NoBom)
}

function Test-IPv4InPrefix {
    param([string]$Ip, [string]$Prefix, [int]$Length)
    $a = [BitConverter]::ToUInt32([byte[]]([Net.IPAddress]::Parse($Ip).GetAddressBytes()[3..0]), 0)
    $b = [BitConverter]::ToUInt32([byte[]]([Net.IPAddress]::Parse($Prefix).GetAddressBytes()[3..0]), 0)
    if ($Length -eq 0) { return $true }
    $mask = [uint32]([uint64]4294967295 -shl (32 - $Length) -band [uint64]4294967295)
    return (($a -band $mask) -eq ($b -band $mask))
}

function Test-KaputPrivateIPv4 {
    param([string]$Ip)
    foreach ($r in (Get-KaputDeniedIPv4Ranges)) {
        $parts = $r.Split('/')
        if (Test-IPv4InPrefix -Ip $Ip -Prefix $parts[0] -Length ([int]$parts[1])) { return $true }
    }
    return $false
}

function Get-KaputDeniedIPv4Ranges {
    # Destinations interdites à la VM : Windows, LAN, liens locaux, multicast, plages spéciales.
    return @(
        '0.0.0.0/8', '10.0.0.0/8', '100.64.0.0/10', '127.0.0.0/8', '169.254.0.0/16',
        '172.16.0.0/12', '192.0.0.0/24', '192.0.2.0/24', '192.88.99.0/24', '192.168.0.0/16',
        '198.18.0.0/15', '198.51.100.0/24', '203.0.113.0/24', '224.0.0.0/4', '240.0.0.0/4'
    )
}

# ---------------------------------------------------------------------------
# Réseau hôte : commutateur interne + NAT, sans DHCP ni DNS fournis par Windows
# ---------------------------------------------------------------------------
function Initialize-KaputNetwork {
    $cfg = Get-KaputConfig

    $existingNat = Get-NetNat -ErrorAction SilentlyContinue
    foreach ($n in @($existingNat)) {
        if ($n -and $n.Name -ne $cfg.NatName) {
            throw ("Un autre réseau NAT Windows existe déjà ({0}, {1}). Windows n'en accepte qu'un : supprimez-le ou adaptez kaput.psd1." -f $n.Name, $n.InternalIPInterfaceAddressPrefix)
        }
    }

    # Le sous-réseau Kaput ne doit chevaucher aucune adresse existante.
    $conflicts = Get-NetIPAddress -AddressFamily IPv4 -ErrorAction SilentlyContinue |
        Where-Object { $_.InterfaceAlias -ne $cfg.HostAlias -and (Test-IPv4InPrefix -Ip $_.IPAddress -Prefix $cfg.SubnetPrefix -Length $cfg.PrefixLength) }
    if ($conflicts) { throw ("Le sous-réseau {0} est déjà utilisé sur ce PC ({1}). Changez SubnetPrefix dans kaput.psd1." -f $cfg.SubnetCidr, ($conflicts.IPAddress -join ', ')) }

    if (-not (Get-VMSwitch -Name $cfg.SwitchName -ErrorAction SilentlyContinue)) {
        Write-KaputLog "Création du commutateur interne $($cfg.SwitchName)"
        New-VMSwitch -Name $cfg.SwitchName -SwitchType Internal | Out-Null
    }
    $sw = Get-VMSwitch -Name $cfg.SwitchName
    if ($sw.SwitchType -ne 'Internal') { throw "Le commutateur $($cfg.SwitchName) existe mais n'est pas de type Internal." }

    $ifc = Get-NetAdapter -Name $cfg.HostAlias -ErrorAction Stop
    $ip = Get-NetIPAddress -InterfaceIndex $ifc.ifIndex -AddressFamily IPv4 -ErrorAction SilentlyContinue
    if (-not ($ip | Where-Object { $_.IPAddress -eq $cfg.HostIp })) {
        $ip | Remove-NetIPAddress -Confirm:$false -ErrorAction SilentlyContinue
        New-NetIPAddress -InterfaceIndex $ifc.ifIndex -IPAddress $cfg.HostIp -PrefixLength $cfg.PrefixLength | Out-Null
    }

    if (-not (Get-NetNat -Name $cfg.NatName -ErrorAction SilentlyContinue)) {
        Write-KaputLog "Création du NAT $($cfg.NatName) pour $($cfg.SubnetCidr)"
        New-NetNat -Name $cfg.NatName -InternalIPInterfaceAddressPrefix $cfg.SubnetCidr | Out-Null
    }

    # Réduire ce que Windows expose sur cette interface : pas de partage de fichiers, pas de client SMB,
    # pas d'IPv6, pas de découverte réseau.
    foreach ($component in 'ms_server', 'ms_msclient', 'ms_tcpip6', 'ms_lltdio', 'ms_rspndr', 'ms_lldp', 'ms_pacer') {
        $b = Get-NetAdapterBinding -Name $cfg.HostAlias -ComponentID $component -ErrorAction SilentlyContinue
        if ($b -and $b.Enabled) { Disable-NetAdapterBinding -Name $cfg.HostAlias -ComponentID $component -Confirm:$false }
    }
    try { Set-NetConnectionProfile -InterfaceAlias $cfg.HostAlias -NetworkCategory Public -ErrorAction Stop } catch { }

    if ($cfg.HostFirewallBlock) {
        $rule = Get-NetFirewallRule -Name 'Kaput-Block-VM-To-Host' -ErrorAction SilentlyContinue
        if (-not $rule) {
            New-NetFirewallRule -Name 'Kaput-Block-VM-To-Host' -DisplayName 'Kaput : bloquer la VM vers Windows' `
                -Description 'Bloque tout trafic entrant depuis le commutateur Kaput vers Windows.' `
                -Direction Inbound -Action Block -InterfaceAlias $cfg.HostAlias -Profile Any -Enabled True | Out-Null
        } else {
            Set-NetFirewallRule -Name 'Kaput-Block-VM-To-Host' -Enabled True -Action Block -Direction Inbound
        }
    }
}

function Remove-KaputNetwork {
    $cfg = Get-KaputConfig
    Get-NetFirewallRule -Name 'Kaput-Block-VM-To-Host' -ErrorAction SilentlyContinue | Remove-NetFirewallRule
    Get-NetNat -Name $cfg.NatName -ErrorAction SilentlyContinue | Remove-NetNat -Confirm:$false
    Get-VMSwitch -Name $cfg.SwitchName -ErrorAction SilentlyContinue | Remove-VMSwitch -Force
}

# ---------------------------------------------------------------------------
# Durcissement de la VM
# ---------------------------------------------------------------------------
function Set-KaputVmHardening {
    param([Parameter(Mandatory)][string]$VMName, [Parameter(Mandatory)][string]$SessionDir)
    $cfg = Get-KaputConfig
    $vm = Get-VM -Name $VMName

    Set-VM -VM $vm -CheckpointType Disabled -AutomaticCheckpointsEnabled $false `
        -AutomaticStartAction Nothing -AutomaticStopAction TurnOff `
        -SmartPagingFilePath $SessionDir -SnapshotFileLocation $SessionDir `
        -EnhancedSessionTransportType HvSocket
    try { Set-VM -VM $vm -GuestControlledCacheTypes $false -ErrorAction Stop } catch { }

    Set-VMMemory -VM $vm -DynamicMemoryEnabled $false -StartupBytes ([int64]$cfg.MemoryGB * 1GB)
    Set-VMProcessor -VM $vm -Count $cfg.CpuCount -ExposeVirtualizationExtensions $false
    try { Set-VMProcessor -VM $vm -EnableHostResourceProtection $true -ErrorAction Stop } catch { }

    Set-VMFirmware -VM $vm -EnableSecureBoot On -SecureBootTemplate 'MicrosoftUEFICertificateAuthority'
    $hdd = Get-VMHardDiskDrive -VM $vm | Select-Object -First 1
    Set-VMFirmware -VM $vm -FirstBootDevice $hdd

    Get-VMDvdDrive -VM $vm -ErrorAction SilentlyContinue | Remove-VMDvdDrive
    foreach ($n in 1, 2) { try { Set-VMComPort -VM $vm -Number $n -Path '' -ErrorAction Stop } catch { } }
    try { Disable-VMTPM -VM $vm -ErrorAction Stop } catch { }

    # Seul le service « Arrêt » reste actif. Désactivés : échange de données (KVP, qui envoie le
    # nom de l'hôte), interface de services invité (copie de fichiers), synchronisation de l'heure,
    # VSS, pulsation.
    foreach ($svc in Get-VMIntegrationService -VM $vm) {
        $isShutdown = $svc.Id -like "*$($script:ShutdownServiceGuid)"
        if ($isShutdown) { if (-not $svc.Enabled) { Enable-VMIntegrationService -VMIntegrationService $svc } }
        elseif ($svc.Enabled) { Disable-VMIntegrationService -VMIntegrationService $svc }
    }

    $nic = Get-VMNetworkAdapter -VM $vm
    if (@($nic).Count -ne 1) { throw 'La VM doit avoir exactement une carte réseau.' }
    Set-VMNetworkAdapter -VMNetworkAdapter $nic -MacAddressSpoofing Off -DhcpGuard On -RouterGuard On `
        -PortMirroring None -IeeePriorityTag Off -AllowTeaming Off -DeviceNaming Off
}

function Set-KaputNetworkAcl {
    # Règles appliquées par le commutateur virtuel Hyper-V, en dehors de la VM : un invité
    # compromis (même root) ne peut pas les modifier.
    param([Parameter(Mandatory)][string]$VMName)
    $cfg = Get-KaputConfig
    Get-VMNetworkAdapterExtendedAcl -VMName $VMName -ErrorAction SilentlyContinue | Remove-VMNetworkAdapterExtendedAcl

    $denied = New-Object System.Collections.Generic.List[string]
    foreach ($r in Get-KaputDeniedIPv4Ranges) { $denied.Add($r) }

    # Toute adresse IPv4 de Windows qui ne serait pas déjà dans une plage interdite.
    foreach ($a in Get-NetIPAddress -AddressFamily IPv4 -ErrorAction SilentlyContinue) {
        if (-not (Test-KaputPrivateIPv4 -Ip $a.IPAddress)) { $denied.Add("$($a.IPAddress)/32") }
    }
    # IP publique de sortie (souvent l'interface WAN de la box, joignable par hairpin NAT).
    if ($cfg.BlockPublicIp) {
        try {
            $pub = Resolve-DnsName -Name 'myip.opendns.com' -Server 'resolver1.opendns.com' -Type A -DnsOnly -ErrorAction Stop |
                Where-Object { $_.Type -eq 'A' } | Select-Object -First 1
            if ($pub -and -not (Test-KaputPrivateIPv4 -Ip $pub.IPAddress)) { $denied.Add("$($pub.IPAddress)/32") }
        } catch { Write-KaputLog 'IP publique non détectée : la règle anti-hairpin n''est pas appliquée pour cette session.' 'WARN' }
    }

    $w = 200
    foreach ($range in ($denied | Select-Object -Unique)) {
        Add-VMNetworkAdapterExtendedAcl -VMName $VMName -Action Deny -Direction Outbound -RemoteIPAddress $range -Weight $w | Out-Null
        $w++
    }
    $ipv6Ok = $true
    try {
        Add-VMNetworkAdapterExtendedAcl -VMName $VMName -Action Deny -Direction Outbound -RemoteIPAddress '::/0' -Weight 199 -ErrorAction Stop | Out-Null
    } catch {
        $ipv6Ok = $false
        Write-KaputLog 'Règle IPv6 refusée par Hyper-V : l''IPv6 reste bloqué par l''absence d''IPv6 sur le NAT et sur l''interface hôte.' 'WARN'
    }
    # Internet : TCP et UDP sortants autorisés, réponses suivies (stateful).
    Add-VMNetworkAdapterExtendedAcl -VMName $VMName -Action Allow -Direction Outbound -Protocol TCP -Weight 20 -Stateful $true -IdleSessionTimeout 3600 | Out-Null
    Add-VMNetworkAdapterExtendedAcl -VMName $VMName -Action Allow -Direction Outbound -Protocol UDP -Weight 21 -Stateful $true -IdleSessionTimeout 300 | Out-Null
    # Tout le reste (ICMP sortant, tout trafic entrant non sollicité) : refusé.
    Add-VMNetworkAdapterExtendedAcl -VMName $VMName -Action Deny -Direction Outbound -Weight 2 | Out-Null
    Add-VMNetworkAdapterExtendedAcl -VMName $VMName -Action Deny -Direction Inbound -Weight 1 | Out-Null

    $expected = @($denied | Select-Object -Unique).Count + 4 + [int]$ipv6Ok
    $actual = @(Get-VMNetworkAdapterExtendedAcl -VMName $VMName).Count
    if ($actual -lt $expected) { throw "Règles réseau incomplètes ($actual/$expected) : session refusée." }
    return $expected
}

# ---------------------------------------------------------------------------
# Fenêtre VMConnect : uniquement écran, clavier, souris et sortie audio
# ---------------------------------------------------------------------------
function Get-KaputVmConnectConfigPath {
    param([Parameter(Mandatory)][Guid]$VMId)
    $dir = Join-Path $env:APPDATA 'Microsoft\Windows\Hyper-V\Client\1.0'
    return Join-Path $dir ('vmconnect.rdp.{0}.config' -f $VMId)
}

function ConvertTo-KaputVmConnectXml {
    # Réglages VMConnect : toutes les redirections coupées sauf la sortie audio.
    param([Parameter(Mandatory)][string]$VMName, [int]$Width = 1600, [int]$Height = 900)
    $settings = @(
        @('AudioCaptureRedirectionMode', 'System.Boolean', 'False'),
        @('AudioPlaybackRedirectionMode', 'Microsoft.Virtualization.Client.RdpOptions+AudioPlaybackRedirectionType', 'AUDIO_MODE_REDIRECT'),
        @('ClipboardRedirection', 'System.Boolean', 'False'),
        @('DesktopSize', 'System.Drawing.Size', ('{0}, {1}' -f $Width, $Height)),
        @('EnablePrinterRedirection', 'System.Boolean', 'False'),
        @('FullScreen', 'System.Boolean', 'False'),
        @('PrinterRedirection', 'System.Boolean', 'False'),
        @('RedirectedDrives', 'System.String', ''),
        @('RedirectedPnpDevices', 'System.String', ''),
        @('RedirectedUsbDevices', 'System.String', ''),
        @('SavedConfigExists', 'System.Boolean', 'True'),
        @('SmartCardsRedirection', 'System.Boolean', 'False'),
        @('UseAllMonitors', 'System.Boolean', 'False'),
        @('VmName', 'System.String', $VMName),
        @('VmServerName', 'System.String', 'localhost'),
        @('WebAuthnRedirection', 'System.Boolean', 'False'),
        @('SaveButtonChecked', 'System.Boolean', 'True')
    )
    $sb = New-Object System.Text.StringBuilder
    [void]$sb.AppendLine('<?xml version="1.0" encoding="utf-8"?>')
    [void]$sb.AppendLine('<configuration>')
    [void]$sb.AppendLine('  <Microsoft.Virtualization.Client.RdpOptions>')
    foreach ($s in $settings) {
        $value = [System.Security.SecurityElement]::Escape($s[2])
        [void]$sb.AppendLine(('    <setting name="{0}" type="{1}">' -f $s[0], $s[1]))
        if ($value -eq '') { [void]$sb.AppendLine('      <value />') } else { [void]$sb.AppendLine(('      <value>{0}</value>' -f $value)) }
        [void]$sb.AppendLine('    </setting>')
    }
    [void]$sb.AppendLine('  </Microsoft.Virtualization.Client.RdpOptions>')
    [void]$sb.AppendLine('</configuration>')
    return $sb.ToString()
}

function Set-KaputVmConnectConfig {
    param([Parameter(Mandatory)][string]$VMName)
    $cfg = Get-KaputConfig
    $vm = Get-VM -Name $VMName
    $path = Get-KaputVmConnectConfigPath -VMId $vm.Id
    $dir = Split-Path -Parent $path
    if (-not (Test-Path -LiteralPath $dir)) { New-Item -ItemType Directory -Path $dir -Force | Out-Null }
    Assert-KaputNoReparsePoint -Path $dir
    if (Test-Path -LiteralPath $path) { Assert-KaputNoReparsePoint -Path $path; Remove-Item -LiteralPath $path -Force }
    $xml = ConvertTo-KaputVmConnectXml -VMName $VMName -Width $cfg.DesktopWidth -Height $cfg.DesktopHeight
    [System.IO.File]::WriteAllText($path, $xml, $script:Utf8NoBom)
    # Seuls SYSTEM et les administrateurs (jeton élevé) peuvent le modifier ; niveau d'intégrité élevé.
    & icacls.exe $path '/inheritance:r' '/grant:r' '*S-1-5-18:F' '*S-1-5-32-544:F' "*$([Security.Principal.WindowsIdentity]::GetCurrent().User.Value):R" | Out-Null
    & icacls.exe $path '/setintegritylevel' 'H' | Out-Null
    return $path
}

function Test-KaputVmConnectConfigSafe {
    # Renvoie la liste des redirections dangereuses actives (vide = conforme).
    param([Parameter(Mandatory)][Guid]$VMId)
    $path = Get-KaputVmConnectConfigPath -VMId $VMId
    if (-not (Test-Path -LiteralPath $path)) { return @('fichier de configuration absent') }
    [xml]$x = Get-Content -LiteralPath $path -Raw
    $bad = @()
    foreach ($name in 'ClipboardRedirection', 'PrinterRedirection', 'EnablePrinterRedirection', 'SmartCardsRedirection', 'AudioCaptureRedirectionMode', 'WebAuthnRedirection') {
        $n = $x.SelectSingleNode("//setting[@name='$name']/value")
        if ($n -and $n.InnerText -eq 'True') { $bad += $name }
    }
    foreach ($name in 'RedirectedDrives', 'RedirectedPnpDevices', 'RedirectedUsbDevices') {
        $n = $x.SelectSingleNode("//setting[@name='$name']/value")
        if ($n -and $n.InnerText.Trim() -ne '') { $bad += $name }
    }
    return $bad
}

# ---------------------------------------------------------------------------
# Image de base
# ---------------------------------------------------------------------------
function Get-KaputBaseInfo {
    $cfg = Get-KaputConfig
    $meta = Join-Path $cfg.BaseDir 'base.json'
    if (-not (Test-Path -LiteralPath $meta)) { return $null }
    $info = Get-Content -LiteralPath $meta -Raw | ConvertFrom-Json
    if ($info.File -notmatch '^kaput-base-\d{8}-\d{4}\.vhdx$' -or $info.Sha256 -notmatch '^[0-9A-F]{64}$') { throw 'base.json invalide : reconstruisez l''image.' }
    $info | Add-Member -NotePropertyName Path -NotePropertyValue (Join-Path $cfg.BaseDir $info.File) -Force
    return $info
}

function Test-KaputBaseIntegrity {
    $info = Get-KaputBaseInfo
    if (-not $info) { throw 'Image de base absente : lancez Build-KaputBase.ps1.' }
    if (-not (Test-Path -LiteralPath $info.Path)) { throw "Image de base introuvable : $($info.Path)" }
    $h = (Get-FileHash -LiteralPath $info.Path -Algorithm SHA256).Hash
    if ($h -ne $info.Sha256) { throw "L'image de base a été modifiée depuis sa construction (empreinte différente) : session refusée. Reconstruisez-la avec Build-KaputBase.ps1." }
    return $info
}

function Add-KaputVhdFooter {
    # Transforme une image disque brute en VHD fixe en ajoutant le pied de page de 512 octets
    # défini par la spécification VHD de Microsoft.
    param([Parameter(Mandatory)][string]$Path)
    $size = [uint64](Get-Item -LiteralPath $Path).Length
    if ($size % 512 -ne 0) { throw 'Taille d''image non multiple de 512 octets.' }

    $footer = New-Object byte[] 512
    $setBE = {
        param([byte[]]$buf, [int]$off, [uint64]$val, [int]$len)
        for ($i = $len - 1; $i -ge 0; $i--) { $buf[$off + $i] = [byte]($val -band 255); $val = $val -shr 8 }
    }
    $ascii = [Text.Encoding]::ASCII
    [Array]::Copy($ascii.GetBytes('conectix'), 0, $footer, 0, 8)
    & $setBE $footer 8 2 4                       # features
    & $setBE $footer 12 65536 4                  # version 1.0
    for ($i = 16; $i -lt 24; $i++) { $footer[$i] = 255 }   # data offset : disque fixe
    $epoch = New-Object DateTime(2000, 1, 1, 0, 0, 0, [DateTimeKind]::Utc)
    & $setBE $footer 24 ([uint64][Math]::Floor(([DateTime]::UtcNow - $epoch).TotalSeconds)) 4
    [Array]::Copy($ascii.GetBytes('kapt'), 0, $footer, 28, 4)
    & $setBE $footer 32 65536 4
    [Array]::Copy($ascii.GetBytes('Wi2k'), 0, $footer, 36, 4)
    & $setBE $footer 40 $size 8                  # taille d'origine
    & $setBE $footer 48 $size 8                  # taille actuelle

    # Géométrie CHS (algorithme de l'annexe de la spécification VHD).
    $total = [uint64]($size / 512)
    if ($total -gt 65535 * 16 * 255) { $total = [uint64](65535 * 16 * 255) }
    if ($total -ge 65535 * 16 * 63) {
        $spt = 255; $heads = 16; $cth = [uint64][Math]::Floor($total / $spt)
    } else {
        $spt = 17; $cth = [uint64][Math]::Floor($total / $spt)
        $heads = [uint64][Math]::Floor(($cth + 1023) / 1024)
        if ($heads -lt 4) { $heads = 4 }
        if ($cth -ge ($heads * 1024) -or $heads -gt 16) { $spt = 31; $heads = 16; $cth = [uint64][Math]::Floor($total / $spt) }
        if ($cth -ge ($heads * 1024)) { $spt = 63; $heads = 16; $cth = [uint64][Math]::Floor($total / $spt) }
    }
    $cyl = [uint64][Math]::Floor($cth / $heads)
    & $setBE $footer 56 $cyl 2
    $footer[58] = [byte]$heads
    $footer[59] = [byte]$spt
    & $setBE $footer 60 2 4                      # type : fixe
    [Array]::Copy([Guid]::NewGuid().ToByteArray(), 0, $footer, 68, 16)

    $sum = [uint64]0
    foreach ($b in $footer) { $sum += $b }
    $checksum = [uint64]4294967295 - ($sum -band [uint64]4294967295)
    & $setBE $footer 64 $checksum 4

    $fs = [System.IO.File]::Open($Path, [System.IO.FileMode]::Append, [System.IO.FileAccess]::Write)
    try { $fs.Write($footer, 0, 512) } finally { $fs.Dispose() }
}

function Set-KaputDirectoryAcl {
    # SYSTEM et Administrateurs : contrôle total. Processus des VM Hyper-V : accès selon $VmAccess.
    # Aucun accès pour les utilisateurs standard.
    param([Parameter(Mandatory)][string]$Path, [ValidateSet('None','Read','Modify')][string]$VmAccess = 'None')
    $grants = @('*S-1-5-18:(OI)(CI)F', '*S-1-5-32-544:(OI)(CI)F')
    if ($VmAccess -eq 'Read') { $grants += '*S-1-5-83-0:(OI)(CI)RX' }
    if ($VmAccess -eq 'Modify') { $grants += '*S-1-5-83-0:(OI)(CI)M' }
    $icaclsArgs = @($Path, '/inheritance:r', '/grant:r') + $grants
    & icacls.exe @icaclsArgs | Out-Null
    if ($LASTEXITCODE -ne 0) { throw "icacls a échoué sur $Path" }
}

function Assert-KaputNoReparsePoint {
    param([Parameter(Mandatory)][string]$Path)
    $item = Get-Item -LiteralPath $Path -Force -ErrorAction SilentlyContinue
    if ($item -and ($item.Attributes -band [IO.FileAttributes]::ReparsePoint)) { throw "$Path est un lien ou une jonction : refusé." }
}

function Initialize-KaputDirectories {
    $cfg = Get-KaputConfig
    foreach ($d in $cfg.RootDir, $cfg.SessionsDir, $cfg.BaseDir, $cfg.BuildDir, $cfg.LogDir) {
        if (-not (Test-Path -LiteralPath $d)) { New-Item -ItemType Directory -Path $d -Force | Out-Null }
        Assert-KaputNoReparsePoint -Path $d
    }
    # Un logiciel non administrateur a pu créer ces dossiers avant l'installation : reprendre la propriété.
    & icacls.exe $cfg.RootDir '/setowner' '*S-1-5-32-544' '/T' '/C' | Out-Null
    foreach ($f in Get-ChildItem -LiteralPath $cfg.RootDir -Recurse -Force -ErrorAction SilentlyContinue) {
        if ($f.Attributes -band [IO.FileAttributes]::ReparsePoint) { throw "Lien ou jonction inattendu : $($f.FullName)" }
    }
    Set-KaputDirectoryAcl -Path $cfg.RootDir -VmAccess 'Read'
    Set-KaputDirectoryAcl -Path $cfg.SessionsDir -VmAccess 'Modify'
    Set-KaputDirectoryAcl -Path $cfg.BuildDir -VmAccess 'Modify'
    Set-KaputDirectoryAcl -Path $cfg.LogDir -VmAccess 'None'
}

# ---------------------------------------------------------------------------
# Destruction
# ---------------------------------------------------------------------------
function Stop-KaputVm {
    param([Parameter(Mandatory)][string]$VMName, [int]$GracefulSeconds = 15)
    $vm = Get-VM -Name $VMName -ErrorAction SilentlyContinue
    if (-not $vm -or $vm.State -eq 'Off') { return }
    if ($GracefulSeconds -gt 0 -and $vm.State -eq 'Running') {
        $job = Stop-VM -VM $vm -Force -AsJob -ErrorAction SilentlyContinue
        if ($job) { Wait-Job -Job $job -Timeout $GracefulSeconds | Out-Null; Remove-Job -Job $job -Force -ErrorAction SilentlyContinue }
    }
    $vm = Get-VM -Name $VMName -ErrorAction SilentlyContinue
    if ($vm -and $vm.State -ne 'Off') { Stop-VM -VM $vm -TurnOff -Force -ErrorAction SilentlyContinue }
    $deadline = (Get-Date).AddSeconds(60)
    while ((Get-Date) -lt $deadline) {
        $vm = Get-VM -Name $VMName -ErrorAction SilentlyContinue
        if (-not $vm -or $vm.State -eq 'Off') { return }
        Start-Sleep -Milliseconds 500
    }
    throw "La VM $VMName ne s'arrête pas."
}

function Remove-KaputSession {
    # Détruit la VM et tout ce qu'elle a produit sur l'hôte. Renvoie le rapport de vérification.
    param([Parameter(Mandatory)][string]$VMName, [string]$SessionDir, [int]$GracefulSeconds = 15)
    $report = [ordered]@{}
    $vm = Get-VM -Name $VMName -ErrorAction SilentlyContinue
    $vmId = $null
    if ($vm) {
        $vmId = $vm.Id
        if (-not $SessionDir) { $SessionDir = Split-Path -Parent $vm.Path }
        Get-Process -Name vmconnect -ErrorAction SilentlyContinue | Where-Object {
            try { $_.MainWindowTitle -like "*$VMName*" } catch { $false }
        } | Stop-Process -Force -ErrorAction SilentlyContinue
        Stop-KaputVm -VMName $VMName -GracefulSeconds $GracefulSeconds
        Remove-VM -VM (Get-VM -Name $VMName) -Force
    }
    $report['VM supprimée'] = -not (Get-VM -Name $VMName -ErrorAction SilentlyContinue)

    if ($vmId) {
        $connectCfg = Get-KaputVmConnectConfigPath -VMId $vmId
        Remove-Item -LiteralPath $connectCfg -Force -ErrorAction SilentlyContinue
        $report['Réglages VMConnect supprimés'] = -not (Test-Path -LiteralPath $connectCfg)
    }

    if ($SessionDir -and (Test-Path -LiteralPath $SessionDir)) {
        for ($i = 0; $i -lt 20 -and (Test-Path -LiteralPath $SessionDir); $i++) {
            try { Remove-Item -LiteralPath $SessionDir -Recurse -Force -ErrorAction Stop } catch { Start-Sleep -Seconds 1 }
        }
    }
    $report['Disque, configuration et état de la VM supprimés'] = -not ($SessionDir -and (Test-Path -LiteralPath $SessionDir))
    return $report
}

function Test-KaputMutexHeld {
    # Vrai si un autre processus Kaput détient ce verrou (session en cours ou mise à jour en cours).
    param([Parameter(Mandatory)][string]$Name)
    $m = New-Object System.Threading.Mutex($false, $Name)
    try {
        $got = $false
        try { $got = $m.WaitOne(0) } catch [System.Threading.AbandonedMutexException] { $got = $true }
        if ($got) { $m.ReleaseMutex(); return $false }
        return $true
    } finally { $m.Dispose() }
}

function Remove-KaputOrphans {
    # Nettoie les sessions laissées par un arrêt brutal (plantage, coupure de courant), sans jamais
    # toucher à une session ou à une mise à jour en cours dans un autre processus.
    param([switch]$SessionsOnly, [switch]$BuildOnly)
    $cfg = Get-KaputConfig
    $found = 0
    $sessionBusy = Test-KaputMutexHeld -Name 'Global\Kaput-Session'
    $buildBusy = Test-KaputMutexHeld -Name 'Global\Kaput-Build'
    foreach ($vm in Get-VM -ErrorAction SilentlyContinue) {
        $isSession = $vm.Name -like "$($script:VmNamePrefix)*"
        $isBuild = $vm.Name -eq $script:BuildVmName
        if ($isSession -and ($BuildOnly -or $sessionBusy)) { continue }
        if ($isBuild -and ($SessionsOnly -or $buildBusy)) { continue }
        if (-not ($isSession -or $isBuild)) { continue }
        Write-KaputLog "Session orpheline détectée ($($vm.Name)) : destruction." 'WARN'
        Remove-KaputSession -VMName $vm.Name -GracefulSeconds 0 | Out-Null
        $found++
    }
    if ($BuildOnly -or $sessionBusy) { return $found }
    if (Test-Path -LiteralPath $cfg.SessionsDir) {
        foreach ($d in Get-ChildItem -LiteralPath $cfg.SessionsDir -Directory -ErrorAction SilentlyContinue) {
            Remove-Item -LiteralPath $d.FullName -Recurse -Force -ErrorAction SilentlyContinue
            $found++
        }
    }
    # Réglages VMConnect de VM Kaput qui n'existent plus.
    $dir = Join-Path $env:APPDATA 'Microsoft\Windows\Hyper-V\Client\1.0'
    if (Test-Path -LiteralPath $dir) {
        foreach ($f in Get-ChildItem -LiteralPath $dir -Filter 'vmconnect.rdp.*.config' -ErrorAction SilentlyContinue) {
            try {
                [xml]$x = Get-Content -LiteralPath $f.FullName -Raw
                $n = $x.SelectSingleNode("//setting[@name='VmName']/value")
                if ($n -and $n.InnerText -like 'Kaput-*') { Remove-Item -LiteralPath $f.FullName -Force; $found++ }
            } catch { }
        }
    }
    return $found
}

# ---------------------------------------------------------------------------
# Vérification de conformité d'une VM (appelée avant chaque démarrage : fail closed)
# ---------------------------------------------------------------------------
function New-KaputCheck {
    param([string]$Name, [bool]$Pass, [string]$Detail = '')
    [pscustomobject]@{ Test = $Name; Resultat = $(if ($Pass) { 'OK' } else { 'ÉCHEC' }); Pass = $Pass; Detail = $Detail }
}

function Test-KaputVmCompliance {
    param([Parameter(Mandatory)][string]$VMName, [int]$ExpectedAclCount = 0)
    $cfg = Get-KaputConfig
    $vm = Get-VM -Name $VMName
    $r = @()
    $r += New-KaputCheck 'VM de génération 2' ($vm.Generation -eq 2)
    $fw = Get-VMFirmware -VM $vm
    $r += New-KaputCheck 'Démarrage sécurisé actif' ($fw.SecureBoot -eq 'On')
    $r += New-KaputCheck 'Points de contrôle (snapshots) désactivés' ($vm.CheckpointType -eq 'Disabled')
    $r += New-KaputCheck 'Pas de sauvegarde de l''état à l''arrêt de Windows' ($vm.AutomaticStopAction -eq 'TurnOff')
    $r += New-KaputCheck 'Mémoire fixe (pas de ballon)' (-not (Get-VMMemory -VM $vm).DynamicMemoryEnabled)
    $r += New-KaputCheck 'Virtualisation imbriquée désactivée' (-not (Get-VMProcessor -VM $vm).ExposeVirtualizationExtensions)
    $r += New-KaputCheck 'Aucun lecteur DVD' (@(Get-VMDvdDrive -VM $vm -ErrorAction SilentlyContinue).Count -eq 0)
    $disks = @(Get-VMHardDiskDrive -VM $vm)
    $r += New-KaputCheck 'Un seul disque (disque de session)' ($disks.Count -eq 1)
    $r += New-KaputCheck 'Aucun disque physique transmis' (@($disks | Where-Object { $_.DiskNumber -ne $null }).Count -eq 0)
    $pci = @(); if (Get-Command Get-VMAssignableDevice -ErrorAction SilentlyContinue) { $pci = @(Get-VMAssignableDevice -VM $vm -ErrorAction SilentlyContinue) }
    $r += New-KaputCheck 'Aucun périphérique PCI transmis' ($pci.Count -eq 0)
    $gpu = @(); if (Get-Command Get-VMGpuPartitionAdapter -ErrorAction SilentlyContinue) { $gpu = @(Get-VMGpuPartitionAdapter -VM $vm -ErrorAction SilentlyContinue) }
    $r += New-KaputCheck 'Aucune partition GPU' ($gpu.Count -eq 0)
    $com = @(Get-VMComPort -VM $vm -ErrorAction SilentlyContinue | Where-Object { $_.Path })
    $r += New-KaputCheck 'Aucun port série connecté' ($com.Count -eq 0)
    $tpm = $null; try { $tpm = Get-VMSecurity -VM $vm -ErrorAction Stop } catch { }
    $r += New-KaputCheck 'Pas de TPM virtuel' (-not ($tpm -and $tpm.TpmEnabled))

    $enabled = @(Get-VMIntegrationService -VM $vm | Where-Object { $_.Enabled })
    $onlyShutdown = ($enabled.Count -le 1) -and (@($enabled | Where-Object { $_.Id -notlike "*$($script:ShutdownServiceGuid)" }).Count -eq 0)
    $r += New-KaputCheck 'Services d''intégration : seul « Arrêt » actif' $onlyShutdown (($enabled | ForEach-Object { $_.Name }) -join ', ')

    $nics = @(Get-VMNetworkAdapter -VM $vm)
    $r += New-KaputCheck 'Une seule carte réseau' ($nics.Count -eq 1)
    if ($nics.Count -eq 1) {
        $n = $nics[0]
        $r += New-KaputCheck 'Carte réseau sur le commutateur isolé Kaput' ($n.SwitchName -eq $cfg.SwitchName)
        $r += New-KaputCheck 'Usurpation d''adresse MAC interdite' ($n.MacAddressSpoofing -eq 'Off')
        $r += New-KaputCheck 'Protection DHCP et routeur active' (($n.DhcpGuard -eq 'On') -and ($n.RouterGuard -eq 'On'))
        $r += New-KaputCheck 'Pas de recopie de port' ($n.PortMirroringMode -eq 'None')
    }
    $acl = @(Get-VMNetworkAdapterExtendedAcl -VMName $VMName -ErrorAction SilentlyContinue)
    $r += New-KaputCheck 'Règles réseau Hyper-V appliquées' ($acl.Count -ge [Math]::Max(5, $ExpectedAclCount)) "$($acl.Count) règles"
    $denyLan = @($acl | Where-Object { $_.Action -eq 'Deny' -and $_.Direction -eq 'Outbound' -and $_.RemoteIPAddress -eq '192.168.0.0/16' })
    $denyHost = @($acl | Where-Object { $_.Action -eq 'Deny' -and $_.Direction -eq 'Outbound' -and $_.RemoteIPAddress -eq '10.0.0.0/8' })
    $r += New-KaputCheck 'VM → Windows et VM → LAN refusés' (($denyLan.Count -eq 1) -and ($denyHost.Count -eq 1))
    $r += New-KaputCheck 'Mode session améliorée via socket Hyper-V' ($vm.EnhancedSessionTransportType -eq 'HvSocket')
    $bad = @(Test-KaputVmConnectConfigSafe -VMId $vm.Id)
    $r += New-KaputCheck 'VMConnect : presse-papiers, lecteurs, imprimantes, USB, micro, cartes à puce désactivés' ($bad.Count -eq 0) ($bad -join ', ')
    return $r
}

function Test-KaputHostCompliance {
    $cfg = Get-KaputConfig
    $r = @()
    $sw = Get-VMSwitch -Name $cfg.SwitchName -ErrorAction SilentlyContinue
    $r += New-KaputCheck 'Commutateur Kaput interne (non relié au réseau physique)' ($sw -and $sw.SwitchType -eq 'Internal')
    $nat = Get-NetNat -Name $cfg.NatName -ErrorAction SilentlyContinue
    $r += New-KaputCheck 'NAT Kaput présent' ($nat -and $nat.InternalIPInterfaceAddressPrefix -eq $cfg.SubnetCidr)
    foreach ($c in 'ms_server', 'ms_msclient', 'ms_tcpip6') {
        $b = Get-NetAdapterBinding -Name $cfg.HostAlias -ComponentID $c -ErrorAction SilentlyContinue
        $label = @{ ms_server = 'Partage de fichiers Windows'; ms_msclient = 'Client réseau Windows'; ms_tcpip6 = 'IPv6' }[$c]
        $r += New-KaputCheck "$label désactivé sur l'interface Kaput" (-not ($b -and $b.Enabled))
    }
    if ($cfg.HostFirewallBlock) {
        $fr = Get-NetFirewallRule -Name 'Kaput-Block-VM-To-Host' -ErrorAction SilentlyContinue
        $r += New-KaputCheck 'Pare-feu Windows : VM → Windows bloqué' ($fr -and $fr.Enabled -eq 'True' -and $fr.Action -eq 'Block')
    }
    $info = Get-KaputBaseInfo
    $r += New-KaputCheck 'Image de base présente' ($null -ne $info)
    if ($info) {
        $age = ((Get-Date) - [DateTime]$info.Created).TotalDays
        $r += New-KaputCheck "Image de base récente (< $($cfg.BaseMaxAgeDays) jours)" ($age -lt $cfg.BaseMaxAgeDays) ('{0:N1} jours' -f $age)
        $ro = (Get-Item -LiteralPath $info.Path).IsReadOnly
        $r += New-KaputCheck 'Image de base en lecture seule' $ro
    }
    $task = Get-ScheduledTask -TaskName 'Kaput-Update' -ErrorAction SilentlyContinue
    $r += New-KaputCheck 'Mises à jour automatiques programmées (recommandé)' ($null -ne $task -and $task.State -ne 'Disabled')
    $leftover = @(Get-VM -ErrorAction SilentlyContinue | Where-Object { $_.Name -like "$($script:VmNamePrefix)*" })
    $r += New-KaputCheck 'Aucune session résiduelle' ($leftover.Count -eq 0)
    $bl = $null; try { $bl = Get-BitLockerVolume -MountPoint $env:SystemDrive -ErrorAction Stop } catch { }
    $r += New-KaputCheck 'Disque système chiffré (BitLocker) — recommandé' ($bl -and $bl.ProtectionStatus -eq 'On') 'sans chiffrement, des traces peuvent subsister sur le disque'
    return $r
}

function Remove-KaputStaleBases {
    # Supprime les anciennes images de base qui ne servent plus à aucune session.
    $cfg = Get-KaputConfig
    $info = $null; try { $info = Get-KaputBaseInfo } catch { }
    foreach ($f in Get-ChildItem -LiteralPath $cfg.BaseDir -Filter 'kaput-base-*.vhdx' -ErrorAction SilentlyContinue) {
        if ($info -and $f.Name -eq $info.File) { continue }
        try { $f.IsReadOnly = $false; Remove-Item -LiteralPath $f.FullName -Force -ErrorAction Stop }
        catch { $f.IsReadOnly = $true }   # encore utilisée par une session : ce sera pour la prochaine fois
    }
}

function Get-KaputUpdateStatus {
    $cfg = Get-KaputConfig
    $p = Join-Path $cfg.BaseDir 'update-status.json'
    if (-not (Test-Path -LiteralPath $p)) { return $null }
    try { return Get-Content -LiteralPath $p -Raw | ConvertFrom-Json } catch { return $null }
}

function Set-KaputKeepAwake {
    # Empêche la veille et la veille prolongée pendant une session : la RAM de la VM n'est pas écrite
    # dans hiberfil.sys. Une veille forcée (batterie critique) reste possible : voir le README.
    param([bool]$Enabled)
    if (-not ('Kaput.Power' -as [type])) {
        Add-Type -Namespace Kaput -Name Power -MemberDefinition '[DllImport("kernel32.dll")] public static extern uint SetThreadExecutionState(uint esFlags);'
    }
    $flags = if ($Enabled) { [uint32]2147483649 } else { [uint32]2147483648 }   # ES_CONTINUOUS (| ES_SYSTEM_REQUIRED)
    [void][Kaput.Power]::SetThreadExecutionState($flags)
}

Export-ModuleMember -Function *-Kaput*, Test-KaputMutexHeld, Remove-KaputStaleBases, ConvertTo-KaputVmConnectXml, Assert-KaputNoReparsePoint, Test-IPv4InPrefix, Test-KaputPrivateIPv4, Get-KaputDeniedIPv4Ranges, Add-KaputVhdFooter, New-KaputCheck
