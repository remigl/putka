#Requires -Version 5.1
<#
.SYNOPSIS
    Tests automatiques de Kaput, exécutés en CI sur Windows (Windows PowerShell 5.1) avant chaque release.
    Ils ne nécessitent pas Hyper-V : syntaxe de tous les scripts, fonctions réseau, format VHD (monté
    réellement par Windows), réglages VMConnect.
#>
$ErrorActionPreference = 'Stop'
$root = Split-Path -Parent $PSScriptRoot
$failures = 0
function Check([string]$name, [bool]$ok, [string]$detail = '') {
    if ($ok) { Write-Host "[OK]    $name" -ForegroundColor Green }
    else { Write-Host "[ÉCHEC] $name $detail" -ForegroundColor Red; $script:failures++ }
}

Write-Host "PowerShell $($PSVersionTable.PSVersion)"

# 1. Syntaxe de tous les scripts
foreach ($f in Get-ChildItem -Path (Join-Path $root '*') -Recurse -Include *.ps1, *.psm1, *.psd1) {
    $tokens = $null; $errors = $null
    [void][System.Management.Automation.Language.Parser]::ParseFile($f.FullName, [ref]$tokens, [ref]$errors)
    Check "Syntaxe $($f.Name)" ($errors.Count -eq 0) (($errors | ForEach-Object { "L$($_.Extent.StartLineNumber): $($_.Message)" }) -join ' | ')
    $bytes = [IO.File]::ReadAllBytes($f.FullName)
    $hasBom = $bytes.Length -ge 3 -and $bytes[0] -eq 0xEF -and $bytes[1] -eq 0xBB -and $bytes[2] -eq 0xBF
    $hasNonAscii = @($bytes | Where-Object { $_ -gt 127 }).Count -gt 0
    Check "Encodage $($f.Name) (BOM si accents)" ((-not $hasNonAscii) -or $hasBom)
}

# 2. Chargement du module et configuration
Import-Module (Join-Path $root 'lib\Kaput.psm1') -Force
$cfg = Get-KaputConfig
Check 'Configuration lisible' ($cfg.SubnetCidr -eq '10.254.254.0/24')
Check 'Passerelle dans le sous-réseau' (Test-IPv4InPrefix -Ip $cfg.HostIp -Prefix $cfg.SubnetPrefix -Length $cfg.PrefixLength)

Check 'VM de mise à jour sur une autre adresse que les sessions' (($cfg.BuildGuestIp -ne $cfg.GuestIp) -and (Test-IPv4InPrefix -Ip $cfg.BuildGuestIp -Prefix $cfg.SubnetPrefix -Length $cfg.PrefixLength))
Check 'Délais de mise à jour cohérents (6 < 7 < 14 jours)' (($cfg.UpdateIntervalDays -lt $cfg.BaseMaxAgeDays) -and ($cfg.BaseMaxAgeDays -lt $cfg.BaseHardMaxAgeDays))

# Verrou : une mise à jour en cours dans un autre processus doit être détectée.
$name = 'Global\Kaput-Test-' + [Guid]::NewGuid()
Check 'Verrou libre détecté comme libre' (-not (Test-KaputMutexHeld -Name $name))
$job = Start-Job -ScriptBlock { param($n) $m = New-Object System.Threading.Mutex($false, $n); [void]$m.WaitOne(); Start-Sleep -Seconds 20; $m.ReleaseMutex() } -ArgumentList $name
Start-Sleep -Seconds 8
Check 'Verrou tenu par un autre processus détecté' (Test-KaputMutexHeld -Name $name)
Stop-Job $job -ErrorAction SilentlyContinue; Remove-Job $job -Force -ErrorAction SilentlyContinue

# 3. Classification des adresses (ce qui doit être refusé à la VM)
$cases = @{
    '10.254.254.1' = $true; '192.168.1.1' = $true; '172.16.5.4' = $true; '172.31.255.255' = $true
    '172.32.0.1' = $false; '100.64.0.1' = $true; '169.254.169.254' = $true; '127.0.0.1' = $true
    '224.0.0.251' = $true; '239.255.255.250' = $true; '8.8.8.8' = $false; '9.9.9.9' = $false
    '1.1.1.1' = $false; '151.101.1.69' = $false; '0.0.0.0' = $true; '255.255.255.255' = $true
}
foreach ($k in $cases.Keys) { Check "Plage interdite ? $k → $($cases[$k])" ((Test-KaputPrivateIPv4 -Ip $k) -eq $cases[$k]) }

# 4. Conversion image brute → VHD : Windows doit pouvoir monter le résultat
$tmp = Join-Path $env:TEMP ("kaput-test-" + [Guid]::NewGuid())
New-Item -ItemType Directory -Path $tmp | Out-Null
try {
    foreach ($size in 8MB, 3GB) {
        $raw = Join-Path $tmp "disk-$size.raw"
        & fsutil.exe file createnew $raw $size | Out-Null
        Add-KaputVhdFooter -Path $raw
        $vhd = [IO.Path]::ChangeExtension($raw, '.vhd')
        Move-Item -LiteralPath $raw -Destination $vhd
        Check "VHD $size : taille = données + 512 octets" ((Get-Item -LiteralPath $vhd).Length -eq ($size + 512))
        $mounted = $false
        try {
            $img = Mount-DiskImage -ImagePath $vhd -StorageType VHD -NoDriveLetter -PassThru
            $img = Get-DiskImage -ImagePath $vhd
            $mounted = $img.Attached
            Check "VHD $size : monté par Windows" $img.Attached
            Check "VHD $size : taille reconnue" ($img.Size -eq $size) "($($img.Size))"
        } catch {
            Check "VHD $size : monté par Windows" $false $_.Exception.Message
        } finally {
            if ($mounted) { Dismount-DiskImage -ImagePath $vhd | Out-Null }
        }
    }
} finally {
    Remove-Item -LiteralPath $tmp -Recurse -Force -ErrorAction SilentlyContinue
}

# 5. Réglages VMConnect : rien d'autre que la sortie audio
$xmlText = ConvertTo-KaputVmConnectXml -VMName 'Kaput-Session-test' -Width 1600 -Height 900
[xml]$x = $xmlText
$val = { param($n) $x.SelectSingleNode("//setting[@name='$n']/value").InnerText }
Check 'VMConnect : XML valide, 17 réglages' (@($x.SelectNodes('//setting')).Count -eq 17)
foreach ($n in 'ClipboardRedirection', 'PrinterRedirection', 'EnablePrinterRedirection', 'SmartCardsRedirection', 'AudioCaptureRedirectionMode', 'WebAuthnRedirection', 'FullScreen', 'UseAllMonitors') {
    Check "VMConnect : $n = False" ((& $val $n) -eq 'False')
}
foreach ($n in 'RedirectedDrives', 'RedirectedPnpDevices', 'RedirectedUsbDevices') { Check "VMConnect : $n vide" ((& $val $n) -eq '') }
Check 'VMConnect : sortie audio redirigée' ((& $val 'AudioPlaybackRedirectionMode') -eq 'AUDIO_MODE_REDIRECT')
Check 'VMConnect : réglages enregistrés (pas de boîte de dialogue)' (((& $val 'SavedConfigExists') -eq 'True') -and ((& $val 'SaveButtonChecked') -eq 'True'))

# La détection d'une redirection activée doit fonctionner.
$id = [Guid]::NewGuid()
$path = Get-KaputVmConnectConfigPath -VMId $id
New-Item -ItemType Directory -Path (Split-Path -Parent $path) -Force | Out-Null
[IO.File]::WriteAllText($path, $xmlText)
Check 'Surveillance : réglages sûrs reconnus' (@(Test-KaputVmConnectConfigSafe -VMId $id).Count -eq 0)
[IO.File]::WriteAllText($path, ($xmlText -replace '(name="ClipboardRedirection" type="System.Boolean">\s*<value>)False', '${1}True'))
Check 'Surveillance : presse-papiers activé détecté' (@(Test-KaputVmConnectConfigSafe -VMId $id) -contains 'ClipboardRedirection')
Remove-Item -LiteralPath $path -Force

# 6. Fichiers destinés à Linux : fins de ligne LF
foreach ($f in Get-ChildItem -LiteralPath (Join-Path $root 'guest') -Recurse -File) {
    $hasCr = ([IO.File]::ReadAllBytes($f.FullName) -contains 13)
    Check "LF uniquement : $($f.Name)" (-not $hasCr)
}

Write-Host ''
if ($failures -gt 0) { Write-Host "$failures test(s) en échec" -ForegroundColor Red; exit 1 }
Write-Host 'Tous les tests sont réussis' -ForegroundColor Green
exit 0
