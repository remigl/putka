# Configuration de Kaput (edition Hyper-V).
# Ce fichier est lu par tous les scripts. Il est installe dans C:\Program Files\Kaput\config\
# (modifiable uniquement par un administrateur).
@{
    # --- Reseau isole -------------------------------------------------------
    # Sous-reseau prive reserve a la VM. Il ne doit pas chevaucher votre LAN.
    SubnetPrefix   = '10.254.254.0'
    PrefixLength   = 24
    HostIp         = '10.254.254.1'     # adresse de Windows sur le commutateur Kaput (passerelle NAT)
    GuestIp        = '10.254.254.2'     # adresse fixe de la VM
    BuildGuestIp   = '10.254.254.3'     # adresse de la VM de mise à jour (peut tourner pendant une session)
    SwitchName     = 'KaputSwitch'
    NatName        = 'KaputNAT'

    # Resolveurs DNS publics utilises PAR LA VM (DNS-over-TLS). Windows ne fournit aucun DNS.
    DnsServers     = @('9.9.9.9', '149.112.112.112')
    DnsTlsName     = 'dns.quad9.net'
    DohUrl         = 'https://dns.quad9.net/dns-query'

    # Ajoute une regle de refus pour l'IP publique de sortie (interface du routeur via hairpin NAT).
    BlockPublicIp  = $true

    # Regle de pare-feu Windows bloquant tout trafic entrant depuis la VM vers Windows.
    HostFirewallBlock = $true

    # --- VM ---------------------------------------------------------------
    CpuCount       = 4
    MemoryGB       = 4
    DiskGB         = 16
    DesktopWidth   = 1600
    DesktopHeight  = 900
    KeyboardLayout = 'be'               # disposition XKB dans la VM (be, fr, ch, us...)
    Locale         = 'fr_BE.UTF-8'

    # --- Image de base ----------------------------------------------------
    RootDir        = 'C:\ProgramData\Kaput'
    ImageBaseUrl   = 'https://cloud.debian.org/images/cloud/trixie/latest/'
    ImageFileName  = 'debian-13-generic-amd64.raw'
    ChecksumFile   = 'SHA512SUMS'
    # Optionnel : épingler l'empreinte SHA-512 attendue (vérifiée hors ligne). Vide = confiance HTTPS.
    ImageSha512    = ''
    # Mises à jour automatiques : une tâche Windows reconstruit l'image en arrière-plan.
    UpdateIntervalDays = 6              # âge à partir duquel la tâche quotidienne reconstruit l'image
    BaseMaxAgeDays = 7                  # au-delà : avertissement et mise à jour lancée en arrière-plan
    BaseHardMaxAgeDays = 14             # au-delà : mise à jour obligatoire avant toute session
    ProvisionTimeoutMinutes = 45

    # --- Destruction ------------------------------------------------------
    RetrimAfterSession = $true          # demande au SSD d'effacer les blocs liberes (TRIM)
}
