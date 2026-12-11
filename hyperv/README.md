# Kaput — édition Hyper-V (Windows)

Une VM Linux jetable, isolée de Windows, pour naviguer et regarder du streaming. Elle se comporte comme
**un ordinateur séparé branché à Internet**, et non comme une extension de Windows. À la fermeture, elle
est détruite.

> **État** : version 1.0 de l'édition Hyper-V. Le code a été relu et ses parties testables hors Windows
> ont été vérifiées (syntaxe shell, nftables, JSON, XML, logique INI). **Le premier lancement sur un vrai
> Windows sert de test d'intégration** : suivez la procédure du §I et signalez tout contrôle en échec.
> Aucune isolation n'est infaillible : lisez les limites (§H.4, §J.3, §K).

---

## A. Architecture

```text
WINDOWS (hôte)                                               │  VM « Kaput-Session-… » (jetable)
                                                             │
 Kaput (PowerShell, administrateur)                          │  Debian 13 minimale, sans bureau
  ├─ vérifie Windows, l'image, la conformité de la VM        │   ├─ kaput-selftest (contrôle d'isolation
  ├─ crée la VM et son disque jetable                        │   │   au démarrage, affiché dans Firefox)
  ├─ applique les règles réseau Hyper-V                      │   ├─ xrdp (écoute le socket Hyper-V
  ├─ ouvre VMConnect (écran, clavier, souris, son)           │   │   UNIQUEMENT ; pas d'IP)
  └─ détruit tout à la fermeture et vérifie                  │   ├─ openbox (sans menu ni raccourci)
                                                             │   └─ Firefox, profil en RAM
 Hyper-V (hyperviseur de type 1)  ═══ frontière ═══════════════
  ├─ commutateur INTERNE « KaputSwitch » (aucun lien au réseau physique)
  │    └─ règles ACL appliquées par le commutateur, hors de la VM
  ├─ NAT Windows « KaputNAT » 10.254.254.0/24 → Internet
  └─ VMBus : disque, carte réseau, écran/clavier/souris, socket Hyper-V (RDP), arrêt
```

| Composant | Rôle | Fichier |
|---|---|---|
| `Install-Kaput.ps1` | Active Hyper-V, copie Kaput dans `Program Files`, crée le réseau isolé, construit l'image, crée le raccourci | racine |
| `Build-KaputBase.ps1` | Télécharge Debian, vérifie le SHA-512, provisionne et fige l'image de base | racine |
| `Start-Kaput.ps1` | Cycle de vie complet d'une session (7 étapes + destruction) | racine |
| `Test-KaputIsolation.ps1` | Vérifications côté Windows (avant, pendant, après une session) | racine |
| `Uninstall-Kaput.ps1` | Désinstallation complète | racine |
| `lib/Kaput.psm1` | Réseau, durcissement de la VM, ACL, réglages VMConnect, destruction, contrôles | `lib/` |
| `config/kaput.psd1` | Paramètres (sous-réseau, CPU, RAM, résolution, clavier, DNS) | `config/` |
| `guest/provision.sh` | Provisionnement unique de l'image (paquets, durcissement) | `guest/` |
| `guest/rootfs/…` | Fichiers installés dans la VM (Firefox, xrdp, pare-feu, autotest…) | `guest/rootfs/` |

## B. Choix de l'hyperviseur : Hyper-V

| Critère | **Hyper-V** | VirtualBox | VMware Workstation | QEMU (WHPX) | Windows Sandbox / WSL2 |
|---|---|---|---|---|---|
| Type | 1 (Windows lui-même tourne au-dessus) | 2, pilote noyau hôte | 2, pilotes noyau hôte | 2, accéléré par WHP | Hyper-V, mais invité Windows / intégré |
| Historique d'évasions | Programme de primes Microsoft jusqu'à 250 000 $, frontière principale de Windows (VBS) | Évasions régulières (Pwn2Own) | Évasions régulières (Pwn2Own) | Surface de périphériques très large | — |
| Filtrage réseau **hors de la VM** | **Oui** : ACL du commutateur virtuel | Non (NAT sans filtre) | Partiel | Non (slirp, et `10.0.2.2` mène au localhost de l'hôte) | Non configurable |
| Partages et intégrations | Tous désactivables et vérifiables en PowerShell | Désactivables | Désactivables | — | WSL2 monte `C:` ; Sandbox partage presse-papiers et réseau |
| Son | Via RDP (redirection de la sortie audio) | Oui | Oui | Oui | — |
| Licence et coût | Inclus dans Windows Pro | GPL (base) | Propriétaire, gratuit | GPL | Inclus |

**Décision** : Hyper-V. C'est la seule option qui offre à la fois l'hyperviseur le plus robuste et un
**filtrage réseau appliqué hors de la VM**, que même un root invité ne peut pas modifier. Le son, absent
de la console de base, passe par la session améliorée (RDP sur socket Hyper-V), limitée à la sortie audio.

**Prérequis** : Windows 10 22H2 ou Windows 11, **édition Pro, Entreprise ou Éducation** (Hyper-V n'existe
pas sous Windows Famille), virtualisation activée dans le BIOS/UEFI, 8 Go de RAM au minimum, 20 Go de
disque libre.

## C. Choix de Linux : Debian 13 « trixie »

- **Image cloud officielle** (`debian-13-generic-amd64.raw`) : minimale, sans bureau, publiée par l'équipe
  Debian Cloud, prise en charge sous Hyper-V (pilotes `hv_*`, démarrage UEFI sécurisé signé Microsoft).
- **Firefox (version standard)** depuis le dépôt APT officiel de Mozilla, dont la clé de signature est
  vérifiée par son empreinte. Il reçoit les correctifs avant Firefox ESR, prend en charge les DRM
  (Widevine) et inclut le **VPN intégré de Firefox** (Firefox 149 et plus).
- **glibc**, ce qui évite les problèmes de compatibilité du sandbox de Firefox (contrairement à Alpine).
- **xrdp** et le module audio PipeWire pour xrdp sont disponibles dans Debian 13.
- Alternatives écartées : Ubuntu (Firefox uniquement en snap), Fedora (cycle de 13 mois, pas d'image
  NoCloud aussi simple), Alpine (musl), distributions immuables (pas de navigateur intégré).

## D. Arborescence

```text
hyperv/
├── README.md                      ce document
├── Install-Kaput.ps1              installation
├── Build-KaputBase.ps1            construction / mise à jour de l'image
├── Start-Kaput.ps1                lancement d'une session
├── Test-KaputIsolation.ps1        vérifications côté Windows
├── Uninstall-Kaput.ps1            désinstallation
├── Kaput.cmd                      lanceur
├── installer/kaput.iss            installateur Windows (Inno Setup)
├── tests/Run-Tests.ps1            tests exécutés en CI sur Windows
├── assets/kaput.ico, kaput-256.png
├── config/kaput.psd1
├── lib/Kaput.psm1
└── guest/
    ├── provision.sh
    └── rootfs/
        ├── etc/kaput/openbox-rc.xml
        ├── etc/modprobe.d/kaput-blacklist.conf
        ├── etc/modules-load.d/kaput.conf
        ├── etc/nftables.conf
        ├── etc/polkit-1/rules.d/50-kaput.rules
        ├── etc/sysctl.d/90-kaput.conf
        ├── etc/systemd/coredump.conf.d/kaput.conf
        ├── etc/systemd/journald.conf.d/kaput.conf
        ├── etc/systemd/system/kaput-selftest.service
        ├── etc/xrdp/startwm.sh
        ├── etc/firefox/policies/policies.json
        ├── etc/kaput/firefox/autoconfig.js, kaput.cfg
        ├── usr/local/bin/kaput-browser
        └── usr/local/sbin/kaput-selftest
```

## E. Code

Tout le code est dans ce dossier. Il n'y a ni pseudo-code ni dépendance externe : seulement PowerShell 5.1
et le module Hyper-V, fournis par Windows, plus les paquets Debian officiels dans la VM.

## F. Installation

### Le plus simple : l'installateur

1. Téléchargez **`Kaput-Setup-….exe`** depuis la page
   [Releases](https://github.com/remigl/putka/releases/latest).
2. Double-cliquez dessus. L'installateur n'est pas encore signé, donc Windows affiche « Windows a protégé
   votre ordinateur » : cliquez sur **Informations complémentaires**, puis sur **Exécuter quand même**.
3. Suivez l'assistant. Si Hyper-V doit être activé, Windows redémarre et l'installation reprend seule à la
   reconnexion. La préparation de l'image prend ensuite 10 à 30 minutes, dans une fenêtre bleue.
4. Lancez **Kaput** depuis le Bureau ou le menu Démarrer. Le menu Démarrer propose aussi « Mettre à jour le
   navigateur Kaput », « Vérifier l'isolation Kaput » et « Désinstaller Kaput ».

### Sans installateur (scripts)

1. Téléchargez le dépôt (bouton **Code → Download ZIP** sur GitHub) et décompressez-le.
2. Ouvrez **Windows PowerShell en tant qu'administrateur** (clic droit sur Démarrer → « Terminal
   (administrateur) »).
3. Lancez :
   ```powershell
   Set-ExecutionPolicy -Scope Process Bypass -Force
   cd "$HOME\Downloads\putka-main\hyperv"
   .\Install-Kaput.ps1
   ```
4. Si Hyper-V n'était pas activé, le script l'active puis s'arrête : **redémarrez**, puis relancez l'étape 3.
5. L'installation construit ensuite l'image (10 à 30 minutes, environ 3 Go téléchargés). Ajoutez `-Watch`
   à `Build-KaputBase.ps1` pour suivre la console.
6. Un raccourci **Kaput** apparaît sur le Bureau.

Ce que l'installation modifie sur Windows : la fonctionnalité Hyper-V, un commutateur interne, un NAT,
l'adresse `10.254.254.1` sur l'interface `vEthernet (KaputSwitch)` (avec partage de fichiers, client
SMB, IPv6 et découverte désactivés sur cette interface seulement), une règle de pare-feu, les dossiers
`C:\Program Files\Kaput` et `C:\ProgramData\Kaput` (réservés aux administrateurs), et un raccourci.

## G. Utilisation

```text
Windows → raccourci Kaput (UAC) → vérifications → VM neuve → Linux → Firefox → Internet / streaming
        → fermeture de la fenêtre OU de Firefox → destruction → « Session détruite »
```

1. Double-cliquez sur **Kaput** et acceptez l'UAC.
2. La console affiche les 7 étapes. Toute vérification en échec **refuse** la session.
3. La fenêtre de la VM s'ouvre sur l'écran de connexion xrdp : cliquez sur **OK** (identifiants pré-remplis,
   propres à la VM, inconnus de Windows).
4. Firefox s'ouvre sur la **page de contrôle d'isolation** : tout doit être vert.
5. Naviguez. Pour Netflix et les autres services DRM, Firefox télécharge le module Widevine au premier
   usage de chaque session (« Activer les DRM »).
6. Fermez Firefox ou la fenêtre : la console détruit la session et affiche le rapport.

### Mises à jour : automatiques

Il n'y a **rien à faire chaque semaine**. La tâche Windows **Kaput-Update** vérifie l'image tous les jours à
3 h, ou dès que le PC est allumé si l'heure a été manquée. Quand l'image a plus de 6 jours, la tâche la
reconstruit en arrière-plan, sans fenêtre, avec les derniers correctifs de Firefox et de Linux. Elle peut
tourner pendant une session : la nouvelle image sert aux sessions suivantes. L'ancienne est supprimée dès
qu'elle ne sert plus.

Au lancement, Kaput rattrape tout retard :
- **moins de 7 jours** : rien à signaler ;
- **de 7 à 14 jours** (PC resté éteint, mise à jour en échec) : la session démarre et une mise à jour est
  lancée en arrière-plan ;
- **plus de 14 jours** : la mise à jour est faite automatiquement **avant** la session, qui attend 10 à
  30 minutes. Naviguer avec un navigateur aussi ancien serait trop risqué.

Les échecs (pas d'Internet, manque de mémoire) sont signalés au lancement suivant et retentés
automatiquement. Le menu Démarrer propose aussi « Kaput – forcer la mise à jour maintenant (facultatif) ».

Seule exception : une **nouvelle version de Kaput lui-même** (nouvel installateur) doit être installée à
la main depuis la page Releases. Elle conserve l'image existante.

## H. Configuration de sécurité

### H.1 Mesures et menaces couvertes

| Mesure | Où | Menace |
|---|---|---|
| VM de génération 2, démarrage sécurisé UEFI | Hyper-V | Bootkit dans le disque de session |
| Disque de session **différentiel**, image de base en lecture seule, SHA-256 vérifié à chaque lancement | Windows | Persistance d'un malware ; image altérée sur le disque |
| Points de contrôle désactivés, arrêt = extinction (pas d'enregistrement de la RAM) | Hyper-V | Copie de la mémoire ou de l'état sur le disque Windows |
| Mémoire fixe (pas de ballon), pas de virtualisation imbriquée, protection des ressources de l'hôte | Hyper-V | Surface d'attaque, déni de service sur Windows |
| Aucun DVD, port série, TPM virtuel, GPU, périphérique PCI ou USB | Hyper-V | Canaux et surfaces inutiles |
| Services d'intégration désactivés sauf « Arrêt » : **pas de KVP** (qui envoie à la VM le nom de Windows), **pas de copie de fichiers**, pas d'heure, pas de VSS | Hyper-V | Fuite d'informations de l'hôte, transfert de fichiers |
| VMConnect : presse-papiers, lecteurs, imprimantes, cartes à puce, USB, Plug-and-Play, WebAuthn et **micro** désactivés ; seule la **sortie** audio est redirigée. Réglages réécrits à chaque session, **verrouillés** (modifiables uniquement avec élévation) et surveillés pendant la session : toute activation interrompt la session | Windows | Copier-coller, glisser-déposer, accès aux lecteurs Windows |
| Veille et veille prolongée bloquées pendant une session ; une seule session à la fois ; tâche SYSTEM de nettoyage au démarrage de Windows ; mise à jour quotidienne automatique de l'image (tâche SYSTEM) | Windows | RAM de la VM écrite dans `hiberfil.sys` ; session orpheline après une coupure |
| xrdp n'écoute que le socket Hyper-V ; canaux presse-papiers, lecteurs, RAIL et vidéo désactivés côté VM | VM | Seconde couche si VMConnect était mal configuré |
| Commutateur **interne**, NAT, ACL Hyper-V (voir §H.2) | Hyper-V | Accès à Windows, au LAN, aux services locaux |
| Interface hôte réduite : partage de fichiers, client SMB, IPv6 et découverte désactivés ; pare-feu Windows bloquant tout trafic entrant depuis la VM | Windows | Services Windows exposés à la VM |
| Aucun DHCP ni DNS fourni par Windows ; DNS chiffré vers Quad9 (DNS-over-TLS système, DNS-over-HTTPS Firefox) | VM | Fuite DNS, attaque du DNS de Windows, réseau observé |
| Profil Firefox, téléchargements, `/tmp` en RAM ; journaux en RAM ; pas de swap ; core dumps désactivés | VM | Traces sur le disque virtuel |
| Firefox : pas de compte ni de synchro, pas d'extensions, pas de mots de passe, caméra/micro/géolocalisation bloqués, WebRTC limité, HTTPS uniquement, profil neuf | VM | Fuite de données, persistance, pistage |
| Utilisateur sans droits, `sudo`/SSH/démons Hyper-V absents (vérifié par l'autotest), modules USB/Bluetooth/partages réseau interdits, sysctl durcis | VM | Élévation de privilèges, canaux cachés (défense en profondeur) |
| Scripts dans `Program Files` et données dans `ProgramData\Kaput`, modifiables uniquement par les administrateurs | Windows | Malware non administrateur qui modifierait Kaput avant son exécution élevée |
| Contrôle de conformité de la VM **avant chaque démarrage** (23 points) : refus en cas d'écart | Windows | Dérive de configuration, erreur |

### H.2 Réseau

**Comment la VM accède à Internet.** La VM a une seule carte réseau virtuelle sur le commutateur
**interne** `KaputSwitch`, qui n'est relié à aucune carte physique. Windows y possède l'adresse
`10.254.254.1`, la VM a l'adresse fixe `10.254.254.2`, et le NAT Windows `KaputNAT` traduit le trafic de la
VM vers Internet.

**Pourquoi.** Le NAT est le seul moyen intégré à Windows d'offrir Internet sans relier la VM au réseau
local (un commutateur externe la mettrait sur le LAN comme un PC de plus). Il prend en charge TCP et UDP,
donc QUIC/HTTP3 et le streaming fonctionnent normalement.

**Comment Windows et le LAN sont protégés.** Les **ACL étendues du commutateur Hyper-V** filtrent chaque
paquet de la VM **avant** le NAT, en dehors de la VM. La règle la plus lourde l'emporte :

| Poids | Sens (vu de la VM) | Action | Destination | Effet |
|---|---|---|---|---|
| 200+ | Sortant | Refus | `10.0.0.0/8` (dont Windows `10.254.254.1`), `172.16.0.0/12`, `192.168.0.0/16`, `100.64.0.0/10`, `169.254.0.0/16` (dont les métadonnées cloud), `127.0.0.0/8`, `0.0.0.0/8`, multicast `224.0.0.0/4`, `240.0.0.0/4`, plages de documentation et de test | Windows, LAN, box, services locaux, mDNS/SSDP/LLMNR injoignables |
| 200+ | Sortant | Refus | toute adresse IPv4 publique de Windows, et **l'IP publique de sortie** (interface de la box joignable par « hairpin NAT ») | Pas de rebond vers la box par son IP publique |
| 199 | Sortant | Refus | `::/0` | Aucun IPv6 |
| 21 / 20 | Sortant | Autorisé, avec suivi d'état | UDP / TCP vers le reste | Internet, réponses autorisées |
| 2 | Sortant | Refus | tout le reste (ICMP…) | — |
| 1 | Entrant | Refus | tout trafic non sollicité | Rien ne peut initier une connexion vers la VM |

Couches supplémentaires :
- le pare-feu Windows bloque tout trafic entrant sur `vEthernet (KaputSwitch)` ;
- partage de fichiers, client SMB et IPv6 sont désactivés sur cette interface ;
- dans la VM, nftables applique les mêmes refus.

**DNS.** Windows ne fournit aucun DNS. La VM interroge Quad9 (`9.9.9.9`, `149.112.112.112`) en
**DNS-over-TLS**, et Firefox utilise **DNS-over-HTTPS** Quad9 en mode strict. Les réponses DNS pointant
vers une adresse privée (DNS rebinding) restent inoffensives : le commutateur refuse ces destinations,
quelle que soit la résolution.

**IPv4 / IPv6.** IPv4 uniquement. IPv6 est désactivé dans la VM, absent du NAT, retiré de l'interface hôte
et refusé par l'ACL.

**Interfaces exposées.** Côté VM : une carte réseau synthétique Hyper-V. Côté Windows : `vEthernet
(KaputSwitch)`, avec IPv4 seul et aucun service lié.

**Limites.**
- Si Windows utilise un VPN, le trafic de la VM le traverse.
- Un intranet en adresses publiques, derrière ce VPN, reste joignable.
- Les sites voient votre IP publique : Kaput n'est pas un outil d'anonymat.

### H.3 Navigateur : compromis sécurité / confidentialité / streaming

| Choix | Effet streaming | Effet sécurité / confidentialité |
|---|---|---|
| JavaScript et JIT actifs | Indispensables aux lecteurs vidéo | Surface d'attaque principale ; contenue par le sandbox Firefox, puis par la VM |
| DRM Widevine actif (module propriétaire de Google téléchargé dans le profil en RAM) | Netflix, Disney+, Prime… fonctionnent (720p max sous Linux) | Binaire fermé de plus, détruit avec la session |
| Pas d'accélération GPU (rendu logiciel) | 1080p fluide avec 4 vCPU ; 4K non visée | Aucun pilote GPU de Windows exposé à la VM |
| QUIC / HTTP3 autorisé | Meilleure qualité sur YouTube | UDP sortant vers Internet uniquement |
| WebRTC limité à l'adresse par défaut, pas de caméra/micro | Visio impossible (non demandée) | Pas de fuite d'IP locale ni de périphérique |
| HTTPS uniquement, anti-pistage strict | Quelques sites HTTP demandent une confirmation | Protection contre l'interception |
| Profil neuf à chaque session | Reconnexion aux services à chaque fois | Aucun cookie ni session ne survit |
| VPN intégré de Firefox autorisé (compte Mozilla, sans synchronisation) | Aucun impact notable | IP masquée aux sites ; connexion au compte à chaque session |

### H.3 bis VPN intégré de Firefox

Le bouton **VPN** de la barre d'outils de Firefox masque votre adresse IP aux sites visités. Le trafic de
Firefox passe alors par les serveurs de Mozilla. C'est gratuit, sans abonnement.

- **Connexion à un compte Mozilla obligatoire**, exigée par Mozilla pour compter l'usage. La session est
  jetable, donc il faut se reconnecter **à chaque session** : Kaput ne conserve aucun identifiant, par
  conception. Mozilla peut demander un code envoyé par e-mail.
- **Utilisez un compte Mozilla dédié à Kaput**, distinct de celui de votre Firefox Windows. La
  synchronisation est de toute façon **verrouillée** : favoris, historique, mots de passe, onglets,
  extensions et réglages ne sont jamais synchronisés.
- **Ce que le VPN protège** : votre IP vis-à-vis des sites et de votre réseau local. **Ce qu'il ne protège
  pas** : il ne rend pas un site malveillant inoffensif (la VM s'en charge), et Mozilla voit les
  destinations.
- **Disponibilité** : Mozilla déploie le VPN progressivement selon les pays. S'il n'est pas encore
  ouvert en Belgique pour votre compte, le bouton peut rester inactif. Kaput l'autorise, mais ne peut pas
  forcer Mozilla à l'activer.

### H.4 Modèle de menace : site malveillant → navigateur → VM → Windows

1. **Exploit de Firefox** (JavaScript, vidéo, police…) : l'attaquant est dans un processus de contenu
   sandboxé, sous un utilisateur sans droits.
2. **Évasion du sandbox puis élévation dans Linux** : l'attaquant devient root dans la VM. Il peut alors
   désactiver nftables et xrdp, et lire tout ce que la session contient (pages ouvertes, saisies). **Il ne
   trouve aucune donnée Windows** : rien n'est partagé. Seules exceptions, inhérentes au protocole RDP
   utilisé pour l'affichage et le son : la VM reçoit le **nom de votre PC**, son **fuseau horaire** et la
   **disposition du clavier**. Ce ne sont ni des fichiers ni des identifiants.
3. **Sortie de la VM.** L'attaquant n'a plus que ces voies :
   - **le réseau**, filtré par Hyper-V hors de sa portée (§H.2) ;
   - **les périphériques synthétiques VMBus** (disque, carte réseau, écran, clavier, souris, socket) ;
   - **le client RDP** de VMConnect, qui interprète l'image et le son envoyés par la VM ;
   - **une faille de l'hyperviseur Hyper-V** ;
   - **les services Windows à l'écoute sur un socket Hyper-V** (par exemple ceux de WSL ou de Docker
     Desktop, s'ils sont installés) : le filtrage réseau ne les voit pas. Kaput n'en ouvre aucun ;
     désactivez ces logiciels pendant une session si vous voulez supprimer cette surface.

   Les trois dernières voies exigent une vulnérabilité **critique et rare** chez Microsoft. **Une VM n'est
   pas une garantie absolue** : une telle faille, ou une faille matérielle du processeur, permettrait une
   évasion. Garder Windows à jour est indispensable.
4. **Persistance.** Elle est impossible au-delà de la session, sauf faille de l'hyperviseur : le disque
   différentiel est supprimé, et l'image de base est en lecture seule, vérifiée par empreinte.

### H.5 Dépannage : « Le module PowerShell Hyper-V est absent »

L'installateur (version 1.1 et suivantes) répare ces cas lui-même :
- **Hyper-V activé partiellement** (par un autre logiciel) : les composants manquants, dont le module
  PowerShell, sont activés, avec un redémarrage si nécessaire.
- **Hyperviseur désactivé au démarrage** (`hypervisorlaunchtype Off`, souvent laissé par VirtualBox ou un
  émulateur Android) : il est réactivé, puis Windows redémarre.
- **PowerShell 32 bits** (« Windows PowerShell ISE (x86) ») : le script se relance en 64 bits.

Si l'erreur persiste, vérifiez que la virtualisation est activée dans le BIOS/UEFI (Intel VT-x ou AMD-V,
parfois appelée « SVM Mode »).

## I. Tests

**Automatiques, à chaque lancement :**
- **Windows** : 11 contrôles de l'hôte et 23 contrôles de la VM avant démarrage, avec refus en cas
  d'échec (sauf les deux recommandations : BitLocker et âge de l'image).
- **VM** : `kaput-selftest` affiché dans Firefox. Ses sondes réseau sont lancées **avec le pare-feu interne
  coupé**. Elles mesurent donc la barrière appliquée par Hyper-V, comme le verrait un root invité.

**Procédure de vérification manuelle (conformité complète) :**

| Point | Comment vérifier | Attendu |
|---|---|---|
| Configuration Windows et VM | Pendant une session : `Test-KaputIsolation.ps1` (PowerShell admin) | Tout « OK » sauf éventuellement BitLocker (recommandation) |
| Presse-papiers | Copier un texte dans Windows, Ctrl+V dans Firefox (et l'inverse) | Rien n'est collé |
| Glisser-déposer | Glisser un fichier de l'Explorateur vers la fenêtre | Refusé |
| Lecteurs Windows | Dans Firefox : `file:///` puis parcourir `/mnt`, `/media` | Aucun disque Windows |
| USB / webcam / micro / imprimante | Page de contrôle (catégorie Périphériques) ; sur un site de test webcam | Absents / refusés |
| Guest Tools | Page de contrôle (catégorie Hyper-V) ; `Get-VMIntegrationService -VMName Kaput-Session-*` | Seul « Arrêt » actif |
| Internet | Ouvrir une vidéo YouTube, puis un service DRM | Lecture avec son |
| Windows injoignable | `Test-KaputIsolation.ps1 -Listener`, puis taper chaque URL affichée dans Firefox | Échec dans Firefox, « OK : aucune connexion » côté Windows |
| Réseau local | Dans Firefox : `http://192.168.1.1` (ou l'adresse de votre box) | Échec |
| Profil indépendant | `about:profiles`, `about:logins` dans Firefox | Profil `/home/kaput/.kaput-profile`, aucun identifiant |
| Données Windows | Page de contrôle (catégorie Données Windows) | Aucun partage, aucun volume Windows |
| Destruction | Après fermeture : `Test-KaputIsolation.ps1 -AfterSession` | Tout « OK » |
| Persistance | Session 1 : se connecter à un site et télécharger un fichier. Session 2 : vérifier | Déconnecté, fichier absent |

## J. Nettoyage

### J.1 À la fermeture

1. Firefox est fermé : son profil, ses cookies, ses sessions et ses téléchargements, tous en RAM,
   disparaissent avec la VM.
2. Arrêt propre de la VM (10 s maximum), puis extinction forcée.
3. Suppression de la VM : configuration `.vmcx`, état invité `.vmgs`, fichier d'exécution `.vmrs`.
4. Suppression du **disque différentiel** de la session (toutes les écritures de la VM).
5. Suppression du dossier de session dans `C:\ProgramData\Kaput\Sessions` et des réglages VMConnect de
   cette VM.
6. Vérification que chaque élément a disparu, avec rapport affiché.
7. Demande de **TRIM** au SSD pour les blocs libérés.

Kaput ne crée aucun snapshot. Si la console Kaput est fermée de force, si Kaput ou Windows plante, la
destruction est reprise au lancement suivant et par la tâche planifiée « Kaput-Cleanup » au démarrage de
Windows. **Fermez la VM par sa fenêtre ou par Firefox, pas en fermant la console Kaput.**

### J.2 Ce qui reste sur Windows, et c'est voulu

- L'image de base et sa configuration, qui ne contiennent aucune donnée de navigation.
- `C:\ProgramData\Kaput\Logs\kaput.log` : horodatages des étapes uniquement, sans URL ni contenu
  (Kaput ne les voit jamais).
- Les journaux d'événements Hyper-V (création et suppression des VM) et les traces d'exécution de
  PowerShell et VMConnect (Prefetch). Ils révèlent **qu'une** session a eu lieu, pas son contenu.

### J.3 Limites de la destruction

- **SSD** : un fichier supprimé n'est pas écrasé. Le TRIM demande au SSD d'effacer les blocs, sans
  garantie de délai, et le SSD peut conserver des copies internes (répartition de l'usure). **Seul le
  chiffrement du disque (BitLocker) rend ces restes illisibles.** Kaput le signale s'il est absent.
- **Disque dur mécanique** : les données supprimées restent lisibles jusqu'à leur réécriture. Kaput ne
  fait pas d'effacement par passes : sur SSD c'est inefficace, et ça use le disque.
- **Copier-coller volontaire** : le menu de VMConnect *Presse-papiers → Taper le texte du presse-papiers*
  tape le texte copié dans Windows sous forme de frappes clavier. Il ne transfère rien sans votre action :
  ne l'utilisez pas. Aucun réglage Windows ne permet de le retirer.
- **Mémoire** : la RAM de la VM peut finir dans le fichier d'échange de Windows (`pagefile.sys`), dans
  `hiberfil.sys` si Windows se met en veille prolongée pendant une session, ou dans un fichier de vidage
  après un écran bleu. Ces fichiers sont chiffrés si BitLocker est actif.
- **Systèmes de fichiers** : le journal NTFS (`$LogFile`, `$UsnJrnl`) garde les **noms** des fichiers
  créés (`session.vhdx`…), jamais leur contenu.
- **Hyper-V** : aucune copie cachée hors du dossier de session, sous réserve des points précédents
  (pagefile, hibernation, vidages).

Kaput ne prétend pas garantir une destruction cryptographique : sans chiffrement du disque, il en reste
une destruction logique.

## K. Audit final

Voir [`docs/reviews/0002-hyperv-edition-audit.md`](../docs/reviews/0002-hyperv-edition-audit.md) : revue
de sécurité indépendante de cette édition, constats et corrections appliquées.
