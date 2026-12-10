# 0002 — Audit offensif indépendant de l'édition Hyper-V

> Auteur : auditeur de sécurité offensive, indépendant. Je n'ai pas écrit ce code.
> Date : 2026-12-10. Objet : `hyperv/` (README, `lib/Kaput.psm1`, scripts `*.ps1`, `config/kaput.psd1`,
> `guest/provision.sh`, `guest/rootfs/**`), comparé aux exigences de l'utilisateur (priorités :
> isolation > VM compromise > fuites > destruction > Internet > streaming > confort).
> Méthode : revue statique (pas de Windows ni de PowerShell dans le conteneur), tests unitaires en bash
> des fragments shell, environ 10 vérifications en ligne. Aucun fichier existant n'a été modifié.
> Posture : chercher ce qui casse l'isolation ou ce qui ne marchera pas, pas confirmer que c'est bien.

---

## 1. Verdict

**En l'état, Kaput Hyper-V ne fonctionne pas.** Trois bugs certains bloquent tout : l'image de base ne se
construit jamais (B-01 et B-02), et même avec une image, chaque session serait refusée par le contrôle de
conformité (B-03). Le choix d'architecture réseau est bon : commutateur interne, NAT, ACL étendues
appliquées hors de la VM. La documentation Microsoft confirme la sémantique supposée (sens vu de la VM,
poids décroissants, règles avec état). **Je n'ai trouvé aucune rupture d'isolation certaine.** En
revanche, l'isolation du presse-papiers et des imprimantes face à une VM compromise repose
**uniquement** sur un fichier VMConnect non documenté, modifiable sans élévation (HV-01). De plus, le
README affirme à tort que la VM ignore le nom du PC (HV-02).

---

## 2. Constats de sécurité (triés par gravité)

Aucun constat **critical**.

### HIGH

#### HV-01 · Presse-papiers, imprimantes et cartes à puce : une seule barrière, non vérifiée et modifiable sans droits admin
- **Où** : `lib/Kaput.psm1:260-319` (écriture et contrôle du fichier), `Start-Kaput.ps1:99-114` (surveillance),
  `guest/provision.sh:75-78` (canaux xrdp).
- **Scénario** : côté invité, `cliprdr=false` et `rdpdr=false` ne valent rien contre un root invité, qui
  peut réécrire `xrdp.ini` et relancer xrdp. La seule barrière qui tient contre la priorité n° 2 est donc
  le client RDP de VMConnect. Or :
  1. le format `vmconnect.rdp.<VMID>.config` n'est pas documenté. Si VMConnect l'ignore (nom ou type
     de réglage inexact, build différent), il applique ses **valeurs par défaut** de session améliorée :
     presse-papiers, imprimantes et cartes à puce **activés** ;
  2. la surveillance (`Start-Kaput.ps1:108`) lit **le fichier**, pas l'état réel de la connexion : si
     VMConnect ignore le fichier, le fichier reste « conforme » et rien ne se déclenche ;
  3. le fichier se trouve dans `%APPDATA%`, modifiable par tout processus **non élevé** du même
     utilisateur. Entre `Set-KaputVmConnectConfig` (ligne 81) et la lecture du fichier par VMConnect
     (ligne 99), une fenêtre TOCTOU existe, et la scrutation toutes les 2 s arrive après la négociation
     des canaux.
  Précédent concret : CVE-2019-0887 (« reverse RDP »). Un invité Hyper-V malveillant passait par le
  presse-papiers de la session améliorée pour écrire des fichiers sur l'hôte. Avec le presse-papiers
  actif, un root invité lit aussi tout ce que l'utilisateur copie sous Windows (mots de passe).
- **Correction** :
  ```powershell
  # Après WriteAllText dans Set-KaputVmConnectConfig : niveau d'intégrité Haut + ACL admin/SYSTEM.
  $dirItem = Get-Item -LiteralPath $dir -Force
  if ($dirItem.Attributes -band [IO.FileAttributes]::ReparsePoint) { throw "Dossier VMConnect redirigé : refus." }
  & icacls.exe $path /inheritance:r /grant:r '*S-1-5-18:F' '*S-1-5-32-544:F' /setintegritylevel H | Out-Null
  if ($LASTEXITCODE -ne 0) { throw 'Protection des réglages VMConnect impossible.' }
  ```
  Ajouter aussi un **test d'intégration obligatoire** au §I, sans lequel la v1.0 ne devrait pas être
  annoncée : dans une session, passer root dans la VM, remettre `cliprdr=true` et `rdpdr=true`, relancer
  xrdp, se reconnecter, puis vérifier qu'aucun copier-coller ni lecteur ne passe. Proposer enfin un mode
  `-NoAudio` (session de base, sans RDP) pour qui veut l'isolation maximale.

### MEDIUM

#### HV-02 · Fuite de l'identité de Windows vers la VM par RDP (le README dit l'inverse)
- **Où** : `README.md:163`, `README.md:236-237` (« la VM ignore jusqu'au nom de votre PC »). Mécanisme :
  session améliorée, `provision.sh:68-94`.
- **Scénario** : le client RDP envoie au serveur (xrdp, donc à la VM) les *Client Core Data* et *Client
  Info* : **nom de l'ordinateur Windows**, disposition du clavier, fuseau horaire, build du client, et
  éventuellement le nom d'utilisateur ou le domaine. xrdp les écrit dans `/var/log/xrdp*.log`. Ces journaux
  sont des fichiers, pas journald, et se retrouvent sur le disque différentiel. Un root invité les lit.
  Couper le KVP ne suffit donc pas à rendre la VM aveugle. Cela touche la priorité n° 3.
- **Correction** : corriger le README (H.1, H.4) en écrivant « le nom du PC et le fuseau horaire sont
  transmis par la session RDP ». Mettre les journaux en RAM avec
  `tmpfs /var/log tmpfs rw,nosuid,nodev,noexec,size=64M,mode=0755 0 0` dans `provision.sh:98-102`. Option
  supplémentaire : renommer le PC n'est pas réaliste. À documenter comme fuite résiduelle acceptée.

#### HV-03 · Squat de `C:\ProgramData\Kaput` et `base.json` non validé : contournement de l'intégrité et suppression arbitraire en admin
- **Où** : `lib/Kaput.psm1:395-416` (ACL), `:324-331` (`$info.File` non validé), `Build-KaputBase.ps1:187-190`
  (`IsReadOnly=$false` puis `Remove-Item $previous.Path`), `lib/Kaput.psm1:40-43` (rotation du journal).
- **Scénario** : `ProgramData` autorise les utilisateurs à créer des dossiers. Un malware non admin, présent
  avant l'installation, crée `C:\ProgramData\Kaput` et en devient **propriétaire**. `icacls /inheritance:r
  /grant:r` ne change pas le propriétaire, qui garde `WRITE_DAC` et peut se rendre les droits. Il réécrit
  ensuite `base.json` et l'image ensemble, ce qui neutralise le SHA-256. Avec
  `File = "..\..\..\Windows\System32\<x>"`, la reconstruction suivante **supprime en administrateur** un
  fichier arbitraire. Une jonction sur `Logs` détourne aussi `Move-Item` et `AppendAllText`. Ce sont des
  primitives classiques d'élévation de privilèges (priorité 7 du brief d'audit).
- **Correction** :
  ```powershell
  # Initialize-KaputDirectories, avant tout icacls :
  foreach ($d in $cfg.RootDir, $cfg.SessionsDir, $cfg.BaseDir, $cfg.BuildDir, $cfg.LogDir) {
      $it = Get-Item -LiteralPath $d -Force
      if ($it.Attributes -band [IO.FileAttributes]::ReparsePoint) { throw "Point d'analyse refusé : $d" }
  }
  & icacls.exe $cfg.RootDir /setowner '*S-1-5-32-544' /T /C | Out-Null
  # Get-KaputBaseInfo :
  if ($info.File -notmatch '^kaput-base-\d{8}-\d{4}\.vhdx$') { throw 'base.json invalide.' }
  ```

#### HV-04 · Destruction non garantie : console fermée, fermeture de session, veille, lancements concurrents
- **Où** : `Start-Kaput.ps1:120-151` (`finally`), `lib/Kaput.psm1:472-499`, `README.md:160`, `:290`.
- **Scénarios** :
  1. fermer la **console** PowerShell (croix) ou fermer la session Windows tue le processus sans exécuter
     le `finally`. La VM **continue de tourner** avec sa fenêtre, et rien n'est détruit avant un prochain
     lancement, peut-être jamais ;
  2. **veille prolongée** de l'hôte pendant une session : sur Hyper-V client, les VM en cours sont
     généralement **enregistrées** (`.vmrs` = RAM de la VM sur le disque). `AutomaticStopAction TurnOff`
     ne couvre que l'arrêt de Windows. La phrase « arrêt = extinction (pas d'enregistrement de la RAM) »
     est donc trop forte (à vérifier, Q-05) ;
  3. un second lancement (double-clic) exécute `Remove-KaputOrphans` et **détruit la session en cours**,
     puisque toutes les VM `Kaput-Session-*` sont traitées comme orphelines. Une reconstruction lancée
     pendant une session fait de même et tue **toutes** les fenêtres VMConnect (`Build-KaputBase.ps1:171`).
- **Correction** :
  - créer à l'installation une tâche planifiée SYSTEM « Kaput-Cleanup » (au démarrage, à l'ouverture de
    session, puis toutes les 5 min) qui détruit toute VM `Kaput-*` sans processus `vmconnect` associé ;
  - empêcher la veille pendant la session avec
    `Add-Type -MemberDefinition '[DllImport("kernel32.dll")] public static extern uint SetThreadExecutionState(uint f);' -Name P -Namespace K; [K.P]::SetThreadExecutionState(0x80000001)`,
    puis relâcher avec `0x80000000` dans le `finally` ;
  - verrou global : `$m = New-Object Threading.Mutex($false, 'Global\Kaput'); if (-not $m.WaitOne(0)) { throw 'Une session Kaput est déjà ouverte.' }`.

#### HV-05 · Chaîne d'approvisionnement : empreinte téléchargée au même endroit que l'image, cible mouvante
- **Où** : `Build-KaputBase.ps1:43-53`, `config/kaput.psd1:36-38`.
- **Scénario** : `SHA512SUMS` et l'image viennent du **même serveur**, sans signature vérifiée. La somme ne
  protège que contre la corruption ; la confiance réelle se limite à HTTPS et à l'AC. `latest/` change sans
  prévenir, donc une image compromise sur le miroir serait acceptée. Les clés apt sont celles **de l'image** :
  tout ce que vérifie apt ensuite hérite de cette confiance initiale.
- **Correction** : figer un dossier daté (`.../trixie/20261201-XXXX/`) et inscrire son SHA-512 dans
  `kaput.psd1` (`ImageSha512 = '…'`), mis à jour par le mainteneur après vérification de la signature
  (`SHA512SUMS.sign`, si Debian la publie : Q-08) avec la clé Debian Cloud épinglée. Refuser l'image si
  l'empreinte téléchargée diffère de l'empreinte épinglée.

#### HV-06 · ICMP refusé dans les deux sens : trous noirs de PMTU (streaming bloqué derrière un VPN, PPPoE ou 4G)
- **Où** : `lib/Kaput.psm1:242-243`, `guest/rootfs/etc/nftables.conf:24-31`.
- **Scénario** : le « fragmentation nécessaire » (ICMP type 3 code 4), qu'il vienne de WinNAT/Windows ou
  d'un routeur, est refusé par la règle entrante de poids 1. Si le lien de Windows a un MTU inférieur à
  1500, les grands segments TCP disparaissent : HTTPS se bloque après la poignée de main, et la vidéo ne
  démarre pas. QUIC s'en sort (paquets de 1200 octets), TCP non.
- **Correction** : dans `guest/rootfs/etc/sysctl.d/90-kaput.conf`, ajouter
  `net.ipv4.tcp_mtu_probing = 1` et `net.ipv4.tcp_base_mss = 1024`. Option : `[Link]` puis `MTUBytes=1400`
  dans `10-kaput.network` (`provision.sh:119-134`).

### LOW

#### HV-07 · `sudo` reste installé, contrairement au README
- `README.md:171` annonce « `sudo` absent », mais `provision.sh:41-43` ne le purge pas, alors que le paquet
  vient de l'image cloud (recommandé par cloud-init). L'utilisateur n'a aucun droit sudo, mais le binaire
  setuid reste une surface d'élévation locale (classe CVE-2025-32463).
  **Correction** : ajouter `sudo` à la boucle de purge. Contrôler aussi
  `find / -xdev -perm -4000 -type f` dans `kaput-selftest`.

#### HV-08 · L'image de base garde l'ACL de `Build` (« Virtual Machines : Modification »)
- `Build-KaputBase.ps1:176` : `Move-Item` sur le même volume conserve les ACE héritées de `Build`
  (`Modify` pour S-1-5-83-0). Tout processus `vmwp` peut alors ôter l'attribut lecture seule et écrire dans
  l'image. Seul le hachage du lancement suivant le détecterait.
  **Correction** : `& icacls.exe $finalPath /reset | Out-Null` juste après le `Move-Item`.

#### HV-09 · Élévation détournable chez un administrateur à jeton filtré (contournement de l'UAC)
- `Import-Module Hyper-V` (`lib/Kaput.psm1:59`) et le chargement automatique de `NetNat`, `NetTCPIP`,
  `DnsClient`… parcourent d'abord `Documents\WindowsPowerShell\Modules`, modifiable sans élévation. Même
  remarque pour `%APPDATA%\…\Hyper-V\Client\1.0` (jonction possible, voir HV-01).
  **Correction**, en tête de chaque script élevé :
  `$env:PSModulePath = "$env:WINDIR\System32\WindowsPowerShell\v1.0\Modules"`, et import par chemin
  complet du module Hyper-V.

#### HV-10 · L'autotest peut se tromper ou laisser le pare-feu interne coupé
- `kaput-selftest:12` : si `GW` est vide (route absente), `probe "" port` échoue, et le test affiche
  « Windows injoignable : OK ». C'est un faux négatif.
- `:24-25` : si le script est tué par `TimeoutStartSec`, bash n'exécute pas toujours le piège `EXIT`, et nftables
  peut rester vidé pendant la navigation. Les sondes ne testent pas l'UDP non plus.
  **Correction** : `GW=${KAPUT_HOST_IP:-10.254.254.1}` (écrit dans `/etc/kaput/session.env` par
  `provision.sh`), `trap restore_fw EXIT TERM INT`, et dans `startwm.sh`, refuser de lancer Firefox si
  `nft list table inet kaput` échoue.

#### HV-11 · Règles anti-Windows figées au démarrage ; requête OpenDNS révélatrice
- `lib/Kaput.psm1:214-224` : les IPv4 de l'hôte sont relevées **une fois**. Une connexion VPN ou un
  changement de Wi-Fi qui attribue une adresse publique à Windows en cours de session n'est pas couvert.
  Le pare-feu Windows reste une seconde couche. La requête vers `resolver1.opendns.com` à chaque session
  apprend aussi à un tiers quand Kaput est utilisé.
  **Correction** : dans la boucle de `Start-Kaput.ps1:102`, comparer `Get-NetIPAddress` à la liste initiale
  et interrompre la session si une nouvelle adresse non couverte apparaît. Documenter la requête OpenDNS
  ou la rendre optionnelle.

#### HV-12 · VM de construction : VMConnect avec réglages par défaut, et fichier résiduel
- `Build-KaputBase.ps1:161` (`-Watch`) ouvre VMConnect sans `Set-KaputVmConnectConfig`. Une fois xrdp
  installé, la session améliorée s'active avec presse-papiers et imprimantes. Le fichier
  `vmconnect.rdp.<id>.config` de `Kaput-Build` n'est jamais supprimé, car `Remove-KaputOrphans` ne filtre
  que `Kaput-Session-*` (`lib/Kaput.psm1:494`).
  **Correction** : appeler `Set-KaputVmConnectConfig -VMName $vmName` avant l'ouverture, et filtrer
  `-like 'Kaput-*'`.

#### HV-13 · Surface résiduelle non filtrable : client RDP, « Taper le texte du presse-papiers », sockets Hyper-V
- Le menu VMConnect *Presse-papiers → Taper le texte du presse-papiers* injecte le presse-papiers Windows
  sous forme de frappes, sur action volontaire. L'utilisateur a demandé « je ne veux pas pouvoir » : il faut
  au moins le documenter.
- Un root invité peut joindre tout service hôte à l'écoute sur un socket Hyper-V (WSL, Docker, logiciels
  tiers). Les ACL ne voient pas ce trafic. À ajouter à §H.4, point 3.

#### HV-14 · tmpfs plus grands que la RAM, sans swap
- `provision.sh:99-101` : 3 Go + 1 Go + 256 Mo de tmpfs pour 4 Go de RAM. Un gros téléchargement ou un
  cache vidéo important provoque l'OOM-killer (Firefox tué, donc session terminée).
  **Correction** : `size=1536M` pour `/home/kaput`, `size=256M` pour `/tmp`.

---

## 3. Bugs bloquants de fonctionnement (séparés)

| ID | Où | Effet | Certitude | Correction |
|---|---|---|---|---|
| **B-01** | `guest/provision.sh:63` | `PW=$(tr … < /dev/urandom \| head -c 32)` sous `set -euo pipefail` : `tr` reçoit SIGPIPE et le pipeline renvoie 141, ce qui fait sortir le script. Testé dans le conteneur : `exit=141`, la ligne suivante n'est jamais atteinte. `/var/lib/kaput/provisioned` n'est pas créé, la VM ne s'éteint pas, et la construction échoue après 45 min. | **certain** (reproduit) | `PW=$(od -An -tx1 -N16 /dev/urandom \| tr -d ' \n')` |
| **B-02** | `guest/provision.sh:152-154` | La purge de `isc-dhcp-client` **et** de `dhcpcd-base` retire tous les clients DHCP, or cloud-init dépend de `dhcpcd-base \| udhcpc \| isc-dhcp-client` : apt **supprime cloud-init pendant son propre `runcmd`**. Ensuite, `touch /etc/cloud/cloud-init.disabled` peut échouer (fin du script avec `set -e`), et le module `power_state` ne peut plus s'exécuter : pas d'extinction, échec après 45 min. | **quasi certain** (dépendance vérifiée dans le `control` Debian) | Ne purger que `ifupdown netplan.io`. Garder le client DHCP, inactif avec `DHCP=no`, et cloud-init désactivé par `cloud-init.disabled`. |
| **B-03** | `lib/Kaput.psm1:551-552` | `$bad = Test-KaputVmConnectConfigSafe …` renvoie `@()`, que PowerShell déroule en `$null`. Ensuite, `$bad.Count` sous `Set-StrictMode -Version 2.0` (ligne 4) lève une erreur, car les propriétés « de substitution » `Count`/`Length` sont interdites en mode strict sur `$null` et sur les scalaires en v3 à 5.1. Résultat : **toute session est refusée** (« erreur » au lieu de « non conforme »). | **très probable** (comportement documenté de PS 3 à 5.1) | `$bad = @(Test-KaputVmConnectConfigSafe -VMId $vm.Id)` |
| B-04 | `lib/Kaput.psm1:525-526` | Si `Get-VMAssignableDevice` ou `Get-VMGpuPartitionAdapter` n'existe pas sur l'édition ou le build client, `-ErrorAction SilentlyContinue` **n'intercepte pas** `CommandNotFoundException`, et la session est refusée. | à vérifier | `if (Get-Command Get-VMAssignableDevice -ErrorAction SilentlyContinue) { … } else { $true }` |
| B-05 | `Start-Kaput.ps1:108-109` | Une valeur unique renvoyée est un **scalaire** de type chaîne, donc `$bad[0]` vaut son premier caractère (`'f'`). L'exemption « fichier absent » ne s'applique jamais : si VMConnect supprime ou réécrit le fichier, la session est coupée. | certain (logique) | `$bad = @(Test-KaputVmConnectConfigSafe -VMId $vmId)` |
| B-06 | tous les `*.ps1` et `*.psm1` | Les fichiers du dépôt sont actuellement en **UTF-8 sans BOM** (vérifié). PowerShell 5.1 les lit alors en Windows-1252, et les accents s'affichent mal. La syntaxe reste valide : les `—` (dont l'octet 0x94 devient `”`) ne figurent que dans des chaînes entre apostrophes ou des commentaires. | certain | Enregistrer avec BOM **dans le dépôt** (le zip GitHub conserve les octets) et ajouter un test CI qui vérifie `EF BB BF`. |
| B-07 | `Set-KaputVmHardening` + `provision.sh:27` | Avec la synchronisation de l'heure coupée, l'horloge invitée suit l'horloge RTC virtuelle. Si elle est en heure locale et interprétée en UTC, l'horloge **retarde** à l'ouest de l'UTC, et `apt-get update` échoue (« Release file … not valid yet »). | conditionnel (Q-06) | Dans `provision.sh`, avant apt : `timedatectl set-ntp true; timeout 60 systemctl start systemd-time-wait-sync \|\| true`, en installant `systemd-timesyncd`. |

Hors blocage, mais à corriger en même temps : HV-06 (PMTU) peut rendre le streaming inutilisable sur
certains réseaux.

---

## 4. Points vérifiés et corrects

- **ACL étendues** : la documentation Microsoft confirme que le sens est **vu de la VM** (Outbound = émis
  par la VM), que les poids plus élevés sont évalués d'abord, que les règles avec état **autorisent** le
  trafic et créent l'état des deux côtés (les réponses passent malgré le refus entrant de poids 1), et
  qu'une règle sans critère (`-Action Deny -Direction Inbound -Weight 1`) est valide. Elle correspond
  d'ailleurs à l'exemple officiel. Le schéma 200+ refus, 20/21 autorisation avec état, 2/1 refus est
  cohérent.
- **Refus par destination** : l'usurpation d'IP source par un root invité ne contourne pas des règles
  fondées sur l'adresse distante. ARP n'est pas filtré, mais seul Windows est sur le commutateur, avec
  IPv4 nu. Les adresses de diffusion (`10.254.254.255`, `255.255.255.255`) et le multicast sont couverts
  par `10/8`, `240/4` et `224/4`. Le DNS rebinding vers le privé est neutralisé par le commutateur.
  L'IPv6 a trois couches : invité, liaison `ms_tcpip6` côté hôte, règle `::/0`.
- **Commutateur interne + WinNAT**, `MacAddressSpoofing Off`, `DhcpGuard`/`RouterGuard`, une seule carte
  réseau, aucun DHCP ni DNS fourni par Windows : conforme.
- **Services d'intégration** : `9F8233AC-BE49-4C79-8EE3-E7E1985B2077` correspond, à ma connaissance, au
  service Arrêt (Heartbeat `84EAAE65…`, KVP `2A34B1C2…`, Heure `2497F4DE…`, VSS `5CED1297…`, Interface
  invité `6C09BB55…`). Je n'ai pas trouvé de source en ligne qui le confirme. **Défaut sûr** : si l'identifiant
  était faux, tout serait désactivé, le contrôle « ≤ 1 actif » passerait, et l'arrêt se ferait par
  extinction forcée.
- **GUID de classe VMBus** de `kaput-selftest` (KVP `a9a0f4e7…`, fcopy `34d14be3…`, VSS `35fa2e29…`,
  timesync `9527e630…`, PCI `44c4f61d…`, ballon `525074dc…`) : corrects.
- **`ini_set`** (awk) testé sur un extrait de `xrdp.ini` Debian. Il remplace la vraie clé **et** supprime
  les exemples commentés `;   port=…` (un seul `port=vsock://-1:3389` reste) et crée les sections
  absentes. Défaut cosmétique seulement : la clé ajoutée en fin de section passe après la ligne vide.
- **Paquets** : `pipewire-module-xrdp` et `libpipewire-0.3-modules-xrdp` existent tous les deux
  (source `pipewire-module-xrdp` 0.2).
- **Pied de page VHD** : champs, ordre, géométrie CHS (algorithme de la spécification) et somme de
  contrôle calculée avant écriture : conformes. Bit `RunAsUser` du `.lnk` (octet 0x15, 0x20) : correct.
- **SID** `S-1-5-83-0` (NT VIRTUAL MACHINE\Virtual Machines) : correct. `Export-ModuleMember *-Kaput*`
  couvre bien `Get-KaputConfig`, `Write-KaputLog` et les autres.
- **Test-IPv4InPrefix** : correct quelle que soit la précédence relative de `-shl` et `-band` (même
  résultat), et `/0` est traité.
- **Invité** : profil, `/tmp` et journald en RAM, pas de swap ni de core dumps, `hv_sock` chargé, démons
  Hyper-V absents, `/home` sans `noexec` (nécessaire au module Widevine chargé depuis le profil), polkit
  limité à l'extinction, `pkexec` absent.
- **Program Files\Kaput** : ACL admin/SYSTEM ; le raccourci pointe vers la copie protégée ;
  `-NoProfile` est présent.

---

## 5. Questions ouvertes (à trancher au premier lancement sur Windows)

- **Q-01** Noms et types des réglages de `vmconnect.rdp.<VMID>.config` (`ClipboardRedirection`,
  `EnablePrinterRedirection`, `AudioPlaybackRedirectionMode`, `SaveButtonChecked`…) : VMConnect les
  applique-t-il sans afficher la boîte de configuration ? Le format n'est pas documenté publiquement. Il
  faut le tester avant toute annonce (voir HV-01).
- **Q-02** La règle de pare-feu `Inbound Block` sur `vEthernet (KaputSwitch)` laisse-t-elle passer le trafic
  traduit par WinNAT ? Selon moi oui : les règles du pare-feu Windows filtrent le trafic **destiné** à
  l'hôte, pas le trafic transféré. Ce n'est cependant pas prouvé. Si Internet ne marche pas, ajouter
  `-LocalAddress $cfg.HostIp` à la règle.
- **Q-03** `Add-VMNetworkAdapterExtendedAcl -RemoteIPAddress '::/0'` est-il accepté, et
  `Get-VMNetworkAdapterExtendedAcl` renvoie-t-il `RemoteIPAddress` exactement sous la forme
  `192.168.0.0/16` ? Sinon, `Test-KaputVmCompliance:547-549` échoue et refuse la session (défaut sûr).
- **Q-04** `Get-VMAssignableDevice` et `Get-VMGpuPartitionAdapter` existent-ils sur Windows 10 22H2 et
  11 Pro (B-04) ? Les ACL étendues sont-elles prises en charge par Hyper-V client ?
- **Q-05** Veille prolongée de l'hôte : les VM sont-elles enregistrées (`.vmrs`) ? Si oui, la RAM de la
  session va sur le SSD (HV-04).
- **Q-06** L'horloge RTC virtuelle Gen2 est-elle en heure locale ou en UTC pour un invité Linux (B-07) ?
  L'image Debian *generic* contient-elle `systemd-timesyncd` ou `chrony` ?
- **Q-07** Démarrage sécurisé : l'autorité *Microsoft UEFI CA 2011* expire en juin 2026. Les futurs shim
  Debian signés uniquement par la *CA 2023* démarreront-ils avec le modèle Hyper-V
  `MicrosoftUEFICertificateAuthority` des hôtes non mis à jour ?
- **Q-08** Debian publie-t-il une signature (`SHA512SUMS.sign`) pour les images cloud de trixie (HV-05) ?
- **Q-09** `ExtensionSettings: {"*": blocked}` bloque-t-il le module de langue `firefox-esr-l10n-fr`
  (interface en anglais) ? Le `firefox-esr` de Debian télécharge-t-il bien Widevine (EME activé à la
  compilation) ? Netflix accepte-t-il ce client ?
- **Q-10** Le hachage SHA-256 d'une image de 3 à 4 Go à chaque lancement prend 10 à 30 s. C'est acceptable,
  mais à mesurer.

---

## 6. Corrections appliquées par l'équipe de développement (10/12/2026)

| Constat | Correction |
|---|---|
| B-01 | Mot de passe généré par `od` (compatible `pipefail`) ; testé en bash |
| B-02 | Seuls `ifupdown` et `netplan.io` sont purgés, en fin de provisionnement |
| B-03, B-05 | Résultats de `Test-KaputVmConnectConfigSafe` entourés de `@()` |
| B-04 | `Get-VMAssignableDevice` et `Get-VMGpuPartitionAdapter` appelés seulement s'ils existent |
| B-06 | Fichiers `.ps1`, `.psm1`, `.psd1` committés en UTF-8 **avec BOM** ; `.gitattributes` fixe les fins de ligne |
| B-07 | Heure réglée via l'en-tête `Date` HTTPS avant apt ; `systemd-timesyncd` actif dans les sessions |
| HV-01 | Fichier VMConnect recréé à chaque session, refus des liens et jonctions, ACL SYSTEM/Administrateurs, niveau d'intégrité élevé (non modifiable sans élévation) ; surveillance maintenue. Barrière unique côté client assumée et documentée (README §H.4) |
| HV-02 | README corrigé : nom du PC, fuseau horaire et clavier transmis par RDP ; `/var/log` en RAM |
| HV-03 | Refus des liens et jonctions sous `ProgramData\Kaput`, reprise de propriété par les Administrateurs, validation stricte de `base.json` |
| HV-04 | Verrou `Global\Kaput-Session` (une session à la fois), veille bloquée pendant la session, tâche planifiée SYSTEM `Kaput-Cleanup` au démarrage, consigne documentée |
| HV-05 | Option `ImageSha512` (empreinte épinglée) dans `kaput.psd1` ; limite documentée (somme de contrôle Debian non signée) |
| HV-06 | `tcp_mtu_probing=1`, `tcp_base_mss=1024` |
| HV-07 | `sudo` purgé ; l'autotest échoue si `sudo` ou `pkexec` sont présents et liste les binaires setuid |
| HV-08 | `icacls /reset` sur l'image de base après déplacement (lecture seule pour les VM) |
| HV-09 | `PSModulePath` restreint au dossier système dans tous les scripts élevés |
| HV-10 | IP de Windows lue depuis la configuration (plus de faux négatif) ; piège `EXIT TERM INT HUP` |
| HV-11 | Session arrêtée si Windows obtient une nouvelle adresse publique ; requête OpenDNS documentée et désactivable (`BlockPublicIp`) |
| HV-12 | `-Watch` applique les réglages VMConnect sûrs ; orphelins filtrés sur `Kaput-*` |
| HV-13 | Documenté : menu « Taper le texte du presse-papiers », services hôtes sur socket Hyper-V |
| HV-14 | tmpfs : 1,5 Go (profil), 256 Mo (`/tmp`), 128 Mo (`/var/tmp`), 64 Mo (`/var/log`) |

Questions ouvertes restantes, à trancher au premier lancement sur Windows : application effective du
fichier VMConnect, compatibilité de la règle de pare-feu avec le NAT, et identifiant du service « Arrêt ».
Les contrôles automatiques de Kaput les signalent.
