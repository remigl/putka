# ADR 0006 — Édition Hyper-V : VM Debian jetable sous Windows, compatible streaming

- **Statut** : Accepté (livré dans `hyperv/`)
- **Date** : 2026-12-10
- **Contexte de décision** : nouveau cahier des charges de l'utilisateur, qui demande une version finale
  fonctionnelle sous Windows, avec streaming, DRM et son.

## Contexte

L'architecture de phase 0 (ADR 0001 à 0005) vise une TCB minimale :
- VMM Rust maison ;
- pas de carte réseau dans la VM ;
- pas de GPU, de son ni de DRM ;
- JIT désactivé.

Sa réalisation exige des prototypes Windows et plusieurs mois de développement. Le nouveau cahier des
charges ajoute deux exigences :
- une solution **complète et fonctionnelle maintenant** sous Windows ;
- un **streaming qui fonctionne** (JavaScript, codecs, DRM, son), en refusant explicitement de casser le
  streaming pour une configuration « théoriquement plus restrictive ».

## Décision

Livrer une **édition Hyper-V**, construite avec des composants éprouvés :
- l'hyperviseur Hyper-V, avec un commutateur interne, le NAT Windows et des ACL étendues ;
- une VM de génération 2 jetable, sur un disque différentiel ;
- Debian 13 et Firefox ESR, avec DRM ;
- l'affichage et le son par VMConnect en session améliorée, sur socket Hyper-V, limitée à la sortie audio.

Les ADR 0001 à 0005 restent la **cible à long terme** (« Kaput natif »). Pour l'édition Hyper-V, ils sont
amendés ainsi :

| Décision de phase 0 | Édition Hyper-V | Raison |
|---|---|---|
| VMM Rust confiné (ADR 0001) | Hyper-V (VMMS, worker process Microsoft) | Disponible et mature ; frontière principale de Windows |
| Aucune NIC, proxy vsock (ADR 0003) | NIC synthétique + NAT + **ACL Hyper-V hors de la VM** | Compatibilité streaming (UDP/QUIC) sans code réseau maison |
| D3 : JIT désactivé | JIT actif | Exigence de streaming |
| D5 : pas de Widevine | Widevine autorisé (téléchargé par Firefox, en RAM) | Exigence explicite |
| Firefox ESR de Debian | Firefox standard du dépôt APT officiel de Mozilla (clé vérifiée par empreinte), comptes Mozilla autorisés pour le seul VPN intégré, synchronisation verrouillée | Exigence explicite : VPN gratuit de Firefox (Firefox 149+) ; correctifs plus rapides |
| D6 : audio désactivé | Sortie audio via RDP ; micro désactivé | Exigence explicite |
| Protocole d'affichage minimal maison (ADR 0005) | Client RDP de Windows (VMConnect) | Disponible ; seule voie offrant le son sous Hyper-V pour un invité Linux |
| TUF + signature (ADR 0004) | Image Debian officielle vérifiée par SHA-512 en HTTPS, reconstruite localement ; hash SHA-256 vérifié à chaque session | Pas d'infrastructure de distribution d'images à ce stade |

## Conséquences

- **Surface hôte plus large** que la cible native, en deux points :
  - le client RDP de Windows interprète l'image et le son envoyés par la VM ;
  - le NAT Windows traite les paquets de la VM.
  Ces deux composants sont maintenus et corrigés par Microsoft. Le risque résiduel est documenté
  (`hyperv/README.md` §H.4).
- **Exige Windows Pro, Entreprise ou Éducation** ; Windows Famille n'est pas pris en charge.
- **Pas de Linux hôte** dans cette édition. Ce besoin reste couvert par la cible native.
- **Fraîcheur de l'image** : l'utilisateur doit la reconstruire. Kaput le propose au-delà de 7 jours.
- **Signature** : les scripts ne sont pas signés ; ils sont installés dans un dossier réservé aux
  administrateurs.
