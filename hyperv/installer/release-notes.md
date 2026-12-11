## Kaput — naviguer en sécurité

Une machine virtuelle Linux **jetable**, isolée de Windows, pour naviguer et regarder du streaming.
Elle est détruite à chaque fermeture.

### Installation (3 clics)

1. Téléchargez **`Kaput-Setup-….exe`** ci-dessous.
2. Double-cliquez dessus. Windows affichera « Windows a protégé votre ordinateur », parce que
   l'installateur n'est pas encore signé : cliquez sur **Informations complémentaires**, puis sur
   **Exécuter quand même**.
3. Suivez l'assistant. Si Hyper-V doit être activé, Windows redémarre et l'installation reprend toute
   seule à la reconnexion. La préparation du navigateur prend ensuite 10 à 30 minutes.

Puis double-cliquez sur **Kaput** sur le Bureau.

### Prérequis

- Windows 10 22H2 ou Windows 11, **édition Pro, Entreprise ou Éducation**. Hyper-V n'existe pas sous
  Windows Famille.
- Virtualisation activée dans le BIOS/UEFI, 8 Go de RAM, 20 Go de disque libre, connexion Internet.

### Ce que vous obtenez

- **Firefox dans une VM Debian 13 neuve** à chaque lancement, avec son, vidéo et DRM (Netflix, etc.).
- **VPN intégré de Firefox** disponible : bouton VPN dans la barre d'outils, connexion à un compte Mozilla
  à chaque session (la synchronisation reste interdite).
- **Aucun échange avec Windows** : pas de presse-papiers, de fichiers, de lecteurs, d'USB, de webcam ni
  de micro.
- **Internet uniquement** : Windows, votre réseau local et votre box sont bloqués par Hyper-V, en
  dehors de la VM.
- **Mises à jour automatiques** de Firefox et de Linux, sans aucune action de votre part.
- **Contrôle d'isolation** affiché à chaque démarrage, et **destruction vérifiée** à la fermeture.

### Limites

Une VM réduit fortement le risque, sans le supprimer : une faille critique d'Hyper-V resterait
exploitable. Gardez Windows à jour et activez BitLocker. Le navigateur se met à jour **tout seul** :
une tâche Windows reconstruit l'image en arrière-plan quand elle a plus de 6 jours. Tous les détails sont dans le
[guide](https://github.com/remigl/putka/blob/main/hyperv/README.md).

Vérifiez votre téléchargement avec `SHA256SUMS.txt`.
