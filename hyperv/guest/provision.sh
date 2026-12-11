#!/bin/bash
# Kaput — provisionnement de l'image de base (exécuté une seule fois, en root, par cloud-init).
# Les paramètres (IP, DNS, clavier) sont dans /opt/kaput/kaput.env, généré côté Windows.
set -euo pipefail
export DEBIAN_FRONTEND=noninteractive
exec > >(tee -a /var/log/kaput-provision.log) 2>&1

# shellcheck source=/dev/null
. /opt/kaput/kaput.env
STAGE=/opt/kaput/rootfs

log() { echo "[kaput] $*"; }

# Écrit KEY=VALUE dans la section [SECTION] d'un fichier INI (ajoute la clé si absente).
ini_set() {
    local file="$1" section="$2" key="$3" value="$4"
    awk -v s="[$section]" -v k="$key" -v v="$value" '
        BEGIN { insec=0; done=0 }
        /^\[/ { if (insec && !done) { print k "=" v; done=1 } insec = ($0 == s) }
        insec && $0 ~ "^[#;]?[ \t]*" k "[ \t]*=" { if (!done) { print k "=" v; done=1 } ; next }
        { print }
        END { if (insec && !done) print k "=" v; else if (!done) { print ""; print s; print k "=" v } }
    ' "$file" > "$file.kaput" && cat "$file.kaput" > "$file" && rm -f "$file.kaput"
}

log "Mise à l'heure (la synchronisation d'heure Hyper-V est volontairement désactivée)"
HTTP_DATE=$(curl -sSI -m 15 https://deb.debian.org/ 2>/dev/null | awk -F': ' 'tolower($1)=="date"{print $2}' | tr -d '\r' || true)
[ -n "$HTTP_DATE" ] && date -u -s "$HTTP_DATE" >/dev/null || true

log "Mise à jour du système"
apt-get update
apt-get -y -o Dpkg::Options::=--force-confold full-upgrade

log "Dépôt officiel de Mozilla (Firefox à jour, nécessaire au VPN intégré de Firefox)"
MOZ_FPR=35BAA0B33E9EB396F59CA838C0BA5CE6DC6315A3
apt-get -y install --no-install-recommends gnupg
install -d -m 0755 /etc/apt/keyrings
curl -fsSL https://packages.mozilla.org/apt/repo-signing-key.gpg -o /etc/apt/keyrings/packages.mozilla.org.asc
GOT=$(gpg -n -q --import --import-options import-show /etc/apt/keyrings/packages.mozilla.org.asc 2>/dev/null | awk '/^pub/{getline; gsub(/ /,""); print; exit}')
if [ "$GOT" != "$MOZ_FPR" ]; then
    log "ERREUR : empreinte de la clé Mozilla inattendue ($GOT)"; exit 1
fi
printf 'Types: deb\nURIs: https://packages.mozilla.org/apt\nSuites: mozilla\nComponents: main\nSigned-By: /etc/apt/keyrings/packages.mozilla.org.asc\n' > /etc/apt/sources.list.d/mozilla.sources
printf 'Package: *\nPin: origin packages.mozilla.org\nPin-Priority: 1000\n' > /etc/apt/preferences.d/mozilla
apt-get update

log "Installation des paquets nécessaires (et rien d'autre)"
apt-get -y -o Dpkg::Options::=--force-confold install --no-install-recommends \
    xrdp xorgxrdp xserver-xorg-core x11-xkb-utils x11-xserver-utils \
    openbox \
    firefox firefox-l10n-fr \
    pipewire pipewire-pulse wireplumber pipewire-module-xrdp libpipewire-0.3-modules-xrdp dbus-user-session \
    nftables systemd-resolved systemd-timesyncd polkitd \
    locales fonts-dejavu-core fonts-noto-core fonts-noto-color-emoji \
    ca-certificates curl

log "Suppression des composants inutiles ou dangereux"
for p in gnupg openssh-server openssh-sftp-server unattended-upgrades hyperv-daemons qemu-guest-agent \
         cloud-guest-utils-extra avahi-daemon cups cups-daemon bluez modemmanager \
         network-manager sudo; do
    if dpkg -s "$p" >/dev/null 2>&1; then apt-get -y purge "$p" || true; fi
done
apt-get -y autoremove --purge
apt-get clean

log "Installation des fichiers de configuration Kaput"
cp -a "$STAGE"/. /
chmod 0755 /usr/local/bin/kaput-browser /usr/local/sbin/kaput-selftest /etc/xrdp/startwm.sh

log "Firefox : réglages verrouillés (autoconfig) — VPN intégré autorisé, synchronisation interdite"
FFDIR=$(dirname "$(readlink -f "$(command -v firefox)")")
[ -n "$FFDIR" ] && [ -d "$FFDIR" ] || { log "ERREUR : Firefox introuvable"; exit 1; }
install -d "$FFDIR/defaults/pref"
cp /etc/kaput/firefox/autoconfig.js "$FFDIR/defaults/pref/autoconfig.js"
cp /etc/kaput/firefox/kaput.cfg "$FFDIR/kaput.cfg"
chmod 0644 "$FFDIR/defaults/pref/autoconfig.js" "$FFDIR/kaput.cfg"

log "Locale et clavier"
sed -i "s/^# *${KAPUT_LOCALE} /${KAPUT_LOCALE} /" /etc/locale.gen
grep -q "^${KAPUT_LOCALE} " /etc/locale.gen || echo "${KAPUT_LOCALE} UTF-8" >> /etc/locale.gen
locale-gen
update-locale LANG="${KAPUT_LOCALE}"
printf 'KAPUT_XKB=%s\nKAPUT_LOCALE=%s\nKAPUT_HOST_IP=%s\n' "$KAPUT_XKB" "$KAPUT_LOCALE" "$KAPUT_HOST_IP" > /etc/kaput/session.env

log "Utilisateur de navigation (sans sudo, sans mot de passe connu de Windows)"
id kaput >/dev/null 2>&1 || useradd -m -s /bin/bash kaput
KUID=$(id -u kaput); KGID=$(id -g kaput)
PW=$(od -An -tx1 -N24 /dev/urandom | tr -d ' \n')
echo "kaput:${PW}" | chpasswd
for g in sudo adm audio video plugdev netdev lpadmin bluetooth; do gpasswd -d kaput "$g" >/dev/null 2>&1 || true; done
passwd -l root

log "xrdp : écoute uniquement sur le socket Hyper-V, canaux limités à l'écran, au clavier, à la souris et au son"
X=/etc/xrdp/xrdp.ini
ini_set "$X" Globals port 'vsock://-1:3389'
ini_set "$X" Globals security_layer rdp
ini_set "$X" Globals crypt_level high
ini_set "$X" Globals autorun Xorg
ini_set "$X" Globals allow_channels true
ini_set "$X" Channels rdpdr false
ini_set "$X" Channels rdpsnd true
ini_set "$X" Channels drdynvc true
ini_set "$X" Channels cliprdr false
ini_set "$X" Channels rail false
ini_set "$X" Channels xrdpvr false
ini_set "$X" Channels tcutils false
ini_set "$X" Xorg username kaput
ini_set "$X" Xorg password "$PW"
chown root:xrdp "$X" 2>/dev/null || true
chmod 0640 "$X"
S=/etc/xrdp/sesman.ini
ini_set "$S" Security AllowRootLogin false
ini_set "$S" Security AllowAlternateShell false
ini_set "$S" Security RestrictOutboundClipboard all
ini_set "$S" Security RestrictInboundClipboard all
ini_set "$S" Sessions KillDisconnected true
ini_set "$S" Sessions DisconnectedTimeLimit 0
ini_set "$S" Sessions MaxSessions 1
systemctl enable xrdp xrdp-sesman

log "Profil et téléchargements en mémoire vive uniquement"
mkdir -p /home/kaput
cat >> /etc/fstab <<EOF
tmpfs /home/kaput tmpfs rw,nosuid,nodev,size=1536M,mode=0700,uid=${KUID},gid=${KGID} 0 0
tmpfs /tmp tmpfs rw,nosuid,nodev,noexec,size=256M,mode=1777 0 0
tmpfs /var/tmp tmpfs rw,nosuid,nodev,noexec,size=128M,mode=1777 0 0
tmpfs /var/log tmpfs rw,nosuid,nodev,noexec,size=64M,mode=0755 0 0
EOF

log "Pare-feu interne (défense en profondeur ; la vraie barrière est appliquée par Hyper-V)"
systemctl enable nftables kaput-selftest systemd-timesyncd

log "Désactivation des services inutiles"
for u in serial-getty@ttyS0.service getty@tty2.service getty@tty3.service getty@tty4.service getty@tty5.service getty@tty6.service \
         apt-daily.timer apt-daily-upgrade.timer man-db.timer e2scrub_all.timer fstrim.timer; do
    systemctl disable --now "$u" >/dev/null 2>&1 || true
    systemctl mask "$u" >/dev/null 2>&1 || true
done
systemctl mask ctrl-alt-del.target

log "Noyau : modules de périphériques inutiles interdits"
update-initramfs -u

log "Réseau : adresse fixe, aucun DHCP, DNS chiffré public (jamais Windows)"
cat > /etc/systemd/network/10-kaput.network <<EOF
[Match]
Driver=hv_netvsc

[Link]
RequiredForOnline=yes

[Network]
Address=${KAPUT_GUEST_IP}/${KAPUT_PREFIX}
Gateway=${KAPUT_HOST_IP}
DHCP=no
IPv6AcceptRA=no
LinkLocalAddressing=no
LLMNR=no
MulticastDNS=no
EOF
DNS_LINE=""
for d in $KAPUT_DNS; do DNS_LINE="$DNS_LINE ${d}#${KAPUT_DNS_TLS_NAME}"; done
mkdir -p /etc/systemd/resolved.conf.d
cat > /etc/systemd/resolved.conf.d/kaput.conf <<EOF
[Resolve]
DNS=${DNS_LINE# }
FallbackDNS=
DNSOverTLS=yes
DNSSEC=no
LLMNR=no
MulticastDNS=no
Cache=yes
EOF
systemctl enable systemd-networkd systemd-resolved
ln -sf /run/systemd/resolve/stub-resolv.conf /etc/resolv.conf

# Bascule finale vers systemd-networkd (plus aucun téléchargement après ce point).
for p in ifupdown netplan.io; do
    if dpkg -s "$p" >/dev/null 2>&1; then apt-get -y purge "$p" || true; fi
done
rm -f /etc/network/interfaces.d/* /etc/netplan/*.yaml 2>/dev/null || true
printf 'auto lo\niface lo inet loopback\n' > /etc/network/interfaces 2>/dev/null || true

log "Nettoyage : identifiants uniques régénérés à chaque session, cloud-init désactivé"
truncate -s 0 /etc/machine-id
rm -f /var/lib/dbus/machine-id
touch /etc/cloud/cloud-init.disabled
rm -rf /var/lib/cloud/instances/*/user-data.txt* /var/lib/cloud/instance/scripts 2>/dev/null || true
rm -f /opt/kaput/kaput.env
rm -rf "$STAGE"
find /var/log -type f -exec truncate -s 0 {} + 2>/dev/null || true

mkdir -p /var/lib/kaput
date -u +%FT%TZ > /var/lib/kaput/provisioned
log "Provisionnement terminé"
