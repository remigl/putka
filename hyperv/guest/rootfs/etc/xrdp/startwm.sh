#!/bin/sh
# Kaput — session graphique ouverte par xrdp : un gestionnaire de fenêtres minimal et le navigateur.
# Quand le navigateur se ferme, la VM s'éteint ; Windows la détruit ensuite.
[ -r /etc/kaput/session.env ] && . /etc/kaput/session.env
export LANG="${KAPUT_LOCALE:-fr_BE.UTF-8}"
export LC_ALL="$LANG"

setxkbmap -layout "${KAPUT_XKB:-be}" 2>/dev/null || true
xset s off -dpms 2>/dev/null || true

openbox --config-file /etc/kaput/openbox-rc.xml &

# Son : charge les modules xrdp de PipeWire (sortie audio vers la fenêtre Windows uniquement).
for f in /usr/libexec/pipewire-module-xrdp/load_pw_modules.sh /usr/lib/pipewire-module-xrdp/load_pw_modules.sh; do
    if [ -x "$f" ]; then "$f" & break; fi
done

# Le contrôle d'isolation (page d'accueil) signale en rouge tout pare-feu interne non rechargé.
/usr/local/bin/kaput-browser

systemctl poweroff || loginctl terminate-user "$(id -un)"
