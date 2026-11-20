#!/bin/sh
# Install the separately privileged Linux route service. Run as root and pass
# the unprivileged Chromium account and its real browser executable path.
set -eu
if [ "$(id -u)" -ne 0 ] || [ "$#" -ne 2 ]; then
  echo "usage: install_linux_route_helper.sh CHROMIUM_USER CHROMIUM_EXECUTABLE" >&2
  exit 2
fi
client_user=$1
client_exe=$(readlink -f -- "$2")
case "$client_exe" in *[[:space:]]*) echo "browser path must not contain whitespace" >&2; exit 1;; esac
client_uid=$(id -u "$client_user")
[ -x "$client_exe" ] || { echo "browser executable is not executable" >&2; exit 1; }
if ! getent group chromium-vpn >/dev/null; then
  groupadd --system chromium-vpn
fi
usermod -a -G chromium-vpn "$client_user"
install -D -o root -g root -m 0755 "$(dirname "$0")/linux_route_helper.py" /usr/libexec/comntr-vpn-route-helper
install -D -o root -g root -m 0644 "$(dirname "$0")/systemd/comntr-vpn-route-helper.socket" /usr/lib/systemd/system/comntr-vpn-route-helper.socket
install -D -o root -g root -m 0644 "$(dirname "$0")/systemd/comntr-vpn-route-helper.service" /usr/lib/systemd/system/comntr-vpn-route-helper.service
install -d -o root -g root -m 0755 /etc/comntr
printf 'COMNTR_ALLOWED_UID=%s\nCOMNTR_ALLOWED_EXE=%s\n' "$client_uid" "$client_exe" > /etc/comntr/vpn-route-helper.conf
chown root:root /etc/comntr/vpn-route-helper.conf
chmod 0644 /etc/comntr/vpn-route-helper.conf
systemctl daemon-reload
systemctl enable --now comntr-vpn-route-helper.socket
printf '%s\n' "Installed helper. Log out/in for supplementary group membership to take effect."
