#!/usr/bin/env bash
# Install Antlin for the current user on Fedora (or any systemd + Wayland distro).
#   ./install.sh            install / upgrade
#   ./install.sh --uninstall
set -euo pipefail

PORT=47823
REPO="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
LIB="$HOME/.local/lib/antlin"
BIN="$HOME/.local/bin/antlin"
UNIT_DIR="${XDG_CONFIG_HOME:-$HOME/.config}/systemd/user"

say() { printf '\n\033[1m==> %s\033[0m\n' "$*"; }

if [[ "${1:-}" == "--uninstall" ]]; then
    systemctl --user disable --now antlin.service 2>/dev/null || true
    rm -rf "$LIB" "$BIN" "$UNIT_DIR/antlin.service"
    systemctl --user daemon-reload
    echo "Removed the program. Your token, CA and certificates are kept in"
    echo "  ~/.config/antlin and ~/.local/share/antlin  (delete them yourself if you want)."
    echo "Firewall: sudo firewall-cmd --permanent --remove-port=$PORT/tcp && sudo firewall-cmd --reload"
    exit 0
fi

python3 -c 'import sys; sys.exit(sys.version_info < (3, 11))' \
    || { echo "Antlin needs Python 3.11 or newer." >&2; exit 1; }

say "Installing system packages (needs sudo)"
pkgs=()
command -v wl-copy   >/dev/null || pkgs+=(wl-clipboard)
command -v qrencode  >/dev/null || pkgs+=(qrencode)
command -v heif-dec  >/dev/null || pkgs+=(libheif-tools)
command -v openssl   >/dev/null || pkgs+=(openssl)
command -v avahi-publish-service >/dev/null || pkgs+=(avahi-tools)
command -v notify-send >/dev/null || pkgs+=(libnotify)
if ((${#pkgs[@]})); then
    if command -v dnf >/dev/null; then
        sudo dnf install -y "${pkgs[@]}"
    else
        echo "Please install these with your package manager: ${pkgs[*]}" >&2
    fi
else
    echo "All present."
fi

say "Copying Antlin to $LIB"
rm -rf "$LIB"
mkdir -p "$LIB" "$(dirname "$BIN")" "$UNIT_DIR"
cp -r "$REPO/antlin" "$LIB/"
find "$LIB" -name '__pycache__' -prune -exec rm -rf {} +
cat > "$BIN" <<EOF
#!/bin/sh
PYTHONPATH="$LIB" exec python3 -m antlin "\$@"
EOF
chmod +x "$BIN"
install -m 644 "$REPO/systemd/antlin.service" "$UNIT_DIR/antlin.service"

say "Opening TCP port $PORT in the firewall (needs sudo)"
if command -v firewall-cmd >/dev/null && systemctl is-active -q firewalld; then
    sudo firewall-cmd --permanent --add-port="$PORT/tcp"
    sudo firewall-cmd --reload
else
    echo "firewalld not running; make sure TCP $PORT is reachable from your Wi-Fi."
fi

say "Creating token, private CA and server certificate"
"$BIN" init

say "Starting the background service"
systemctl --user daemon-reload
systemctl --user enable --now antlin.service
sleep 1
"$BIN" status || true

cat <<EOF

Done. Finish on your iPhone (see README.md → "iPhone setup"):
  1. antlin share-ca   # install + trust the certificate
  2. antlin token      # copy the token into both Shortcuts
EOF
case ":$PATH:" in *":$HOME/.local/bin:"*) ;; *) echo "Note: add ~/.local/bin to your PATH.";; esac
