#!/usr/bin/env bash
#
# Installs the "IP Scanner" applet for the current user.
#
#     bash install.sh
#
set -euo pipefail

UUID="ipscan@jonathan"
SOURCE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
TARGET="$HOME/.local/share/cinnamon/applets/$UUID"

if [ ! -f "$SOURCE/metadata.json" ]; then
    echo "Run this from inside the $UUID folder." >&2
    exit 1
fi

missing=()
command -v python3 >/dev/null 2>&1 || missing+=("python3")
command -v ping    >/dev/null 2>&1 || missing+=("iputils-ping")
command -v ip      >/dev/null 2>&1 || missing+=("iproute2")

if [ ${#missing[@]} -gt 0 ]; then
    echo "Missing: ${missing[*]}" >&2
    echo "Install with: sudo apt install ${missing[*]}" >&2
    echo
    echo "python3 and ping are required. iproute2 is only needed for" >&2
    echo "automatic subnet detection and MAC addresses." >&2
    case " ${missing[*]} " in
        *" python3 "*|*" iputils-ping "*) exit 1 ;;
    esac
fi

echo "Installing to $TARGET"
mkdir -p "$TARGET"
cp -r "$SOURCE"/. "$TARGET"/
chmod +x "$TARGET/scripts/ipscan.py"

echo
echo "Installed. To finish:"
echo "  1. Restart Cinnamon:  Ctrl+Alt+Esc"
echo "  2. Right-click the panel > Applets > IP Scanner > add to panel"
echo "  3. Click the icon; your subnet is filled in automatically"
echo
echo "Settings:  cinnamon-settings applets $UUID"
