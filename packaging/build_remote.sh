#!/usr/bin/env bash
set -e

VERSION="__VERSION__"
PKG="$HOME/wave-hunter-build/pkg"

# Verify Python syntax
python3 -m py_compile "$PKG"/usr/lib/wave-hunter/*.py
echo "REMOTE SYNTAX OK"

# Create APPLaunch & system directories
mkdir -p \
  "$PKG/usr/local/bin" \
  "$PKG/usr/share/APPLaunch/applications" \
  "$PKG/usr/share/APPLaunch/bin" \
  "$PKG/usr/share/APPLaunch/share/images" \
  "$PKG/etc/sudoers.d"

# 1. APPLaunch wrapper (also mirrored to /usr/local/bin/wave-hunter for SSH CLI use)
cat > "$PKG/usr/share/APPLaunch/bin/wave-hunter" <<'SH'
#!/bin/sh
APP=/usr/lib/wave-hunter/main.py
if [ "$(id -u)" != 0 ] && command -v sudo >/dev/null 2>&1; then
    if sudo -n -E /usr/bin/python3 "$APP" "$@" 2>/dev/null; then
        exit 0
    fi
    exec sudo -E /usr/bin/python3 "$APP" "$@"
fi
exec /usr/bin/python3 "$APP" "$@"
SH
chmod 755 "$PKG/usr/share/APPLaunch/bin/wave-hunter"
cp -a "$PKG/usr/share/APPLaunch/bin/wave-hunter" "$PKG/usr/local/bin/wave-hunter"

# 2. APPLaunch .desktop tile (matches quartermaster.desktop)
cat > "$PKG/usr/share/APPLaunch/applications/wave-hunter.desktop" <<'DESK'
[Desktop Entry]
Name=Wave Hunter
Exec=/usr/share/APPLaunch/bin/wave-hunter
Terminal=false
Sysplause=true
Icon=share/images/wave-hunter.png
Type=Application
DESK
chmod 644 "$PKG/usr/share/APPLaunch/applications/wave-hunter.desktop"

# 3. 100x100 RGBA Wave Hunter radar icon
python3 - <<'PY'
import math, os
from PIL import Image, ImageDraw

out_path = os.path.expanduser("~/wave-hunter-build/pkg/usr/share/APPLaunch/share/images/wave-hunter.png")
W = H = 100
img = Image.new("RGBA", (W, H), (0, 0, 0, 0))
d = ImageDraw.Draw(img)

# Rounded dark slate tile background
d.rounded_rectangle((2, 2, W-3, H-3), radius=18, fill=(8, 16, 28, 255), outline=(0, 228, 255, 220), width=3)

# Concentric radar rings & crosshairs
cx, cy = 50, 50
for r, col in ((36, (18, 96, 118, 255)), (24, (18, 86, 106, 255)), (12, (18, 76, 96, 255))):
    d.ellipse((cx-r, cy-r, cx+r, cy+r), outline=col, width=2)
d.line((cx-36, cy, cx+36, cy), fill=(16, 70, 88, 255), width=1)
d.line((cx, cy-36, cx, cy+36), fill=(16, 70, 88, 255), width=1)

# Glowing emerald/cyan sweep wedge
d.pieslice((cx-36, cy-36, cx+36, cy+36), 215, 295, fill=(0, 228, 255, 72), outline=(48, 230, 132, 255), width=2)

# Signal wave arcs at bottom-left + locked target blip at top-right
d.ellipse((cx-4, cy-4, cx+4, cy+4), fill=(90, 255, 235, 255))
bx, by = 64, 30
d.ellipse((bx-9, by-9, bx+9, by+9), outline=(255, 186, 48, 220), width=2)
d.ellipse((bx-4, by-4, bx+4, by+4), fill=(255, 76, 98, 255))
d.ellipse((32, 62, 38, 68), fill=(48, 230, 132, 255))

img.save(out_path)
PY
chmod 644 "$PKG/usr/share/APPLaunch/share/images/wave-hunter.png"

# 4. Scoped NOPASSWD sudoers rule for APPLaunch (validated before packaging)
cat > "$PKG/etc/sudoers.d/wave-hunter" <<'SUDO'
ALL ALL=(root) NOPASSWD: SETENV: /usr/bin/python3 /usr/lib/wave-hunter/main.py
SUDO
chmod 0440 "$PKG/etc/sudoers.d/wave-hunter"
if command -v visudo >/dev/null 2>&1; then
  visudo -cf "$PKG/etc/sudoers.d/wave-hunter"
elif [ -x /usr/sbin/visudo ]; then
  /usr/sbin/visudo -cf "$PKG/etc/sudoers.d/wave-hunter"
fi

# 5. DEBIAN control file
cat > "$PKG/DEBIAN/control" <<EOF
Package: wave-hunter
Version: ${VERSION}
Section: net
Priority: optional
Architecture: arm64
Maintainer: Ryan Gillis <snow42crash@users.noreply.github.com>
Replaces: kali-arsenal-cp0
Conflicts: kali-arsenal-cp0
Depends: python3, python3-pil, python3-numpy, python3-evdev, fonts-dejavu-core, sudo, iproute2, iw, tcpdump, iptables, usbutils
Recommends: nmap, arp-scan, bluez, avahi-utils, alsa-utils, rtl-433, libnfc-bin, i2c-tools, v4l-utils
Description: Wave Hunter — Passive multi-sensor RF spectrum analyzer, Quartermaster parallel scanner, zoomable category/BioRadar & signal origin finder
EOF

# 6. Build .deb, inspect contents, install & restart APPLaunch
DEB="$HOME/wave-hunter_${VERSION}_arm64.deb"
dpkg-deb --root-owner-group --build "$PKG" "$DEB"
echo "--- Package Contents ---"
dpkg-deb -c "$DEB"
echo "------------------------"

sudo DEBIAN_FRONTEND=noninteractive apt-get install -y "$DEB"
export XDG_RUNTIME_DIR="/run/user/$(id -u)"
systemctl --user restart APPLaunch.service || true
echo "=== WAVE HUNTER v${VERSION} INSTALLED & REGISTERED IN APPLAUNCH ==="