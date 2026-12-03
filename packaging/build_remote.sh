#!/usr/bin/env bash
set -e

VERSION="__VERSION__"
PKG="$HOME/wave-hunter-build/pkg"

# Verify Python syntax
python3 -m py_compile "$PKG"/usr/lib/wave-hunter/*.py
echo "REMOTE SYNTAX OK"

# Launcher binary wrapper
cat > "$PKG/usr/local/bin/wave-hunter" <<'SH'
#!/usr/bin/env bash
exec sudo /usr/bin/python3 /usr/lib/wave-hunter/main.py "$@"
SH
chmod 755 "$PKG/usr/local/bin/wave-hunter"

# Clone existing CardputerZero APPLaunch manifest layout from kali-v7, renamed to Wave Hunter
if [ -d "$HOME/kali-v7/pkg/usr/share" ]; then
  mkdir -p "$PKG/usr/share"
  cp -a "$HOME/kali-v7/pkg/usr/share/." "$PKG/usr/share/"
  find "$PKG/usr/share" -type f ! -name '*.png' ! -name '*.jpg' ! -name '*.ico' -exec sed -i \
    -e 's/Kali Deck Pro/Wave Hunter/g' \
    -e 's/Kali Deck/Wave Hunter/g' \
    -e 's/Kali Arsenal/Wave Hunter/g' \
    -e 's|/usr/local/bin/kali-arsenal-cp0|/usr/local/bin/wave-hunter|g' \
    -e 's|/usr/bin/kali-arsenal-cp0|/usr/local/bin/wave-hunter|g' \
    -e 's|/usr/local/bin/kali-deck|/usr/local/bin/wave-hunter|g' \
    -e 's|/usr/lib/kali-deck/main.py|/usr/lib/wave-hunter/main.py|g' \
    -e 's/kali-arsenal-cp0/wave-hunter/g' \
    -e 's/kali-deck/wave-hunter/g' {} +

  while IFS= read -r f; do
    newf="$(echo "$f" | sed 's/kali-arsenal-cp0/wave-hunter/g; s/kali-deck/wave-hunter/g; s/kali/wave/g')"
    if [ "$f" != "$newf" ]; then
      mv "$f" "$newf" 2>/dev/null || true
    fi
  done < <(find "$PKG/usr/share" -depth -name '*kali*')

  # Render crisp Wave Hunter radar icon over any copied PNG icon
  python3 - <<'PY'
import glob, os
from PIL import Image, ImageDraw
root = os.path.expanduser('~/wave-hunter-build/pkg/usr/share')
for p in glob.glob(os.path.join(root, '**', '*.png'), recursive=True):
    try:
        sz = Image.open(p).size
    except Exception:
        sz = (64, 64)
    out = Image.new("RGBA", sz, (8, 16, 26, 255))
    d = ImageDraw.Draw(out)
    w, h = sz; cx, cy = w // 2, h // 2; r = min(w, h) // 2 - 4
    d.ellipse((cx-r, cy-r, cx+r, cy+r), outline=(0, 228, 255, 255), width=max(2, w//24))
    d.ellipse((cx-r*2//3, cy-r*2//3, cx+r*2//3, cy+r*2//3), outline=(18, 120, 130, 255), width=1)
    d.pieslice((cx-r, cy-r, cx+r, cy+r), 220, 320, fill=(0, 228, 255, 70), outline=(48, 230, 132, 255), width=2)
    d.ellipse((cx-3, cy-3, cx+3, cy+3), fill=(90, 255, 235, 255))
    d.ellipse((cx+r//4, cy-r//2, cx+r//4+6, cy-r//2+6), fill=(255, 186, 48, 255))
    out.save(p)
PY
  echo "APPLaunch files:"
  find "$PKG/usr/share" -type f
fi

# DEBIAN control file (cleanly replaces kali-arsenal-cp0)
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

# Build, install & restart M5 APPLaunch
dpkg-deb --root-owner-group --build "$PKG" "$HOME/wave-hunter_${VERSION}_arm64.deb"
sudo DEBIAN_FRONTEND=noninteractive apt-get install -y "$HOME/wave-hunter_${VERSION}_arm64.deb"
export XDG_RUNTIME_DIR="/run/user/$(id -u)"
systemctl --user restart APPLaunch.service || sudo systemctl restart APPLaunch.service || true
echo "=== WAVE HUNTER v${VERSION} INSTALLED & READY ==="
