param(
    [string]$PiUser  = "snow_42_crash",
    [string]$PiHost  = "SnowCrash",
    [string]$Version = "1.0.0"
)
$ErrorActionPreference = "Stop"
$SrcDir = Join-Path $PSScriptRoot "src\wave_hunter"

Write-Host "Uploading Wave Hunter v$Version to ${PiUser}@${PiHost}..." -ForegroundColor Cyan
& ssh "${PiUser}@${PiHost}" "rm -rf ~/wave-hunter-build/pkg && mkdir -p ~/wave-hunter-build/pkg/DEBIAN ~/wave-hunter-build/pkg/usr/lib/wave-hunter ~/wave-hunter-build/pkg/usr/local/bin"
if ($LASTEXITCODE -ne 0) { throw "SSH directory setup failed." }

& scp "$SrcDir\*.py" "${PiUser}@${PiHost}:~/wave-hunter-build/pkg/usr/lib/wave-hunter/"
if ($LASTEXITCODE -ne 0) { throw "SCP upload failed." }

$remoteBuild = @"
set -e
PKG=~/wave-hunter-build/pkg

# 1. Verify Python syntax
python3 -m py_compile \$PKG/usr/lib/wave-hunter/*.py
echo "REMOTE SYNTAX OK"

# 2. Launcher binary wrapper
cat > \$PKG/usr/local/bin/wave-hunter <<'SH'
#!/usr/bin/env bash
exec sudo /usr/bin/python3 /usr/lib/wave-hunter/main.py "\$@"
SH
chmod 755 \$PKG/usr/local/bin/wave-hunter

# 3. Clone existing CardputerZero APPLaunch manifest layout if present from kali-v7, renamed to Wave Hunter
if [ -d ~/kali-v7/pkg/usr/share ]; then
  mkdir -p \$PKG/usr/share
  cp -a ~/kali-v7/pkg/usr/share/. \$PKG/usr/share/
  find \$PKG/usr/share -type f \( -name '*.json' -o -name '*.desktop' -o -name '*.sh' -o -name '*.cfg' -o -name '*.ini' \) -exec sed -i \
    -e 's/Kali Deck Pro/Wave Hunter/g' \
    -e 's/Kali Deck/Wave Hunter/g' \
    -e 's/Kali Arsenal/Wave Hunter/g' \
    -e 's/kali-arsenal-cp0/wave-hunter/g' \
    -e 's|/usr/lib/kali-deck/main.py|/usr/lib/wave-hunter/main.py|g' \
    -e 's|/usr/local/bin/kali-deck|/usr/local/bin/wave-hunter|g' {} +
  for f in \$(find \$PKG/usr/share -depth -name '*kali*'); do
    mv "\$f" "\$(echo "\$f" | sed 's/kali-arsenal-cp0/wave-hunter/g; s/kali-deck/wave-hunter/g; s/kali/wave/g')" 2>/dev/null || true
  done
  # Render crisp Wave Hunter radar icon over any copied PNG icon
  python3 - <<'PY'
import glob
from PIL import Image, ImageDraw
for p in glob.glob('/home/snow_42_crash/wave-hunter-build/pkg/usr/share/**/*.png', recursive=True):
    try:
        im = Image.open(p)
        sz = im.size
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
fi

# 4. DEBIAN control file (replaces kali-arsenal-cp0 cleanly)
cat > \$PKG/DEBIAN/control <<'CTRL'
Package: wave-hunter
Version: $Version
Section: net
Priority: optional
Architecture: arm64
Maintainer: Ryan Gillis <snow42crash@users.noreply.github.com>
Replaces: kali-arsenal-cp0
Conflicts: kali-arsenal-cp0
Depends: python3, python3-pil, python3-numpy, python3-evdev, fonts-dejavu-core, sudo, iproute2, iw, tcpdump, iptables, usbutils
Recommends: nmap, arp-scan, bluez, avahi-utils, alsa-utils, rtl-433, libnfc-bin, i2c-tools, v4l-utils
Description: Wave Hunter — Passive multi-sensor RF spectrum analyzer, Quartermaster parallel scanner, zoomable category/BioRadar & signal origin finder
CTRL

# 5. Build, install & restart M5 APPLaunch
dpkg-deb --root-owner-group --build \$PKG "\$HOME/wave-hunter_${Version}_arm64.deb"
sudo apt install -y "\$HOME/wave-hunter_${Version}_arm64.deb"
systemctl --user restart APPLaunch.service
echo "=== WAVE HUNTER v$Version INSTALLED & READY ==="
"@

$remoteBuild = $remoteBuild -replace "`r`n", "`n"
$remoteBuild | & ssh "${PiUser}@${PiHost}" "bash -s"
if ($LASTEXITCODE -ne 0) { throw "Remote build/install failed." }
