#!/usr/bin/env python3
"""Wave Hunter v2.0 — Core sensors, short/hold Keypad, ESP32-C5 reader, units (m/ft) & display."""
import collections, gc, glob, json, math, mmap, os, re, select
import shutil, socket, struct, subprocess, threading, time, wave
import evdev
from evdev import ecodes
import numpy as np
from PIL import Image, ImageDraw, ImageFont

from scanners import (
    CH_24, CH_5, CH_6, run_cmd, freq_to_band_chan, chan_to_freq,
    get_wifi_ifaces, get_iface_mode, ensure_iface_up, get_default_net,
)

LOG_FILE = "/tmp/wave-hunter.log"
CFG_FILE = "/etc/wave-hunter.json"
CAP_DIR  = "/root/captures"
W, H     = 320, 170
RESAMPLE_NEAREST = getattr(Image, "Resampling", Image).NEAREST

# Wave Hunter Palette
C_BG, C_BAR, C_CARD, C_CARD_SEL, C_BORDER = (8,13,20), (15,22,34), (19,28,42), (24,50,74), (44,64,88)
C_CYAN, C_GREEN, C_AMBER, C_RED = (0,228,255), (48,230,132), (255,186,48), (255,76,98)
C_PURPLE, C_BLUE, C_TEAL, C_PINK, C_ORANGE = (180,124,255), (88,168,255), (44,212,191), (255,112,184), (255,138,62)
C_ALIEN_BG, C_ALIEN_GRID, C_ALIEN_HI = (4,18,22), (18,96,104), (90,255,235)
C_TEXT, C_MUTED = (240,246,252), (132,150,174)

# Global Unit Conversion & Radar Zoom Presets
M_TO_FT = 3.28084
RADAR_RANGES_M  = [3.0, 5.0, 10.0, 15.0, 30.0, 60.0]
RADAR_RANGES_FT = [10.0, 20.0, 35.0, 50.0, 100.0, 200.0]

def radar_max_meters(zoom_idx, use_feet=False):
    if use_feet:
        return RADAR_RANGES_FT[zoom_idx % len(RADAR_RANGES_FT)] / M_TO_FT
    return RADAR_RANGES_M[zoom_idx % len(RADAR_RANGES_M)]

def fmt_dist(dist_m, use_feet=False, signed=False, decimals=1):
    if dist_m is None:
        return "--ft" if use_feet else "--m"
    val = float(dist_m) * M_TO_FT if use_feet else float(dist_m)
    unit = "ft" if use_feet else "m"
    if use_feet and abs(val) >= 20.0:
        decimals = 0
    if signed:
        return f"{val:+.{decimals}f}{unit}"
    return f"{val:.{decimals}f}{unit}"

def fmt_range_label(zoom_idx, use_feet=False):
    if use_feet:
        return f"{int(RADAR_RANGES_FT[zoom_idx % len(RADAR_RANGES_FT)])}ft"
    return f"{int(RADAR_RANGES_M[zoom_idx % len(RADAR_RANGES_M)])}m"

def _build_lut():
    lut = np.zeros((256, 3), dtype=np.uint8)
    for i in range(256):
        v = i / 255.0
        if v < 0.08: r, g, b = 5, 8, int(14 + v * 220)
        elif v < 0.30: t = (v-0.08)/0.22; r, g, b = 6, int(12+138*t), int(32+188*t)
        elif v < 0.55: t = (v-0.30)/0.25; r, g, b = int(6+30*t), int(150+102*t), int(220-120*t)
        elif v < 0.80: t = (v-0.55)/0.25; r, g, b = int(36+219*t), int(252-32*t), int(100-92*t)
        else: t = (v-0.80)/0.20; r, g, b = 255, int(220-185*t), int(8+72*t)
        lut[i] = (r, g, b)
    return lut
THERMAL_LUT = _build_lut()

def _build_density_lut():
    """ESP32-C5 style phosphor persistence LUT (black -> deep blue -> cyan -> green -> yellow -> orange)."""
    lut = np.zeros((256, 3), dtype=np.uint8)
    for i in range(1, 256):
        v = i / 255.0
        if v < 0.25: t = v/0.25; r, g, b = 0, int(40+120*t), int(110+145*t)
        elif v < 0.55: t = (v-0.25)/0.30; r, g, b = int(10+30*t), int(160+95*t), int(255-180*t)
        elif v < 0.82: t = (v-0.55)/0.27; r, g, b = int(40+215*t), int(255-20*t), int(75-65*t)
        else: t = (v-0.82)/0.18; r, g, b = 255, int(235-135*t), int(10+20*t)
        lut[i] = (r, g, b)
    return lut
DENSITY_LUT = _build_density_lut()

def rssi_to_dist(dbm, tx_power=-45.0, n=2.7):
    if dbm is None or dbm >= -5 or dbm <= -110: return None
    return round(10.0 ** ((tx_power - float(dbm)) / (10.0 * n)), 1)

def deg_to_cardinal(deg):
    return ("N","NE","E","SE","S","SW","W","NW")[int(((deg % 360.0) + 22.5) // 45.0) % 8]

def angle_diff(a, b):
    return ((a - b + 180.0) % 360.0) - 180.0

def gps_dist_bearing(lat1, lon1, lat2, lon2):
    r = 6371000.0
    p1, p2 = math.radians(lat1), math.radians(lat2)
    dp, dl = math.radians(lat2 - lat1), math.radians(lon2 - lon1)
    a = math.sin(dp/2)**2 + math.cos(p1)*math.cos(p2)*math.sin(dl/2)**2
    dist = 2 * r * math.atan2(math.sqrt(a), math.sqrt(max(0.0, 1.0 - a)))
    y = math.sin(dl) * math.cos(p2)
    x = math.cos(p1)*math.sin(p2) - math.sin(p1)*math.cos(p2)*math.cos(dl)
    brg = (math.degrees(math.atan2(y, x)) + 360.0) % 360.0
    return dist, brg

def load_font(size, bold=False, mono=False):
    cands = [("/usr/share/fonts/truetype/dejavu/DejaVuSansMono-Bold.ttf" if bold else "/usr/share/fonts/truetype/dejavu/DejaVuSansMono.ttf")] if mono else (
        ["/usr/share/fonts/truetype/dejavu/DejaVuSans-Bold.ttf","/usr/share/fonts/truetype/liberation/LiberationSans-Bold.ttf"] if bold else
        ["/usr/share/fonts/truetype/dejavu/DejaVuSans.ttf","/usr/share/fonts/truetype/liberation/LiberationSans-Regular.ttf"])
    for p in cands:
        if os.path.exists(p):
            try: return ImageFont.truetype(p, size)
            except Exception: pass
    try: return ImageFont.load_default(size=size)
    except Exception: return ImageFont.load_default()

F_XS, F_XS_B = load_font(9), load_font(9, bold=True)
F_SM, F_SM_B = load_font(10), load_font(10, bold=True)
F_MD, F_MD_B = load_font(11), load_font(11, bold=True)
F_LG_B, F_XL_B = load_font(14, bold=True), load_font(18, bold=True, mono=True)
F_MONO = load_font(9, mono=True)

def mem_avail_mb():
    try:
        for ln in open("/proc/meminfo"):
            if ln.startswith("MemAvailable:"): return int(ln.split()[1]) // 1024
    except Exception: pass
    return 0

def free_ram():
    gc.collect()
    return mem_avail_mb()

def draw_loading_screen(fb, title, sub="", pct=None):
    img = Image.new("RGB", (W, H), C_BG)
    d = ImageDraw.Draw(img)
    d.rounded_rectangle((22, 40, W-22, H-40), radius=8, fill=C_BAR, outline=C_CYAN, width=2)
    d.text((36, 52), title[:28], fill=C_CYAN, font=F_MD_B)
    d.text((36, 70), sub[:34], fill=C_MUTED, font=F_SM)
    avail = mem_avail_mb()
    d.text((36, 88), f"FREE RAM: {avail} MB", fill=C_GREEN if avail > 120 else C_AMBER, font=F_XS_B)
    bx, bw = 36, W - 72
    d.rounded_rectangle((bx, 106, bx+bw, 114), radius=3, fill=C_CARD)
    d.rounded_rectangle((bx, 106, bx + max(8, int(bw * (pct if pct is not None else 0.55))), 114), radius=3, fill=C_CYAN)
    fb.present(img)

def read_wireless_rssi():
    out = {}
    try:
        with open("/proc/net/wireless", "r") as f:
            for ln in f.readlines()[2:]:
                p = ln.split()
                if len(p) >= 4:
                    ifn = p[0].rstrip(":")
                    lvl = float(p[3].rstrip("."))
                    if lvl > 0: lvl -= 256.0
                    if -110.0 <= lvl <= -5.0:
                        out[ifn] = lvl
    except Exception:
        pass
    return out

# ==================== ESP32-C5 USB SPECTRUM READER + DEMO GENERATOR ====================
class ESP32C5Spectrum:
    """Reads raw 2.4/5 GHz RF sweeps from an ESP32-C5 USB board or generates realistic Demo sweeps."""
    def __init__(self, dev=""):
        self.dev = dev
        self.running = False
        self.connected = False
        self.demo_mode = False
        self.band = "2.4"
        self._lock = threading.Lock()
        self._bins_24 = None
        self._bins_5  = None
        self._last_rx = 0.0
        self._t0 = time.monotonic()

    def start(self, dev=None):
        if dev is not None: self.dev = dev
        if self.running or not self.dev or not os.path.exists(self.dev): return
        self.running = True
        threading.Thread(target=self._loop, daemon=True).start()

    def stop(self):
        self.running = False
        self.connected = False

    def _loop(self):
        try:
            run_cmd(["stty", "-F", self.dev, "921600", "raw", "-echo"], timeout=2)
        except Exception:
            pass
        while self.running:
            try:
                with open(self.dev, "r", errors="ignore") as f:
                    self.connected = True
                    while self.running:
                        ln = f.readline().strip()
                        if not ln:
                            time.sleep(0.02); continue
                        vals = self._parse_line(ln)
                        if vals is not None and len(vals) >= 16:
                            arr = np.asarray(vals, dtype=np.float32)
                            with self._lock:
                                if self.band == "5": self._bins_5 = arr
                                else: self._bins_24 = arr
                                self._last_rx = time.monotonic()
            except Exception:
                self.connected = False
                time.sleep(1.5)

    def _parse_line(self, ln):
        if ln.startswith("{"):
            try:
                j = json.loads(ln)
                for k in ("bins", "rssi", "dbm", "spectrum", "data"):
                    if isinstance(j.get(k), list) and len(j[k]) >= 16:
                        if j.get("band") in ("5", 5, "5G"): self.band = "5"
                        elif j.get("band") in ("2.4", 2.4, "2.4G"): self.band = "2.4"
                        return [float(x) for x in j[k]]
            except Exception:
                return None
        parts = re.findall(r"-?\d+(?:\.\d+)?", ln)
        if len(parts) >= 20:
            nums = [float(x) for x in parts]
            if nums[0] in (2400.0, 2402.0, 2.4): nums = nums[1:]
            return [max(-100.0, min(-15.0, v if v < 0 else (v - 96.0))) for v in nums]
        return None

    def get_sweep(self, band, n_bins=160):
        """Return (bins_dbm_array, is_live_hw) or (None, False) if no hardware and demo off."""
        if not self.demo_mode:
            with self._lock:
                fresh = (time.monotonic() - self._last_rx) < 2.5
                src = self._bins_5 if band == "5" else self._bins_24
                if fresh and src is not None and len(src) >= 16:
                    xp = np.linspace(0.0, 1.0, len(src))
                    xq = np.linspace(0.0, 1.0, n_bins)
                    return np.interp(xq, xp, src).astype(np.float32), True
            return None, False

        # Realistic Demo Mode matching ESP32-C5 Spectrum views (2.4 & 5 GHz)
        t = time.monotonic() - self._t0
        rng = np.random.default_rng(int(t * 25) & 0xFFFFFFFF)
        noise = -93.0 + rng.normal(0.0, 1.3, size=n_bins).astype(np.float32)

        def _mask_20(center_mhz, lo_mhz, hi_mhz, peak_dbm):
            freqs = np.linspace(lo_mhz, hi_mhz, n_bins, dtype=np.float32)
            df = np.abs(freqs - center_mhz)
            shape = np.where(df <= 8.5, 1.0, np.where(df <= 11.5, 1.0 - (df - 8.5) / 3.0, 0.0))
            ripple = rng.normal(0.0, 1.6, size=n_bins).astype(np.float32)
            return -95.0 + shape * (peak_dbm + 95.0 + ripple)

        if band == "5":
            lo, hi = 5150.0, 5885.0
            out = noise.copy()
            # Busy Ch 36 (5180), moderate Ch 44 (5220), heavy Ch 149 (5745), quiet mid-band
            for cf, pk, duty in ((5180.0, -54.0, 0.78), (5220.0, -64.0, 0.45), (5745.0, -48.0, 0.88), (5785.0, -68.0, 0.30)):
                if (math.sin(t * (2.1 + cf * 0.001)) * 0.5 + 0.5) < duty:
                    out = np.maximum(out, _mask_20(cf, lo, hi, pk))
            return np.clip(out, -96.0, -25.0), False

        # 2.4 GHz (2402-2482 MHz): Ch 1 moderate, Ch 6 hammered by cheap camera/video sender, Ch 11 quiet!
        lo, hi = 2402.0, 2482.0
        out = noise.copy()
        # Channel 6 continuous heavy interference + Wi-Fi (~85-90% busy)
        out = np.maximum(out, _mask_20(2437.0, lo, hi, -51.0 + 3.0 * math.sin(t * 3.7)))
        # Channel 1 intermittent AP (~60% busy)
        if math.sin(t * 1.9) > -0.25:
            out = np.maximum(out, _mask_20(2412.0, lo, hi, -59.0 + 2.5 * math.cos(t * 2.3)))
        # Channel 3/4 occasional BLE/overlap burst
        if math.sin(t * 4.3) > 0.25:
            out = np.maximum(out, _mask_20(2424.0, lo, hi, -67.0))
        # Channel 11 quietest (~4% busy: tiny sporadic beacons)
        if (int(t * 10) % 23) == 0:
            out = np.maximum(out, _mask_20(2462.0, lo, hi, -74.0))
        return np.clip(out, -96.0, -25.0), False

# ==================== 3D TILT-COMPENSATED BMI270 + BMM150 COMPASS ====================
class CompassSensor:
    """Persistent-FD 3D vector compass supporting BACK-AIM (upright) & FLAT/FLOOR postures."""
    def __init__(self):
        self.mag_dir = self.acc_dir = None
        self.has_hw = False
        self.posture = "back"
        self.heading = self.pitch = 0.0
        self._raw_heading = self._raw_pitch = 0.0
        self.forward_offset = 0.0
        self.pitch_zero = 0.0
        self.gyro_dps = 0.0
        self.is_moving = False
        self._moving_until = 0.0
        self.invert = False
        self.axis_rot = 0
        self._acc_scale = self._gyro_scale = 1.0
        self._mx_min = self._my_min = self._mz_min = None
        self._mx_max = self._my_max = self._mz_max = None
        self._fds = {}
        self.probe()

    def _rf_once(self, p):
        try: return float(open(p).read().strip())
        except Exception: return None

    def _rf(self, key):
        fd = self._fds.get(key)
        if fd is None: return None
        try: return float(os.pread(fd, 32, 0).strip())
        except Exception: return None

    def _close_fds(self):
        for fd in self._fds.values():
            try: os.close(fd)
            except Exception: pass
        self._fds.clear()

    def probe(self):
        self._close_fds()
        self.mag_dir = self.acc_dir = None
        for d in sorted(glob.glob("/sys/bus/iio/devices/iio:device*")):
            if os.path.exists(f"{d}/in_magn_x_raw"): self.mag_dir = d
            if os.path.exists(f"{d}/in_accel_x_raw"): self.acc_dir = d
        self.has_hw = bool(self.mag_dir or self.acc_dir)
        if self.acc_dir:
            self._acc_scale = self._rf_once(f"{self.acc_dir}/in_accel_scale") or 0.001
            self._gyro_scale = self._rf_once(f"{self.acc_dir}/in_anglvel_scale") or 0.001
            for k, fn in (("ax","in_accel_x_raw"),("ay","in_accel_y_raw"),("az","in_accel_z_raw"),
                          ("gx","in_anglvel_x_raw"),("gy","in_anglvel_y_raw"),("gz","in_anglvel_z_raw")):
                p = f"{self.acc_dir}/{fn}"
                if os.path.exists(p):
                    try: self._fds[k] = os.open(p, os.O_RDONLY)
                    except Exception: pass
        if self.mag_dir:
            for k, fn in (("mx","in_magn_x_raw"),("my","in_magn_y_raw"),("mz","in_magn_z_raw")):
                p = f"{self.mag_dir}/{fn}"
                if os.path.exists(p):
                    try: self._fds[k] = os.open(p, os.O_RDONLY)
                    except Exception: pass

    def zero_forward(self):
        self.update()
        self.forward_offset = (-self._raw_heading) % 360.0
        self.pitch_zero = self._raw_pitch
        self.heading = 0.0
        self.pitch = 0.0

    def reset_cal(self):
        self._mx_min = self._my_min = self._mz_min = None
        self._mx_max = self._my_max = self._mz_max = None

    def update(self):
        now = time.monotonic()
        g = None
        ax, ay, az = self._rf("ax"), self._rf("ay"), self._rf("az")
        if ax is not None and ay is not None and az is not None:
            ax, ay, az = ax * self._acc_scale, ay * self._acc_scale, az * self._acc_scale
            gn = math.sqrt(ax*ax + ay*ay + az*az) or 1e-6
            g = (ax/gn, ay/gn, az/gn)

        gx, gy, gz = self._rf("gx"), self._rf("gy"), self._rf("gz")
        if gx is not None and gy is not None and gz is not None:
            self.gyro_dps = math.degrees(math.sqrt(gx*gx + gy*gy + gz*gz) * self._gyro_scale)
            if self.gyro_dps >= 22.0:
                self._moving_until = now + 0.65
        self.is_moving = (now < self._moving_until)

        fwd = (0.0, 0.0, -1.0) if self.posture == "back" else (0.0, 1.0, 0.0)
        if g is not None:
            dot_fg = max(-1.0, min(1.0, fwd[0]*g[0] + fwd[1]*g[1] + fwd[2]*g[2]))
            self._raw_pitch = max(-60.0, min(60.0, math.degrees(math.asin(dot_fg))))
            self.pitch = 0.35 * max(-60.0, min(60.0, self._raw_pitch - self.pitch_zero)) + 0.65 * self.pitch

        mx, my, mz = self._rf("mx"), self._rf("my"), self._rf("mz")
        if mx is not None and my is not None and mz is not None and (mx or my or mz):
            if self._mx_min is None:
                self._mx_min = self._mx_max = mx; self._my_min = self._my_max = my; self._mz_min = self._mz_max = mz
            else:
                self._mx_min = min(self._mx_min, mx); self._mx_max = max(self._mx_max, mx)
                self._my_min = min(self._my_min, my); self._my_max = max(self._my_max, my)
                self._mz_min = min(self._mz_min, mz); self._mz_max = max(self._mz_max, mz)
            if (self._mx_max - self._mx_min) > 25: mx -= 0.5 * (self._mx_max + self._mx_min)
            if (self._my_max - self._my_min) > 25: my -= 0.5 * (self._my_max + self._my_min)
            if (self._mz_max - self._mz_min) > 25: mz -= 0.5 * (self._mz_max + self._mz_min)

            if g is not None:
                mg = mx*g[0] + my*g[1] + mz*g[2]
                mh = (mx - mg*g[0], my - mg*g[1], mz - mg*g[2])
                mn = math.sqrt(mh[0]**2 + mh[1]**2 + mh[2]**2) or 1e-6
                nh = (mh[0]/mn, mh[1]/mn, mh[2]/mn)
                eh = (nh[1]*g[2] - nh[2]*g[1], nh[2]*g[0] - nh[0]*g[2], nh[0]*g[1] - nh[1]*g[0])
                fg = fwd[0]*g[0] + fwd[1]*g[1] + fwd[2]*g[2]
                fh = (fwd[0] - fg*g[0], fwd[1] - fg*g[1], fwd[2] - fg*g[2])
                dot_n = fh[0]*nh[0] + fh[1]*nh[1] + fh[2]*nh[2]
                dot_e = fh[0]*eh[0] + fh[1]*eh[1] + fh[2]*eh[2]
                raw_deg = math.degrees(math.atan2(dot_e, dot_n))
            else:
                raw_deg = math.degrees(math.atan2(-my, mx))

            self._raw_heading = (((-raw_deg if self.invert else raw_deg) + self.axis_rot) % 360.0)
            target = (self._raw_heading + self.forward_offset) % 360.0
            self.heading = (self.heading + angle_diff(target, self.heading) * 0.38) % 360.0

    def nudge(self, d_hdg=0.0, d_pitch=0.0):
        self.forward_offset = (self.forward_offset + d_hdg) % 360.0
        self.heading = (self.heading + d_hdg) % 360.0
        self.pitch = max(-60.0, min(60.0, self.pitch + d_pitch))

    def close(self):
        self._close_fds()

# ==================== FAST RAW YUV420 IMX219 CAMERA STREAM ====================
class CameraStream:
    CW, CH = 160, 96
    Y_LEN = 160 * 96
    UV_LEN = 80 * 48
    FRAME_LEN = 160 * 96 * 3 // 2

    def __init__(self):
        self.running = False
        self.proc = None
        self.frame_img = None
        self.motion_score = 0.0
        self.motion_x = 0.0
        self.error = ""
        self._lock = threading.Lock()
        self._prev_y = None

    def start(self):
        if self.running: return
        if not shutil.which("rpicam-vid"):
            self.error = "rpicam-vid missing"; return
        self.error = ""
        self.running = True
        threading.Thread(target=self._loop, daemon=True).start()

    def stop(self):
        self.running = False
        if self.proc and self.proc.poll() is None:
            try: self.proc.terminate(); self.proc.wait(timeout=1.2)
            except Exception:
                try: self.proc.kill()
                except Exception: pass
        self.proc = None
        with self._lock: self.frame_img = None
        self._prev_y = None; self.motion_score = 0.0

    def get_frame(self):
        with self._lock:
            return self.frame_img.copy() if self.frame_img is not None else None

    def _loop(self):
        cmd = ["rpicam-vid", "-n", "-t", "0", "--codec", "yuv420",
               "--width", str(self.CW), "--height", str(self.CH),
               "--framerate", "15", "--flush", "-o", "-"]
        try:
            self.proc = subprocess.Popen(cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE, bufsize=0)
            fd = self.proc.stdout.fileno()
            buf = bytearray()
            while self.running and self.proc.poll() is None:
                if not select.select([fd], [], [], 0.2)[0]: continue
                chunk = os.read(fd, 32768)
                if not chunk: break
                buf.extend(chunk)
                if len(buf) >= self.FRAME_LEN * 2:
                    rem = len(buf) % self.FRAME_LEN
                    keep_start = len(buf) - self.FRAME_LEN - rem
                    if keep_start > 0: del buf[:keep_start]
                if len(buf) >= self.FRAME_LEN:
                    raw = bytes(buf[:self.FRAME_LEN])
                    del buf[:self.FRAME_LEN]
                    y8 = np.frombuffer(raw, dtype=np.uint8, count=self.Y_LEN, offset=0).reshape((self.CH, self.CW))
                    ys = y8[::4, ::4].astype(np.int16)
                    if self._prev_y is not None:
                        diff = np.abs(ys - self._prev_y)
                        mask = diff > 14
                        ratio = float(np.mean(mask))
                        self.motion_score = 0.45 * min(1.0, ratio * 6.0) + 0.55 * self.motion_score
                        if ratio > 0.02:
                            ce = np.sum(diff * mask, axis=0)
                            self.motion_x = 0.4 * (float(np.sum(ce * np.linspace(-1.0, 1.0, 40))) / (float(np.sum(ce)) + 1e-6)) + 0.6 * self.motion_x
                    self._prev_y = ys

                    y = y8.astype(np.int16)
                    u = np.frombuffer(raw, dtype=np.uint8, count=self.UV_LEN, offset=self.Y_LEN).reshape((48, 80)).repeat(2, axis=0).repeat(2, axis=1).astype(np.int16) - 128
                    v = np.frombuffer(raw, dtype=np.uint8, count=self.UV_LEN, offset=self.Y_LEN + self.UV_LEN).reshape((48, 80)).repeat(2, axis=0).repeat(2, axis=1).astype(np.int16) - 128
                    r = np.clip(y + ((359 * v) >> 8), 0, 255).astype(np.uint8)
                    g = np.clip(y - ((88 * u + 183 * v) >> 8), 0, 255).astype(np.uint8)
                    b = np.clip(y + ((454 * u) >> 8), 0, 255).astype(np.uint8)
                    rgb = np.stack((r, g, b), axis=-1).repeat(2, axis=0).repeat(2, axis=1)[11:181, :, :]
                    im = Image.fromarray(rgb, mode="RGB")
                    with self._lock:
                        self.frame_img = im
            if self.running and self.proc and self.proc.poll() is not None:
                err = (self.proc.stderr.read() or b"").decode("utf-8", errors="ignore").strip().splitlines()
                self.error = (err[-1][:34] if err else "Camera busy/unavailable")
        except Exception as e:
            self.error = str(e)[:34]
        finally:
            self.running = False

# ==================== BACKGROUND GPS READER ====================
class GPSReader:
    def __init__(self, dev=""):
        self.dev = dev
        self.running = False
        self.fix = False
        self.lat = self.lon = self.alt = 0.0
        self.sats = 0
        self.speed_mps = 0.0
        self.course_deg = None

    def start(self, dev=None):
        if dev is not None: self.dev = dev
        if self.running or not self.dev: return
        self.running = True
        threading.Thread(target=self._loop, daemon=True).start()

    def stop(self):
        self.running = False

    def _dm(self, v, h):
        if not v or "." not in v: return 0.0
        i = v.index("."); r = float(v[:i-2]) + float(v[i-2:]) / 60.0
        return -r if h in ("S","W") else r

    def _loop(self):
        while self.running:
            if self.dev == "gpsd:2947":
                try:
                    with socket.create_connection(("127.0.0.1", 2947), timeout=1.5) as s:
                        s.sendall(b'?WATCH={"enable":true,"json":true}\n')
                        s.settimeout(1.5)
                        while self.running:
                            data = s.recv(2048).decode("utf-8", errors="ignore")
                            if not data: break
                            for pt in data.splitlines():
                                if '"class":"TPV"' in pt:
                                    j = json.loads(pt)
                                    if "lat" in j and "lon" in j and j.get("mode", 0) >= 2:
                                        self.fix = True
                                        self.lat, self.lon = float(j["lat"]), float(j["lon"])
                                        self.alt = float(j.get("alt", 0.0))
                                        self.speed_mps = float(j.get("speed", 0.0))
                                        if "track" in j and self.speed_mps >= 0.6:
                                            self.course_deg = float(j["track"])
                except Exception:
                    time.sleep(1.5)
            elif self.dev.startswith("/dev/") and os.path.exists(self.dev):
                try:
                    with open(self.dev, "r", errors="ignore") as f:
                        while self.running:
                            ln = f.readline().strip()
                            if ln.startswith(("$GPGGA","$GNGGA")):
                                p = ln.split(",")
                                if len(p) >= 10 and p[6] not in ("","0"):
                                    self.fix = True
                                    self.lat, self.lon = self._dm(p[2], p[3]), self._dm(p[4], p[5])
                                    self.sats = int(p[7]) if p[7].isdigit() else self.sats
                                    self.alt = float(p[9]) if p[9] else self.alt
                            elif ln.startswith(("$GPRMC","$GNRMC")):
                                p = ln.split(",")
                                if len(p) >= 9 and p[2] == "A":
                                    self.speed_mps = float(p[7]) * 0.514444 if p[7] else 0.0
                                    if p[8] and self.speed_mps >= 0.6:
                                        self.course_deg = float(p[8])
                except Exception:
                    time.sleep(1.5)
            else:
                time.sleep(2.0)

# ==================== HARDWARE PROBE, FRAMEBUFFER & SHORT/HOLD KEYPAD ====================
class HardwareProbe:
    def __init__(self):
        self.caps = {}
        self.refresh()

    def refresh(self):
        c = {"wifi":False,"wifi_24":False,"wifi_5":False,"wifi_6":False,"monitor":False,
             "ble":False,"gps":False,"lora":False,"subghz":False,"nfc":False,"ir":False,"imu":False,
             "esp32c5":False,"c5_dev":"",
             "cam":bool(shutil.which("rpicam-vid") and os.path.exists("/dev/video0")),
             "wifi_ifaces":[],"iface_bands":{},"gps_dev":"","lora_dev":"","sdr_dev":"","nfc_dev":"","ir_dev":""}
        phy_map, cur_phy = {}, ""
        for ln in run_cmd(["iw","dev"], timeout=3).stdout.splitlines():
            s = ln.strip()
            if s.startswith("phy#"): cur_phy = "phy" + s.split("#",1)[1]
            elif s.startswith("Interface "): phy_map[s.split()[1]] = cur_phy
        if phy_map: c["wifi"], c["wifi_ifaces"] = True, sorted(phy_map.keys())
        phy_bands, cur_p = {}, ""
        for ln in run_cmd(["iw","phy"], timeout=4).stdout.splitlines():
            s = ln.strip()
            if s.startswith("Wiphy "): cur_p = s.split()[1]; phy_bands.setdefault(cur_p, set())
            elif "* monitor" in s: c["monitor"] = True
            elif "MHz [" in s and "(disabled)" not in s:
                m = re.search(r"\*\s+(\d{4})\.?0*\s+MHz", s)
                if m:
                    f = int(m.group(1))
                    if 2400 <= f <= 2500: c["wifi_24"] = True; phy_bands.setdefault(cur_p, set()).add("2.4")
                    elif 5100 <= f <= 5900: c["wifi_5"] = True; phy_bands.setdefault(cur_p, set()).add("5")
                    elif 5925 <= f <= 7125: c["wifi_6"] = True; phy_bands.setdefault(cur_p, set()).add("6")
        for ifn, p in phy_map.items():
            c["iface_bands"][ifn] = sorted(phy_bands.get(p, {"2.4"}), key=float) or ["2.4"]
        if c["wifi"] and not (c["wifi_24"] or c["wifi_5"] or c["wifi_6"]): c["wifi_24"] = True
        if glob.glob("/sys/class/bluetooth/hci*"): c["ble"] = True
        if any(os.path.exists(f"{d}/in_magn_x_raw") or os.path.exists(f"{d}/in_accel_x_raw") for d in glob.glob("/sys/bus/iio/devices/iio:device*")): c["imu"] = True

        lsusb = run_cmd(["lsusb"], timeout=3).stdout.lower() if shutil.which("lsusb") else ""
        if any(k in lsusb for k in ("0bda:2838","0bda:2832","rtl283","1d50:6089","hackrf","1d50:605b","airspy")): c["subghz"], c["sdr_dev"] = True, "USB SDR"
        if any(k in lsusb for k in ("1546:","u-blox","gnss","gps")): c["gps"], c["gps_dev"] = True, "USB GPS"
        if any(k in lsusb for k in ("9ac4:4b8f","proxmark","072f:","pn532","pn533","04e6:")): c["nfc"], c["nfc_dev"] = True, "USB NFC"
        has_espressif = ("303a:" in lsusb)
        if any(k in lsusb for k in ("239a:","303a:","2886:","rak","heltec","meshtastic","10c4:ea60","1a86:7523")):
            for tty in sorted(glob.glob("/dev/ttyACM*") + glob.glob("/dev/ttyUSB*")):
                if self._peek_nmea(tty):
                    c["gps"], c["gps_dev"] = True, tty
                elif has_espressif and not c["esp32c5"]:
                    c["esp32c5"], c["c5_dev"] = True, tty
                elif not c["lora"]:
                    c["lora"], c["lora_dev"] = True, tty
        if not c["gps"]:
            try:
                with socket.create_connection(("127.0.0.1",2947), timeout=0.25): c["gps"], c["gps_dev"] = True, "gpsd:2947"
            except Exception: pass
        if not c["gps"]:
            for tty in ("/dev/ttyAMA0","/dev/ttyS0","/dev/serial0"):
                if os.path.exists(tty) and self._peek_nmea(tty): c["gps"], c["gps_dev"] = True, tty; break
        for mp in glob.glob("/sys/bus/spi/devices/*/modalias"):
            try:
                mod = open(mp).read().lower()
                if any(k in mod for k in ("sx126","sx127","lora")): c["lora"], c["lora_dev"] = True, "SPI LoRa"
                if "cc1101" in mod: c["subghz"], c["sdr_dev"] = True, "SPI CC1101"
            except Exception: pass
        if not c["nfc"] and shutil.which("nfc-list") and "NFC device:" in run_cmd(["nfc-list"], timeout=2).stdout: c["nfc"], c["nfc_dev"] = True, "libnfc"
        if not c["nfc"] and shutil.which("i2cdetect"):
            for bus in ("1","0"):
                if os.path.exists(f"/dev/i2c-{bus}") and re.search(r"\b(24|28)\b", run_cmd(["i2cdetect","-y",bus], timeout=2).stdout):
                    c["nfc"], c["nfc_dev"] = True, f"I2C-{bus}"; break
        lircs = sorted(glob.glob("/dev/lirc*"))
        if lircs: c["ir"], c["ir_dev"] = True, lircs[0]
        self.caps = c; return c

    def _peek_nmea(self, tty):
        try:
            fd = os.open(tty, os.O_RDONLY | os.O_NONBLOCK)
            try:
                if select.select([fd],[],[],0.2)[0]:
                    return any(t in os.read(fd, 256).decode("ascii", errors="ignore") for t in ("$GP","$GN","$GL","$GA"))
            finally: os.close(fd)
        except Exception: pass
        return False

    def band_label(self):
        b = [x for x, k in (("2.4","wifi_24"),("5","wifi_5"),("6","wifi_6")) if self.caps.get(k)]
        return "TRI-BAND" if len(b)>=3 else ("DUAL-BAND" if len(b)==2 else ("2.4G ONLY" if b else "NO WIFI"))

class Framebuffer:
    def __init__(self):
        self.path = self._detect_fb()
        sfb = f"/sys/class/graphics/{os.path.basename(self.path)}"
        self.bpp = int(self._rs(f"{sfb}/bits_per_pixel", "16"))
        vs = self._rs(f"{sfb}/virtual_size", "320,170").split(",")
        self.fb_w, self.fb_h = int(vs[0]), int(vs[1])
        self.stride = int(self._rs(f"{sfb}/stride", str(self.fb_w * (self.bpp // 8))))
        self.fd = os.open(self.path, os.O_RDWR)
        try: self.mm = mmap.mmap(self.fd, self.stride * self.fb_h, mmap.MAP_SHARED, mmap.PROT_WRITE | mmap.PROT_READ)
        except OSError: self.mm = None

    def _rs(self, p, d):
        try: return open(p).read().strip()
        except Exception: return d

    def _detect_fb(self):
        ef = os.environ.get("APPLAUNCH_LINUX_FBDEV_DEVICE") or os.environ.get("LV_LINUX_FBDEV_DEVICE")
        if ef and os.path.exists(ef): return ef
        try:
            for ln in open("/proc/fb"):
                if any(k in ln.lower() for k in ("st7789","ili","spi","drm")):
                    c = f"/dev/fb{ln.strip().split()[0]}"
                    if os.path.exists(c): return c
        except Exception: pass
        return "/dev/fb0"

    def present(self, img):
        if img.size != (self.fb_w, self.fb_h):
            img = img.rotate(90, expand=True) if img.size == (self.fb_h, self.fb_w) else img.resize((self.fb_w, self.fb_h))
        if self.bpp == 16:
            arr = np.asarray(img, dtype=np.uint16)
            rgb565 = ((arr[:,:,0] & 0xF8) << 8) | ((arr[:,:,1] & 0xFC) << 3) | (arr[:,:,2] >> 3)
            rb = self.fb_w * 2
            if self.stride == rb: buf = rgb565.astype("<u2").tobytes()
            else:
                out = np.zeros((self.fb_h, self.stride), dtype=np.uint8)
                out[:, :rb] = rgb565.astype("<u2").view(np.uint8)
                buf = out.tobytes()
        else:
            bgra = np.asarray(img.convert("RGBA"), dtype=np.uint8)[:,:,[2,1,0,3]]
            rb = self.fb_w * 4
            buf = bgra.tobytes() if self.stride == rb else np.pad(bgra.reshape(self.fb_h, rb), ((0,0),(0,self.stride-rb))).tobytes()
        if self.mm is not None: self.mm.seek(0); self.mm.write(buf)
        else: os.pwrite(self.fd, buf, 0)

    def close(self):
        if self.mm is not None:
            try: self.mm.close()
            except Exception: pass
        try: os.close(self.fd)
        except Exception: pass

class Keypad:
    """Short-press (val=1), nav repeat (val=2), and 0.45s Hold (val=3) detector with instant text_mode."""
    HOLD_SEC = 0.45
    HOLD_KEYS = {
        ecodes.KEY_0, ecodes.KEY_1, ecodes.KEY_2, ecodes.KEY_3, ecodes.KEY_4,
        ecodes.KEY_5, ecodes.KEY_6, ecodes.KEY_7, ecodes.KEY_8, ecodes.KEY_9,
        ecodes.KEY_ENTER, ecodes.KEY_KPENTER, ecodes.KEY_SPACE,
        ecodes.KEY_ESC, ecodes.KEY_Q, ecodes.KEY_E, ecodes.KEY_A, ecodes.KEY_SLASH,
    }
    HOLD_REPEAT_KEYS = {ecodes.KEY_Q, ecodes.KEY_E}

    def __init__(self):
        self.devices = []
        self.text_mode = False
        self._down = {}  # code -> [press_ts, hold_fired]
        for p in evdev.list_devices():
            try:
                dev = evdev.InputDevice(p)
                caps = dev.capabilities().get(ecodes.EV_KEY, [])
                if ecodes.KEY_ENTER in caps or "tca8418" in dev.name.lower() or "key" in dev.name.lower():
                    try: dev.grab()
                    except OSError: pass
                    self.devices.append(dev)
            except Exception: pass
        end = time.monotonic() + 0.25
        while time.monotonic() < end and self.devices:
            for d in select.select(self.devices, [], [], 0.05)[0]:
                try:
                    for _ in d.read(): pass
                except BlockingIOError: pass

    def clear_pending(self):
        self._down.clear()

    def poll(self, timeout=0.05):
        if not self.devices:
            time.sleep(timeout); return []
        wait_t = min(timeout, 0.035) if self._down else timeout
        evts = []
        ready = select.select(self.devices, [], [], wait_t)[0]
        now = time.monotonic()

        for d in ready:
            try:
                for ev in d.read():
                    if ev.type != ecodes.EV_KEY: continue
                    code, val = ev.code, ev.value
                    if self.text_mode or code not in self.HOLD_KEYS:
                        if val in (1, 2): evts.append((code, val))
                        elif val == 0 and code in self._down: self._down.pop(code, None)
                        continue
                    if val == 1:
                        self._down[code] = [now, False]
                    elif val == 2:
                        st = self._down.get(code)
                        if st and st[1] and code in self.HOLD_REPEAT_KEYS:
                            evts.append((code, 3))
                    elif val == 0:
                        st = self._down.pop(code, None)
                        if st is not None and not st[1]:
                            evts.append((code, 1))
            except (BlockingIOError, OSError):
                pass

        # Fire HOLD (val=3) immediately once 0.45s elapses without waiting for release
        now = time.monotonic()
        for code, st in list(self._down.items()):
            if not st[1] and (now - st[0]) >= self.HOLD_SEC:
                st[1] = True
                evts.append((code, 3))
        return evts

    def close(self):
        for d in self.devices:
            try: d.ungrab()
            except Exception: pass
            try: d.close()
            except Exception: pass

# ==================== SYSTEM & AUDIO HELPERS ====================
def get_iface_state(iface):
    try: return open(f"/sys/class/net/{iface}/operstate").read().strip().upper()
    except Exception: return "UNKNOWN"

def set_iface_mode(iface, mode):
    return run_cmd(["bash","-c",f"ip link set {iface} down && iw dev {iface} set type {mode} && ip link set {iface} up"], timeout=7).returncode == 0

def get_link_info(iface):
    out = run_cmd(["iw","dev",iface,"link"], timeout=2).stdout
    if "Connected to" not in out: return None
    ms, mn = re.search(r"signal:\s*(-\d+)", out), re.search(r"SSID:\s*(.+)", out)
    mb, mf = re.search(r"Connected to\s+([0-9a-f:]{17})", out, re.I), re.search(r"freq:\s*(\d+)", out)
    return {"iface":iface,"ssid":(mn.group(1).strip() if mn else iface),"bssid":(mb.group(1).upper() if mb else ""),
            "rssi":float(ms.group(1)) if ms else None,"freq":int(mf.group(1)) if mf else 2412}

def check_stealth_active():
    return run_cmd(["iptables","-C","INPUT","-j","WH_STEALTH"], timeout=3).returncode == 0

def play_tone(freq_hz=880, dur_ms=34, double=False):
    if not shutil.which("aplay"): return
    try:
        sr = 8000; n = int(sr * dur_ms / 1000)
        t = np.linspace(0, dur_ms/1000.0, n, endpoint=False)
        ping = (np.sin(2*np.pi*freq_hz*t) * np.exp(-t*28.0) * 14000).astype("<i2")
        samples = np.concatenate([ping, np.zeros(int(sr*0.03), dtype="<i2"),
                                  (np.sin(2*np.pi*(freq_hz*1.12)*t) * np.exp(-t*32.0) * 11000).astype("<i2")]) if double else ping
        p = "/tmp/wh_ping.wav"
        with wave.open(p, "wb") as wf:
            wf.setnchannels(1); wf.setsampwidth(2); wf.setframerate(sr); wf.writeframes(samples.tobytes())
        subprocess.Popen(["aplay","-q",p], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    except Exception: pass

class PcapMonitor:
    def __init__(self, path):
        self.path, self.offset, self.endian, self.linktype = path, 0, "<", 1
        self.header_done, self.pkts, self.bytes, self.pps = False, 0, 0, 0.0
        self.protos, self.last_pkts, self.last_ts = collections.Counter(), 0, time.monotonic()

    def poll(self):
        if not self.path or not os.path.exists(self.path): return
        try:
            self.bytes = os.path.getsize(self.path)
            with open(self.path, "rb") as f:
                if not self.header_done:
                    if self.bytes < 24: return
                    gh = f.read(24)
                    self.endian = "<" if struct.unpack("<I", gh[:4])[0] == 0xA1B2C3D4 else ">"
                    self.linktype = struct.unpack(self.endian+"I", gh[20:24])[0]
                    self.offset, self.header_done = 24, True
                f.seek(self.offset)
                for _ in range(300):
                    ph = f.read(16)
                    if len(ph) < 16: break
                    _, _, ilen, _ = struct.unpack(self.endian+"IIII", ph)
                    if ilen > 65535: break
                    data = f.read(ilen)
                    if len(data) < ilen: break
                    self.offset += 16 + ilen; self.pkts += 1; self._cls(data)
        except Exception: pass
        now = time.monotonic()
        if now - self.last_ts >= 0.8:
            self.pps = (self.pkts - self.last_pkts) / (now - self.last_ts)
            self.last_pkts, self.last_ts = self.pkts, now

    def _cls(self, d):
        if self.linktype == 127: self.protos["802.11"] += 1; return
        if self.linktype == 1 and len(d) >= 14:
            et = struct.unpack("!H", d[12:14])[0]
            if et == 0x0806: self.protos["ARP"] += 1
            elif et == 0x0800 and len(d) >= 24:
                p = d[23]
                if p == 6: self.protos["TCP"] += 1
                elif p == 17:
                    ihl = (d[14] & 0x0F) * 4
                    if len(d) >= 14+ihl+4 and any(x in (53,5353) for x in struct.unpack("!HH", d[14+ihl:14+ihl+4])):
                        self.protos["DNS"] += 1; return
                    self.protos["UDP"] += 1
                elif p == 1: self.protos["ICMP"] += 1
                else: self.protos["IP"] += 1
            elif et == 0x86DD: self.protos["IPv6"] += 1
            else: self.protos["OTH"] += 1
        else: self.protos["RAW"] += 1