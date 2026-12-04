#!/usr/bin/env python3
"""Wave Hunter v2.0 — ESP32-C5 Spectrum (PEAK+WF, DENS, CHAN), Funnel Device List & Cardioid Hunt."""
import collections, math, re, time
import numpy as np
from PIL import Image
from evdev import ecodes

from signatures import (
    CATEGORY_COLORS, CONF_RANK, oui_lookup, get_tip, proximity_band,
)
from scanners import (
    CH_24, CH_5, CH_6, run_cmd, chan_to_freq, get_wifi_ifaces, get_iface_mode,
    scan_wifi_managed, do_lan_scan, probe_device_ports,
)
from core import (
    W, H, RESAMPLE_NEAREST, THERMAL_LUT, DENSITY_LUT,
    C_BG, C_BAR, C_CARD, C_CARD_SEL, C_BORDER, C_CYAN, C_GREEN, C_AMBER, C_RED,
    C_PURPLE, C_PINK, C_BLUE, C_ORANGE, C_TEAL, C_TEXT, C_MUTED,
    F_XS, F_XS_B, F_SM, F_SM_B, F_MD, F_MD_B, F_LG_B, F_MONO,
    rssi_to_dist, fmt_dist, angle_diff, play_tone,
)
from maps import cardioid_bearing

KEY_CHARS = {
    ecodes.KEY_A:"a",ecodes.KEY_B:"b",ecodes.KEY_C:"c",ecodes.KEY_D:"d",ecodes.KEY_E:"e",
    ecodes.KEY_F:"f",ecodes.KEY_G:"g",ecodes.KEY_H:"h",ecodes.KEY_I:"i",ecodes.KEY_J:"j",
    ecodes.KEY_K:"k",ecodes.KEY_L:"l",ecodes.KEY_M:"m",ecodes.KEY_N:"n",ecodes.KEY_O:"o",
    ecodes.KEY_P:"p",ecodes.KEY_Q:"q",ecodes.KEY_R:"r",ecodes.KEY_S:"s",ecodes.KEY_T:"t",
    ecodes.KEY_U:"u",ecodes.KEY_V:"v",ecodes.KEY_W:"w",ecodes.KEY_X:"x",ecodes.KEY_Y:"y",
    ecodes.KEY_Z:"z",ecodes.KEY_0:"0",ecodes.KEY_1:"1",ecodes.KEY_2:"2",ecodes.KEY_3:"3",
    ecodes.KEY_4:"4",ecodes.KEY_5:"5",ecodes.KEY_6:"6",ecodes.KEY_7:"7",ecodes.KEY_8:"8",
    ecodes.KEY_9:"9",ecodes.KEY_DOT:".",ecodes.KEY_MINUS:"-",ecodes.KEY_SEMICOLON:":",
    ecodes.KEY_SPACE:" ",
}

SPAN_STEPS = [22.0, 45.0, 80.0, 200.0, 735.0, 1200.0]

DEV_FILTERS = [
    ("ALL",     "ALL"),
    ("FLAGGED", "FLAGGED"),
    ("SAVED",   "SAVED"),
    ("ALERTS",  "ALERTS"),
    ("SKIM",    "SKIMMERS"),
    ("TRACK",   "TRACKERS"),
    ("GLASS",   "GLASS"),
    ("ALPR",    "ALPR/AXON"),
    ("CAM",     "CAMERAS"),
    ("MIC",     "MICS"),
    ("DRONE",   "DRONES"),
    ("WIFI",    "WIFI"),
    ("BLE",     "BLE"),
    ("LAN",     "LAN"),
    ("IOT",     "IOT"),
    ("RF",      "SUBG/RF"),
]

SWEEP_TIPS = [
    "Hold on chest, turn slowly in place.",
    "Walk a few steps, pause, watch trend.",
    "Body shields rear RF — face peak wedge.",
]

CHAN_24_SCORE = list(range(1, 14))
CHAN_5_SCORE  = [36, 40, 44, 48, 52, 56, 60, 64, 100, 149, 153, 157, 161, 165]

MASK_COLORS = [
    (88, 168, 255),  # Blue
    (48, 230, 132),  # Green
    (180, 124, 255), # Purple
    (0, 228, 255),   # Cyan
    (255, 186, 48),  # Amber
    (255, 112, 184), # Pink
]

def _safe_freq(val, default=2412.0):
    try: return float(val)
    except Exception: return default

def _est_dist(dev_or_dbm, typ="WIFI"):
    if isinstance(dev_or_dbm, dict):
        dbm = dev_or_dbm.get("dbm")
        typ = dev_or_dbm.get("type", "WIFI")
    else:
        dbm = dev_or_dbm
    if dbm is None: return None
    txp = -52.0 if typ == "BLE" else -45.0
    n_exp = 2.5 if typ == "BLE" else 2.7
    return rssi_to_dist(dbm, tx_power=txp, n=n_exp)

def _busy_color(pct):
    if pct < 15.0: return C_GREEN
    if pct < 40.0: return C_AMBER
    if pct < 65.0: return C_ORANGE
    return C_RED

def _build_trace_grad(h):
    """Vertical RGB gradient (top=bright green/yellow -> orange -> bottom=red) matching ESP32-C5 PEAK view."""
    g = np.zeros((h, 3), dtype=np.uint8)
    for y in range(h):
        v = 1.0 - (y / max(1, h - 1))  # 1 at top, 0 at bottom
        if v < 0.30:
            t = v / 0.30
            g[y] = (255, int(24 + 90 * t), 16)
        elif v < 0.65:
            t = (v - 0.30) / 0.35
            g[y] = (255, int(114 + 126 * t), int(16 + 18 * t))
        else:
            t = (v - 0.65) / 0.35
            g[y] = (int(255 - 195 * t), int(240 + 10 * t), int(34 + 90 * t))
    return g

class WaveSpectrum:
    WF_BINS = 160
    WF_ROWS = 60
    DENS_H  = 72
    PEAK_H  = 56
    SPLIT_ROWS = 36

    def __init__(self, app):
        self.app = app
        self.pane = 7           # 7=AIR, 8=DEV, 9=HUNT (switched via Q/E)
        self.air_view = 0       # 0=PEAK+WF, 1=DENS, 2=CHAN, 3=SPLIT-2
        self.split_mode = 0     # 0=AUTO, 1=BANDS, 2=TARGETS
        self.flagged_only = False
        self.source = "ALL"
        self.band = "2.4"
        self.win_center = 2442.0
        self.span_idx = 2       # 80 MHz (2402-2482 MHz)
        self.cursor_bin = self.WF_BINS // 2
        self.cursor_sub = 0

        if not hasattr(self.app, "rf_bearings"):
            self.app.rf_bearings = {}

        self.running = False
        self.wf_bins = np.full(self.WF_BINS, -96.0, dtype=np.float32)
        self.wf_peak = np.full(self.WF_BINS, -96.0, dtype=np.float32)
        self.wf_img = np.zeros((self.WF_ROWS, self.WF_BINS, 3), dtype=np.uint8)
        self.dens_buf = np.zeros((self.DENS_H, self.WF_BINS), dtype=np.float32)
        self.split_imgs = [np.zeros((self.SPLIT_ROWS, self.WF_BINS, 3), dtype=np.uint8) for _ in range(2)]
        self.split_bins = [np.full(self.WF_BINS, -96.0, dtype=np.float32) for _ in range(2)]
        self._trace_grad = _build_trace_grad(self.PEAK_H)

        self.chan_busy_24 = {c: 0.0 for c in CHAN_24_SCORE}
        self.chan_busy_5  = {c: 0.0 for c in CHAN_5_SCORE}
        self._c5_live = False
        self._c5_demo = False

        self.frozen_devices = []
        self.paused = False
        self.dev_filter = 0
        self.sort_mode = 0      # 0=DIST/RSSI, 1=CATEGORY, 2=A-Z, 3=FLAG/STAR, 4=CONF%, 5=CHAN
        self.search_mode = False
        self.search_query = ""
        self.list_idx = 0

        # Hunt views: 0=Warmer/Colder Line + Dist Graph, 1=SnitchZero Cardioid Sweep, 2=Evidence & Tips
        self.hunt_view = 0
        self.hunt_tips = True
        self.hunt_history = collections.deque(maxlen=60)
        self.dist_history = collections.deque(maxlen=60)
        self.sweep_bins = {}    # 10-deg sector (0..35) -> smoothed dBm
        self.sweep_peak_deg = None
        self.sweep_conf = 0.0
        self.hunt_smooth = self.hunt_max = self.hunt_ref = None
        self.hunt_trend = "LOCK A TARGET (6)"
        self.hunt_audio = bool(app.cfg.get("geiger_default", False))
        self.hunt_last_beep = 0.0
        self.stats = {"ap":0,"ble":0,"rf":0,"alerts":0,"fps":0.0}
        self._last_tick = time.monotonic()

    @property
    def win_span(self):
        return SPAN_STEPS[self.span_idx % len(SPAN_STEPS)]

    @property
    def targets(self):
        return self.app.global_targets

    @property
    def target(self):
        return self.app.active_target()

    def reset_hunt_state(self):
        self.hunt_history.clear()
        self.dist_history.clear()
        self.sweep_bins.clear()
        self.sweep_peak_deg = None
        self.sweep_conf = 0.0
        self.hunt_smooth = self.hunt_max = self.hunt_ref = None
        self.hunt_trend = "SAMPLING..." if self.target else "LOCK A TARGET (6)"

    def start(self):
        srcs = self.sources()
        if self.source not in srcs: self.source = srcs[0]
        bands = self.bands_for_source(self.source)
        if self.band not in bands: self.band = bands[0]
        self._snap_window_to_band(self.band)
        self.reset_wf()
        self.running = True
        self._sync_scanner_hint()

    def stop(self):
        self.running = False
        self.search_mode = False
        if hasattr(self.app, "keys"): self.app.keys.text_mode = False
        self.wf_img = np.zeros((1, 1, 3), dtype=np.uint8)
        self.dens_buf = np.zeros((1, 1), dtype=np.float32)
        self.split_imgs = [np.zeros((1, 1, 3), dtype=np.uint8) for _ in range(2)]
        self.frozen_devices.clear()

    def _sync_scanner_hint(self):
        if getattr(self.app, "scan_mgr", None):
            self.app.scan_mgr.active_band = self.band
            self.app.sync_scan_targets()

    def sources(self):
        s = ["ALL"] + list(get_wifi_ifaces())
        if self.app.hw.caps.get("esp32c5") or getattr(self.app, "c5", None) and self.app.c5.demo_mode:
            s.append("C5")
        for cap, lbl in (("ble","BLE"),("subghz","SUBG"),("lora","LORA"),("nfc","NFC")):
            if self.app.hw.caps.get(cap) or self.app.cfg.get("show_all_tools"):
                s.append(lbl)
        s.append("MIX")
        return s

    def bands_for_source(self, src):
        if src == "MIX": return ["MIX"]
        if src == "BLE": return ["BLE"]
        if src == "C5":  return ["2.4", "5"]
        if src == "SUBG": return ["315M","433.92M","868M","915M"]
        if src == "LORA": return ["915M"]
        if src == "NFC": return ["13.56M"]
        if src in self.app.hw.caps.get("iface_bands", {}) and not self.app.cfg.get("show_all_tools"):
            return self.app.hw.caps["iface_bands"][src]
        b = [x for x, k in (("2.4","wifi_24"),("5","wifi_5"),("6","wifi_6"))
             if self.app.hw.caps.get(k) or (x != "2.4" and self.app.cfg.get("show_all_tools"))]
        if self.app.hw.caps.get("ble"): b.append("BLE")
        if self.app.hw.caps.get("subghz") or self.app.cfg.get("show_all_tools"): b.append("433M")
        if self.app.hw.caps.get("lora") or self.app.cfg.get("show_all_tools"): b.append("915M")
        b.append("MIX")
        return b or ["2.4"]

    def _attached_ranges(self):
        c, sa = self.app.hw.caps, self.app.cfg.get("show_all_tools", False)
        c5_demo = bool(getattr(self.app, "c5", None) and self.app.c5.demo_mode)
        r = []
        if c.get("nfc") or sa: r.append((12.5, 14.5, "NFC"))
        if c.get("subghz") or sa: r.append((300.0, 450.0, "SUBG"))
        if c.get("lora") or c.get("subghz") or sa: r.append((860.0, 930.0, "LORA"))
        if c.get("wifi_24", True) or c.get("ble"): r.append((2402.0, 2482.0, "2.4"))
        if c.get("wifi_5") or c.get("esp32c5") or c5_demo or sa: r.append((5150.0, 5885.0, "5"))
        if c.get("wifi_6") or sa: r.append((5925.0, 7125.0, "6"))
        return r or [(2402.0, 2482.0, "2.4")]

    def _snap_window_to_band(self, band):
        if band in ("2.4", "BLE", "MIX"): self.win_center, self.span_idx = 2442.0, 2
        elif band == "5": self.win_center, self.span_idx = 5517.5, 4
        elif band == "6": self.win_center, self.span_idx = 6525.0, 5
        elif band == "315M": self.win_center, self.span_idx = 315.0, 0
        elif band in ("433M", "433.92M"): self.win_center, self.span_idx = 433.92, 0
        elif band == "868M": self.win_center, self.span_idx = 868.0, 0
        elif band == "915M": self.win_center, self.span_idx = 915.0, 1
        elif band == "13.56M": self.win_center, self.span_idx = 13.56, 0

    def scroll_freq(self, direction):
        ranges = self._attached_ranges()
        step = max(5.0, self.win_span * 0.25)
        nxt = self.win_center + direction * step
        cur_i = 0
        for i, (lo, hi, _) in enumerate(ranges):
            if lo - 12 <= self.win_center <= hi + 12:
                cur_i = i; break
        lo, hi, _ = ranges[cur_i]
        if nxt > hi:
            if cur_i + 1 < len(ranges):
                nlo, nhi, nlbl = ranges[cur_i + 1]
                self.band = nlbl if nlbl in ("2.4","5","6") else self.band
                self._snap_window_to_band(nlbl)
            else:
                self.win_center = hi
        elif nxt < lo:
            if cur_i - 1 >= 0:
                plo, phi, plbl = ranges[cur_i - 1]
                self.band = plbl if plbl in ("2.4","5","6") else self.band
                self._snap_window_to_band(plbl)
            else:
                self.win_center = lo
        else:
            self.win_center = nxt
        self.cursor_sub = 0; self._sync_scanner_hint(); self.reset_wf()

    def reset_wf(self):
        self.wf_bins.fill(-96.0); self.wf_peak.fill(-96.0)
        self.wf_img = np.zeros((self.WF_ROWS, self.WF_BINS, 3), dtype=np.uint8)
        self.dens_buf = np.zeros((self.DENS_H, self.WF_BINS), dtype=np.float32)
        self.split_imgs = [np.zeros((self.SPLIT_ROWS, self.WF_BINS, 3), dtype=np.uint8) for _ in range(2)]
        for b in self.split_bins: b.fill(-96.0)

    def _win_bounds(self):
        half = self.win_span * 0.5
        return self.win_center - half, self.win_center + half

    def _freq_to_bin_win(self, freq_mhz, lo_mhz, hi_mhz):
        span = max(1.0, hi_mhz - lo_mhz)
        if freq_mhz < lo_mhz - 12 or freq_mhz > hi_mhz + 12: return None
        return int(max(0, min(self.WF_BINS - 1, (freq_mhz - lo_mhz) / span * (self.WF_BINS - 1))))

    def _freq_to_bin(self, freq_mhz, band, typ="WIFI"):
        f = _safe_freq(freq_mhz)
        if band == "MIX":
            if typ in ("NFC","SUBG","LORA"): return 14 if typ=="SUBG" else (6 if typ=="NFC" else 22)
            if typ == "BLE": return 102
            if f <= 2500: return 27 + int(max(0, min(65, (f-2402.0)/88.0*65)))
            return 115 + int(max(0, min(44, (f-5160.0)/720.0*44)))
        lo, hi = self._win_bounds()
        return self._freq_to_bin_win(f, lo, hi)

    def _bin_freq(self, b_idx):
        lo, hi = self._win_bounds()
        return lo + (b_idx / max(1, self.WF_BINS - 1)) * (hi - lo)

    def _fmt_freq(self, f_mhz):
        return f"{f_mhz/1000.0:.3f}G" if f_mhz >= 1000.0 else f"{f_mhz:.1f}M"

    def _splat_channel(self, bins, freq_mhz, dbm, lo, hi, bw_mhz=20.0):
        """Chanalyzer-style flat-top OFDM trapezoid splat for Wi-Fi or narrow Gaussian for BLE."""
        if freq_mhz < lo - bw_mhz or freq_mhz > hi + bw_mhz: return
        freqs = np.linspace(lo, hi, self.WF_BINS, dtype=np.float32)
        df = np.abs(freqs - float(freq_mhz))
        flat = bw_mhz * 0.42
        skirt = bw_mhz * 0.62
        shape = np.where(df <= flat, 1.0, np.where(df <= skirt, 1.0 - (df - flat) / max(0.5, skirt - flat), 0.0))
        sig = -96.0 + shape * (float(dbm) + 96.0)
        np.maximum(bins, sig, out=bins)

    def _splat(self, bins, center, dbm, sigma=3.5):
        if center is None: return
        lo, hi = max(0, int(center - sigma*3)), min(self.WF_BINS, int(center + sigma*3) + 1)
        idx = np.arange(lo, hi, dtype=np.float32)
        bins[lo:hi] = np.maximum(bins[lo:hi], dbm - 30.0*(1.0 - np.exp(-0.5*((idx - center)/sigma)**2)))

    def _push_wf_and_density(self, bins):
        self.wf_bins = 0.72 * bins + 0.28 * self.wf_bins
        self.wf_peak = np.maximum(self.wf_peak - 0.30, self.wf_bins)
        idx = (np.clip((self.wf_bins + 95.0)/52.0, 0.0, 1.0) * 255.0).astype(np.uint8)
        self.wf_img[1:] = self.wf_img[:-1]
        self.wf_img[0] = THERMAL_LUT[idx]

        # Update 2D phosphor Spectral Density heatmap (DENS view)
        self.dens_buf *= 0.91
        norm_y = np.clip((self.wf_bins + 96.0) / 48.0, 0.0, 1.0)
        rows = (self.DENS_H - 1 - (norm_y * (self.DENS_H - 2)).astype(np.int32))
        cols = np.arange(self.WF_BINS)
        self.dens_buf[rows, cols] = np.minimum(1.0, self.dens_buf[rows, cols] + 0.46)
        rows_u = np.clip(rows - 1, 0, self.DENS_H - 1)
        rows_d = np.clip(rows + 1, 0, self.DENS_H - 1)
        self.dens_buf[rows_u, cols] = np.minimum(1.0, self.dens_buf[rows_u, cols] + 0.22)
        self.dens_buf[rows_d, cols] = np.minimum(1.0, self.dens_buf[rows_d, cols] + 0.22)

    def _update_channel_scores(self, bins, lo, hi, band_key):
        """Compute rolling % busy above +6 dB (-88 dBm) per Wi-Fi channel for CHAN scorecard & Best ch."""
        freqs = np.linspace(lo, hi, self.WF_BINS, dtype=np.float32)
        if band_key == "5":
            chans, store = CHAN_5_SCORE, self.chan_busy_5
        else:
            chans, store = CHAN_24_SCORE, self.chan_busy_24
            band_key = "2.4"

        for ch in chans:
            cf = float(chan_to_freq(band_key, ch))
            mask = np.abs(freqs - cf) <= 9.0
            if not np.any(mask):
                continue
            seg = bins[mask]
            # Fraction of channel above +6 dB threshold + strength weighting
            above = seg > -88.0
            if np.any(above):
                pk = float(np.max(seg))
                inst = min(100.0, float(np.mean(above)) * 55.0 + max(0.0, (pk + 88.0) * 1.45))
            else:
                inst = 0.0
            store[ch] = 0.82 * store.get(ch, 0.0) + 0.18 * inst

    def _best_channel(self):
        if self.band == "5":
            best = min(CHAN_5_SCORE, key=lambda c: self.chan_busy_5.get(c, 0.0))
            return best, int(round(self.chan_busy_5.get(best, 0.0)))
        # Prefer standard non-overlapping channels 1, 6, 11 when tied; check 1..11 US channels
        us_24 = list(range(1, 12))
        best = min(us_24, key=lambda c: (round(self.chan_busy_24.get(c, 0.0), 1), 0 if c in (1, 6, 11) else 1))
        return best, int(round(self.chan_busy_24.get(best, 0.0)))

    def _split_specs(self):
        use_tgts = (self.split_mode == 2) or (self.split_mode == 0 and len(self.targets) >= 2)
        if use_tgts and self.targets:
            specs = []
            for i in range(2):
                t = self.targets[i % len(self.targets)]
                f = _safe_freq(t.get("freq", 2412.0))
                specs.append((f"T{i+1}:{t['name'][:8]}", f - 15.0, f + 15.0, t.get("mac","").upper()))
            return specs
        c = self.app.hw.caps
        specs = [("2.4 GHz", 2402.0, 2482.0, None)]
        if c.get("wifi_5") or c.get("esp32c5") or self._c5_demo or self.app.cfg.get("show_all_tools"):
            specs.append(("5 GHz", 5150.0, 5885.0, None))
        elif c.get("ble"):
            specs.append(("BLE 2.4G", 2400.0, 2484.0, "BLE_ONLY"))
        else:
            specs.append(("2.4 Hi", 2435.0, 2484.0, None))
        return specs

    def _source_matches(self, d):
        s = self.source
        if s in ("ALL", "MIX", "C5"): return True
        if s == "BLE": return d.get("type") == "BLE"
        if s == "SUBG": return d.get("type") == "SUBG"
        if s == "LORA": return d.get("type") == "LORA"
        if s == "NFC": return d.get("type") == "NFC"
        return d.get("iface") == s or d.get("type") == "WIFI"

    def _devices_under_cursor(self):
        pool = self.app.store.snapshot(max_age=14.0)
        hits = []
        for d in pool:
            if d.get("dbm") is None or d.get("ignored") or not self._source_matches(d): continue
            k = (d.get("mac") or "").upper()
            if self.flagged_only and k not in self.app.flagged: continue
            b = self._freq_to_bin(d.get("freq", 2412.0), self.band, d.get("type","WIFI"))
            if b is not None and abs(b - self.cursor_bin) <= 7:
                hits.append(d)
        hits.sort(key=lambda d: -(d.get("dbm") or -100))
        return hits

    def _active_item(self):
        if self.pane == 7:
            u = self._devices_under_cursor()
            return u[self.cursor_sub % len(u)] if u else self.target
        if self.pane == 8:
            items = self.filtered_devices()
            return items[self.list_idx % len(items)] if items else None
        return self.target

    def filtered_devices(self):
        now = time.monotonic()
        src_list = self.frozen_devices if self.paused else self.app.store.snapshot()
        if self.app.isolated and self.targets:
            tkeys = {(t.get("mac") or t.get("ip","")).upper() for t in self.targets}
            out = [d for d in src_list if (d.get("mac") or d.get("ip","")).upper() in tkeys]
            return out or list(self.targets)

        fcode = DEV_FILTERS[self.dev_filter % len(DEV_FILTERS)][0]
        q = self.search_query.lower().strip()
        q_clean = re.sub(r"[:\- ]", "", q)
        out = []
        for d in src_list:
            if d.get("ignored") or now < d.get("snooze_until", 0.0): continue
            k = (d.get("mac") or d.get("ip","")).upper()
            if self.flagged_only and k not in self.app.flagged: continue
            cat = d.get("category") or d.get("cls") or ""
            if fcode == "FLAGGED" and k not in self.app.flagged: continue
            elif fcode == "SAVED" and k not in self.app.pinned: continue
            elif fcode == "ALERTS" and not d.get("alert"): continue
            elif fcode == "ALPR" and cat not in ("ALPR", "AXON"): continue
            elif fcode in ("SKIM", "TRACK", "GLASS", "CAM", "MIC", "DRONE") and cat != fcode: continue
            elif fcode == "WIFI" and d.get("type") != "WIFI": continue
            elif fcode == "BLE" and d.get("type") != "BLE": continue
            elif fcode == "LAN" and not (d.get("type") == "LAN" or d.get("ip")): continue
            elif fcode == "IOT" and not d.get("is_iot"): continue
            elif fcode == "RF" and d.get("type") not in ("SUBG", "LORA", "NFC"): continue
            if q:
                prof = self.app.profiles.get(k, {})
                notes = prof.get("notes", "")
                blob = f"{d.get('ssid','')} {d.get('mac','')} {d.get('ip','')} {d.get('vendor','')} {cat} {notes} {' '.join(d.get('evidence') or [])}".lower()
                mac_clean = re.sub(r"[:\- ]", "", (d.get("mac") or "").lower())
                if q not in blob and (not q_clean or q_clean not in mac_clean):
                    continue
            out.append(d)

        sm = self.sort_mode
        if sm == 0:
            out.sort(key=lambda d: (_est_dist(d) if _est_dist(d) is not None else 9999.0, -(d["dbm"] if d.get("dbm") is not None else -105)))
        elif sm == 1:
            cat_pri = {"SKIM":0,"TRACK":1,"GLASS":2,"ALPR":3,"AXON":4,"CAM":5,"MIC":6,"DRONE":7,"IOT":8,"BLE":9,"WIFI":10,"LAN":11}
            out.sort(key=lambda d: (cat_pri.get(d.get("category",""), 20), d.get("category","Z"), -(d["dbm"] if d.get("dbm") is not None else -105)))
        elif sm == 2:
            out.sort(key=lambda d: (d.get("ssid") or d.get("ip") or d.get("mac") or "z").lower())
        elif sm == 3:
            out.sort(key=lambda d: (
                0 if self.app.profiles.get((d.get("mac") or "").upper(), {}).get("starred") else 1,
                0 if (d.get("mac") or "").upper() in self.app.flagged else 1,
                0 if (d.get("mac") or "").upper() in self.app.pinned else 1,
                -(d["dbm"] if d.get("dbm") is not None else -105),
            ))
        elif sm == 4:
            out.sort(key=lambda d: (-int(d.get("conf_pct") or 0), -CONF_RANK.get(d.get("confidence",""), 0), -(d["dbm"] if d.get("dbm") is not None else -105)))
        else:
            out.sort(key=lambda d: (d.get("chan",999), -(d["dbm"] if d.get("dbm") is not None else -105)))
        return out

    def fingerprint_selected(self, dev):
        if not dev: return
        mac = (dev.get("mac") or "").upper()
        stored = self.app.store.get(mac) or dev
        ip = stored.get("ip", "")
        vend = stored.get("vendor") or oui_lookup(mac)
        if not ip:
            g = f"{vend or stored.get('cls','RF')} (no IP)"
            self.app.store.upsert({"mac": mac, "guess": g})
            self.app.notify(g[:28]); return
        ports, guess = probe_device_ports(ip)
        final_g = guess or vend or "Host"
        self.app.store.upsert({"mac": mac, "ports": ports, "guess": final_g})
        for t in self.targets:
            if (t.get("mac") or "").upper() == mac:
                t["ports"], t["guess"] = ports, final_g
        self.app.notify(f"{final_g[:14]} [{','.join(str(p) for p in ports[:4]) or 'none'}]")

    def full_rescan(self):
        for ifn in get_wifi_ifaces():
            if get_iface_mode(ifn) != "monitor":
                for ap in scan_wifi_managed(ifn): self.app.store.upsert(ap)
        for h in do_lan_scan(): self.app.store.upsert(h)
        if self.paused: self.frozen_devices = self.app.store.snapshot()
        self.list_idx = 0
        self.app.notify(f"Total signals: {self.app.store.count()}")

    def _aim_distance_color(self, dist_m, aim_deg):
        if dist_m is None: return C_MUTED
        on_aim = (aim_deg is not None and abs(aim_deg) <= 22.0)
        near_aim = (aim_deg is not None and abs(aim_deg) <= 50.0)
        if dist_m < 1.6:
            return C_RED if (on_aim or aim_deg is None) else C_ORANGE
        if on_aim:
            return C_GREEN if dist_m < 8.0 else C_CYAN
        if near_aim:
            return C_AMBER if dist_m < 5.0 else C_CYAN
        return C_BLUE

    def _update_hunt(self, dbm):
        if dbm is None:
            self.hunt_trend = "SIGNAL LOST"; return
        t = self.target
        if t: t["dbm"] = int(dbm)
        self.hunt_smooth = float(dbm) if self.hunt_smooth is None else (0.45*float(dbm) + 0.55*self.hunt_smooth)
        self.hunt_max = self.hunt_smooth if self.hunt_max is None else max(self.hunt_max, self.hunt_smooth)
        if self.hunt_ref is None: self.hunt_ref = self.hunt_smooth
        self.hunt_history.append(self.hunt_smooth)

        dist = _est_dist(self.hunt_smooth, t.get("type", "WIFI") if t else "WIFI")
        if dist is not None:
            self.dist_history.append(dist)

        # Record 360-deg body-shielded cardioid sweep bins
        hdg = self.app.compass.heading
        sec = int(((hdg + 5.0) % 360.0) // 10.0) % 36
        prev = self.sweep_bins.get(sec)
        self.sweep_bins[sec] = float(dbm) if prev is None else (0.55 * float(dbm) + 0.45 * prev)
        peak_deg, conf = cardioid_bearing(self.sweep_bins)
        if peak_deg is not None:
            self.sweep_peak_deg = peak_deg
            self.sweep_conf = conf
            if t and t.get("mac"):
                mac = t["mac"].upper()
                st = self.app.rf_bearings.get(mac)
                if st:
                    st["bearing"] = peak_deg
                    st["sectors"] = dict(self.sweep_bins)
                else:
                    self.app.rf_bearings[mac] = {
                        "bearing": peak_deg, "peak_dbm": dbm, "last_dbm": dbm,
                        "sectors": dict(self.sweep_bins),
                        "gps_pts": collections.deque(maxlen=28), "gps_est": None,
                    }

        if len(self.hunt_history) >= 6:
            hl = list(self.hunt_history); dl = sum(hl[-3:])/3.0 - sum(hl[-6:-3])/3.0
            self.hunt_trend = ("HOT / VERY CLOSE" if self.hunt_smooth >= -44 else
                               "WARMER" if dl >= 1.2 else
                               "COLDER" if dl <= -1.2 else
                               "PEAK SIGNAL" if abs(self.hunt_smooth - self.hunt_max) <= 1.5 else "STEADY")
        else:
            self.hunt_trend = "SAMPLING..."

        if self.hunt_audio and self.pane == 9:
            nm = max(0.0, min(1.0, (self.hunt_smooth + 95.0)/60.0))
            if time.monotonic() - self.hunt_last_beep >= max(0.14, 1.2 - nm*1.02):
                self.hunt_last_beep = time.monotonic(); play_tone(int(440 + nm*1150), 28)

    def tick(self):
        if not self.running: return
        now = time.monotonic()
        dt = max(0.04, now - self._last_tick)
        self._last_tick = now

        if self.pane == 9:
            self.app.compass.update()

        pool = self.app.store.snapshot()
        tmacs = {(t.get("mac") or "").upper() for t in self.targets if t.get("mac")}
        lo, hi = self._win_bounds()

        # 1. Check ESP32-C5 live hardware or Demo Mode first
        c5 = getattr(self.app, "c5", None)
        c5_bins, is_c5_hw = (None, False)
        if c5 is not None and self.band in ("2.4", "5") and not self.flagged_only and not self.app.isolated:
            c5_bins, is_c5_hw = c5.get_sweep(self.band, self.WF_BINS)
        self._c5_live = is_c5_hw
        self._c5_demo = bool(c5 and c5.demo_mode and c5_bins is not None and not is_c5_hw)

        if c5_bins is not None:
            bins = c5_bins.copy()
        else:
            bins = np.full(self.WF_BINS, -96.0, dtype=np.float32)
            for d in pool:
                if d.get("dbm") is None or d.get("ignored"): continue
                age = now - d.get("ts", now)
                if age > 7.0: continue
                k = (d.get("mac") or "").upper()
                if self.app.isolated and tmacs and k not in tmacs: continue
                if self.flagged_only and k not in self.app.flagged: continue
                if not self._source_matches(d): continue
                if self.band == "BLE" and d.get("type") != "BLE": continue
                if self.band == "MIX":
                    b = self._freq_to_bin(d.get("freq", 2412.0), self.band, d.get("type","WIFI"))
                    if b is not None: self._splat(bins, b, float(d["dbm"]) - age * 1.1, sigma=3.5)
                else:
                    bw = 4.0 if d.get("type") == "BLE" else (2.5 if d.get("type") in ("SUBG","LORA","NFC") else 20.0)
                    self._splat_channel(bins, _safe_freq(d.get("freq", 2412.0)), float(d["dbm"]) - age * 1.1, lo, hi, bw_mhz=bw)

        self._push_wf_and_density(bins)
        if self.band in ("2.4", "5", "BLE", "MIX"):
            self._update_channel_scores(bins, lo, hi, "5" if self.band == "5" else "2.4")

        # 2. Update Split-2 waterfalls if active
        if self.pane == 7 and self.air_view == 3:
            specs = self._split_specs()
            for idx_s, (_, slo, shi, filt) in enumerate(specs):
                sb = np.full(self.WF_BINS, -96.0, dtype=np.float32)
                for d in pool:
                    if d.get("dbm") is None or d.get("ignored"): continue
                    age = now - d.get("ts", now)
                    if age > 7.0: continue
                    k = (d.get("mac") or "").upper()
                    if self.flagged_only and k not in self.app.flagged: continue
                    if filt == "BLE_ONLY" and d.get("type") != "BLE": continue
                    elif filt and filt != "BLE_ONLY" and k != filt: continue
                    self._splat_channel(sb, _safe_freq(d.get("freq", 2412.0)), float(d["dbm"]) - age * 1.1, slo, shi, bw_mhz=18.0)
                self.split_bins[idx_s] = 0.70 * sb + 0.30 * self.split_bins[idx_s]
                c_idx = (np.clip((self.split_bins[idx_s] + 95.0)/52.0, 0.0, 1.0) * 255.0).astype(np.uint8)
                self.split_imgs[idx_s][1:] = self.split_imgs[idx_s][:-1]
                self.split_imgs[idx_s][0] = THERMAL_LUT[c_idx]

        # 3. Update live Hunt target
        t = self.target
        if t and self.pane == 9:
            live = self.app.store.get(t.get("mac", ""))
            if live and live.get("dbm") is not None and (now - live.get("ts", 0.0)) <= 6.5:
                t["ip"] = live.get("ip") or t.get("ip", "")
                t["ports"] = live.get("ports") or t.get("ports", [])
                t["guess"] = live.get("guess") or t.get("guess", "")
                t["evidence"] = live.get("evidence") or t.get("evidence", [])
                t["category"] = live.get("category") or t.get("category", t.get("cls", "RF"))
                t["confidence"] = live.get("confidence", "")
                t["conf_pct"] = live.get("conf_pct", 0)
                self._update_hunt(live["dbm"])
            elif t.get("type") == "LAN" and t.get("ip"):
                m = re.search(r"time=([\d.]+)", run_cmd(["ping","-c","1","-W","1",t["ip"]], timeout=2).stdout)
                self._update_hunt(max(-95, min(-35, int(-40 - float(m.group(1))*2.5))) if m else None)
            elif (now - (live.get("ts", 0.0) if live else 0.0)) > 8.0:
                self._update_hunt(None)

        self.stats = {
            "ap": sum(1 for d in pool if d.get("type") == "WIFI"),
            "ble": sum(1 for d in pool if d.get("type") == "BLE"),
            "rf": sum(1 for d in pool if d.get("type") in ("SUBG","LORA","NFC")),
            "alerts": sum(1 for d in pool if d.get("alert") and not d.get("ignored")),
            "fps": 1.0 / dt,
        }

    # ==================== ESP32-C5 SPECTRUM RENDERING ====================
    def _draw_channel_occupancy_bar(self, d, y_top):
        """Bottom segmented per-channel busy strip + 'Best ch X · Y%' badge (ESP32-C5 style)."""
        d.rectangle((0, y_top, W, y_top + 11), fill=(7, 10, 15))
        chans = CHAN_5_SCORE if self.band == "5" else CHAN_24_SCORE
        store = self.chan_busy_5 if self.band == "5" else self.chan_busy_24
        bar_w = W - 96
        seg_w = max(4, bar_w // max(1, len(chans)))
        for i, ch in enumerate(chans):
            x1 = 3 + i * seg_w
            x2 = min(bar_w, x1 + seg_w - 2)
            pct = store.get(ch, 0.0)
            col = _busy_color(pct) if pct > 1.5 else (26, 42, 54)
            d.rectangle((x1, y_top + 5, x2, y_top + 9), fill=col)

        best_ch, best_pct = self._best_channel()
        badge = f"Best ch {best_ch} · {best_pct}%"
        bw = int(d.textlength(badge, font=F_XS_B)) + 8
        bx1 = W - bw - 3
        d.rounded_rectangle((bx1, y_top + 1, W - 3, y_top + 10), radius=2, fill=(10, 26, 20), outline=C_GREEN)
        d.text((bx1 + 4, y_top + 1), badge, fill=C_GREEN, font=F_XS_B)

    def _draw_chanalyzer_masks(self, d, gx1, gy1, gw, gh, lo, hi):
        """Draw Chanalyzer-style trapezoidal Wi-Fi channel masks with boxed channel badges."""
        if self.band not in ("2.4", "5"): return
        pool = self.app.store.snapshot(max_age=10.0)
        ch_peaks = {}
        for dev in pool:
            if dev.get("type") != "WIFI" or dev.get("dbm") is None or dev.get("ignored"): continue
            if dev.get("band") != self.band: continue
            k = (dev.get("mac") or "").upper()
            if self.flagged_only and k not in self.app.flagged: continue
            ch = int(dev.get("chan") or 0)
            if ch <= 0: continue
            if ch not in ch_peaks or dev["dbm"] > ch_peaks[ch]:
                ch_peaks[ch] = dev["dbm"]

        if not ch_peaks and self._c5_demo:
            ch_peaks = ({1: -58, 6: -50, 11: -73} if self.band == "2.4" else {36: -54, 44: -64, 149: -48})

        span = max(1.0, hi - lo)
        for idx, (ch, pk_dbm) in enumerate(sorted(ch_peaks.items())[:6]):
            cf = float(chan_to_freq(self.band, ch))
            if cf < lo - 10 or cf > hi + 10: continue
            x_l0 = gx1 + int(((cf - 11.0 - lo) / span) * (gw - 1))
            x_l1 = gx1 + int(((cf - 8.5 - lo) / span) * (gw - 1))
            x_r1 = gx1 + int(((cf + 8.5 - lo) / span) * (gw - 1))
            x_r0 = gx1 + int(((cf + 11.0 - lo) / span) * (gw - 1))
            x_c  = gx1 + int(((cf - lo) / span) * (gw - 1))
            nm = max(0.18, min(0.95, (float(pk_dbm) + 96.0) / 48.0))
            yt = gy1 + gh - 2 - int(nm * (gh - 8))
            yb = gy1 + gh - 2
            col = MASK_COLORS[idx % len(MASK_COLORS)]
            d.line([(x_l0, yb), (x_l1, yt), (x_r1, yt), (x_r0, yb)], fill=col, width=1)
            if gx1 + 8 <= x_c <= gx1 + gw - 12:
                lbl = str(ch)
                lw = int(d.textlength(lbl, font=F_XS_B)) + 4
                by = max(gy1 + 1, yt - 5)
                d.rectangle((x_c - lw//2, by, x_c + lw//2, by + 9), fill=(8, 12, 18), outline=col)
                d.text((x_c - lw//2 + 2, by), lbl, fill=col, font=F_XS_B)

    def _draw_air_peak_wf(self, img, d):
        lo, hi = self._win_bounds()
        py1, py2 = 30, 30 + self.PEAK_H
        wy1, wy2 = py2 + 2, 140
        cx = int(self.cursor_bin / (self.WF_BINS - 1) * (W - 1))

        # Vectorized thermal gradient fill for live spectrum trace
        norm_live = np.clip((self.wf_bins + 96.0) / 48.0, 0.0, 1.0)
        trace_row = (self.PEAK_H - 1 - (norm_live * (self.PEAK_H - 4)).astype(np.int32))
        y_idx = np.arange(self.PEAK_H, dtype=np.int32)[:, None]
        fill_mask = y_idx >= trace_row[None, :]
        spec_rgb = np.full((self.PEAK_H, self.WF_BINS, 3), (7, 10, 16), dtype=np.uint8)
        spec_rgb[fill_mask] = np.broadcast_to(self._trace_grad[:, None, :], (self.PEAK_H, self.WF_BINS, 3))[fill_mask]
        img.paste(Image.fromarray(spec_rgb, mode="RGB").resize((W, self.PEAK_H), RESAMPLE_NEAREST), (0, py1))

        # +12 / +24 / +36 dB gridlines
        for db_above, lbl in ((12, "+12"), (24, "+24"), (36, "+36")):
            gy = py2 - 2 - int((db_above / 48.0) * (self.PEAK_H - 4))
            if py1 + 2 < gy < py2 - 2:
                d.line((0, gy, W, gy), fill=(26, 36, 48))
                d.text((2, gy - 8), lbl, fill=(110, 130, 152), font=F_XS)

        # Chanalyzer channel masks + crisp peak-hold polyline
        self._draw_chanalyzer_masks(d, 0, py1, W, self.PEAK_H, lo, hi)
        pts_pk = [
            (int(i / (self.WF_BINS - 1) * (W - 1)),
             py2 - 2 - int(max(0.0, min(1.0, (self.wf_peak[i] + 96.0) / 48.0)) * (self.PEAK_H - 4)))
            for i in range(self.WF_BINS)
        ]
        d.line(pts_pk, fill=(235, 245, 255), width=1)
        d.line((0, py2, W, py2), fill=C_BORDER)

        # Frequency-aligned waterfall below
        img.paste(Image.fromarray(self.wf_img, mode="RGB").resize((W, max(8, wy2 - wy1)), RESAMPLE_NEAREST), (0, wy1))
        for idx_t, tg in enumerate(self.targets):
            tb = self._freq_to_bin(tg.get("freq", 2412.0), self.band, tg.get("type", "WIFI"))
            if tb is not None:
                fx = int(tb / (self.WF_BINS - 1) * (W - 1))
                d.line((fx, py1, fx, wy2), fill=C_RED if idx_t == self.app.target_idx else C_AMBER, width=1)

        # Crosshair across both panes
        d.line((cx, py1, cx, wy2), fill=C_TEXT, width=1)
        d.polygon([(cx, py1), (cx - 3, py1 + 4), (cx + 3, py1 + 4)], fill=C_AMBER)

        # Channel ticks along waterfall bottom
        if self.band == "2.4":
            for ch in (1, 6, 11):
                bx = self._freq_to_bin_win(float(chan_to_freq("2.4", ch)), lo, hi)
                if bx is not None:
                    tx = int(bx / (self.WF_BINS - 1) * (W - 1))
                    d.text((max(2, tx - 4), wy2 - 10), str(ch), fill=C_TEXT, font=F_XS_B)
        self._draw_channel_occupancy_bar(d, 140)

    def _draw_air_density(self, img, d):
        lo, hi = self._win_bounds()
        dy1, dy2 = 30, 140
        dh = dy2 - dy1
        idx = (np.clip(self.dens_buf, 0.0, 1.0) * 255.0).astype(np.uint8)
        rgb = DENSITY_LUT[idx]
        # Dark slate floor background where persistence == 0
        zero = (idx == 0)
        rgb[zero] = (6, 10, 16)
        img.paste(Image.fromarray(rgb, mode="RGB").resize((W, dh), RESAMPLE_NEAREST), (0, dy1))

        for db_above, lbl in ((12, "+12 dB"), (24, "+24 dB"), (36, "+36 dB")):
            gy = dy2 - 2 - int((db_above / 48.0) * (dh - 4))
            d.line((0, gy, W, gy), fill=(24, 34, 46))
            d.text((3, gy - 9), lbl, fill=(120, 142, 164), font=F_XS)

        cx = int(self.cursor_bin / (self.WF_BINS - 1) * (W - 1))
        d.line((cx, dy1, cx, dy2), fill=(180, 210, 230), width=1)
        if self.band == "2.4":
            for ch in (1, 6, 11):
                bx = self._freq_to_bin_win(float(chan_to_freq("2.4", ch)), lo, hi)
                if bx is not None:
                    tx = int(bx / (self.WF_BINS - 1) * (W - 1))
                    d.text((max(2, tx - 4), dy2 - 11), str(ch), fill=C_TEXT, font=F_XS_B)
        self._draw_channel_occupancy_bar(d, 140)

    def _draw_air_chan_scorecard(self, d):
        chans = CHAN_5_SCORE if self.band == "5" else CHAN_24_SCORE
        store = self.chan_busy_5 if self.band == "5" else self.chan_busy_24
        d.rectangle((0, 30, W, 151), fill=(7, 11, 17))
        gx1, gy1, gx2, gy2 = 28, 36, W - 6, 126
        gh = gy2 - gy1

        for pct in (25, 50, 75, 100):
            gy = gy2 - int((pct / 100.0) * gh)
            d.line((gx1, gy, gx2, gy), fill=(22, 32, 44))
            d.text((2, gy - 5), f"{pct}%", fill=C_MUTED, font=F_XS)

        n = len(chans)
        slot_w = max(8, (gx2 - gx1) // max(1, n))
        bar_w = max(6, slot_w - 4)
        for i, ch in enumerate(chans):
            pct = max(0.0, min(100.0, store.get(ch, 0.0)))
            bh = max(2, int((pct / 100.0) * gh))
            x1 = gx1 + i * slot_w + 2
            x2 = x1 + bar_w
            y1 = gy2 - bh
            col = _busy_color(pct)
            d.rectangle((x1, y1, x2, gy2), fill=col)
            if n <= 14:
                d.text((x1 - 1, max(31, y1 - 10)), f"{int(round(pct))}%", fill=C_TEXT, font=F_XS)
            d.text((x1 + 1, gy2 + 2), str(ch), fill=C_MUTED, font=F_XS)

        best_ch, best_pct = self._best_channel()
        d.rectangle((0, 138, W, 151), fill=(10, 16, 24))
        d.text((6, 140), f"Quietest channel: ch {best_ch} ({best_pct}% busy above +6 dB)", fill=C_GREEN, font=F_XS_B)

    # ==================== HUNT RENDERING ====================
    def _draw_hunt_line_graph(self, d, t):
        dbm = self.hunt_smooth
        nm = max(0.0, min(1.0, ((dbm if dbm is not None else -95.0) + 95.0) / 60.0))
        dist = _est_dist(dbm, t.get("type", "WIFI"))
        hdg = self.app.compass.heading
        mac = (t.get("mac") or "").upper()
        peak_deg = self.sweep_peak_deg
        if peak_deg is None and mac in self.app.rf_bearings:
            peak_deg = self.app.rf_bearings[mac].get("bearing")
        aim_df = angle_diff(peak_deg, hdg) if peak_deg is not None else None
        col = self._aim_distance_color(dist, aim_df)
        pband, _, _ = proximity_band(dist, self.app.use_feet)

        d.rounded_rectangle((6, 21, W-6, 52), radius=5, fill=C_CARD, outline=col, width=2)
        flg = "*" if mac in self.app.flagged else ""
        d.text((12, 24), f"[{self.app.target_idx+1}/{len(self.targets)}] {flg}{t['name'][:14]}", fill=C_TEXT, font=F_SM_B)
        aim_s = ("SWEEP TO AIM" if aim_df is None else
                 "● POINTED AT IT" if abs(aim_df) <= 18 else
                 f"< TURN LEFT {int(abs(aim_df))}°" if aim_df < 0 else f"TURN RIGHT {int(abs(aim_df))}° >")
        d.text((12, 38), aim_s, fill=col, font=F_XS_B)
        d.text((200, 23), f"{int(dbm)} dBm" if dbm is not None else "-- dBm", fill=col, font=F_LG_B)
        d.text((200, 39), f"{fmt_dist(dist, self.app.use_feet)} {pband[:6]}", fill=C_AMBER, font=F_XS_B)

        d.rounded_rectangle((6, 55, W-6, 86), radius=5, fill=C_CARD, outline=C_BORDER)
        t_col = C_RED if "HOT" in self.hunt_trend else (C_GREEN if ("WARM" in self.hunt_trend or "PEAK" in self.hunt_trend) else (C_BLUE if "COLD" in self.hunt_trend else C_CYAN))
        d.text((12, 58), self.hunt_trend, fill=t_col, font=F_MD_B)
        if self.hunt_ref is not None and dbm is not None:
            df_r = dbm - self.hunt_ref
            d.text((152, 59), f"REF:{df_r:+.0f}dB", fill=C_GREEN if df_r >= 0 else C_RED, font=F_XS_B)
        d.text((W-56, 59), "BEEP:ON" if self.hunt_audio else "MUTED", fill=C_GREEN if self.hunt_audio else C_MUTED, font=F_XS_B)

        lx1, ly1, lx2, ly2 = 12, 74, W - 12, 82
        d.rounded_rectangle((lx1, ly1, lx2, ly2), radius=3, fill=(8, 12, 18), outline=C_BORDER)
        fill_x = lx1 + max(4, int((lx2 - lx1) * nm))
        d.rounded_rectangle((lx1, ly1, fill_x, ly2), radius=3, fill=col)
        d.rectangle((fill_x - 2, ly1 - 2, fill_x + 2, ly2 + 2), fill=C_TEXT)

        gx1, gy1, gx2, gy2 = 6, 90, W - 6, H - 20
        d.rounded_rectangle((gx1, gy1, gx2, gy2), radius=5, fill=(7, 11, 17), outline=C_BORDER)
        dhist = list(self.dist_history)
        unit_lbl = "FT" if self.app.use_feet else "M"
        d.text((gx1 + 4, gy1 + 2), f"DIST GRAPH ({unit_lbl}) — LOWER = CLOSER", fill=C_MUTED, font=F_XS)
        if len(dhist) >= 2:
            d_max = max(5.0, max(dhist) * 1.15)
            d.text((gx2 - 42, gy1 + 2), fmt_dist(d_max, self.app.use_feet), fill=C_MUTED, font=F_XS)
            d.text((gx2 - 28, gy2 - 11), "0" + ("ft" if self.app.use_feet else "m"), fill=C_GREEN, font=F_XS)
            pts = []
            for i, dv in enumerate(dhist):
                px = gx1 + 4 + int((gx2 - gx1 - 10) * i / max(1, len(dhist) - 1))
                norm_d = max(0.0, min(1.0, dv / max(0.5, d_max)))
                py = gy2 - 4 - int(norm_d * (gy2 - gy1 - 18))
                pts.append((px, py))
            d.line(pts, fill=col, width=2)
            d.ellipse((pts[-1][0]-3, pts[-1][1]-3, pts[-1][0]+3, pts[-1][1]+3), fill=C_TEXT, outline=col)
        else:
            d.text((gx1 + 14, gy1 + 24), "Move slowly to plot distance trend...", fill=C_MUTED, font=F_XS)

    def _draw_hunt_snitch_sweep(self, d, t):
        dbm = self.hunt_smooth
        dist = _est_dist(dbm, t.get("type", "WIFI"))
        hdg = self.app.compass.heading
        pband, prng, pcol = proximity_band(dist, self.app.use_feet)

        cx, cy, rad = 66, 86, 54
        d.ellipse((cx-rad, cy-rad, cx+rad, cy+rad), fill=(6, 16, 18), outline=(28, 96, 76), width=1)
        for frac, lbl in ((0.33, "3ft" if self.app.use_feet else "1m"),
                          (0.66, "10ft" if self.app.use_feet else "3m"),
                          (1.0,  "35ft" if self.app.use_feet else "10m")):
            rr = int(rad * frac)
            d.ellipse((cx-rr, cy-rr, cx+rr, cy+rr), outline=(20, 74, 60), width=1)
            d.text((cx + rr - 14, cy - 10), lbl, fill=(46, 140, 108), font=F_XS)
        d.line((cx-rad, cy, cx+rad, cy), fill=(16, 52, 46))
        d.line((cx, cy-rad, cx, cy+rad), fill=(16, 52, 46))

        if self.sweep_bins:
            for sec, sdbm in self.sweep_bins.items():
                deg = sec * 10.0
                rel = math.radians(angle_diff(deg, hdg) - 90.0)
                nm = max(0.0, min(1.0, (sdbm + 95.0) / 55.0))
                rp = int((1.0 - nm * 0.85) * (rad - 5))
                px, py = cx + int(rp * math.cos(rel)), cy + int(rp * math.sin(rel))
                d.ellipse((px-2, py-2, px+2, py+2), fill=C_GREEN if nm > 0.55 else C_TEAL)

        turn_txt = "Hold on chest, turn slowly"
        if self.sweep_peak_deg is not None and len(self.sweep_bins) >= 3:
            df = angle_diff(self.sweep_peak_deg, hdg)
            ang = math.radians(df - 90.0)
            # Soft cardioid wedge cone + center arrow
            w_rad = math.radians(max(12.0, 28.0 - self.sweep_conf * 16.0))
            p1 = (cx + int((rad - 3) * math.cos(ang - w_rad)), cy + int((rad - 3) * math.sin(ang - w_rad)))
            p2 = (cx + int((rad - 3) * math.cos(ang + w_rad)), cy + int((rad - 3) * math.sin(ang + w_rad)))
            d.polygon([(cx, cy), p1, p2], fill=(42, 44, 18))
            tip_x, tip_y = cx + int((rad - 4) * math.cos(ang)), cy + int((rad - 4) * math.sin(ang))
            d.line((cx, cy, tip_x, tip_y), fill=C_AMBER, width=3)
            d.ellipse((tip_x-4, tip_y-4, tip_x+4, tip_y+4), fill=C_AMBER)
            if dist is not None and dist < 1.2:
                turn_txt = "Within arm's reach!"
            elif abs(df) <= 14:
                turn_txt = f"Straight ahead ({int(self.sweep_conf*100)}%)"
            else:
                turn_txt = f"Turn {int(abs(df))}° {'left' if df < 0 else 'right'}"
        elif dist is not None and dist < 1.2:
            turn_txt = "Within arm's reach!"
        d.ellipse((cx-4, cy-4, cx+4, cy+4), fill=C_AMBER)

        rx = 128
        cat = t.get("category") or t.get("cls", "RF")
        ccol = CATEGORY_COLORS.get(cat, C_CYAN)
        d.rounded_rectangle((rx, 24, rx + 44, 35), radius=2, fill=ccol)
        d.text((rx + 3, 25), cat[:6], fill=C_BG, font=F_XS_B)
        d.text((rx + 48, 25), t["name"][:18], fill=C_TEXT, font=F_XS_B)

        d.text((rx, 39), pband, fill=pcol, font=F_LG_B)
        d.text((rx, 56), f"{prng} ({fmt_dist(dist, self.app.use_feet)})", fill=C_MUTED, font=F_XS_B)

        lit = int(max(0.0, min(1.0, ((dbm if dbm is not None else -95.0) + 95.0) / 55.0)) * 10)
        for i in range(10):
            dx = rx + i * 9
            dot_c = (C_RED if i >= 8 else (C_AMBER if i >= 5 else C_GREEN)) if i < lit else (28, 38, 50)
            d.ellipse((dx, 70, dx + 6, 76), fill=dot_c)
        d.text((rx + 94, 68), f"{int(dbm)} dBm" if dbm is not None else "--", fill=C_TEXT, font=F_XS_B)

        d.text((rx, 83), turn_txt[:26], fill=C_TEXT, font=F_SM_B)
        tr_c = C_RED if "HOT" in self.hunt_trend else (C_GREEN if "WARM" in self.hunt_trend else (C_BLUE if "COLD" in self.hunt_trend else C_CYAN))
        d.text((rx, 97), f"▲ {self.hunt_trend}" if ("WARM" in self.hunt_trend or "HOT" in self.hunt_trend) else f"● {self.hunt_trend}", fill=tr_c, font=F_XS_B)

        if self.hunt_tips:
            tip = SWEEP_TIPS[int(time.monotonic() // 7) % len(SWEEP_TIPS)]
            d.rounded_rectangle((rx, 113, W-6, 146), radius=4, fill=(14, 20, 28), outline=C_BORDER)
            d.text((rx+5, 116), f"TIP: {tip[:26]}", fill=C_AMBER, font=F_XS_B)
            if len(tip) > 26: d.text((rx+5, 129), tip[26:56], fill=C_MUTED, font=F_XS)

    def _draw_hunt_detail(self, d, t):
        live = self.app.store.get(t.get("mac", "")) or t
        mac = (t.get("mac") or "").upper()
        prof = self.app.profiles.get(mac, {})
        cat = live.get("category") or t.get("cls", "RF")
        ccol = CATEGORY_COLORS.get(cat, C_CYAN)
        dist = _est_dist(live.get("dbm", t.get("dbm")), t.get("type", "WIFI"))
        pband, prng, _ = proximity_band(dist, self.app.use_feet)
        conf_s = f"{live.get('confidence','')} {live.get('conf_pct',0)}%" if live.get("conf_pct") else (live.get("confidence") or "RF")

        d.rounded_rectangle((6, 21, W-6, H-20), radius=6, fill=C_CARD, outline=ccol)
        d.rounded_rectangle((12, 26, 56, 37), radius=2, fill=ccol)
        d.text((15, 27), cat[:6], fill=C_BG, font=F_XS_B)
        d.text((62, 26), (t.get("name") or "")[:18], fill=C_TEXT, font=F_SM_B)
        d.text((W-68, 26), conf_s[:10], fill=C_RED if "HIGH" in conf_s else C_AMBER, font=F_XS_B)

        d.text((12, 41), f"{mac} · {pband} {prng} · {live.get('dbm','--')}dBm", fill=C_MUTED, font=F_MONO)
        evs = list(live.get("evidence") or [])
        if prof.get("gps_lat") is not None:
            evs.insert(0, f"GPS: {prof['gps_lat']:.5f}, {prof['gps_lon']:.5f}")
        if live.get("ports"):
            evs.append(f"Open ports: {','.join(str(p) for p in live['ports'][:5])}")
        if prof.get("notes"):
            evs.append(f"Note: {prof['notes']}")
        if not evs:
            evs = [f"Vendor: {live.get('vendor') or 'Unknown'}  Radio: {t.get('type','')} Ch:{t.get('chan',0)}"]
        for i, line in enumerate(evs[:3]):
            d.text((14, 57 + i * 14), f"• {line[:42]}", fill=C_CYAN if i == 0 else C_TEXT, font=F_XS_B if i == 0 else F_XS)

        tip = get_tip(cat)
        d.rounded_rectangle((12, 112, W-12, 143), radius=4, fill=(12, 18, 26), outline=C_BORDER)
        d.text((16, 115), f"TIP: {tip[:44]}", fill=C_AMBER, font=F_XS_B)
        if len(tip) > 44: d.text((16, 128), tip[44:90], fill=C_MUTED, font=F_XS)

    # ==================== MAIN RENDER ====================
    def render(self, img, d):
        d.rectangle((0,0,W,18), fill=C_BAR); d.line((0,18,W,18), fill=C_BORDER)
        x = 3
        for num, lbl in ((7,"AIR"),(8,"DEV"),(9,"HUNT")):
            act = (self.pane == num); tw = int(d.textlength(lbl, font=F_XS_B)) + 8
            d.rounded_rectangle((x,2,x+tw,15), radius=3, fill=C_CYAN if act else C_CARD, outline=C_CYAN if act else C_BORDER)
            d.text((x+4,3), lbl, fill=C_BG if act else C_MUTED, font=F_XS_B); x += tw + 3
        d.text((x, 4), "Q/E", fill=C_MUTED, font=F_XS); x += 22

        if self.app.isolated and self.targets:
            lbl = f"ISO:{len(self.targets)}"; tw = int(d.textlength(lbl, font=F_XS_B)) + 6
            d.rounded_rectangle((x,2,x+tw,15), radius=3, fill=C_RED); d.text((x+3,3), lbl, fill=C_BG, font=F_XS_B)
        elif self.flagged_only:
            lbl = f"FLG:{len(self.app.flagged)}"; tw = int(d.textlength(lbl, font=F_XS_B)) + 6
            d.rounded_rectangle((x,2,x+tw,15), radius=3, fill=C_AMBER); d.text((x+3,3), lbl, fill=C_BG, font=F_XS_B)

        if self._c5_live: pt, pc = f"C5:{self.band}G", C_GREEN
        elif self._c5_demo: pt, pc = f"DEMO:{self.band}G", C_AMBER
        else:
            mon_if = self.app.dongle_iface() if self.source in ("ALL","MIX","C5") else self.source
            is_mon = (mon_if in self.app.ifaces and get_iface_mode(mon_if) == "monitor")
            pt, pc = f"{self.source}{'*' if is_mon else ''}:{self.band}", (C_GREEN if is_mon else C_CYAN)
        tw = int(d.textlength(pt, font=F_XS_B)) + 7
        d.rounded_rectangle((W-tw-3,2,W-3,15), radius=3, outline=pc); d.text((W-tw,3), pt, fill=pc, font=F_XS_B)

        if self.pane == 7:
            lo, hi = self._win_bounds()
            under = self._devices_under_cursor()
            cur_dev = under[self.cursor_sub % len(under)] if under else None
            d.rectangle((0,19,W,29), fill=(11,17,26))
            mode_lbl = ["PEAK·LIVE", "DENS", "CHAN", "SPLIT-2"][self.air_view]
            if self.air_view == 2:
                rng_txt = "5150-5885 MHz" if self.band == "5" else "2402-2482 MHz"
                d.text((4,20), f"{'5 GHz' if self.band=='5' else '2.4 GHz'}  {rng_txt}", fill=C_TEXT, font=F_XS_B)
            elif cur_dev and self.air_view != 3:
                cnt_s = f"[{self.cursor_sub%len(under)+1}/{len(under)}]" if len(under) > 1 else ""
                d.text((4,20), f"{self._fmt_freq(self._bin_freq(self.cursor_bin))} {(cur_dev.get('ssid') or cur_dev.get('mac',''))[:13]} {cur_dev.get('dbm')}dB {cnt_s}"[:38], fill=C_AMBER, font=F_XS_B)
            else:
                d.text((4,20), f"{int(lo)}-{int(hi)} MHz  ({self.app.store.count()} sigs)", fill=C_MUTED, font=F_XS_B)
            d.text((W - int(d.textlength(mode_lbl, font=F_XS_B)) - 4, 20), mode_lbl, fill=C_CYAN, font=F_XS_B)

            if self.air_view == 0:
                self._draw_air_peak_wf(img, d)
            elif self.air_view == 1:
                self._draw_air_density(img, d)
            elif self.air_view == 2:
                self._draw_air_chan_scorecard(d)
            else:
                specs = self._split_specs()
                gy1 = 30; tot_h = (H - 19) - gy1; row_h = tot_h // 2
                for i, (lbl, slo, shi, _) in enumerate(specs):
                    sy1 = gy1 + i * row_h; sh = row_h - 1
                    img.paste(Image.fromarray(self.split_imgs[i], mode="RGB").resize((W, max(8, sh)), RESAMPLE_NEAREST), (0, sy1))
                    d.line((0, sy1 + sh, W, sy1 + sh), fill=C_BORDER)
                    tag = f"{lbl} ({self._fmt_freq(slo)}-{self._fmt_freq(shi)})"
                    d.rectangle((2, sy1+1, int(d.textlength(tag, font=F_XS_B)) + 7, sy1+11), fill=(10,16,24))
                    d.text((4, sy1+2), tag, fill=C_AMBER if i == 0 else C_CYAN, font=F_XS_B)
            self.app.draw_footer(d, [("1","Vw/Dm"),("2","Flg/Bnd"),("3","Zm/U"),("4","Flg"),("5","Pin"),("6","Iso"),("9","Vlt")])

        elif self.pane == 8:
            sorts = ["DIST","CAT","A-Z","FLG*","CONF","CH"]
            flbl = DEV_FILTERS[self.dev_filter % len(DEV_FILTERS)][1]
            items = self.filtered_devices()
            if self.search_mode:
                d.rounded_rectangle((4,20,W-4,33), radius=3, fill=C_CARD_SEL, outline=C_AMBER)
                d.text((8,22), f"FIND NAME/MAC: {self.search_query}_ (ENT=Ok ESC=Clr)", fill=C_AMBER, font=F_XS_B)
            else:
                st_s = "PAUSED" if self.paused else f"SRT:{sorts[self.sort_mode]}"
                q_s = f" [{self.search_query[:8]}]" if self.search_query else ""
                d.text((6,21), f"{flbl}({len(items)}) {st_s}{q_s}", fill=C_AMBER if self.paused else C_GREEN, font=F_XS_B)
                d.text((W-64,21), f"TOT:{self.app.store.count()}", fill=C_CYAN, font=F_XS_B)
            if not items and not self.app.busy:
                d.text((48,76), "Scanning all radios... (R=Force)", fill=C_MUTED, font=F_MD)
            else:
                self.app.draw_list(d, items, self._draw_dev_row, top_y=34, visible=4, row_h=27, idx=self.list_idx)
            self.app.draw_footer(d, [("1","Cat"),("3","Srt/U"),("4","Flg"),("5","Pin"),("6","Iso"),("7","GPS"),("9","Vlt")])

        else:  # Pane 9: Hunt
            if not self.target:
                d.text((28,60), "No Target Locked.", fill=C_TEXT, font=F_MD_B)
                d.text((28,80), "Lock a signal on AIR, DEV, Vault (9),", fill=C_MUTED, font=F_SM)
                d.text((28,94), "or Radar using 6 / ENTER.", fill=C_CYAN, font=F_SM_B)
                self.app.draw_footer(d, [("Q/E","Tab"),("9","Vault"),("3h","m/ft")])
            else:
                if self.hunt_view == 0:
                    self._draw_hunt_line_graph(d, self.target)
                    self.app.draw_footer(d, [("1","Swp"),("4","Flg"),("5","Pin"),("6","Iso"),("7","GPS"),("8","Bp"),("9","Vlt")])
                elif self.hunt_view == 1:
                    self._draw_hunt_snitch_sweep(d, self.target)
                    self.app.draw_footer(d, [("1","Evd"),("4","Flg"),("5","Pin"),("7","GPS"),("8","Bp/Clr"),("9","Vlt")])
                else:
                    self._draw_hunt_detail(d, self.target)
                    self.app.draw_footer(d, [("1","Grph"),("4","Flg"),("5","Pin"),("7","GPS/Prt"),("0","Ign"),("9","Vlt")])

    def _draw_dev_row(self, d, it, y, sel):
        k = (it.get("mac") or it.get("ip","")).upper()
        flg, pin = (k in self.app.flagged), (k in self.app.pinned)
        prof = self.app.profiles.get(k, {})
        star = bool(prof.get("starred"))
        has_gps = prof.get("gps_lat") is not None
        is_tgt = any((t.get("mac") or t.get("ip","")).upper() == k for t in self.targets)
        cat = it.get("alert") or it.get("cls") or it.get("type","RF")
        conf = (it.get("confidence") or "")[:1]
        bdg = f"{cat[:4]}{conf}" if conf else cat[:5]
        bc = C_RED if (flg or is_tgt) else (C_AMBER if (pin or star) else it.get("acol", CATEGORY_COLORS.get(cat, C_CYAN)))
        d.rounded_rectangle((10,y+3,50,y+15), radius=2, fill=bc); d.text((12,y+4), bdg[:5], fill=C_BG, font=F_XS_B)
        if is_tgt or flg or star or pin or has_gps:
            lbl = "TGT" if is_tgt else ("FLAG" if flg else ("★PIN" if star else ("GPS" if has_gps else "PIN")))
            d.text((12,y+15), lbl, fill=bc, font=F_XS_B)
        name_s = ("★" if star else "") + (it.get("ssid") or it.get("ip") or k)
        d.text((55,y+2), name_s[:18], fill=C_TEXT, font=F_SM_B if sel else F_SM)
        ev = (it.get("evidence") or [""])[0]
        sub = it.get("guess") or (ev if ev else f"{it.get('ip') or it.get('mac','')} {it.get('vendor','')[:9]}")
        d.text((55,y+15), sub[:28], fill=C_AMBER if ev else (C_CYAN if it.get("guess") else C_MUTED), font=F_MONO)
        if it.get("dbm") is not None:
            dist = _est_dist(it)
            d.text((W-60,y+3), f"{it['dbm']}dB", fill=C_GREEN if it["dbm"]>-65 else (C_AMBER if it["dbm"]>-80 else C_RED), font=F_SM_B)
            d.text((W-60,y+15), fmt_dist(dist, self.app.use_feet), fill=C_MUTED, font=F_XS)
        else:
            d.text((W-46,y+8), it.get("sec",""), fill=C_GREEN, font=F_SM_B)

    # ==================== UNIVERSAL SHORT / HOLD INPUT ====================
    def _cycle_band(self):
        bands = self.bands_for_source(self.source)
        self.band = bands[(bands.index(self.band) + 1) % len(bands)] if self.band in bands else bands[0]
        self._snap_window_to_band(self.band); self._sync_scanner_hint(); self.reset_wf()
        self.app.notify(f"Band: {self.band} ({self._fmt_freq(self.win_center)})")

    def _cycle_source(self):
        srcs = self.sources()
        self.source = srcs[(srcs.index(self.source) + 1) % len(srcs)] if self.source in srcs else srcs[0]
        bands = self.bands_for_source(self.source)
        if self.band not in bands: self.band = bands[0]; self._snap_window_to_band(self.band)
        self._sync_scanner_hint(); self.reset_wf()
        self.app.notify(f"Radio: {self.source} ({self.band})")

    def handle_key(self, code, val):
        up, down = code in (ecodes.KEY_UP, ecodes.KEY_F), code in (ecodes.KEY_DOWN, ecodes.KEY_X)
        left, right = code in (ecodes.KEY_LEFT, ecodes.KEY_Z), code in (ecodes.KEY_RIGHT, ecodes.KEY_C)
        short = (val == 1)
        hold  = (val == 3)
        ok_s  = code in (ecodes.KEY_ENTER, ecodes.KEY_KPENTER, ecodes.KEY_SPACE) and short
        ok_h  = code in (ecodes.KEY_ENTER, ecodes.KEY_KPENTER, ecodes.KEY_SPACE) and hold

        if self.search_mode and self.pane == 8:
            if code in (ecodes.KEY_ENTER, ecodes.KEY_KPENTER) and val == 1:
                self.search_mode = False
                if hasattr(self.app, "keys"): self.app.keys.text_mode = False
            elif val == 1 and code in KEY_CHARS and len(self.search_query) < 20:
                self.search_query += KEY_CHARS[code]; self.list_idx = 0
            return

        # ---- UNIVERSAL CROSS-APP KEYS (Same on AIR, DEV & HUNT) ----
        if code == ecodes.KEY_Q and short:
            self.pane = 9 if self.pane == 7 else self.pane - 1; return
        if code == ecodes.KEY_E and short:
            self.pane = 7 if self.pane == 9 else self.pane + 1; return

        # Hold ENTER: Quick-jump Radar <-> Hunt
        if ok_h:
            if self.pane == 9:
                self.app.jump_to_radar("ALL")
            else:
                it = self._active_item()
                if it and not self.targets: self.app.toggle_target(it)
                self.reset_hunt_state(); self.pane = 9
            return

        # Key 3 Hold (or U): Global Meters <-> Feet
        if (code == ecodes.KEY_3 and hold) or (code == ecodes.KEY_U and short):
            self.app.toggle_units(); return

        # Key 4: Short=Flag/Unflag, Hold=Jump to Flagged Radar
        if code == ecodes.KEY_4:
            if hold:
                self.app.isolated = False; self.app.sync_scan_targets()
                self.app.jump_to_radar("FLAGGED")
            elif short:
                self.app.toggle_flag(self._active_item())
            return

        # Key 5: Short=Pin/Save, Hold=Inline Notes Editor
        if code == ecodes.KEY_5:
            it = self._active_item()
            if hold:
                if hasattr(self.app, "open_note_editor"): self.app.open_note_editor(it)
                else: self.app.toggle_pin(it)
            elif short:
                self.app.toggle_pin(it)
            return

        # Key 6: Short=Lock Target & Isolate, Hold=Restore Wide Net / Next Target
        if code == ecodes.KEY_6:
            if hold:
                if self.app.isolated:
                    self.app.isolated = False; self.app.sync_scan_targets(); self.reset_wf()
                    self.app.notify("Wide Net Restored")
                elif len(self.targets) > 1:
                    self.app.target_idx = (self.app.target_idx + 1) % len(self.targets)
                    self.reset_hunt_state()
                    self.app.notify(f"Target {self.app.target_idx+1}/{len(self.targets)}")
            elif short:
                it = self._active_item()
                if it:
                    self.app.toggle_target(it)
                    self.reset_hunt_state(); self.reset_wf()
                elif self.targets:
                    self.app.isolated = not self.app.isolated
                    self.app.sync_scan_targets(); self.reset_wf()
                    self.app.notify("ISO ON" if self.app.isolated else "WIDE NET")
            return

        # Key 7: Short=GPS Tag Target, Hold=Port Probe
        if code == ecodes.KEY_7:
            it = self._active_item()
            if hold and it:
                self.app.start_worker(f"Probing {it.get('ip') or 'MAC'}...", lambda: self.fingerprint_selected(it))
            elif short:
                if hasattr(self.app, "tag_gps_coords"): self.app.tag_gps_coords(it)
                else: self.app.notify("GPS Tag requires v2 main")
            return

        # Key 8: Short=Geiger Audio, Hold=Reset Sweep (Hunt) or Toggle MON (Air)
        if code == ecodes.KEY_8:
            if hold:
                if self.pane == 9:
                    self.sweep_bins.clear(); self.sweep_peak_deg = None; self.sweep_conf = 0.0
                    self.app.notify("Cardioid sweep cleared")
                else:
                    tgt = self.app.dongle_iface() if self.source in ("ALL","MIX","C5") else (self.source if self.source in self.app.ifaces else self.app.dongle_iface())
                    self.app.start_worker(f"Toggling MON on {tgt}...", lambda: self.app.toggle_monitor_iface(tgt))
            elif short:
                self.hunt_audio = not self.hunt_audio
                self.app.notify("Geiger Beep ON" if self.hunt_audio else "Muted")
            return

        # Key 0: Short=Ignore signal, Hold=Restore All Ignored
        if code == ecodes.KEY_0:
            if hold:
                if hasattr(self.app, "restore_ignored"): self.app.restore_ignored()
                else: self.app.store.clear_ignored(); self.app.notify("Restored ignored")
            elif short:
                it = self._active_item()
                if it:
                    if hasattr(self.app, "ignore_signal"):
                        self.app.ignore_signal(it.get("mac") or it.get("ip",""), it.get("ssid") or it.get("name",""))
                    else:
                        self.app.store.set_ignored(it.get("mac",""), True)
                    if self.pane == 9: self.reset_hunt_state()
            return

        # Direct letter aliases (B=Band, J=Radar, G=Audio, P=Ref/Freeze)
        if code == ecodes.KEY_B and short:
            self._cycle_band(); return
        if code == ecodes.KEY_J and short:
            if self.pane == 8 and not self.app.isolated:
                fcode = DEV_FILTERS[self.dev_filter % len(DEV_FILTERS)][0]
                layer = "FLAGGED" if self.flagged_only else (fcode if fcode in ("ALL","FLAGGED","ALERTS","SKIM","TRACK","GLASS","ALPR","CAM","MIC","DRONE") else "ALL")
                self.app.jump_to_radar(layer)
            else:
                it = self._active_item()
                if it and not self.targets: self.app.toggle_target(it)
                self.app.jump_to_radar("FLAGGED" if self.flagged_only else "ALL")
            return

        # ---- Key 2: Short=Toggle FLAGGED <-> ALL (or Band if 0 flagged on AIR), Hold=Cycle Radio Source ----
        if code == ecodes.KEY_2:
            if hold:
                self._cycle_source()
            elif short:
                if self.pane == 7 and not self.app.flagged:
                    self._cycle_band()
                else:
                    self.flagged_only = not self.flagged_only
                    self.list_idx = 0; self.reset_wf()
                    self.app.notify("Scope: FLAGGED ONLY" if self.flagged_only else "Scope: ALL AROUND ME")
            return

        # ---- PANE-SPECIFIC KEYS ----
        if self.pane == 7:
            if left: self.cursor_bin = max(0, self.cursor_bin - 4); self.cursor_sub = 0
            elif right: self.cursor_bin = min(self.WF_BINS - 1, self.cursor_bin + 4); self.cursor_sub = 0
            elif up: self.scroll_freq(1)
            elif down: self.scroll_freq(-1)
            elif code == ecodes.KEY_1 and short:
                self.air_view = (self.air_view + 1) % 4
                self.app.notify(f"Spectrum: {['PEAK+WF','DENSITY','CHAN SCORE','SPLIT-2'][self.air_view]}")
            elif (code == ecodes.KEY_1 and hold) or (code == ecodes.KEY_D and short):
                c5 = getattr(self.app, "c5", None)
                if c5 is not None:
                    c5.demo_mode = not c5.demo_mode
                    self.reset_wf()
                    self.app.notify("ESP32-C5 Demo ON" if c5.demo_mode else "Live Radio Mode")
            elif code == ecodes.KEY_3 and short:
                self.span_idx = (self.span_idx + 1) % len(SPAN_STEPS); self.reset_wf()
                self.app.notify(f"Span: {int(self.win_span)} MHz")
            elif code in (ecodes.KEY_W, ecodes.KEY_EQUAL) and short:
                self.span_idx = min(len(SPAN_STEPS) - 1, self.span_idx + 1); self.reset_wf()
                self.app.notify(f"Span: {int(self.win_span)} MHz")
            elif code in (ecodes.KEY_N, ecodes.KEY_MINUS) and short:
                self.span_idx = max(0, self.span_idx - 1); self.reset_wf()
                self.app.notify(f"Span: {int(self.win_span)} MHz")
            elif code == ecodes.KEY_M and short:
                self.split_mode = (self.split_mode + 1) % 3
                self.app.notify(f"Split: {['AUTO','BANDS','TARGETS'][self.split_mode]}")
            elif ok_s:
                u = self._devices_under_cursor()
                if len(u) > 1: self.cursor_sub = (self.cursor_sub + 1) % len(u)
                elif u:
                    self.app.toggle_target(u[0])
                    self.reset_hunt_state(); self.reset_wf()

        elif self.pane == 8:
            items = self.filtered_devices()
            if up and items: self.list_idx = (self.list_idx - 1) % len(items)
            elif down and items: self.list_idx = (self.list_idx + 1) % len(items)
            elif code == ecodes.KEY_1 and short:
                self.dev_filter = (self.dev_filter + 1) % len(DEV_FILTERS); self.list_idx = 0
                self.app.notify(f"Filter: {DEV_FILTERS[self.dev_filter][1]}")
            elif (code == ecodes.KEY_1 and hold) or (code == ecodes.KEY_P and short):
                self.paused = not self.paused
                if self.paused: self.frozen_devices = self.app.store.snapshot()
                self.app.notify("List FROZEN" if self.paused else "Live refresh ON")
            elif (code == ecodes.KEY_3 and short) or (code == ecodes.KEY_S and short):
                self.sort_mode = (self.sort_mode + 1) % 6; self.list_idx = 0
                self.app.notify(f"Sort: {['DIST/RSSI','CATEGORY','A-Z NAME','FLAG/STAR','CONF %','CHANNEL'][self.sort_mode]}")
            elif code in (ecodes.KEY_A, ecodes.KEY_SLASH):
                if hold:
                    self.search_query = ""; self.list_idx = 0; self.app.notify("Search cleared")
                elif short:
                    self.search_mode = True
                    if hasattr(self.app, "keys"): self.app.keys.text_mode = True
            elif code == ecodes.KEY_R and short:
                self.app.start_worker("Rescanning radios...", self.full_rescan)
            elif code == ecodes.KEY_O and short and items:
                dev = items[self.list_idx % len(items)]
                self.app.start_worker(f"Probing {dev.get('ip') or 'MAC'}...", lambda: self.fingerprint_selected(dev))
            elif code == ecodes.KEY_H and short and items:
                self.app.toggle_target(items[self.list_idx % len(items)])
                self.reset_hunt_state(); self.pane = 9
            elif ok_s and items:
                self.app.toggle_target(items[self.list_idx % len(items)])
                self.reset_hunt_state(); self.reset_wf()

        elif self.pane == 9:
            if code == ecodes.KEY_1 and short:
                self.hunt_view = (self.hunt_view + 1) % 3
                self.app.notify(f"Hunt: {['LINE + DIST GRAPH','CARDIOID SWEEP','EVIDENCE & TIPS'][self.hunt_view]}")
            elif (code == ecodes.KEY_1 and hold) or (code == ecodes.KEY_T and short):
                self.hunt_tips = not self.hunt_tips
                self.app.notify("Tips ON" if self.hunt_tips else "Tips OFF")
            elif code == ecodes.KEY_3 and short and len(self.targets) > 1:
                self.app.target_idx = (self.app.target_idx + 1) % len(self.targets)
                self.reset_hunt_state()
                self.app.notify(f"Target {self.app.target_idx+1}/{len(self.targets)}: {self.target['name'][:12]}")
            elif code == ecodes.KEY_S and short:
                self.sweep_bins.clear(); self.sweep_peak_deg = None; self.sweep_conf = 0.0
                self.app.notify("Cardioid sweep cleared")
            elif code == ecodes.KEY_P and short and self.hunt_smooth is not None:
                self.hunt_ref = self.hunt_smooth; self.app.notify(f"Ref: {int(self.hunt_ref)} dBm")
            elif code in (ecodes.KEY_G, ecodes.KEY_M) and short:
                self.hunt_audio = not self.hunt_audio; self.app.notify("Geiger Beep ON" if self.hunt_audio else "Muted")
            elif code == ecodes.KEY_O and short and self.target:
                self.app.start_worker("Probing ports...", lambda: self.fingerprint_selected(self.target))
            elif ok_s and len(self.targets) > 1:
                self.app.target_idx = (self.app.target_idx + 1) % len(self.targets)
                self.reset_hunt_state()
                self.app.notify(f"Target {self.app.target_idx+1}/{len(self.targets)}: {self.target['name'][:12]}")