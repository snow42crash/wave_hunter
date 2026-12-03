#!/usr/bin/env python3
"""Wave Hunter v1.1 — Zoomable Multi-Layer Radar (BioRadar + FLAGGED + Category Layers + HUD Cam + Self-Ignore)."""
import collections, hashlib, math, shutil, subprocess, threading, time
import numpy as np
from evdev import ecodes

from signatures import (
    RADAR_LAYERS, CATEGORY_COLORS, is_ble_human_signature,
    matches_radar_layer, get_tip, proximity_band,
)
from scanners import run_cmd, get_default_net
from core import (
    W, H, C_BG, C_BAR, C_CARD, C_CARD_SEL, C_BORDER, C_CYAN, C_GREEN, C_AMBER, C_RED,
    C_PURPLE, C_TEAL, C_PINK, C_ORANGE, C_ALIEN_BG, C_ALIEN_GRID, C_ALIEN_HI, C_TEXT, C_MUTED,
    F_XS, F_XS_B, F_SM, F_SM_B, F_MD, F_MD_B, F_XL_B, F_MONO,
    RADAR_RANGES_M, radar_max_meters, fmt_dist, fmt_range_label,
    rssi_to_dist, deg_to_cardinal, angle_diff, gps_dist_bearing,
    read_wireless_rssi, CameraStream, GPSReader, get_link_info, set_iface_mode, play_tone,
)

class BioAnchor:
    """Multi-window persistent RF anchor for living presence detection & vitals FFT."""
    def __init__(self, key, name, bearing, src="WIFI"):
        self.key, self.name, self.bearing, self.src = key, name, bearing, src
        self.cal_vals, self.base_mean, self.base_std = [], None, 1.0
        self.noise_mult = 1.0
        self.recent = collections.deque(maxlen=64)
        self.times = collections.deque(maxlen=64)
        self.gps_pts = collections.deque(maxlen=24)
        self.gps_est = None
        self.z_score = self.disp_db = self.score = 0.0
        self.var_ratio = 1.0
        self.streak = 0
        self.active_since = None
        self.confirmed = False
        self.confirmed_until = 0.0
        self.breath_bpm = self.hr_bpm = None
        self.breath_snr = self.hr_snr = 0.0
        self.last_dbm = -75.0
        self.last_seen = time.monotonic()

    def suppress_false_positive(self):
        self.noise_mult = min(5.0, self.noise_mult * 2.0)
        self.confirmed = False
        self.streak = 0
        self.active_since = None

    def add_gps_sample(self, lat, lon, dbm):
        if self.gps_pts:
            d, _ = gps_dist_bearing(self.gps_pts[-1][0], self.gps_pts[-1][1], lat, lon)
            if d < 1.2: return
        w = max(0.05, 10.0 ** ((float(dbm) + 95.0) / 22.0))
        self.gps_pts.append((lat, lon, w))
        if len(self.gps_pts) >= 3:
            tw = sum(p[2] for p in self.gps_pts)
            self.gps_est = (sum(p[0]*p[2] for p in self.gps_pts)/tw, sum(p[1]*p[2] for p in self.gps_pts)/tw)

    def push(self, dbm, now, hdg=None, self_moving=False):
        v = float(dbm)
        self.last_dbm, self.last_seen = v, now
        self.recent.append(v); self.times.append(now)
        if self.base_mean is None:
            if not self_moving:
                self.cal_vals.append(v)
                if len(self.cal_vals) >= 14:
                    arr = np.array(self.cal_vals, dtype=np.float64)
                    self.base_mean = float(np.median(arr))
                    self.base_std = max(0.8, float(np.std(arr)))
            return
        if len(self.recent) < 10 or self_moving:
            return

        arr = np.array(self.recent, dtype=np.float64)
        mean_r = float(np.mean(arr[-8:]))
        std_r = float(np.std(arr[-16:]))
        eff_std = self.base_std * self.noise_mult
        self.disp_db = abs(mean_r - self.base_mean)
        self.z_score = self.disp_db / eff_std
        self.var_ratio = std_r / eff_std
        self.score = max(self.z_score, self.var_ratio)

        if self.score >= 2.1 and self.disp_db >= (1.3 * self.noise_mult):
            self.streak = min(40, self.streak + 1)
            if self.active_since is None: self.active_since = now
            if self.streak >= 6 and (now - self.active_since) >= 2.0:
                self.confirmed = True
                self.confirmed_until = now + 2.8
            if hdg is not None and self.gps_est is None:
                self.bearing = (self.bearing + angle_diff(hdg, self.bearing) * 0.22) % 360.0
        else:
            self.streak = max(0, self.streak - 1)
            if self.streak == 0: self.active_since = None
            if now > self.confirmed_until and self.streak < 3: self.confirmed = False
            if self.z_score < 0.75 and self.var_ratio < 1.15:
                self.base_mean = 0.97 * self.base_mean + 0.03 * mean_r
                self.base_std = max(0.8, 0.98 * self.base_std + 0.02 * std_r)

    def analyze_vitals(self):
        if len(self.recent) < 28 or (self.times[-1] - self.times[0]) < 3.5:
            return
        arr = np.array(self.recent, dtype=np.float64)
        ts = np.array(self.times, dtype=np.float64)
        dt = max(0.02, float(np.median(np.diff(ts))))
        fs = 1.0 / dt
        spec = np.abs(np.fft.rfft((arr - np.mean(arr)) * np.hanning(len(arr))))
        freqs = np.fft.rfftfreq(len(arr), d=dt)

        bm = (freqs >= 0.13) & (freqs <= 0.65)
        if np.any(bm):
            bs, bf = spec[bm], freqs[bm]; pi = int(np.argmax(bs))
            self.breath_snr = float(bs[pi]) / (float(np.median(bs)) + 1e-6)
            self.breath_bpm = int(round(bf[pi] * 60.0)) if self.breath_snr >= 1.9 else None

        hm = (freqs >= 0.85) & (freqs <= 2.1)
        if np.any(hm) and fs >= 4.2:
            hs, hf = spec[hm], freqs[hm]; hi = int(np.argmax(hs))
            self.hr_snr = float(hs[hi]) / (float(np.median(hs)) + 1e-6)
            self.hr_bpm = int(round(hf[hi] * 60.0)) if self.hr_snr >= 2.5 else None

class WaveRadar:
    """Unified Radar: BioRadar, FLAGGED-only, Category Layers, Zoom (m/ft), HUD Cam & Isolation."""
    def __init__(self, app):
        self.app = app
        self.view = 0               # 0=M314, 1=TOP, 2=HUD (with K camera toggle)
        self.layer_idx = 0          # Index into RADAR_LAYERS
        self.zoom_idx = 3           # Default 15m / 50ft
        self.hud_cam = False
        self.cal_mode = False
        self.ble_confirm = True
        self.audio = False
        self.strict_bio = True
        self.show_panel = True
        self.show_profile = False
        self.focus_id = None
        self.selected_id = None

        if not hasattr(self.app, "rf_bearings"):
            self.app.rf_bearings = {}
        if not hasattr(self.app, "ignored_bio"):
            self.app.ignored_bio = set()

        self.cam = CameraStream()
        self.gps = GPSReader(app.hw.caps.get("gps_dev", ""))
        self._orient_idx = 0

        self.running = False
        self.wake = threading.Event()
        self._lock = threading.RLock()
        self.trackers = {}
        self.contacts = []
        self.samples = collections.deque(maxlen=128)
        self.status = "CALIBRATING"
        self.pulse = self.angle = 0.0
        self.cal_pct = 0
        self.last_ping = 0.0
        self.router_picker = False
        self.router_profiles = []
        self.router_idx = 0

    @property
    def layer_code(self):
        return RADAR_LAYERS[self.layer_idx % len(RADAR_LAYERS)][0]

    @property
    def layer_name(self):
        return RADAR_LAYERS[self.layer_idx % len(RADAR_LAYERS)][1]

    @property
    def layer_color(self):
        return RADAR_LAYERS[self.layer_idx % len(RADAR_LAYERS)][2]

    def set_layer(self, code):
        for i, (lc, _, _) in enumerate(RADAR_LAYERS):
            if lc == code:
                self.layer_idx = i
                self.selected_id = None
                self.wake.set()
                return

    def start(self):
        with self._lock:
            self.trackers.clear(); self.contacts = []; self.samples.clear()
        self.status, self.cal_pct = "CALIBRATING", 0
        self.running = True; self.wake.clear()
        if self.app.hw.caps.get("gps"):
            self.gps.start(self.app.hw.caps.get("gps_dev", ""))
            self.app.store.gps_provider = lambda: (self.gps.fix, self.gps.lat, self.gps.lon)
        if getattr(self.app, "scan_mgr", None):
            self.app.scan_mgr.on_radiotap_cb = self._on_radiotap
        self._sync_cam()
        threading.Thread(target=self._loop, daemon=True).start()

    def stop(self):
        self.running = False; self.wake.set()
        if getattr(self.app, "scan_mgr", None):
            self.app.scan_mgr.on_radiotap_cb = None
        self.cam.stop()
        self.gps.stop()
        with self._lock:
            self.trackers.clear(); self.contacts = []; self.samples.clear()

    def _sync_cam(self):
        if self.view == 2 and self.hud_cam and self.running:
            self.cam.start()
        else:
            self.cam.stop()

    def _sig_id(self, key):
        return "SIG-" + hashlib.md5(key.encode("utf-8", errors="ignore")).hexdigest()[:4].upper()

    def _on_radiotap(self, freq, dbm, mac, ssid):
        if not self.running: return
        now = time.monotonic()
        hdg = self.app.compass.heading
        moving = self.app.compass.is_moving
        with self._lock:
            tr = self.trackers.get(mac)
            if tr is None:
                if len(self.trackers) >= 16: return
                b0 = (hdg + ((hash(mac) % 100) - 50)) % 360.0
                tr = BioAnchor(mac, ssid or mac[-8:], b0, src="WIFI")
                self.trackers[mac] = tr
            tr.push(dbm, now, hdg, moving)
            if self.gps.fix:
                tr.add_gps_sample(self.gps.lat, self.gps.lon, dbm)

    def _target_keys(self):
        tgts = getattr(self.app, "global_targets", []) or []
        return {(t.get("mac") or t.get("ip") or t.get("name", "")).upper() for t in tgts if t}

    def _visible_contacts(self):
        hdg = self.app.compass.heading
        ign_bio = getattr(self.app, "ignored_bio", set())
        vis = [c for c in self.contacts if c["id"] not in ign_bio]
        if getattr(self.app, "isolated", False):
            tkeys = self._target_keys()
            if tkeys:
                vis = [c for c in vis if (c.get("mac","").upper() in tkeys or c["id"].upper() in tkeys)]
        vis.sort(key=lambda c: angle_diff(c["bearing"], hdg))
        return vis

    def _selected_contact(self, vis=None):
        vis = vis if vis is not None else self._visible_contacts()
        if not vis: return None
        if self.selected_id:
            for c in vis:
                if c["id"] == self.selected_id: return c
        self.selected_id = vis[0]["id"]
        return vis[0]

    def _score_living(self, tr, bt_match, links, cam_match):
        move_pts = min(26, int(tr.streak * 1.9) + min(12, int(tr.disp_db * 1.9)))
        if tr.disp_db > 14.0: move_pts = max(6, move_pts - 10)
        br_pts = min(32, int(max(0.0, tr.breath_snr - 1.4) * 13.0))
        hr_pts = min(14, int(max(0.0, tr.hr_snr - 1.8) * 6.5))
        multi_pts = 8 if links >= 2 else 0
        bt_pts = 20 if bt_match else 0
        cam_pts = 18 if cam_match else 0
        pct = min(99, move_pts + br_pts + hr_pts + multi_pts + bt_pts + cam_pts)
        label = "CONFIRMED BIO" if pct >= 70 else ("POSSIBLE BIO" if pct >= 46 else "RF MOTION")
        return pct, label

    def _build_rf_contacts(self, hdg, pitch, layer, tkeys, isolated):
        now = time.monotonic()
        max_age = 120.0 if (layer == "FLAGGED" or isolated) else 35.0
        devs = self.app.store.snapshot(max_age=max_age)
        contacts = []
        rf_b = self.app.rf_bearings
        for d in devs:
            if d.get("ignored") or now < d.get("snooze_until", 0.0):
                continue
            mac = (d.get("mac") or "").upper()
            is_tgt = mac in tkeys
            if isolated and tkeys:
                if not is_tgt: continue
            else:
                if not matches_radar_layer(d, layer, self.app.flagged): continue

            dbm = d.get("dbm")
            if dbm is None: continue

            st = rf_b.get(mac)
            if st is None:
                init_b = (hdg + ((hash(mac) % 90) - 45)) % 360.0
                st = {"bearing": init_b, "peak_dbm": dbm, "last_dbm": dbm, "gps_pts": collections.deque(maxlen=24), "gps_est": None}
                rf_b[mac] = st
            else:
                if dbm >= st["peak_dbm"] - 1 and not self.app.compass.is_moving:
                    st["peak_dbm"] = max(st["peak_dbm"], dbm)
                    st["bearing"] = (st["bearing"] + angle_diff(hdg, st["bearing"]) * 0.35) % 360.0
                elif dbm > st["last_dbm"] + 1:
                    st["bearing"] = (st["bearing"] + angle_diff(hdg, st["bearing"]) * 0.25) % 360.0
                st["last_dbm"] = dbm

            gps_tri = False
            if self.gps.fix:
                if not st["gps_pts"] or gps_dist_bearing(st["gps_pts"][-1][0], st["gps_pts"][-1][1], self.gps.lat, self.gps.lon)[0] >= 1.2:
                    w = max(0.05, 10.0 ** ((float(dbm) + 95.0) / 22.0))
                    st["gps_pts"].append((self.gps.lat, self.gps.lon, w))
                    if len(st["gps_pts"]) >= 3:
                        tw = sum(p[2] for p in st["gps_pts"])
                        st["gps_est"] = (sum(p[0]*p[2] for p in st["gps_pts"])/tw, sum(p[1]*p[2] for p in st["gps_pts"])/tw)
            if self.gps.fix and st["gps_est"] is not None:
                gd, gbrg = gps_dist_bearing(self.gps.lat, self.gps.lon, st["gps_est"][0], st["gps_est"][1])
                est_d = max(0.4, min(150.0, round(gd, 1)))
                brg = gbrg
                gps_tri = True
            else:
                txp = -52.0 if d.get("type") == "BLE" else -45.0
                n_exp = 2.5 if d.get("type") == "BLE" else 2.7
                est_d = max(0.4, min(120.0, rssi_to_dist(dbm, tx_power=txp, n=n_exp) or 8.0))
                brg = st["bearing"]

            elev = round(est_d * math.sin(math.radians(pitch)), 1)
            cat = d.get("category") or d.get("cls") or d.get("type", "RF")
            conf = d.get("confidence", "")
            ev = d.get("evidence") or []
            is_flg = mac in self.app.flagged
            contacts.append({
                "id": mac, "sig": cat[:6], "name": (d.get("ssid") or mac)[:16], "mac": mac,
                "kind": "RF", "category": cat, "flagged": is_flg,
                "color": C_RED if (layer == "FLAGGED" or is_tgt) else (d.get("acol") or CATEGORY_COLORS.get(cat, C_CYAN)),
                "dist": est_d, "bearing": brg, "elev_m": elev, "dbm": dbm,
                "freq": d.get("freq", 2412.0), "band": d.get("band", "2.4"), "chan": d.get("chan", 0),
                "type": d.get("type", "WIFI"), "vendor": d.get("vendor", ""), "ip": d.get("ip", ""),
                "conf": conf, "conf_pct": d.get("conf_pct", 0), "evidence": ev, "gps_tri": gps_tri,
                "score": 0.0, "disp_db": 0.0, "bt_devs": [], "bt_conf": d.get("type") == "BLE",
                "cam_conf": False, "breath": None, "hr": None, "links": 1,
                "bio_pct": d.get("conf_pct") or (95 if conf == "HIGH" else (70 if conf == "MED" else 45)),
                "bio_lbl": f"{cat} {conf}".strip(), "moving": False,
            })

        contacts.sort(key=lambda c: (0 if c["mac"] in tkeys else 1, 0 if c["flagged"] else 1, c["dist"]))
        return contacts[:18]

    def _loop(self):
        def_if, gw, _ = get_default_net()
        pp = None
        if gw:
            try: pp = subprocess.Popen(["ping","-i","0.14",gw], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
            except Exception: pp = None

        last_meta, last_vitals = 0.0, 0.0
        ap_meta = {}

        try:
            while self.running and self.app.running:
                self.app.compass.update()
                now = time.monotonic()

                if self.gps.fix and self.gps.course_deg is not None and self.gps.speed_mps >= 0.8:
                    diff_gps = angle_diff(self.gps.course_deg, self.app.compass.heading)
                    if abs(diff_gps) > 8.0:
                        self.app.compass.forward_offset = (self.app.compass.forward_offset + diff_gps * 0.04) % 360.0

                self_moving = self.app.compass.is_moving
                hdg = self.app.compass.heading
                pitch = self.app.compass.pitch
                layer = self.layer_code
                isolated = getattr(self.app, "isolated", False)
                tkeys = self._target_keys()

                if now - last_meta >= 8.0:
                    last_meta = now
                    def_if = get_default_net()[0]
                    dif = self.app.dongle_iface()
                    for tag, ifn in (("R1", def_if), ("R2", dif if dif != def_if else "")):
                        if not ifn: continue
                        lk = get_link_info(ifn)
                        if lk: ap_meta[ifn] = (tag, lk["bssid"] or ifn, lk["ssid"][:8])

                wr = read_wireless_rssi()
                with self._lock:
                    for ifn, (tag, bssid, ssid) in list(ap_meta.items()):
                        if ifn in wr:
                            k = f"{tag}:{bssid}"
                            tr = self.trackers.get(k)
                            if tr is None:
                                tr = BioAnchor(k, f"{tag}:{ssid}", (hdg + (0 if tag=="R1" else 28)) % 360.0, src=tag)
                                self.trackers[k] = tr
                            tr.push(wr[ifn], now, hdg, self_moving)
                            if self.gps.fix: tr.add_gps_sample(self.gps.lat, self.gps.lon, wr[ifn])

                    for k in [k for k, v in self.trackers.items() if now - v.last_seen > 12.0]:
                        del self.trackers[k]
                    if self.trackers:
                        self.cal_pct = min(100, int(max(14 if t.base_mean is not None else len(t.cal_vals) for t in self.trackers.values()) / 14.0 * 100))

                if layer != "BIO" or (isolated and tkeys):
                    rf_contacts = self._build_rf_contacts(hdg, pitch, layer, tkeys, isolated)
                    if layer != "BIO" or rf_contacts:
                        self.contacts = rf_contacts
                        vis = self._visible_contacts()
                        self.status = (f"ISO LOCK ({len(vis)})" if (isolated and tkeys) else
                                       f"{layer}: {len(vis)} FOUND" if vis else
                                       ("0 FLAGGED (4=Flg)" if layer == "FLAGGED" else f"{layer}: SCANNING"))
                        if self.audio and vis and not self_moving:
                            cl = min(c["dist"] for c in vis)
                            if now - self.last_ping >= max(0.22, min(1.35, cl / 12.0)):
                                self.last_ping = now; play_tone(int(920 + max(0.0, (12.0 - cl) * 80)), 24, double=True)
                        self.pulse = (self.pulse + 0.09) % 1.0
                        self.angle = (self.angle + 16.0) % 360.0
                        self.app.dirty = True
                        self.wake.wait(0.045); self.wake.clear()
                        continue

                with self._lock:
                    tr_list = list(self.trackers.values())

                ign_bio = getattr(self.app, "ignored_bio", set())
                confirmed = sorted(
                    [t for t in tr_list if t.key not in ign_bio and t.base_mean is not None and (t.confirmed if self.strict_bio else t.streak >= 3)],
                    key=lambda t: (t.confirmed, t.streak, t.score), reverse=True,
                )

                ble_devs = []
                if confirmed and self.ble_confirm:
                    for bd in self.app.store.snapshot(max_age=18.0):
                        if bd.get("type") == "BLE" and not bd.get("ignored") and is_ble_human_signature(bd) and bd.get("dbm") is not None:
                            ble_devs.append({
                                "name": (bd.get("ssid") or "BLE")[:14], "mac": bd["mac"],
                                "dist": rssi_to_dist(bd["dbm"], tx_power=-52.0, n=2.5) or 5.0,
                            })

                cam_active = (self.view == 2 and self.hud_cam and self.cam.motion_score >= 0.22 and not self_moving)
                cam_motion_deg = (hdg + self.cam.motion_x * 31.0) % 360.0
                run_fft = (now - last_vitals >= 0.35)
                if run_fft: last_vitals = now

                contacts = []
                for tr in confirmed:
                    if run_fft: tr.analyze_vitals()
                    if self.gps.fix and tr.gps_est is not None:
                        gd, gbrg = gps_dist_bearing(self.gps.lat, self.gps.lon, tr.gps_est[0], tr.gps_est[1])
                        est_d, brg, gps_tri = max(0.5, min(30.0, round(gd, 1))), gbrg, True
                    else:
                        ap_d = rssi_to_dist(tr.last_dbm, tx_power=-40.0, n=2.6) or 4.5
                        est_d = max(0.5, min(18.0, round(ap_d * max(0.35, 1.0 - min(0.55, (tr.score - 2.0) * 0.08)), 1)))
                        brg, gps_tri = tr.bearing, False

                    elev = round(est_d * math.sin(math.radians(pitch)), 1)
                    cam_match = cam_active and (abs(angle_diff(brg, cam_motion_deg)) <= 24.0)
                    merged = False
                    for c in contacts:
                        if abs(angle_diff(brg, c["bearing"])) <= 35.0 and abs(est_d - c["dist"]) <= 2.0:
                            c["score"] = max(c["score"], tr.score)
                            c["disp_db"] = max(c["disp_db"], round(tr.disp_db, 1))
                            c["dist"] = round((c["dist"] + est_d) * 0.5, 1)
                            c["links"] += 1
                            c["cam_conf"] = c["cam_conf"] or cam_match
                            c["gps_tri"] = c["gps_tri"] or gps_tri
                            pct, lbl = self._score_living(tr, c["bt_conf"], c["links"], c["cam_conf"])
                            if pct > c["bio_pct"]: c["bio_pct"], c["bio_lbl"] = pct, lbl
                            merged = True; break
                    if not merged and len(contacts) < 4:
                        matched_bt = [b for b in ble_devs if abs(b["dist"] - est_d) <= 3.8][:3]
                        bio_pct, bio_lbl = self._score_living(tr, bool(matched_bt), 1, cam_match)
                        if self.strict_bio and bio_pct < 38: continue
                        bmac = tr.key[-17:].upper()
                        contacts.append({
                            "id": tr.key, "sig": self._sig_id(tr.key), "name": tr.name, "mac": bmac,
                            "kind": "BIO", "category": "BIO", "flagged": bmac in self.app.flagged,
                            "color": C_GREEN if bio_pct >= 70 else C_AMBER,
                            "dist": est_d, "bearing": brg, "elev_m": elev, "dbm": int(tr.last_dbm),
                            "freq": 2412.0, "band": "2.4", "chan": 0, "type": "WIFI", "vendor": "BioTarget", "ip": "",
                            "conf": "HIGH" if bio_pct >= 70 else "MED", "conf_pct": bio_pct,
                            "evidence": [f"Z:{tr.score:.1f}", f"DSP:{tr.disp_db:.1f}dB"],
                            "score": tr.score, "disp_db": round(tr.disp_db, 1), "moving": tr.score >= 3.5,
                            "bt_devs": matched_bt, "bt_conf": bool(matched_bt),
                            "cam_conf": cam_match, "gps_tri": gps_tri,
                            "breath": tr.breath_bpm, "hr": tr.hr_bpm, "links": 1,
                            "bio_pct": bio_pct, "bio_lbl": bio_lbl,
                        })
                self.contacts = contacts

                prim = confirmed[0] if confirmed else next((t for t in tr_list if t.base_mean is not None), None)
                if prim is not None: self.samples.append(prim.last_dbm)

                vis = self._visible_contacts()
                best = max(vis, key=lambda c: c["bio_pct"]) if vis else None
                self.status = ("HOLD STILL" if self_moving else
                               f"CAL {self.cal_pct}%" if (self.cal_pct < 100 and not vis) else
                               f"{best['bio_lbl']} {best['bio_pct']}%" if best else "SECTOR CLEAR")

                if self.audio and vis and not self_moving:
                    cl = min(c["dist"] for c in vis)
                    if now - self.last_ping >= max(0.20, min(1.30, cl / 10.0)):
                        self.last_ping = now; play_tone(int(980 + max(0.0, (10.0 - cl) * 95)), 26, double=True)

                self.pulse = (self.pulse + 0.09) % 1.0
                self.angle = (self.angle + 16.0) % 360.0
                self.app.dirty = True
                self.wake.wait(0.042); self.wake.clear()
        finally:
            if pp:
                try: pp.terminate()
                except Exception: pass

    # ==================== DRAWING ====================
    def _aim_cue(self, sel):
        if not sel: return "CLEAR", C_MUTED, "● LVL"
        df = angle_diff(sel["bearing"], self.app.compass.heading)
        aim = "LOCKED" if abs(df) <= 12 else (f"< L{int(abs(df))}" if df < 0 else f"R{int(abs(df))} >")
        acol = C_GREEN if abs(df) <= 12 else C_AMBER
        ev = sel["elev_m"]
        elev = "● LVL" if abs(ev) < 0.3 else (f"▲ {fmt_dist(ev, self.app.use_feet, signed=True)}" if ev > 0 else f"▼ {fmt_dist(ev, self.app.use_feet, signed=True)}")
        return aim, acol, elev

    def _blip_color(self, c):
        if c["kind"] == "RF":
            return c.get("color", C_CYAN)
        if c["bio_pct"] >= 70: return C_RED if c["dist"] < 3.5 else C_GREEN
        if c["bio_pct"] >= 46: return C_AMBER
        return C_ALIEN_HI

    def _posture_tag(self):
        return "BACK" if self.app.compass.posture == "back" else "FLAT"

    def _draw_aliens(self, d, vis, sel):
        d.rectangle((0,20,W,H-18), fill=C_ALIEN_BG)
        full = not self.show_panel
        ox, oy, max_r = (160 if full else 112), 148, (122 if full else 112)
        hdg = self.app.compass.heading
        max_m = radar_max_meters(self.zoom_idx, self.app.use_feet)
        rng_lbl = fmt_range_label(self.zoom_idx, self.app.use_feet)

        d.pieslice((ox-max_r, oy-max_r, ox+max_r, oy+max_r), 210, 330, fill=(6,28,34), outline=C_ALIEN_GRID, width=2)
        for frac in (0.25, 0.50, 0.75, 1.0):
            rr = int(max_r * frac); d.arc((ox-rr, oy-rr, ox+rr, oy+rr), 210, 330, fill=C_ALIEN_GRID, width=1)
        for deg in (230, 250, 270, 290, 310):
            rad = math.radians(deg); d.line((ox, oy, ox+int(max_r*math.cos(rad)), oy+int(max_r*math.sin(rad))), fill=(12,62,68), width=1)
        pr = max(8, int(max_r * self.pulse))
        d.arc((ox-pr, oy-pr, ox+pr, oy+pr), 210, 330, fill=(40,210,195), width=2)
        d.ellipse((ox-4,oy-4,ox+4,oy+4), fill=C_ALIEN_HI)

        aim, acol, elev = self._aim_cue(sel)
        d.text((6, 22), f"{int(hdg):03d}{deg_to_cardinal(hdg)} RNG:{rng_lbl}", fill=C_AMBER if self.app.compass.is_moving else C_ALIEN_HI, font=F_XS_B)
        if sel:
            d.text((ox - 24, 22), aim, fill=acol, font=F_XS_B)
            if full: d.text((W - 84, 22), f"{fmt_dist(sel['dist'], self.app.use_feet)} {sel['sig']}", fill=C_AMBER, font=F_XS_B)

        ex, ey1, ey2 = 8, 42, 138; ymid = (ey1 + ey2) // 2
        d.line((ex, ey1, ex, ey2), fill=C_ALIEN_GRID, width=2); d.line((ex-3, ymid, ex+3, ymid), fill=C_MUTED)
        if sel:
            py = max(ey1+2, min(ey2-2, ymid - int(sel["elev_m"] * 10)))
            d.ellipse((ex-4, py-4, ex+4, py+4), fill=C_AMBER)

        for c in vis:
            ang = math.radians(270.0 + max(-56.0, min(56.0, angle_diff(c["bearing"], hdg))))
            oob = c["dist"] > max_m
            r_px = max(12, int(min(1.0, c["dist"] / max(0.5, max_m)) * (max_r - 7)))
            px, py = ox + int(r_px*math.cos(ang)), oy + int(r_px*math.sin(ang))
            if self.focus_id and c["id"] != self.focus_id:
                d.ellipse((px-3,py-3,px+3,py+3), outline=(22,74,78), width=1); continue
            col = self._blip_color(c)
            if oob:
                d.ellipse((px-5,py-5,px+5,py+5), outline=col, width=2)
            else:
                d.ellipse((px-8,py-8,px+8,py+8), outline=(36,160,150), width=1)
                d.ellipse((px-4,py-4,px+4,py+4), fill=col)
            if c.get("flagged"): d.ellipse((px-9,py-9,px+9,py+9), outline=C_RED, width=1)
            elif c["bt_conf"]: d.ellipse((px-10,py-10,px+10,py+10), outline=C_AMBER, width=1)
            if sel and c["id"] == sel["id"]: d.rectangle((px-11,py-11,px+11,py+11), outline=C_AMBER, width=2)

        if self.show_panel:
            rx = 220
            d.rounded_rectangle((rx, 23, W-4, 148), radius=5, fill=(6,22,26), outline=C_ALIEN_GRID, width=1)
            cl = sel["dist"] if sel else None
            d_col = C_RED if (cl is not None and cl < 3.0) else (C_AMBER if cl is not None else C_ALIEN_GRID)
            flg_m = "*" if (sel and sel.get("flagged")) else ""
            d.text((rx+5, 26), (f"{flg_m}{sel['name'][:12]}" if sel else f"LAY:{self.layer_code}"), fill=C_RED if flg_m else (C_CYAN if sel else C_MUTED), font=F_XS_B)
            d.text((rx+5, 37), fmt_dist(cl, self.app.use_feet) if cl is not None else ("--ft" if self.app.use_feet else "--.-m"), fill=d_col, font=F_XL_B)
            if sel:
                d.text((rx+5, 59), f"{sel['sig']} {sel['dbm']}dB" if sel["kind"]=="RF" else f"BIO:{sel['bio_pct']}% {sel['bio_lbl'][:6]}", fill=self._blip_color(sel), font=F_XS_B)
                d.text((rx+5, 71), f"{elev}", fill=C_AMBER, font=F_XS_B)
                ev_txt = (sel["evidence"][0][:13] if sel["evidence"] else f"L:{sel['links']} {'GPS' if sel['gps_tri'] else ''}")
                d.text((rx+5, 83), ev_txt, fill=C_CYAN, font=F_XS_B)
            else:
                d.text((rx+5, 62), self.status[:13], fill=C_ALIEN_HI, font=F_SM_B)
                d.text((rx+5, 77), f"RNG:{rng_lbl} {self._posture_tag()}", fill=C_MUTED, font=F_XS)
            d.line((rx+4, 98, W-8, 98), fill=C_ALIEN_GRID)
            if sel and sel["kind"] == "RF":
                d.text((rx+5, 102), f"{sel['vendor'][:13] or sel['type']}", fill=C_GREEN, font=F_XS_B)
                d.text((rx+5, 114), f"{sel['mac'][-11:]}", fill=C_MUTED, font=F_MONO)
            else:
                d.text((rx+5, 102), f"BR:{(sel['breath'] if sel else None) or '--'} BPM", fill=C_GREEN, font=F_XS_B)
                d.text((rx+5, 114), f"HR:{(sel['hr'] if sel else None) or '--'} EST", fill=C_PINK if (sel and sel['hr']) else C_MUTED, font=F_XS)
            iso_s = "ISO" if getattr(self.app, "isolated", False) else ("FOC" if self.focus_id else "WIDE")
            d.text((rx+5, 130), f"{iso_s} 9:Ign W/N", fill=C_CYAN, font=F_XS_B)

    def _draw_top(self, d, vis, sel):
        full = not self.show_panel
        cx, cy, rad = (160 if full else 68), 86, (56 if full else 48)
        hdg = self.app.compass.heading
        max_m = radar_max_meters(self.zoom_idx, self.app.use_feet)
        rng_lbl = fmt_range_label(self.zoom_idx, self.app.use_feet)

        d.ellipse((cx-rad,cy-rad,cx+rad,cy+rad), fill=(8,16,20), outline=C_TEAL, width=1)
        for rr in (rad//3, (rad*2)//3): d.ellipse((cx-rr,cy-rr,cx+rr,cy+rr), outline=(22,54,62), width=1)
        d.line((cx-rad,cy,cx+rad,cy), fill=(18,44,52)); d.line((cx,cy-rad,cx,cy+rad), fill=(18,44,52))
        d.polygon([(cx,cy-rad-4),(cx-4,cy-rad+2),(cx+4,cy-rad+2)], fill=C_AMBER)
        for lbl, deg, col in (("N",0,C_RED),("E",90,C_MUTED),("S",180,C_MUTED),("W",270,C_MUTED)):
            r = math.radians(deg - hdg - 90.0)
            d.text((cx+int((rad+6)*math.cos(r))-3, cy+int((rad+6)*math.sin(r))-5), lbl, fill=col, font=F_XS_B)
        sa = math.radians(self.angle - 90.0); d.line((cx,cy,cx+int(rad*math.cos(sa)),cy+int(rad*math.sin(sa))), fill=C_GREEN, width=2)

        for c in vis:
            r = math.radians(c["bearing"] - hdg - 90.0)
            oob = c["dist"] > max_m
            rp = int(min(1.0, c["dist"] / max(0.5, max_m)) * (rad - 6))
            px, py = cx + int(rp*math.cos(r)), cy + int(rp*math.sin(r))
            if self.focus_id and c["id"] != self.focus_id:
                d.ellipse((px-3,py-3,px+3,py+3), outline=(24,62,68), width=1); continue
            if sel and c["id"] == sel["id"]: d.ellipse((px-7,py-7,px+7,py+7), outline=C_AMBER, width=2)
            col = self._blip_color(c)
            if oob: d.ellipse((px-4,py-4,px+4,py+4), outline=col, width=2)
            else: d.ellipse((px-4,py-4,px+4,py+4), fill=col)

        if self.show_panel:
            rx = 132; aim, acol, elev = self._aim_cue(sel)
            d.rounded_rectangle((rx,23,W-6,41), radius=4, fill=C_CARD, outline=acol)
            d.text((rx+6,26), f"{self.status[:14]} {rng_lbl}", fill=acol, font=F_XS_B)
            d.text((rx+2,45), f"{int(hdg):03d}{deg_to_cardinal(hdg)} {self._posture_tag()} {elev}", fill=C_MUTED, font=F_XS_B)
            if sel:
                d.text((rx+2,59), f"{sel['name'][:12]} {fmt_dist(sel['dist'], self.app.use_feet)}", fill=C_AMBER, font=F_SM_B)
                d.text((rx+2,73), f"{sel['sig']} {sel['dbm']}dB {aim}" if sel["kind"]=="RF" else f"BR:{sel['breath'] or '--'} HR:{sel['hr'] or '--'} BIO:{sel['bio_pct']}%", fill=C_GREEN, font=F_XS_B)
            else:
                d.text((rx+2,64), f"Layer: {self.layer_name[:18]}", fill=C_MUTED, font=F_XS_B)
            wx1, wy1, wx2, wy2 = rx, 96, W-6, H-21; d.rounded_rectangle((wx1,wy1,wx2,wy2), radius=3, fill=(7,10,16), outline=C_BORDER)
            vals = list(self.samples)[-48:]
            if len(vals) >= 2:
                mn, sp = min(vals), max(2.0, max(vals)-min(vals))
                d.line([(wx1+3+int((wx2-wx1-6)*i/max(1,len(vals)-1)), wy2-3-int(((v-mn)/sp)*(wy2-wy1-6))) for i, v in enumerate(vals)], fill=C_PURPLE, width=2)

    def _draw_hud(self, img, d, vis, sel):
        hdg, pitch = self.app.compass.heading, self.app.compass.pitch
        fov_half = 31.0 if self.hud_cam else 58.0
        max_m = radar_max_meters(self.zoom_idx, self.app.use_feet)

        if self.hud_cam:
            frame = self.cam.get_frame()
            if frame is not None:
                img.paste(frame, (0, 0))
            else:
                d.rectangle((0,20,W,H-18), fill=(8,12,16))
                d.text((54, 78), self.cam.error or "Starting Fast YUV Camera...", fill=C_AMBER if self.cam.error else C_CYAN, font=F_MD_B)
        else:
            d.rectangle((0,20,W,H-18), fill=(7,12,18))

        d.rectangle((0,20,W,34), fill=(10,16,26))
        for deg in range(0, 360, 15):
            df = angle_diff(deg, hdg)
            if abs(df) <= fov_half + 4:
                tx = 160 + int((df / fov_half) * 150)
                d.line((tx, 29, tx, 34), fill=C_RED if deg==0 else C_MUTED)
                if deg % 45 == 0:
                    lbl = deg_to_cardinal(deg); d.text((tx-4, 21), lbl, fill=C_RED if lbl=="N" else C_TEXT, font=F_XS_B)
        d.polygon([(160,34),(156,38),(164,38)], fill=C_AMBER)

        vy1, vy2 = 36, (148 if not self.show_panel else 128)
        hy = max(vy1 + 12, min(vy2 - 12, (vy1 + vy2) // 2 + int(pitch * 0.85)))
        if not self.hud_cam: d.line((6, hy, W-6, hy), fill=(26,62,74))
        d.line((150, hy, 156, hy), fill=C_AMBER); d.line((164, hy, 170, hy), fill=C_AMBER)
        d.line((160, hy-10, 160, hy-4), fill=C_AMBER); d.line((160, hy+4, 160, hy+10), fill=C_AMBER)

        sx = 4
        d.rectangle((sx, 38, sx+48, 49), fill=(12,26,38)); d.text((sx+3, 39), f"RNG:{fmt_range_label(self.zoom_idx, self.app.use_feet)}", fill=C_CYAN, font=F_XS_B); sx += 52
        if self.app.compass.is_moving:
            d.rectangle((sx, 38, sx+46, 49), fill=(48,26,8)); d.text((sx+3, 39), "PAN", fill=C_AMBER, font=F_XS_B); sx += 50
        if self.gps.fix:
            d.rectangle((sx, 38, sx+42, 49), fill=(12,44,28)); d.text((sx+3, 39), f"GPS:{self.gps.sats}", fill=C_GREEN, font=F_XS_B)

        ol = or_ = 0
        for c in vis:
            if c["dist"] > max_m * 1.5 and not getattr(self.app, "isolated", False): continue
            df = angle_diff(c["bearing"], hdg)
            if df < -fov_half: ol += 1; continue
            if df > fov_half: or_ += 1; continue
            px = 160 + int((df / fov_half) * 146)
            rel_elev = math.degrees(math.atan2(c["elev_m"], max(0.8, c["dist"]))) - pitch
            py = max(vy1 + 8, min(vy2 - 8, hy - int((rel_elev / 24.0) * 40)))
            if self.focus_id and c["id"] != self.focus_id:
                d.ellipse((px-3,py-3,px+3,py+3), outline=(36,86,92), width=1); continue
            col = self._blip_color(c)
            is_sel = bool(sel and c["id"] == sel["id"])
            r = max(5, min(12, int(14 - (c["dist"] / max(1.0, max_m)) * 8)))
            d.ellipse((px-r, py-r, px+r, py+r), outline=C_AMBER if is_sel else col, width=2 if is_sel else 1)
            d.ellipse((px-3, py-3, px+3, py+3), fill=col)
            tag = f"{c['sig']} {fmt_dist(c['dist'], self.app.use_feet)}"
            tx = min(W - 64, max(4, px + r + 3))
            d.rectangle((tx-2, py-6, tx + int(d.textlength(tag, font=F_XS_B)) + 2, py+5), fill=(8,14,20))
            d.text((tx, py-5), tag, fill=C_AMBER if is_sel else col, font=F_XS_B)

        if ol: d.rectangle((2, 76, 30, 89), fill=(24,18,8)); d.text((5, 78), f"<<{ol}", fill=C_AMBER, font=F_XS_B)
        if or_: d.rectangle((W-30, 76, W-2, 89), fill=(24,18,8)); d.text((W-27, 78), f"{or_}>>", fill=C_AMBER, font=F_XS_B)

        if self.show_panel:
            aim, acol, elev = self._aim_cue(sel)
            d.rectangle((0, 129, W, H-18), fill=(10,16,24))
            d.line((0, 129, W, 129), fill=C_ALIEN_GRID)
            d.text((6, 131), f"{int(hdg):03d}{deg_to_cardinal(hdg)} {self._posture_tag()} {aim} {elev}", fill=acol, font=F_XS_B)
            d.text((W-58, 131), "CAM:ON" if self.hud_cam else "CAM:OFF", fill=C_GREEN if self.hud_cam else C_MUTED, font=F_XS_B)
            if sel:
                d.text((6, 141), f"{sel['name'][:14]} {sel['sig']} {fmt_dist(sel['dist'], self.app.use_feet)} {sel['dbm']}dB", fill=C_GREEN, font=F_XS_B)
            else:
                d.text((6, 141), f"{self.status} (K=Cam  2=Layer  W/N=Zoom)", fill=C_MUTED, font=F_XS)

    def render(self, img, d):
        vw = ["M314","TOP","HUD+CAM" if self.hud_cam else "HUD"][self.view]
        pill_txt = f"ISO:{self.layer_code}" if getattr(self.app, "isolated", False) else self.layer_code
        pill_col = C_RED if getattr(self.app, "isolated", False) else self.layer_color
        vis = self._visible_contacts()
        sel = self._selected_contact(vis)

        if self.cal_mode:
            self.app.draw_header(d, "FORWARD CALIBRATION", pill=(self._posture_tag(), C_AMBER))
            d.rounded_rectangle((10, 26, W-10, H-22), radius=8, fill=C_BAR, outline=C_CYAN, width=2)
            d.text((22, 34), "POINT WAVE HUNTER FORWARD", fill=C_CYAN, font=F_MD_B)
            post_desc = "Back/Camera aimed at target" if self.app.compass.posture == "back" else "Held flat / angled to floor"
            d.text((22, 52), f"Posture: {self._posture_tag()}-AIM ({post_desc})", fill=C_AMBER, font=F_XS_B)
            d.text((22, 68), "Hold still for 2 sec, then press ENTER", fill=C_TEXT, font=F_SM)
            d.text((22, 82), "to lock Forward = 0 deg & RF baseline.", fill=C_MUTED, font=F_SM)
            d.text((22, 102), f"Raw HDG:{int(self.app.compass._raw_heading):03d} PITCH:{self.app.compass._raw_pitch:+.1f} GPS:{'3D' if self.gps.fix else 'NO'}", fill=C_GREEN, font=F_MONO)
            d.rounded_rectangle((74, 120, 246, 140), radius=5, fill=C_CYAN)
            d.text((90, 125), "ENTER: LOCK FORWARD", fill=C_BG, font=F_SM_B)
            self.app.draw_footer(d, [("ENT","Lock0"),("O","Posture"),("H","Align"),("ESC","Cancel")])
            return

        if self.router_picker:
            self.app.draw_header(d, f"RADAR [{vw}]", pill=(pill_txt, pill_col))
            d.rounded_rectangle((12,26,W-12,H-22), radius=7, fill=C_BAR, outline=C_CYAN, width=2)
            d.text((20,32), f"2ND ROUTER ON {self.app.dongle_iface().upper()}", fill=C_CYAN, font=F_SM_B)
            st = max(0, self.router_idx - 3)
            for sl, pr in enumerate(self.router_profiles[st:st+4]):
                y = 48 + sl*23; s = (st+sl == self.router_idx)
                d.rounded_rectangle((18,y,W-18,y+20), radius=4, fill=C_CARD_SEL if s else C_CARD, outline=C_GREEN if s else C_BORDER)
                d.text((24,y+4), pr[:36], fill=C_TEXT if s else C_MUTED, font=F_SM_B if s else F_SM)
            self.app.draw_footer(d, [("F/X","Pick"),("ENT","Connect"),("ESC","Close")])
            return

        if self.show_profile and sel:
            pband, prng, pcol = proximity_band(sel["dist"], self.app.use_feet)
            self.app.draw_header(d, f"DETAIL: {sel['name'][:14]}", pill=(f"{sel['sig']} {sel['bio_pct']}%", self._blip_color(sel)))
            d.rounded_rectangle((8,22,W-8,H-20), radius=7, fill=C_BAR, outline=C_ALIEN_HI, width=2)
            d.text((14,27), f"{pband} ({prng})  {sel['dbm']}dBm", fill=pcol, font=F_SM_B)
            d.text((14,41), f"MAC:{sel['mac']}  {sel['vendor'][:12]}", fill=C_CYAN, font=F_XS_B)
            ev_str = ", ".join(sel["evidence"][:3]) or "Active RF tracking"
            d.text((14,55), f"EVIDENCE: {ev_str[:38]}", fill=C_AMBER, font=F_XS_B)
            if sel["kind"] == "BIO":
                d.text((14,69), f"BR:{sel['breath'] or '--'} BPM  HR:{sel['hr'] or '--'} EST  BT:{len(sel['bt_devs'])}", fill=C_TEXT, font=F_XS_B)
                for i, b in enumerate(sel["bt_devs"][:2]):
                    d.text((14,83+i*13), f"- {b['name'][:12]:<12} {b['mac']} ({fmt_dist(b['dist'], self.app.use_feet)})", fill=C_MUTED, font=F_MONO)
            else:
                d.text((14,70), f"RADIO: {sel['type']} {sel['band']} Ch:{sel['chan']} ({int(sel['freq'])}MHz)", fill=C_TEXT, font=F_MONO)
                d.text((14,84), f"IP: {sel['ip'] or 'Not in ARP'}  GPS:{'3D' if sel['gps_tri'] else 'IMU'}", fill=C_MUTED, font=F_MONO)
            # SnitchZero-style practical tip strip
            tip = get_tip(sel.get("category"))
            d.rounded_rectangle((12,114,W-12,144), radius=4, fill=(14,22,30), outline=C_BORDER)
            d.text((16,117), f"TIP: {tip[:44]}", fill=C_AMBER, font=F_XS_B)
            if len(tip) > 44: d.text((16,129), tip[44:90], fill=C_MUTED, font=F_XS)
            self.app.draw_footer(d, [("4","Flg"),("5","Pin"),("6","Iso"),("9","Ign"),("J","Hnt"),("I","Cls")])
            return

        if self.view == 2:
            self._draw_hud(img, d, vis, sel)
            self.app.draw_header(d, f"WAVE RADAR [{vw}]", pill=(pill_txt, pill_col))
            self.app.draw_footer(d, [("2","Lay"),("3","Vw"),("4","Flg"),("5","Pin"),("6","Iso"),("K","Cam"),("9","Ign")])
        else:
            self.app.draw_header(d, f"WAVE RADAR [{vw}]", pill=(pill_txt, pill_col))
            if self.view == 0: self._draw_aliens(d, vis, sel)
            else: self._draw_top(d, vis, sel)
            self.app.draw_footer(d, [("2","Lay"),("3","Vw"),("4","Flg"),("5","Pin"),("6","Iso"),("9","Ign"),("J","Hnt")])

    def _contact_to_dev(self, sel):
        return {
            "type": sel.get("type", "WIFI"), "mac": sel["mac"], "ssid": sel["name"], "name": sel["name"],
            "ip": sel.get("ip", ""), "freq": sel.get("freq", 2412.0), "band": sel.get("band", "2.4"),
            "chan": sel.get("chan", 0), "sec": sel.get("kind", "RF"), "vendor": sel.get("vendor", ""),
            "cls": sel["sig"], "dbm": sel.get("dbm", -65), "evidence": sel.get("evidence", []),
        }

    def handle_key(self, code, val):
        up, down = code in (ecodes.KEY_UP, ecodes.KEY_F), code in (ecodes.KEY_DOWN, ecodes.KEY_X)
        left, right = code in (ecodes.KEY_LEFT, ecodes.KEY_Z), code in (ecodes.KEY_RIGHT, ecodes.KEY_C)
        ok = code in (ecodes.KEY_ENTER, ecodes.KEY_KPENTER, ecodes.KEY_SPACE) and val == 1

        if self.cal_mode:
            if ok:
                self.app.compass.zero_forward()
                self.cal_mode = False
                with self._lock:
                    self.trackers.clear(); self.contacts = []; self.samples.clear()
                self.cal_pct = 0; self.wake.set()
                self.app.notify(f"Forward Locked ({self._posture_tag()}) + Calibrating")
            elif val == 1 and code == ecodes.KEY_O:
                self.app.compass.posture = "flat" if self.app.compass.posture == "back" else "back"
                self.app.notify(f"Posture: {self._posture_tag()}-AIM")
            elif val == 1 and code == ecodes.KEY_H:
                self._orient_idx = (self._orient_idx + 1) % 8
                self.app.compass.axis_rot = (self._orient_idx % 4) * 90
                self.app.compass.invert = (self._orient_idx >= 4)
                self.app.notify(f"Align: {self.app.compass.axis_rot}deg {'INV' if self.app.compass.invert else 'NRM'}")
            return

        if self.router_picker:
            if up and self.router_profiles: self.router_idx = (self.router_idx - 1) % len(self.router_profiles)
            elif down and self.router_profiles: self.router_idx = (self.router_idx + 1) % len(self.router_profiles)
            elif ok and self.router_profiles:
                ch = self.router_profiles[self.router_idx]; self.router_picker = False
                self.app.start_worker(f"Connecting {ch[:13]}...", lambda: self._connect_second_router(ch))
            return

        vis = self._visible_contacts()
        sel = self._selected_contact(vis)

        if (left or up) and val == 1 and vis:
            cur_i = next((i for i, c in enumerate(vis) if c["id"] == self.selected_id), 0)
            self.selected_id = vis[(cur_i - 1) % len(vis)]["id"]; return
        if (right or down) and val == 1 and vis:
            cur_i = next((i for i, c in enumerate(vis) if c["id"] == self.selected_id), 0)
            self.selected_id = vis[(cur_i + 1) % len(vis)]["id"]; return

        if val == 1 and code in (ecodes.KEY_W, ecodes.KEY_EQUAL):
            self.zoom_idx = min(len(RADAR_RANGES_M) - 1, self.zoom_idx + 1)
            self.app.notify(f"Radar Range: {fmt_range_label(self.zoom_idx, self.app.use_feet)}")
        elif val == 1 and code in (ecodes.KEY_N, ecodes.KEY_MINUS):
            self.zoom_idx = max(0, self.zoom_idx - 1)
            self.app.notify(f"Radar Range: {fmt_range_label(self.zoom_idx, self.app.use_feet)}")
        elif val == 1 and code == ecodes.KEY_U:
            self.app.toggle_units()
        elif val == 1 and code in (ecodes.KEY_2, ecodes.KEY_L):
            self.layer_idx = (self.layer_idx + 1) % len(RADAR_LAYERS)
            self.selected_id = None; self.wake.set()
            self.app.notify(f"Layer: {self.layer_name}")
        elif val == 1 and code in (ecodes.KEY_3, ecodes.KEY_V):
            self.view = (self.view + 1) % 3
            self._sync_cam()
            self.app.notify(f"View: {['M314','TOP','HUD'][self.view]}")
        elif val == 1 and code == ecodes.KEY_4:
            if sel: self.app.toggle_flag(self._contact_to_dev(sel))
            else: self.app.notify("Select a blip to flag")
        elif val == 1 and code in (ecodes.KEY_5, ecodes.KEY_P) and sel:
            self.app.save_profile({
                "id": sel["sig"], "name": sel["name"], "mac": sel["mac"], "source": f"Radar/{self.layer_code}",
                "dist": sel["dist"], "disp_db": sel["disp_db"], "breath": sel["breath"], "hr": sel["hr"],
                "bt_devs": sel["bt_devs"], "type": sel.get("type", "WIFI"), "freq": sel.get("freq", 2412.0),
                "band": sel.get("band", "2.4"), "chan": sel.get("chan", 0), "vendor": sel.get("vendor", ""),
                "category": sel.get("category", "RF"), "evidence": sel.get("evidence", []),
            })
        elif (val == 1 and code == ecodes.KEY_6) or ok:
            if getattr(self.app, "isolated", False) and val == 1 and code == ecodes.KEY_6:
                self.app.isolated = False
                self.app.sync_scan_targets()
                self.app.notify("Wide Net Restored")
            elif sel:
                self.app.toggle_target(self._contact_to_dev(sel))
            elif getattr(self.app, "global_targets", None):
                self.app.isolated = not self.app.isolated
                self.app.sync_scan_targets()
                self.app.notify("TARGET ISOLATED" if self.app.isolated else "WIDE NET")
        elif val == 1 and code == ecodes.KEY_J:
            if sel and not getattr(self.app, "global_targets", None):
                self.app.toggle_target(self._contact_to_dev(sel))
            self.app.jump_to_hunt()
        elif val == 1 and code == ecodes.KEY_K:
            self.hud_cam = not self.hud_cam
            if self.hud_cam and self.view != 2: self.view = 2
            self._sync_cam()
            self.app.notify("HUD Camera ON" if self.hud_cam else "HUD Camera OFF")
        elif val == 1 and code == ecodes.KEY_O:
            self.app.compass.posture = "flat" if self.app.compass.posture == "back" else "back"
            self.app.notify(f"Posture: {self._posture_tag()}-AIM")
        elif val == 1 and code == ecodes.KEY_R:
            self.cal_mode = True
        elif val == 1 and code == ecodes.KEY_H:
            self._orient_idx = (self._orient_idx + 1) % 8
            self.app.compass.axis_rot = (self._orient_idx % 4) * 90
            self.app.compass.invert = (self._orient_idx >= 4)
            self.app.notify(f"Compass: {self.app.compass.axis_rot}deg {'INV' if self.app.compass.invert else 'NRM'}")
        elif val == 1 and code in (ecodes.KEY_7, ecodes.KEY_TAB): self.show_panel = not self.show_panel
        elif val == 1 and code == ecodes.KEY_8 and sel:
            self.focus_id = None if self.focus_id == sel["id"] else sel["id"]
            self.app.notify("Focus: " + sel["sig"] if self.focus_id else "Focus OFF")
        elif val == 1 and code == ecodes.KEY_9 and sel:
            if sel["kind"] == "BIO":
                self.app.ignored_bio.add(sel["id"])
                with self._lock:
                    tr = self.trackers.get(sel["id"])
                    if tr: tr.suppress_false_positive()
                if hasattr(self.app, "save_cfg"): self.app.save_cfg()
                self.app.notify(f"Ignored Bio {sel['sig']} (0=Rst)")
            else:
                if hasattr(self.app, "ignore_signal"):
                    self.app.ignore_signal(sel["mac"], sel["name"])
                else:
                    self.app.store.set_ignored(sel["mac"], True)
                    self.app.notify(f"Ignored {sel['name'][:12]} (0=Rst)")
            if self.focus_id == sel["id"]: self.focus_id = None
            self.show_profile = False
        elif val == 1 and code == ecodes.KEY_0:
            self.focus_id = None
            self.app.ignored_bio.clear()
            with self._lock:
                for tr in self.trackers.values(): tr.noise_mult = 1.0
            if hasattr(self.app, "restore_ignored"):
                self.app.restore_ignored()
            else:
                self.app.store.clear_ignored()
                self.app.notify("Restored all targets")
        elif val == 1 and code == ecodes.KEY_B:
            self.ble_confirm = not self.ble_confirm; self.app.notify("Post-Detect BT ON" if self.ble_confirm else "BT Confirm OFF")
        elif val == 1 and code == ecodes.KEY_G:
            self.audio = not self.audio; self.app.notify("Sonar Ping ON" if self.audio else "Sonar Ping OFF")
        elif val == 1 and code == ecodes.KEY_S:
            self.strict_bio = not self.strict_bio; self.app.notify("Bio Filter STRICT" if self.strict_bio else "Bio Filter LOOSE")
        elif val == 1 and code == ecodes.KEY_I and sel:
            self.show_profile = not self.show_profile
        elif val == 1 and code == ecodes.KEY_T:
            self._open_router_picker()
        elif code == ecodes.KEY_Q: self.app.compass.nudge(d_hdg=-10.0)
        elif code == ecodes.KEY_E: self.app.compass.nudge(d_hdg=10.0)
        elif code == ecodes.KEY_A: self.app.compass.nudge(d_pitch=6.0)
        elif code == ecodes.KEY_D: self.app.compass.nudge(d_pitch=-6.0)

    def _open_router_picker(self):
        self.router_profiles = []
        if shutil.which("nmcli"):
            for ln in run_cmd(["nmcli","-t","-f","NAME,TYPE","connection","show"], timeout=4).stdout.splitlines():
                p = ln.split(":")
                if len(p) >= 2 and "wireless" in p[1]: self.router_profiles.append(p[0])
        self.router_profiles.append("[Release wlan1 -> Unmanaged]")
        self.router_idx, self.router_picker = 0, True

    def _connect_second_router(self, choice):
        dif = self.app.dongle_iface()
        if dif == get_default_net()[0]: self.app.notify("Plug in 2nd Wi-Fi dongle"); return
        if choice.startswith("[Release"):
            run_cmd(["nmcli","dev","disconnect",dif], timeout=5); run_cmd(["nmcli","dev","set",dif,"managed","no"], timeout=3)
            self.app.notify(f"{dif} unmanaged"); return
        set_iface_mode(dif, "managed"); run_cmd(["nmcli","dev","set",dif,"managed","yes"], timeout=3); time.sleep(0.4)
        r = run_cmd(["nmcli","connection","up",choice,"ifname",dif], timeout=14)
        self.app.notify(f"{dif} -> {choice[:14]}" if r.returncode == 0 else f"Err: {r.stderr.strip()[:22]}")