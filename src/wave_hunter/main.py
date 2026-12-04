#!/usr/bin/env python3
"""Wave Hunter v2.0 — Funnel Navigation, Global Vault (9), ESP32-C5 Spectrum, SnitchZero Polar & Offline Map."""
import concurrent.futures, datetime, json, os, re, shutil, signal, socket
import subprocess, sys, threading, time, traceback
from PIL import Image, ImageDraw
from evdev import ecodes

from signatures import (
    RADAR_LAYERS, CATEGORY_COLORS, oui_lookup, proximity_band, get_tip,
)
from scanners import (
    DeviceStore, ScanManager, run_cmd, get_wifi_ifaces, get_iface_mode,
    ensure_iface_up, get_default_net, do_lan_scan,
)
from core import (
    LOG_FILE, CFG_FILE, CAP_DIR, W, H,
    C_BG, C_BAR, C_CARD, C_CARD_SEL, C_BORDER, C_CYAN, C_GREEN, C_AMBER, C_RED,
    C_PURPLE, C_BLUE, C_TEAL, C_PINK, C_ORANGE, C_ALIEN_HI, C_TEXT, C_MUTED,
    F_XS, F_XS_B, F_SM, F_SM_B, F_MD, F_MD_B, F_LG_B, F_MONO,
    Framebuffer, Keypad, HardwareProbe, CompassSensor, GPSReader, ESP32C5Spectrum,
    PcapMonitor, free_ram, draw_loading_screen, get_iface_state, set_iface_mode,
    check_stealth_active, rssi_to_dist, fmt_dist,
)
from maps import OfflineMapEngine
from spectrum import WaveSpectrum, DEV_FILTERS, KEY_CHARS
from radar import WaveRadar

# Funnel Sub-Menus (6 symmetrical cards per 3x2 grid)
SURV_CARDS = [
    ("CAM",   "Cameras",    "IP/Hidden", C_AMBER,  ("CAM",)),
    ("SKIM",  "Skimmers",   "BT Serial", C_RED,    ("SKIM",)),
    ("GLASS", "Glasses",    "Meta/Snap", C_PINK,   ("GLASS",)),
    ("ALPR",  "Flock/ALPR", "ALPR/Axon", C_RED,    ("ALPR", "AXON")),
    ("TRACK", "Trackers",   "AirTag/BT", C_PURPLE, ("TRACK",)),
    ("MIC",   "Mics/Audio", "Listeners", C_ORANGE, ("MIC",)),
]

DEV_CARDS = [
    ("WIFI",  "Wi-Fi APs",  "2.4/5/6G",  C_CYAN,   "WIFI"),
    ("BLE",   "Bluetooth",  "BLE Adv",   C_PURPLE, "BLE"),
    ("LAN",   "LAN Hosts",  "ARP/Local", C_GREEN,  "LAN"),
    ("IOT",   "IoT/Smart",  "ESP/Tuya",  C_TEAL,   "IOT"),
    ("DRONE", "Drones",     "RemoteID",  C_AMBER,  "DRONE"),
    ("ALL",   "All Signals","Everything",C_TEXT,   "ALL"),
]

RADIO_CARDS = [
    ("C5",    "ESP32-C5",   "2.4/5 Spec",C_AMBER,  "esp32c5"),
    ("SUBG",  "Sub-GHz",    "SDR/ISM",   C_PINK,   "subghz"),
    ("LORA",  "LoRa Mesh",  "915 MHz",   C_ORANGE, "lora"),
    ("NFC",   "NFC/RFID",   "13.56 MHz", C_BLUE,   "nfc"),
    ("BLE",   "BLE Air",    "2.4G Adv",  C_PURPLE, "ble"),
    ("IR",    "IR Bench",   "LIRC Raw",  C_TEAL,   "ir"),
]

TOOL_CARDS = [
    ("sniff",     "Sniffer",   "PCAP Rec",  C_RED),
    ("lan",       "LAN Audit", "Ports/mDNS",C_TEAL),
    ("shield",    "Shield",    "Stealth/MC",C_BLUE),
    ("map_cache", "Map Cache", "10mi Tiles",C_GREEN),
    ("settings",  "Settings",  "m/ft & HW", C_AMBER),
    ("system",    "System",    "CPU/RAM/IP",C_CYAN),
]

VAULT_TABS = ("FLAGGED", "PINNED", "TARGETS", "IGNORED")

class WaveHunterApp:
    def __init__(self):
        os.makedirs(CAP_DIR, exist_ok=True)
        self.cfg = self._load_cfg()
        self.use_feet = bool(self.cfg.get("use_feet", False))
        self.pinned = set(k.upper() for k in self.cfg.get("pinned", []))
        self.flagged = set(k.upper() for k in self.cfg.get("flagged", []))
        self.ignored_macs = set(k.upper() for k in self.cfg.get("ignored_macs", []))
        self.ignored_bio = set(self.cfg.get("ignored_bio", []))
        self.profiles = self.cfg.get("profiles", {})
        self.global_targets = list(self.cfg.get("global_targets", []))
        self.target_idx = 0
        self.isolated = False
        self.rf_bearings = {}

        self.fb = Framebuffer()
        draw_loading_screen(self.fb, "WAVE HUNTER v2.0", "Probing sensors, GPS & scanners...", 0.35)
        self.hw = HardwareProbe()
        self.compass = CompassSensor()
        self.keys = Keypad()

        # Shared GPS, Offline Map Engine & ESP32-C5 Spectrum Reader
        self.gps = GPSReader(self.hw.caps.get("gps_dev", ""))
        self.map_engine = OfflineMapEngine()
        self.c5 = ESP32C5Spectrum(self.hw.caps.get("c5_dev", ""))
        if self.hw.caps.get("esp32c5"):
            self.c5.start(self.hw.caps.get("c5_dev", ""))

        self.ifaces = get_wifi_ifaces()
        self.iface_idx, self.iface_mode = 0, get_iface_mode(self.ifaces[0])
        self.stealth = check_stealth_active()

        # Quartermaster-grade shared parallel DeviceStore & ScanManager
        self.store = DeviceStore()
        self.store.load_ignored(self.ignored_macs)
        if self.hw.caps.get("gps"):
            self.gps.start(self.hw.caps.get("gps_dev", ""))
            self.store.gps_provider = lambda: (self.gps.fix, self.gps.lat, self.gps.lon)
        self.scan_mgr = ScanManager(self.store, self.hw.caps)
        self.scan_mgr.start(enable_subg=bool(self.hw.caps.get("subghz")))

        self.running = True
        self.screen = "home"
        self.nav_stack = []
        self.home_idx = 0       # 0=RADAR, 1=SPECTRUM, 2=SURV, 3=DEV, 4=BIO, 5=RADIOS, 6=TOOLS, 7=VAULT
        self.funnel_idx = 0
        self.list_idx = 0
        self.dirty = True
        self.busy, self.busy_msg, self.toast, self.toast_until = False, "", "", 0.0

        self.spec_mod = None
        self.radar_mod = None

        # Global Key-9 Vault Overlay State
        self.vault_open = False
        self.vault_tab = 0      # 0=FLAGGED, 1=PINNED, 2=TARGETS, 3=IGNORED
        self.vault_idx = 0
        self.vault_detail = False
        self.vault_search_mode = False
        self.vault_search_q = ""

        # Global Inline Notes/Details Modal Editor
        self.note_edit_active = False
        self.note_edit_key = ""
        self.note_edit_buf = ""

        # Tools state
        self.sniff_proc = self.pcap_mon = None
        self.sniff_file, self.sniff_start, self.sniff_err = "", 0.0, ""
        self.lan_mode, self.lan_list, self.port_results, self.mdns_results = 0, [], [], []
        self.shield_idx, self.settings_idx, self.sys_data = 0, 0, {}

    def _load_cfg(self):
        d = {
            "show_all_tools": False, "geiger_default": False, "use_feet": False,
            "pinned": [], "flagged": [], "ignored_macs": [], "ignored_bio": [],
            "profiles": {}, "global_targets": [],
        }
        try:
            if os.path.exists(CFG_FILE): d.update(json.load(open(CFG_FILE)))
        except Exception: pass
        return d

    def save_cfg(self):
        self.cfg["use_feet"] = self.use_feet
        self.cfg["pinned"] = sorted(self.pinned)
        self.cfg["flagged"] = sorted(self.flagged)
        self.cfg["ignored_macs"] = sorted(self.ignored_macs)
        self.cfg["ignored_bio"] = sorted(self.ignored_bio)
        self.cfg["profiles"] = self.profiles
        self.cfg["global_targets"] = self.global_targets[:8]
        try: json.dump(self.cfg, open(CFG_FILE, "w"), indent=2)
        except Exception: pass

    def active_target(self):
        if not self.global_targets: return None
        return self.global_targets[self.target_idx % len(self.global_targets)]

    def sync_scan_targets(self):
        if not getattr(self, "scan_mgr", None): return
        if self.isolated and self.global_targets:
            chs = sorted({int(t["chan"]) for t in self.global_targets if t.get("type") == "WIFI" and t.get("chan")})
            self.scan_mgr.target_channels = chs
        else:
            self.scan_mgr.target_channels = []

    def toggle_units(self):
        self.use_feet = not self.use_feet
        self.save_cfg()
        self.notify("Units: FEET (ft)" if self.use_feet else "Units: METERS (m)")

    def ignore_signal(self, mac, name=""):
        k = (mac or "").upper().strip()
        if not k: return
        self.ignored_macs.add(k)
        self.store.set_ignored(k, True)
        self.global_targets = [t for t in self.global_targets if (t.get("mac") or "").upper() != k]
        if not self.global_targets: self.isolated = False
        self.sync_scan_targets(); self.save_cfg()
        self.notify(f"Ignored {(name or k)[:14]} (0h=Rst)")

    def toggle_ignore_mac(self, mac, name=""):
        k = (mac or "").upper().strip()
        if not k: return
        if k in self.ignored_macs:
            self.ignored_macs.discard(k); self.store.set_ignored(k, False); self.save_cfg()
            self.notify(f"Restored {(name or k)[:14]}")
        else:
            self.ignore_signal(k, name)

    def restore_ignored(self):
        self.ignored_macs.clear()
        self.ignored_bio.clear()
        self.store.clear_ignored()
        self.save_cfg()
        self.notify("Restored all ignored signals")

    def _make_target_dict(self, dev):
        mac = (dev.get("mac") or dev.get("ip") or "").upper()
        stored = self.store.get(mac) or dev
        prof = self.profiles.get(mac, {})
        return {
            "type": stored.get("type", dev.get("type", prof.get("type", "WIFI"))),
            "mac": mac,
            "name": stored.get("ssid") or dev.get("name") or prof.get("name") or mac,
            "ip": stored.get("ip", dev.get("ip", "")),
            "freq": float(stored.get("freq") or dev.get("freq") or prof.get("freq") or 2412.0),
            "band": stored.get("band") or dev.get("band") or prof.get("band", "2.4"),
            "chan": int(stored.get("chan") or dev.get("chan") or prof.get("chan") or 0),
            "sec": stored.get("sec", dev.get("sec", "")),
            "vendor": stored.get("vendor") or dev.get("vendor") or prof.get("vendor") or oui_lookup(mac),
            "category": stored.get("category") or dev.get("category") or prof.get("category") or dev.get("cls", "RF"),
            "cls": stored.get("cls") or dev.get("cls", "RF"),
            "dbm": stored.get("dbm", dev.get("dbm")),
            "ports": list(stored.get("ports") or dev.get("ports") or []),
            "guess": stored.get("guess") or dev.get("guess", ""),
            "evidence": list(stored.get("evidence") or dev.get("evidence") or prof.get("evidence") or []),
            "confidence": stored.get("confidence", dev.get("confidence", "")),
            "conf_pct": stored.get("conf_pct", dev.get("conf_pct", 0)),
        }

    def toggle_target(self, dev):
        if not dev: return
        mac = (dev.get("mac") or dev.get("ip") or "").upper()
        if not mac: return
        idx = next((i for i, t in enumerate(self.global_targets) if (t.get("mac") or "").upper() == mac), -1)
        if idx >= 0:
            self.global_targets.pop(idx)
            if not self.global_targets: self.isolated = False
            self.sync_scan_targets(); self.save_cfg()
            self.notify(f"Untargeted ({len(self.global_targets)} left)")
        else:
            td = self._make_target_dict(dev)
            self.global_targets.append(td)
            self.target_idx = len(self.global_targets) - 1
            self.isolated = True
            self.sync_scan_targets(); self.save_cfg()
            self.notify(f"TARGET LOCK #{len(self.global_targets)}: {td['name'][:12]}")

    def set_single_target(self, dev):
        if not dev: return
        td = self._make_target_dict(dev)
        self.global_targets = [td]
        self.target_idx = 0
        self.isolated = True
        self.sync_scan_targets(); self.save_cfg()

    def toggle_flag(self, dev):
        if not dev: self.notify("No signal selected"); return
        k = (dev.get("mac") or dev.get("ip") or "").upper()
        if not k: return
        if k in self.flagged:
            self.flagged.remove(k); self.save_cfg()
            self.notify(f"Unflagged: {(dev.get('ssid') or dev.get('name') or k)[:14]}")
        else:
            self.flagged.add(k)
            # Store basic metadata so Vault always has a clean name even if signal leaves range
            if k not in self.profiles:
                td = self._make_target_dict(dev)
                self.profiles[k] = {
                    "id": td["name"][:12], "name": td["name"], "mac": k, "source": "Flag",
                    "type": td["type"], "freq": td["freq"], "band": td["band"], "chan": td["chan"],
                    "vendor": td["vendor"], "category": td["category"], "dbm": td["dbm"],
                    "evidence": td["evidence"], "starred": False, "notes": "", "bt_devs": [],
                }
            self.save_cfg()
            self.notify(f"Flagged: {(dev.get('ssid') or dev.get('name') or k)[:14]}")

    def toggle_pin(self, dev):
        if not dev: self.notify("No signal selected"); return
        k = (dev.get("mac") or dev.get("ip") or "").upper()
        if not k: return
        if k in self.pinned:
            self.pinned.remove(k)
            if k not in self.flagged: self.profiles.pop(k, None)
            self.save_cfg(); self.notify("Unpinned")
        else:
            td = self._make_target_dict(dev)
            self.save_profile({
                "id": td["name"][:12], "name": td["name"], "mac": k, "source": "Pin",
                "type": td["type"], "freq": td["freq"], "band": td["band"], "chan": td["chan"],
                "vendor": td["vendor"], "category": td["category"], "dbm": td["dbm"],
                "evidence": td["evidence"], "bt_devs": [],
            })

    def save_profile(self, prof):
        k = (prof.get("mac") or prof.get("id") or "").upper()
        if not k: return
        prev = self.profiles.get(k, {})
        for keep in ("starred", "notes", "gps_lat", "gps_lon", "gps_time"):
            if keep in prev and keep not in prof:
                prof[keep] = prev[keep]
        prof.setdefault("starred", False)
        prof.setdefault("notes", "")
        self.pinned.add(k)
        self.profiles[k] = prof
        self.save_cfg()
        self.notify(f"Pinned: {prof.get('name', k)[:16]}")

    def tag_gps_coords(self, dev, lat=None, lon=None):
        """Stamp live GPS or trilaterated coordinates onto a signal & save into Vault."""
        if not dev:
            self.notify("No signal selected to tag"); return
        k = (dev.get("mac") or dev.get("ip") or "").upper()
        if not k: return
        if lat is None or lon is None:
            st = self.rf_bearings.get(k, {})
            if st.get("gps_est") is not None:
                lat, lon = st["gps_est"]
            elif self.gps.fix:
                lat, lon = self.gps.lat, self.gps.lon
        if lat is None or lon is None:
            self.notify("No GPS fix yet — wait for satellites"); return

        td = self._make_target_dict(dev)
        prof = dict(self.profiles.get(k, {}))
        prof.update({
            "id": td["name"][:12], "name": td["name"], "mac": k,
            "type": td["type"], "freq": td["freq"], "band": td["band"], "chan": td["chan"],
            "vendor": td["vendor"], "category": td["category"], "dbm": td["dbm"],
            "evidence": td["evidence"],
            "gps_lat": round(float(lat), 6), "gps_lon": round(float(lon), 6),
            "gps_time": datetime.datetime.now().strftime("%m-%d %H:%M"),
        })
        prof.setdefault("starred", False)
        prof.setdefault("notes", "")
        self.pinned.add(k)
        self.profiles[k] = prof
        self.save_cfg()
        self.notify(f"GPS Tagged: {lat:.4f},{lon:.4f}", dur=2.6)

    def open_note_editor(self, dev):
        if not dev: self.notify("No signal selected"); return
        k = (dev.get("mac") or dev.get("ip") or "").upper()
        if not k: return
        if k not in self.profiles:
            td = self._make_target_dict(dev)
            self.save_profile({
                "id": td["name"][:12], "name": td["name"], "mac": k, "source": "Note",
                "type": td["type"], "freq": td["freq"], "band": td["band"], "chan": td["chan"],
                "vendor": td["vendor"], "category": td["category"], "dbm": td["dbm"],
                "evidence": td["evidence"], "bt_devs": [],
            })
        else:
            self.pinned.add(k)
        self.note_edit_key = k
        self.note_edit_buf = self.profiles[k].get("notes", "")
        self.note_edit_active = True
        self.keys.text_mode = True
        self.dirty = True

    @property
    def iface(self): return self.ifaces[self.iface_idx % len(self.ifaces)]

    def dongle_iface(self):
        def_if = get_default_net()[0]
        for ifn in self.ifaces:
            if ifn != def_if: return ifn
        return self.ifaces[0]

    def notify(self, msg, dur=2.2):
        self.toast, self.toast_until, self.dirty = msg, time.monotonic() + dur, True

    def start_worker(self, msg, fn):
        if self.busy: return
        self.busy, self.busy_msg, self.dirty = True, msg, True
        def _w():
            try: fn()
            except Exception as e: self.notify(f"Err: {str(e)[:28]}")
            finally: self.busy, self.busy_msg, self.dirty = False, "", True
        threading.Thread(target=_w, daemon=True).start()

    def unload_views(self):
        if self.spec_mod is not None:
            self.spec_mod.stop(); self.spec_mod = None
        if self.radar_mod is not None:
            self.radar_mod.stop(); self.radar_mod = None
        self.keys.text_mode = False
        self.save_cfg()
        free_ram()

    def open_screen(self, target, radar_layer=None, radar_view=None, spec_pane=7,
                    dev_filter_code=None, hunt_view=None, spec_source=None,
                    flagged_only=None, push_nav=True):
        if push_nav and self.screen != target:
            self.nav_stack.append(self.screen)
            if len(self.nav_stack) > 8: self.nav_stack.pop(0)
        self.unload_views()
        self.vault_open = False
        self.vault_detail = False
        self.vault_search_mode = False
        self.screen = target
        self.funnel_idx = 0
        self.list_idx = 0
        self.dirty = True

        if target == "spectrum":
            self.spec_mod = WaveSpectrum(self)
            self.spec_mod.pane = spec_pane
            if spec_source:
                self.spec_mod.source = spec_source
            if flagged_only is not None:
                self.spec_mod.flagged_only = flagged_only
            if dev_filter_code:
                for idx, (fc, _) in enumerate(DEV_FILTERS):
                    if fc == dev_filter_code:
                        self.spec_mod.dev_filter = idx
                        break
            if hunt_view is not None:
                self.spec_mod.hunt_view = hunt_view
            self.spec_mod.start()
        elif target == "radar":
            self.radar_mod = WaveRadar(self)
            if radar_layer: self.radar_mod.set_layer(radar_layer)
            if radar_view is not None: self.radar_mod.view = radar_view
            self.radar_mod.start()
        elif target == "lan" and not self.lan_list:
            self.start_worker("Scanning LAN...", self.run_lan_audit)
        elif target == "system":
            self.refresh_system()

    def go_back(self):
        self.unload_views()
        self.vault_open = False
        prev = self.nav_stack.pop() if self.nav_stack else "home"
        if prev in ("spectrum", "radar"):
            prev = "home"
        self.screen = prev
        self.dirty = True

    def jump_to_radar(self, layer_code=None, view=None):
        self.open_screen("radar", radar_layer=layer_code, radar_view=view)

    def jump_to_hunt(self, hunt_view=0):
        self.open_screen("spectrum", spec_pane=9, hunt_view=hunt_view)

    # ==================== FUNNEL DATA HELPERS ====================
    def _surv_hits(self, cats):
        snap = self.store.snapshot(max_age=90.0)
        hits = [d for d in snap if not d.get("ignored") and (d.get("category") in cats)]
        hits.sort(key=lambda d: (0 if d.get("follower") else 1, -(d["dbm"] if d.get("dbm") is not None else -105)))
        return hits

    def _dev_cat_count(self, code):
        snap = self.store.snapshot(max_age=90.0)
        act = [d for d in snap if not d.get("ignored")]
        if code == "ALL": return len(act)
        if code == "WIFI": return sum(1 for d in act if d.get("type") == "WIFI")
        if code == "BLE": return sum(1 for d in act if d.get("type") == "BLE")
        if code == "LAN": return sum(1 for d in act if d.get("type") == "LAN" or d.get("ip"))
        if code == "IOT": return sum(1 for d in act if d.get("is_iot"))
        if code == "DRONE": return sum(1 for d in act if d.get("category") == "DRONE")
        return 0

    def _vault_items(self):
        tab = VAULT_TABS[self.vault_tab % len(VAULT_TABS)]
        q = self.vault_search_q.lower().strip()
        q_clean = re.sub(r"[:\- ]", "", q)

        if tab == "FLAGGED":
            keys = list(self.flagged)
        elif tab == "PINNED":
            keys = list(self.pinned)
        elif tab == "TARGETS":
            keys = [(t.get("mac") or t.get("ip") or "").upper() for t in self.global_targets if t]
        else:
            keys = list(self.ignored_macs)

        rows = []
        seen = set()
        for k in keys:
            ku = k.upper()
            if not ku or ku in seen: continue
            seen.add(ku)
            prof = dict(self.profiles.get(ku, {}))
            live = self.store.get(ku) or {}
            name = prof.get("name") or live.get("ssid") or ku
            item = {
                "mac": ku, "name": name, "ssid": name,
                "vendor": prof.get("vendor") or live.get("vendor") or oui_lookup(ku),
                "category": prof.get("category") or live.get("category") or live.get("type", "RF"),
                "type": prof.get("type") or live.get("type", "WIFI"),
                "freq": prof.get("freq") or live.get("freq", 2412.0),
                "band": prof.get("band") or live.get("band", "2.4"),
                "chan": prof.get("chan") or live.get("chan", 0),
                "dbm": live.get("dbm", prof.get("dbm")),
                "starred": bool(prof.get("starred", False)),
                "notes": prof.get("notes", ""),
                "gps_lat": prof.get("gps_lat"), "gps_lon": prof.get("gps_lon"),
                "gps_time": prof.get("gps_time", ""),
                "evidence": live.get("evidence") or prof.get("evidence") or [],
                "ip": live.get("ip") or prof.get("ip", ""),
            }
            if q:
                blob = f"{item['name']} {ku} {item['vendor']} {item['category']} {item['notes']}".lower()
                mc = re.sub(r"[:\- ]", "", ku.lower())
                if q not in blob and (not q_clean or q_clean not in mc):
                    continue
            rows.append(item)

        rows.sort(key=lambda r: (
            0 if r["starred"] else 1,
            0 if r["gps_lat"] is not None else 1,
            r["name"].lower(),
        ))
        return rows

    # ==================== HARDWARE / TOOLS ACTIONS ====================
    def toggle_monitor_iface(self, target_if=None):
        iface = target_if or self.iface
        if iface == get_default_net()[0] and get_iface_mode(iface) != "monitor":
            self.notify("Use wlan1 for MON (keeps SSH)"); return
        target = "managed" if get_iface_mode(iface) == "monitor" else "monitor"
        self.scan_mgr.stop()
        ok = set_iface_mode(iface, target)
        self.iface_mode = get_iface_mode(self.iface)
        self.hw.refresh()
        self.scan_mgr = ScanManager(self.store, self.hw.caps)
        self.scan_mgr.start(enable_subg=bool(self.hw.caps.get("subghz")))
        if self.radar_mod: self.scan_mgr.on_radiotap_cb = self.radar_mod._on_radiotap
        self.sync_scan_targets()
        self.notify(f"{iface} -> {target.upper()}" if ok else f"{iface} busy")

    def toggle_stealth(self):
        cmd = ("iptables -N WH_STEALTH 2>/dev/null || iptables -F WH_STEALTH;"
               "iptables -A WH_STEALTH -m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT;"
               "iptables -A WH_STEALTH -i lo -j ACCEPT; iptables -A WH_STEALTH -i tailscale0 -j ACCEPT 2>/dev/null || true;"
               "iptables -A WH_STEALTH -p tcp --dport 22 -j ACCEPT; iptables -A WH_STEALTH -j DROP;"
               "iptables -C INPUT -j WH_STEALTH 2>/dev/null || iptables -I INPUT 1 -j WH_STEALTH") if not self.stealth else (
               "iptables -D INPUT -j WH_STEALTH 2>/dev/null || true; iptables -F WH_STEALTH 2>/dev/null || true; iptables -X WH_STEALTH 2>/dev/null || true")
        run_cmd(["bash","-c",cmd], timeout=5); self.stealth = check_stealth_active()
        self.notify("Stealth ON (SSH Safe)" if self.stealth else "Stealth OFF")

    def randomize_mac(self):
        if self.iface == get_default_net()[0]: self.notify("Skip SSH iface! Press 1"); return
        rnd = "02:%02x:%02x:%02x:%02x:%02x" % tuple(os.urandom(5))
        r = run_cmd(["bash","-c",f"ip link set {self.iface} down && ip link set {self.iface} address {rnd} && ip link set {self.iface} up"], timeout=6)
        self.notify(f"MAC -> {rnd[:11]}.." if r.returncode == 0 else "MAC change failed")

    def toggle_sniff(self):
        if self.sniff_proc and self.sniff_proc.poll() is None:
            try: self.sniff_proc.send_signal(signal.SIGTERM); self.sniff_proc.wait(timeout=3)
            except Exception: self.sniff_proc.kill()
            self.sniff_proc = None
            if self.pcap_mon: self.pcap_mon.poll()
            self.notify(f"Saved {os.path.basename(self.sniff_file)}"); return
        self.sniff_err = ""
        if not ensure_iface_up(self.iface): self.sniff_err = f"Cannot UP {self.iface}"; self.notify(self.sniff_err); return
        self.sniff_file = os.path.join(CAP_DIR, f"wh_{self.iface}_{datetime.datetime.now().strftime('%H%M%S')}.pcap")
        self.sniff_start, self.pcap_mon = time.monotonic(), PcapMonitor(self.sniff_file)
        try:
            self.sniff_proc = subprocess.Popen(["tcpdump","-i",self.iface,"-U","-n","-w",self.sniff_file], stdout=subprocess.DEVNULL, stderr=subprocess.PIPE, text=True)
            time.sleep(0.35)
            if self.sniff_proc.poll() is not None:
                err = (self.sniff_proc.stderr.read() or "").strip().splitlines()
                self.sniff_err = err[-1][:44] if err else f"exit {self.sniff_proc.returncode}"
                self.sniff_proc = None; self.notify("Capture failed!")
            else: self.notify(f"Sniffing {self.iface}")
        except Exception as e: self.sniff_err, self.sniff_proc = str(e)[:44], None

    def run_lan_audit(self):
        if self.lan_mode == 0: self.lan_list = do_lan_scan(); self.notify(f"LAN: {len(self.lan_list)} hosts")
        elif self.lan_mode == 1:
            _, gw, _ = get_default_net()
            tgt = self.lan_list[self.list_idx]["ip"] if (self.lan_list and self.list_idx < len(self.lan_list)) else (gw or "127.0.0.1")
            def _pr(port):
                try:
                    with socket.create_connection((tgt, port), timeout=0.6) as s:
                        s.settimeout(0.35); bn = ""
                        try:
                            if port in (80,8080,8000): s.sendall(b"HEAD / HTTP/1.0\r\n\r\n")
                            bn = s.recv(64).decode("utf-8", errors="ignore").strip().replace("\r"," ").replace("\n"," ")
                        except Exception: pass
                        return (tgt, port, bn[:22])
                except Exception: return None
            with concurrent.futures.ThreadPoolExecutor(max_workers=15) as ex:
                self.port_results = [x for x in ex.map(_pr, [21,22,23,53,80,139,443,445,554,1400,1883,3389,8000,8080,8554]) if x]
            self.notify(f"{tgt}: {len(self.port_results)} open")
        else:
            items, seen = [], set()
            if shutil.which("avahi-browse"):
                for ln in run_cmd(["timeout","4s","avahi-browse","-a","-t","-p"], timeout=6).stdout.splitlines():
                    p = ln.split(";")
                    if len(p) >= 5 and p[0] in ("+","=") and (p[3],p[4]) not in seen:
                        seen.add((p[3],p[4])); items.append((p[3][:18], p[4][:20]))
            self.mdns_results = items[:24]; self.notify(f"mDNS: {len(self.mdns_results)}")
        self.list_idx = 0

    def refresh_system(self):
        temp = 0.0
        try: temp = int(open("/sys/class/thermal/thermal_zone0/temp").read().strip())/1000.0
        except Exception: pass
        mt, ma = 512, 256
        try:
            for ln in open("/proc/meminfo"):
                if ln.startswith("MemTotal:"): mt = int(ln.split()[1])//1024
                elif ln.startswith("MemAvailable:"): ma = int(ln.split()[1])//1024
        except Exception: pass
        batt = None
        for p in ("/sys/class/power_supply/bq27220-battery/capacity","/sys/class/power_supply/BAT0/capacity"):
            if os.path.exists(p):
                try: batt = int(open(p).read().strip()); break
                except Exception: pass
        ifs = []
        for ifn in get_wifi_ifaces() + ["eth0","tailscale0"]:
            if not os.path.exists(f"/sys/class/net/{ifn}"): continue
            m = re.search(r"inet\s+(\d+\.\d+\.\d+\.\d+)", run_cmd(["ip","-4","-o","addr","show","dev",ifn], timeout=2).stdout)
            ifs.append((ifn, m.group(1) if m else get_iface_state(ifn), get_iface_mode(ifn) if ifn.startswith("wl") else "NET"))
        self.sys_data = {"temp":temp,"mem_used":max(0,mt-ma),"mem_tot":max(1,mt),"batt":batt,"ifaces":ifs[:3]}; self.dirty = True

    def _cache_map_area(self):
        if self.gps.fix:
            lat, lon = self.gps.lat, self.gps.lon
        elif self.map_engine.has_cache():
            lat, lon = float(self.map_engine.meta["center_lat"]), float(self.map_engine.meta["center_lon"])
        else:
            lat, lon = 42.1946, -122.7095  # Ashland fallback until first GPS fix
        def _job():
            _, msg = self.map_engine.download_area(lat, lon)
            self.notify(msg, dur=3.0)
        self.start_worker("Caching 10mi dark map...", _job)

    # ==================== DRAWING PRIMITIVES ====================
    def draw_header(self, d, title, pill=None):
        d.rectangle((0,0,W,20), fill=C_BAR); d.line((0,20,W,20), fill=C_BORDER)
        d.text((6,4), title[:23], fill=C_CYAN, font=F_MD_B)
        pt, pc = pill if pill else (f"{self.store.count()} SIG | {'FT' if self.use_feet else 'M'}", C_GREEN)
        tw = int(d.textlength(pt, font=F_XS_B)); px = W - 40 - tw - 10
        d.rounded_rectangle((px,3,px+tw+8,17), radius=3, outline=pc, width=1)
        d.text((px+4,4), pt, fill=pc, font=F_XS_B)
        if self.stealth: d.ellipse((px-11,7,px-5,13), fill=C_AMBER)
        d.text((W-34,4), datetime.datetime.now().strftime("%H:%M"), fill=C_MUTED, font=F_XS_B)

    def draw_footer(self, d, hints):
        d.rectangle((0,H-18,W,H), fill=C_BAR); d.line((0,H-18,W,H-18), fill=C_BORDER)
        if time.monotonic() < self.toast_until and self.toast:
            d.text((6,H-14), self.toast[:50], fill=C_AMBER, font=F_SM_B); return
        x = 4
        for k, lbl in hints:
            kw = int(d.textlength(k, font=F_XS_B)) + 4
            d.rounded_rectangle((x,H-15,x+kw,H-3), radius=2, fill=C_CARD_SEL, outline=C_BORDER)
            d.text((x+2,H-14), k, fill=C_CYAN, font=F_XS_B); x += kw + 2
            d.text((x,H-14), lbl, fill=C_MUTED, font=F_XS); x += int(d.textlength(lbl, font=F_XS)) + 4

    def draw_list(self, d, items, fn, top_y=24, visible=4, row_h=28, idx=None):
        cur = self.list_idx if idx is None else idx
        cur = min(cur, max(0, len(items)-1))
        st = max(0, min(cur-(visible-1), max(0, len(items)-visible)))
        for sl, it in enumerate(items[st:st+visible]):
            y = top_y + sl*(row_h+2); s = (st+sl == cur)
            d.rounded_rectangle((6,y,W-6,y+row_h), radius=5, fill=C_CARD_SEL if s else C_CARD, outline=C_CYAN if s else C_BORDER)
            fn(d, it, y, s)

    def _draw_pair(self, d, top, bot, col, y, sel):
        d.text((14,y+4), str(top)[:34], fill=col if sel else C_TEXT, font=F_SM_B)
        d.text((14,y+16), str(bot)[:42], fill=C_MUTED, font=F_MONO)

    # ==================== HOME & FUNNEL RENDERERS ====================
    def _draw_home(self, d):
        gps_tag = "GPS:3D" if self.gps.fix else ("MAP:OK" if self.map_engine.has_cache() else f"{self.store.count()} SIG")
        self.draw_header(d, "WAVE HUNTER v2.0", pill=(f"{gps_tag} | {'FT' if self.use_feet else 'M'}", C_GREEN if self.gps.fix else C_CYAN))

        # Top Row: 2 Dedicated Primary Buttons (RADAR & SPECTRUM)
        top_btns = [
            (0, "RADAR",    f"Polar·Map·HUD ({'FLG' if self.flagged else 'ALL'})", C_GREEN, 6, 156),
            (1, "SPECTRUM", f"Peak·Dens·Chan ({'FLG' if self.flagged else 'ALL'})", C_CYAN, 164, W-6),
        ]
        for idx, ttl, sub, col, x1, x2 in top_btns:
            sel = (self.home_idx == idx)
            d.rounded_rectangle((x1, 24, x2, 57), radius=6, fill=(18, 46, 56) if sel else (14, 24, 36), outline=col if sel else C_BORDER, width=2 if sel else 1)
            # Crisp mini icon
            if idx == 0:
                cx, cy = x1 + 17, 40
                d.ellipse((cx-10, cy-10, cx+10, cy+10), outline=col, width=2)
                d.pieslice((cx-10, cy-10, cx+10, cy+10), 220, 310, fill=(20, 96, 78), outline=col)
                d.ellipse((cx-2, cy-2, cx+2, cy+2), fill=C_AMBER)
            else:
                bx, by = x1 + 9, 48
                for i, bh in enumerate((6, 13, 18, 10, 15)):
                    d.rectangle((bx + i*4, by - bh, bx + i*4 + 2, by), fill=C_AMBER if i == 2 else col)
            d.text((x1 + 33, 28), ttl, fill=col if sel else C_TEXT, font=F_MD_B)
            d.text((x1 + 33, 43), sub[:21], fill=C_TEXT if sel else C_MUTED, font=F_XS)

        # Bottom 2 Rows: 5 Broad Funnels + Vault [9]
        surv_cnt = sum(len(self._surv_hits(c[4])) for c in SURV_CARDS)
        dev_cnt  = self._dev_cat_count("ALL")
        rad_cnt  = sum(1 for k in ("esp32c5","subghz","lora","nfc","ble","ir") if self.hw.caps.get(k))
        vlt_sub  = f"F:{len(self.flagged)} P:{len(self.pinned)} T:{len(self.global_targets)}"

        funnels = [
            (2, "SURVEIL",  f"{surv_cnt} alerts" if surv_cnt else "Cam/Skim/Tag", C_RED if surv_cnt else C_AMBER),
            (3, "DEVICES",  f"{dev_cnt} nearby",                                   C_CYAN),
            (4, "BIORADAR", "Living/Vitals",                                       C_GREEN),
            (5, "RADIOS",   f"{rad_cnt} attached",                                 C_PURPLE),
            (6, "TOOLS",    "Sniff·Map·Sys",                                       C_TEAL),
            (7, "VAULT [9]",vlt_sub,                                               C_AMBER),
        ]
        for slot, (idx, ttl, sub, col) in enumerate(funnels):
            r, c = divmod(slot, 3)
            x1, y1 = 6 + c * 104, 62 + r * 44
            x2, y2 = x1 + 99, y1 + 39
            sel = (self.home_idx == idx)
            d.rounded_rectangle((x1, y1, x2, y2), radius=5, fill=C_CARD_SEL if sel else C_CARD, outline=col if sel else C_BORDER, width=2 if sel else 1)
            d.ellipse((x1 + 7, y1 + 9, x1 + 13, y1 + 15), fill=col)
            d.text((x1 + 17, y1 + 7), ttl[:10], fill=C_TEXT, font=F_SM_B)
            d.text((x1 + 8, y1 + 23), sub[:14], fill=col if sel else C_MUTED, font=F_XS_B if sel else F_XS)

        self.draw_footer(d, [("ZCXF","Nav"),("ENT","Open"),("9","Vault"),("3h","m/ft"),("ESC","Exit")])

    def _draw_funnel_surv(self, d):
        total = sum(len(self._surv_hits(c[4])) for c in SURV_CARDS)
        self.draw_header(d, "SURVEILLANCE CHECK", pill=(f"{total} ALERTS", C_RED if total else C_GREEN))
        for idx, (code, name, sub, col, cats) in enumerate(SURV_CARDS):
            r, c = divmod(idx, 3)
            x1, y1 = 6 + c * 104, 24 + r * 62
            x2, y2 = x1 + 99, y1 + 57
            sel = (self.funnel_idx == idx)
            hits = self._surv_hits(cats)
            has_f = any(h.get("follower") for h in hits)
            d.rounded_rectangle((x1, y1, x2, y2), radius=5, fill=C_CARD_SEL if sel else C_CARD, outline=C_CYAN if sel else (col if hits else C_BORDER), width=2 if sel else 1)
            d.ellipse((x1 + 7, y1 + 7, x1 + 12, y1 + 12), fill=col)
            d.text((x1 + 16, y1 + 5), name[:11], fill=col, font=F_XS_B)
            if hits:
                top = hits[0]
                d.text((x1 + 8, y1 + 19), f"{len(hits)} {'FOLLOW' if has_f else 'FOUND'}", fill=C_RED if (has_f or code in ("SKIM","ALPR")) else col, font=F_MD_B)
                d.text((x1 + 8, y1 + 36), (top.get("ssid") or top["mac"])[:13], fill=C_TEXT, font=F_XS)
                d.text((x1 + 8, y1 + 46), f"{top.get('dbm','--')}dBm", fill=C_AMBER, font=F_XS)
            else:
                d.text((x1 + 8, y1 + 21), "CLEAR", fill=C_GREEN, font=F_MD_B)
                d.text((x1 + 8, y1 + 39), sub[:13], fill=C_MUTED, font=F_XS)
        self.draw_footer(d, [("ENT","Devices"),("J","Radar"),("H","Hunt"),("4","Flg"),("9","Vault")])

    def _draw_funnel_dev(self, d):
        self.draw_header(d, "CHECK DEVICES", pill=(f"{self._dev_cat_count('ALL')} TOTAL", C_CYAN))
        for idx, (code, name, sub, col, _) in enumerate(DEV_CARDS):
            r, c = divmod(idx, 3)
            x1, y1 = 6 + c * 104, 24 + r * 62
            x2, y2 = x1 + 99, y1 + 57
            sel = (self.funnel_idx == idx)
            cnt = self._dev_cat_count(code)
            d.rounded_rectangle((x1, y1, x2, y2), radius=5, fill=C_CARD_SEL if sel else C_CARD, outline=col if sel else C_BORDER, width=2 if sel else 1)
            d.text((x1 + 8, y1 + 7), name[:12], fill=col, font=F_SM_B)
            d.text((x1 + 8, y1 + 23), str(cnt), fill=C_TEXT, font=F_LG_B)
            d.text((x1 + 8, y1 + 42), sub[:13], fill=C_MUTED, font=F_XS)
        self.draw_footer(d, [("ENT","List"),("J","Radar"),("9","Vault"),("ESC","Back")])

    def _draw_funnel_radios(self, d):
        self.draw_header(d, "RADIOS & SENSORS", pill=(self.hw.band_label(), C_PURPLE))
        for idx, (code, name, sub, col, cap_k) in enumerate(RADIO_CARDS):
            r, c = divmod(idx, 3)
            x1, y1 = 6 + c * 104, 24 + r * 62
            x2, y2 = x1 + 99, y1 + 57
            sel = (self.funnel_idx == idx)
            present = bool(self.hw.caps.get(cap_k, False))
            d.rounded_rectangle((x1, y1, x2, y2), radius=5, fill=C_CARD_SEL if sel else C_CARD, outline=col if sel else C_BORDER, width=2 if sel else 1)
            d.text((x1 + 8, y1 + 7), name[:12], fill=col if present or code == "C5" else C_MUTED, font=F_SM_B)
            st = "LIVE HW" if present else ("DEMO RDY" if code == "C5" else "NO HW")
            d.text((x1 + 8, y1 + 24), st, fill=C_GREEN if present else (C_AMBER if code == "C5" else C_MUTED), font=F_XS_B)
            d.text((x1 + 8, y1 + 40), sub[:13], fill=C_MUTED, font=F_XS)
        self.draw_footer(d, [("ENT","Open"),("R","ProbeHW"),("9","Vault"),("ESC","Back")])

    def _draw_funnel_tools(self, d):
        self.draw_header(d, "TOOLS & SYSTEM")
        for idx, (key, name, sub, col) in enumerate(TOOL_CARDS):
            r, c = divmod(idx, 3)
            x1, y1 = 6 + c * 104, 24 + r * 62
            x2, y2 = x1 + 99, y1 + 57
            sel = (self.funnel_idx == idx)
            d.rounded_rectangle((x1, y1, x2, y2), radius=5, fill=C_CARD_SEL if sel else C_CARD, outline=col if sel else C_BORDER, width=2 if sel else 1)
            d.text((x1 + 8, y1 + 8), name[:12], fill=col, font=F_SM_B)
            extra = ("REC" if (key == "sniff" and self.sniff_proc) else
                     ("ON" if (key == "shield" and self.stealth) else
                     ("CACHED" if (key == "map_cache" and self.map_engine.has_cache()) else sub)))
            d.text((x1 + 8, y1 + 28), extra[:13], fill=C_TEXT if sel else C_MUTED, font=F_XS_B if sel else F_XS)
        self.draw_footer(d, [("ENT","Open"),("9","Vault"),("3h","m/ft"),("ESC","Back")])

    # ==================== GLOBAL KEY-9 VAULT OVERLAY ====================
    def _draw_vault_row(self, d, it, y, sel):
        mac = it["mac"]
        star = it["starred"]
        flg = mac in self.flagged
        has_gps = it["gps_lat"] is not None
        is_tgt = any((t.get("mac") or "").upper() == mac for t in self.global_targets)
        bc = C_RED if (is_tgt or flg) else (C_AMBER if star else (C_GREEN if has_gps else C_CYAN))
        tag = "TGT" if is_tgt else ("FLAG" if flg else ("GPS" if has_gps else it["category"][:4]))
        d.rounded_rectangle((10, y + 3, 46, y + 15), radius=2, fill=bc)
        d.text((13, y + 4), tag[:4], fill=C_BG, font=F_XS_B)
        sub_m = ("★" if star else "") + ("G" if has_gps else "") + ("F" if flg else "")
        if sub_m: d.text((13, y + 15), sub_m, fill=C_AMBER if star else C_GREEN, font=F_XS_B)
        d.text((52, y + 2), (("★ " if star else "") + it["name"])[:21], fill=C_AMBER if star else C_TEXT, font=F_SM_B if sel else F_SM)
        if it["notes"]:
            sub = f"Note: {it['notes']}"
            sc = C_CYAN
        elif has_gps:
            sub = f"GPS {it['gps_lat']:.4f},{it['gps_lon']:.4f}"
            sc = C_GREEN
        else:
            sub = f"{mac} {it['vendor'][:9]}"
            sc = C_MUTED
        d.text((52, y + 15), sub[:32], fill=sc, font=F_MONO)
        if it.get("dbm") is not None:
            d.text((W - 44, y + 4), f"{it['dbm']}dB", fill=C_GREEN if it["dbm"] > -65 else C_AMBER, font=F_XS_B)

    def _draw_vault_overlay(self, d):
        d.rectangle((0, 0, W, H), fill=C_BG)
        d.rectangle((0, 0, W, 19), fill=C_BAR); d.line((0, 19, W, 19), fill=C_AMBER)
        x = 3
        counts = [len(self.flagged), len(self.pinned), len(self.global_targets), len(self.ignored_macs)]
        for i, lbl in enumerate(("FLG", "PIN", "TGT", "IGN")):
            act = (self.vault_tab == i)
            txt = f"{lbl}:{counts[i]}"
            tw = int(d.textlength(txt, font=F_XS_B)) + 7
            d.rounded_rectangle((x, 2, x + tw, 16), radius=3, fill=C_AMBER if act else C_CARD, outline=C_AMBER if act else C_BORDER)
            d.text((x + 3, 3), txt, fill=C_BG if act else C_MUTED, font=F_XS_B)
            x += tw + 3
        d.text((W - 58, 4), "VAULT [9]", fill=C_AMBER, font=F_XS_B)

        items = self._vault_items()
        if self.vault_search_mode:
            d.rounded_rectangle((4, 21, W - 4, 34), radius=3, fill=C_CARD_SEL, outline=C_AMBER)
            d.text((8, 23), f"SEARCH VAULT: {self.vault_search_q}_ (ENT=Ok ESC=Clr)", fill=C_AMBER, font=F_XS_B)
        else:
            tab_name = VAULT_TABS[self.vault_tab]
            q_s = f" [{self.vault_search_q[:10]}]" if self.vault_search_q else ""
            d.text((6, 21), f"{tab_name} ({len(items)}){q_s}  Q/E:Tab  A:Find", fill=C_CYAN, font=F_XS_B)

        if not items:
            d.text((34, 68), f"No {VAULT_TABS[self.vault_tab].lower()} signals yet.", fill=C_TEXT, font=F_MD_B)
            d.text((34, 86), "Use 4=Flag, 5=Pin, 6=Target anywhere.", fill=C_MUTED, font=F_SM)
            self.draw_footer(d, [("Q/E","Tab"),("9","Close"),("9h","Home")])
            return

        it = items[self.vault_idx % len(items)]
        if self.vault_detail:
            d.rounded_rectangle((6, 34, W - 6, H - 20), radius=6, fill=C_CARD, outline=C_AMBER if it["starred"] else C_CYAN, width=2)
            d.text((12, 38), f"{'★ ' if it['starred'] else ''}{it['name'][:20]} [{it['category']}]", fill=C_AMBER if it["starred"] else C_CYAN, font=F_SM_B)
            d.text((12, 53), f"MAC:{it['mac']}  {it['vendor'][:12]}", fill=C_TEXT, font=F_MONO)
            gps_s = f"{it['gps_lat']:.5f}, {it['gps_lon']:.5f} ({it['gps_time']})" if it["gps_lat"] is not None else "Not tagged — press 7 to tag GPS"
            d.text((12, 67), f"GPS: {gps_s[:36]}", fill=C_GREEN if it["gps_lat"] is not None else C_MUTED, font=F_XS_B)
            d.rounded_rectangle((12, 82, W - 12, 134), radius=4, fill=(10, 16, 24), outline=C_BORDER)
            note = it["notes"] or "(No details — press 5 to type notes)"
            d.text((16, 86), "DETAILS / NOTES:", fill=C_AMBER, font=F_XS_B)
            d.text((16, 99), note[:44], fill=C_TEXT if it["notes"] else C_MUTED, font=F_XS)
            if len(note) > 44: d.text((16, 112), note[44:88], fill=C_TEXT, font=F_XS)
            self.draw_footer(d, [("3","★"),("5","Note"),("6","Tgt"),("7","GPS/Mp"),("0","Del"),("I","Cls")])
        else:
            self.draw_list(d, items, self._draw_vault_row, top_y=35, visible=4, row_h=27, idx=self.vault_idx)
            self.draw_footer(d, [("3","★"),("4","Flg"),("5","Note"),("6","Tgt"),("7","GPS"),("0","Del"),("ENT","Rdr")])

    def _draw_note_editor(self, d):
        p = self.profiles.get(self.note_edit_key, {})
        d.rectangle((0, 0, W, H), fill=C_BG)
        self.draw_header(d, "EDIT SIGNAL DETAILS", pill=("NOTE", C_AMBER))
        d.rounded_rectangle((8, 25, W - 8, H - 22), radius=7, fill=C_BAR, outline=C_AMBER, width=2)
        d.text((16, 31), f"{(p.get('name') or self.note_edit_key)[:24]}", fill=C_AMBER, font=F_SM_B)
        d.text((16, 45), f"MAC: {self.note_edit_key}", fill=C_MUTED, font=F_MONO)
        d.rounded_rectangle((14, 62, W - 14, 118), radius=5, fill=C_CARD_SEL, outline=C_CYAN)
        buf = self.note_edit_buf + "_"
        d.text((20, 68), buf[:34], fill=C_TEXT, font=F_SM_B)
        if len(buf) > 34: d.text((20, 84), buf[34:68], fill=C_TEXT, font=F_SM_B)
        if len(buf) > 68: d.text((20, 100), buf[68:102], fill=C_TEXT, font=F_SM_B)
        d.text((16, 124), "Type details on keyboard — ENTER saves", fill=C_MUTED, font=F_XS)
        self.draw_footer(d, [("ENT","Save"),("BKSP","Del"),("ESC","Cancel")])

    # ==================== MAIN RENDER ====================
    def render(self):
        img = Image.new("RGB", (W, H), C_BG)
        d = ImageDraw.Draw(img)

        if self.note_edit_active:
            self._draw_note_editor(d)
        elif self.vault_open:
            self._draw_vault_overlay(d)
        elif self.screen == "spectrum" and self.spec_mod:
            self.spec_mod.render(img, d)
        elif self.screen == "radar" and self.radar_mod:
            self.radar_mod.render(img, d)
        elif self.screen == "home":
            self._draw_home(d)
        elif self.screen == "funnel_surv":
            self._draw_funnel_surv(d)
        elif self.screen == "funnel_dev":
            self._draw_funnel_dev(d)
        elif self.screen == "funnel_radios":
            self._draw_funnel_radios(d)
        elif self.screen == "funnel_tools":
            self._draw_funnel_tools(d)
        elif self.screen == "map_cache":
            self.draw_header(d, "OFFLINE MAP (10 MI)", pill=("CACHED" if self.map_engine.has_cache() else "EMPTY", C_GREEN if self.map_engine.has_cache() else C_AMBER))
            d.rounded_rectangle((8, 25, W - 8, H - 22), radius=7, fill=C_CARD, outline=C_CYAN)
            gps_s = f"{self.gps.lat:.5f}, {self.gps.lon:.5f} ({self.gps.sats} sats)" if self.gps.fix else "No live GPS fix (uses last/default area)"
            d.text((14, 31), f"GPS: {gps_s[:40]}", fill=C_GREEN if self.gps.fix else C_AMBER, font=F_XS_B)
            if self.map_engine.has_cache():
                m = self.map_engine.meta
                d.text((14, 49), f"Cached Center: {m['center_lat']}, {m['center_lon']}", fill=C_TEXT, font=F_MONO)
                d.text((14, 64), f"Tiles: {m['tile_count']} chunky dark PNGs (10mi)", fill=C_CYAN, font=F_XS_B)
                d.text((14, 78), f"Updated: {m.get('cached_at','')}", fill=C_MUTED, font=F_XS)
                if self.gps.fix:
                    dm = self.map_engine.distance_from_cache_miles(self.gps.lat, self.gps.lon)
                    out = self.map_engine.is_outside_cache(self.gps.lat, self.gps.lon)
                    d.text((14, 94), f"Offset: {dm:.1f} mi ({'OUTSIDE — RELOAD!' if out else 'Inside cache'})", fill=C_RED if out else C_GREEN, font=F_XS_B)
            else:
                d.text((14, 54), "No local map tiles cached yet.", fill=C_AMBER, font=F_SM_B)
                d.text((14, 72), "Connect Wi-Fi/hotspot and press ENTER", fill=C_TEXT, font=F_XS)
                d.text((14, 86), "to cache 10-mile radius chunky tiles.", fill=C_MUTED, font=F_XS)
            d.rounded_rectangle((16, 114, 170, 136), radius=5, fill=C_CYAN)
            d.text((28, 120), "ENT: CACHE 10-MI AREA", fill=C_BG, font=F_XS_B)
            d.rounded_rectangle((178, 114, W - 16, 136), radius=5, fill=C_GREEN)
            d.text((196, 120), "J: OPEN MAP", fill=C_BG, font=F_XS_B)
            self.draw_footer(d, [("ENT","LoadArea"),("J","OpenMap"),("9","Vault"),("ESC","Back")])
        elif self.screen == "sniff":
            self.draw_header(d, "PACKET SNIFFER")
            act = self.sniff_proc is not None and self.sniff_proc.poll() is None
            if act and self.pcap_mon: self.pcap_mon.poll()
            d.rounded_rectangle((8,25,W-8,H-23), radius=8, fill=C_CARD, outline=C_RED if act else C_BORDER, width=2 if act else 1)
            if act:
                el = int(time.monotonic()-self.sniff_start); pm = self.pcap_mon
                if int(time.monotonic()*2)%2 == 0: d.ellipse((18,34,28,44), fill=C_RED)
                d.text((34,33), f"REC {self.iface.upper()} {el//60:02d}:{el%60:02d}", fill=C_RED, font=F_MD_B)
                d.text((18,53), f"Pkts: {pm.pkts} ({pm.pps:.1f}/s) {pm.bytes/1024:.1f} KB", fill=C_TEXT, font=F_SM_B)
                d.text((18,72), (" ".join(f"{k}:{v}" for k, v in pm.protos.most_common(4)) or "Listening...")[:42], fill=C_CYAN, font=F_MONO)
                d.rounded_rectangle((96,114,224,134), radius=5, fill=C_RED); d.text((118,118), "ENTER: STOP", fill=C_BG, font=F_SM_B)
            else:
                d.text((18,34), f"Ready on {self.iface} ({self.iface_mode}/{get_iface_state(self.iface)})", fill=C_TEXT, font=F_SM_B)
                d.text((18,54), f"ERR: {self.sniff_err[:38]}" if self.sniff_err else "Auto-brings interface UP before capture.", fill=C_RED if self.sniff_err else C_MUTED, font=F_SM)
                d.rounded_rectangle((90,110,230,132), radius=5, fill=C_CYAN); d.text((112,115), "ENTER: START", fill=C_BG, font=F_SM_B)
            self.draw_footer(d, [("ENT","Start/Stop"),("1","Iface"),("M","Mon/Mgd"),("9","Vault"),("ESC","Back")])
        elif self.screen == "lan":
            self.draw_header(d, f"LAN AUDIT [{['HOSTS','PORTS','mDNS'][self.lan_mode]}]")
            cur = self.lan_list if self.lan_mode == 0 else (self.port_results if self.lan_mode == 1 else self.mdns_results)
            if not cur and not self.busy: d.text((54,72), "Press R to run LAN audit", fill=C_MUTED, font=F_MD)
            elif self.lan_mode == 0: self.draw_list(d, cur, lambda dd, it, y, s: self._draw_pair(dd, it["ip"], f"{it['mac']} {it['vendor']}", C_GREEN, y, s))
            elif self.lan_mode == 1: self.draw_list(d, cur, lambda dd, it, y, s: self._draw_pair(dd, f"{it[0]}:{it[1]}", it[2] or "open", C_TEAL, y, s))
            else: self.draw_list(d, cur, lambda dd, it, y, s: self._draw_pair(dd, it[0], it[1], C_CYAN, y, s))
            self.draw_footer(d, [("Q/E","Mode"),("R","Run"),("9","Vault"),("ESC","Back")])
        elif self.screen == "shield":
            self.draw_header(d, "DEFENSIVE SHIELD")
            opts = [("Stealth Firewall","ON (SSH Safe)" if self.stealth else "OFF",C_AMBER if self.stealth else C_MUTED),
                    (f"Wi-Fi Mode ({self.iface})",self.iface_mode.upper(),C_CYAN),
                    (f"Randomize MAC ({self.iface})","Non-SSH iface",C_PURPLE),
                    (f"Bring {self.iface} UP",get_iface_state(self.iface),C_GREEN)]
            for i, (lb, vl, cl) in enumerate(opts):
                y = 26+i*30; s = (i == self.shield_idx)
                d.rounded_rectangle((8,y,W-8,y+26), radius=5, fill=C_CARD_SEL if s else C_CARD, outline=cl if s else C_BORDER)
                d.text((16,y+7), lb, fill=C_TEXT, font=F_SM_B if s else F_SM); d.text((W-108,y+7), vl[:14], fill=cl, font=F_SM_B)
            self.draw_footer(d, [("F/X","Nav"),("ENT","Run"),("1","Iface"),("9","Vault"),("ESC","Back")])
        elif self.screen == "settings":
            self.draw_header(d, "SETTINGS & SENSORS")
            sa = self.cfg.get("show_all_tools", False)
            opts = [("Distance Units","FEET (ft)" if self.use_feet else "METERS (m)",C_GREEN),
                    ("ESP32-C5 Demo Mode","ON" if self.c5.demo_mode else "OFF",C_AMBER if self.c5.demo_mode else C_MUTED),
                    ("Geiger Audio Default","ON" if self.cfg.get("geiger_default") else "OFF",C_PURPLE),
                    ("Re-Probe Hardware",self.hw.band_label(),C_CYAN)]
            for i, (lb, vl, cl) in enumerate(opts):
                y = 23+i*21; s = (i == self.settings_idx)
                d.rounded_rectangle((8,y,W-8,y+19), radius=4, fill=C_CARD_SEL if s else C_CARD, outline=cl if s else C_BORDER)
                d.text((15,y+4), lb, fill=C_TEXT, font=F_XS_B if s else F_XS); d.text((W-108,y+4), vl[:15], fill=cl, font=F_XS_B)
            d.text((10,108), f"SENSORS (CAM:{'Y' if self.hw.caps.get('cam') else '-'} C5:{'Y' if self.hw.caps.get('esp32c5') else '-'} GPS:{'Y' if self.hw.caps.get('gps') else '-'}):", fill=C_MUTED, font=F_XS_B)
            for idx, (lb, ok) in enumerate([("2.4G",self.hw.caps["wifi_24"]),("5G",self.hw.caps["wifi_5"]),("6G",self.hw.caps["wifi_6"]),
                ("MON",self.hw.caps["monitor"]),("BLE",self.hw.caps["ble"]),("GPS",self.hw.caps["gps"]),("LoRa",self.hw.caps["lora"]),
                ("SubG",self.hw.caps["subghz"]),("NFC",self.hw.caps["nfc"]),("IMU",self.hw.caps["imu"])]):
                r, c = divmod(idx, 5); px, py = 8+c*61, 120+r*15
                d.rounded_rectangle((px,py,px+56,py+13), radius=3, fill=(18,48,36) if ok else C_CARD, outline=C_GREEN if ok else C_BORDER)
                d.text((px+5,py+1), f"{lb}:{'Y' if ok else '-'}", fill=C_GREEN if ok else C_MUTED, font=F_XS_B)
            self.draw_footer(d, [("F/X","Nav"),("ENT","Toggle"),("R","Probe"),("9","Vault"),("ESC","Back")])
        elif self.screen == "system":
            self.draw_header(d, "SYSTEM STATUS")
            s = self.sys_data; temp, used, tot, batt = s.get("temp",0.0), s.get("mem_used",0), s.get("mem_tot",512), s.get("batt")
            d.rounded_rectangle((8,25,110,68), radius=6, fill=C_CARD, outline=C_BORDER)
            d.text((14,30), "CPU TEMP", fill=C_MUTED, font=F_XS_B); d.text((14,44), f"{temp:.1f} C", fill=C_RED if temp>70 else C_GREEN, font=F_LG_B)
            d.rounded_rectangle((116,25,224,68), radius=6, fill=C_CARD, outline=C_BORDER)
            d.text((122,30), f"RAM {used}/{tot}M", fill=C_MUTED, font=F_XS_B)
            d.rounded_rectangle((122,48,216,58), radius=3, fill=C_BG); d.rounded_rectangle((122,48,122+max(4,int(94*min(1.0,used/max(1,tot)))),58), radius=3, fill=C_CYAN)
            d.rounded_rectangle((230,25,W-8,68), radius=6, fill=C_CARD, outline=C_BORDER)
            d.text((236,30), "BATTERY", fill=C_MUTED, font=F_XS_B); d.text((236,44), f"{batt}%" if batt is not None else "USB", fill=C_GREEN, font=F_LG_B)
            d.rounded_rectangle((8,74,W-8,H-23), radius=6, fill=C_CARD, outline=C_BORDER)
            d.text((14,79), f"IFACES ({self.hw.band_label()})  SIGS:{self.store.count()} IGN:{len(self.ignored_macs)}", fill=C_MUTED, font=F_XS_B)
            for i, (ifn, ip, md) in enumerate(s.get("ifaces",[])): d.text((14,94+i*16), f"{ifn:<10} {ip:<15} {md}", fill=C_TEXT, font=F_MONO)
            self.draw_footer(d, [("R","Refresh"),("0h","RstIgn"),("9","Vault"),("ESC","Back")])

        if self.busy:
            d.rounded_rectangle((44,58,W-44,112), radius=8, fill=C_BAR, outline=C_CYAN, width=2)
            d.text((58,72), self.busy_msg[:28], fill=C_TEXT, font=F_MD_B)
            if self.map_engine.dl_status:
                d.text((58,90), self.map_engine.dl_status[:28], fill=C_AMBER, font=F_XS_B)
        self.fb.present(img); self.dirty = False

    # ==================== INPUT HANDLERS ====================
    def _handle_vault_key(self, code, val):
        up, down = code in (ecodes.KEY_UP, ecodes.KEY_F), code in (ecodes.KEY_DOWN, ecodes.KEY_X)
        short, hold = (val == 1), (val == 3)
        ok_s = code in (ecodes.KEY_ENTER, ecodes.KEY_KPENTER, ecodes.KEY_SPACE) and short
        ok_h = code in (ecodes.KEY_ENTER, ecodes.KEY_KPENTER, ecodes.KEY_SPACE) and hold
        back = (code in (ecodes.KEY_ESC, ecodes.KEY_BACKSPACE) and val == 1) or (code == ecodes.KEY_ESC and hold)

        if self.vault_search_mode:
            if code == ecodes.KEY_BACKSPACE and val == 1:
                self.vault_search_q = self.vault_search_q[:-1]; self.vault_idx = 0
            elif code == ecodes.KEY_ESC and val == 1:
                self.vault_search_q = ""; self.vault_search_mode = False; self.keys.text_mode = False
            elif code in (ecodes.KEY_ENTER, ecodes.KEY_KPENTER) and val == 1:
                self.vault_search_mode = False; self.keys.text_mode = False
            elif val == 1 and code in KEY_CHARS and len(self.vault_search_q) < 20:
                self.vault_search_q += KEY_CHARS[code]; self.vault_idx = 0
            return

        if back:
            if self.vault_detail: self.vault_detail = False
            else: self.vault_open = False
            return

        if code == ecodes.KEY_Q and short:
            self.vault_tab = (self.vault_tab - 1) % len(VAULT_TABS); self.vault_idx = 0; self.vault_detail = False; return
        if code == ecodes.KEY_E and short:
            self.vault_tab = (self.vault_tab + 1) % len(VAULT_TABS); self.vault_idx = 0; self.vault_detail = False; return
        if code in (ecodes.KEY_A, ecodes.KEY_SLASH):
            if hold: self.vault_search_q = ""; self.vault_idx = 0; self.notify("Search cleared")
            elif short: self.vault_search_mode = True; self.keys.text_mode = True
            return
        if (code == ecodes.KEY_3 and hold) or (code == ecodes.KEY_U and short):
            self.toggle_units(); return

        items = self._vault_items()
        if not items: return
        if up: self.vault_idx = (self.vault_idx - 1) % len(items); return
        if down: self.vault_idx = (self.vault_idx + 1) % len(items); return

        it = items[self.vault_idx % len(items)]
        mac = it["mac"]
        tab = VAULT_TABS[self.vault_tab]

        if code == ecodes.KEY_I and short:
            self.vault_detail = not self.vault_detail
        elif (code == ecodes.KEY_3 and short) or (code == ecodes.KEY_S and short):
            if mac not in self.profiles:
                self.save_profile(self._make_target_dict(it))
            self.profiles[mac]["starred"] = not bool(self.profiles[mac].get("starred"))
            self.pinned.add(mac); self.save_cfg()
            self.notify(f"{'Starred ★' if self.profiles[mac]['starred'] else 'Unstarred'}: {it['name'][:14]}")
        elif code == ecodes.KEY_4:
            if hold:
                self.vault_open = False; self.isolated = False; self.sync_scan_targets()
                self.open_screen("radar", radar_layer="FLAGGED")
            elif short:
                self.toggle_flag(it)
        elif code == ecodes.KEY_5:
            if hold or (short and mac in self.pinned):
                self.open_note_editor(it)
            elif short:
                self.toggle_pin(it)
        elif code == ecodes.KEY_6:
            if hold:
                self.isolated = False; self.sync_scan_targets(); self.notify("Wide Net Restored")
            elif short:
                self.toggle_target(it)
        elif code == ecodes.KEY_7:
            if hold:
                self.vault_open = False
                self.set_single_target(it)
                self.open_screen("radar", radar_layer="ALL", radar_view=1)
            elif short:
                self.tag_gps_coords(it)
        elif code == ecodes.KEY_0 or (code == ecodes.KEY_D and short):
            if code == ecodes.KEY_0 and hold:
                self.restore_ignored()
            elif tab == "IGNORED":
                self.toggle_ignore_mac(mac, it["name"])
            elif tab == "FLAGGED":
                self.flagged.discard(mac); self.save_cfg(); self.notify(f"Unflagged {it['name'][:14]}")
            elif tab == "TARGETS":
                self.global_targets = [t for t in self.global_targets if (t.get("mac") or "").upper() != mac]
                if not self.global_targets: self.isolated = False
                self.sync_scan_targets(); self.save_cfg(); self.notify("Removed target")
            else:
                self.pinned.discard(mac); self.profiles.pop(mac, None); self.save_cfg()
                self.vault_detail = False; self.notify("Deleted from Vault")
        elif ok_h or (code == ecodes.KEY_H and short):
            self.vault_open = False
            self.set_single_target(it)
            self.jump_to_hunt(hunt_view=0)
        elif ok_s or (code == ecodes.KEY_J and short):
            self.vault_open = False
            self.set_single_target(it)
            v = 1 if it["gps_lat"] is not None else 0
            self.open_screen("radar", radar_layer="ALL", radar_view=v)

    def handle_key(self, code, val):
        up, down = code in (ecodes.KEY_UP, ecodes.KEY_F), code in (ecodes.KEY_DOWN, ecodes.KEY_X)
        left, right = code in (ecodes.KEY_LEFT, ecodes.KEY_Z), code in (ecodes.KEY_RIGHT, ecodes.KEY_C)
        short, hold = (val == 1), (val == 3)
        ok_s = code in (ecodes.KEY_ENTER, ecodes.KEY_KPENTER, ecodes.KEY_SPACE) and short
        ok_h = code in (ecodes.KEY_ENTER, ecodes.KEY_KPENTER, ecodes.KEY_SPACE) and hold
        back = (code in (ecodes.KEY_ESC, ecodes.KEY_BACKSPACE) and val == 1) or (code == ecodes.KEY_ESC and hold)

        # 1. Text-entry intercepts (inline Notes editor & Spectrum Dev search)
        if self.note_edit_active:
            if code == ecodes.KEY_BACKSPACE and val == 1:
                self.note_edit_buf = self.note_edit_buf[:-1]
            elif code == ecodes.KEY_ESC and val == 1:
                self.note_edit_active = False; self.keys.text_mode = False; self.notify("Edit cancelled")
            elif code in (ecodes.KEY_ENTER, ecodes.KEY_KPENTER) and val == 1:
                if self.note_edit_key in self.profiles:
                    self.profiles[self.note_edit_key]["notes"] = self.note_edit_buf.strip()
                    self.save_cfg(); self.notify("Details saved")
                self.note_edit_active = False; self.keys.text_mode = False
            elif val == 1 and code in KEY_CHARS and len(self.note_edit_buf) < 96:
                self.note_edit_buf += KEY_CHARS[code]
            elif val == 1 and code == ecodes.KEY_COMMA and len(self.note_edit_buf) < 96:
                self.note_edit_buf += ","
            elif val == 1 and code == ecodes.KEY_SLASH and len(self.note_edit_buf) < 96:
                self.note_edit_buf += "/"
            self.dirty = True; return

        if self.screen == "spectrum" and self.spec_mod and self.spec_mod.search_mode and not self.vault_open:
            if code == ecodes.KEY_BACKSPACE and val == 1:
                self.spec_mod.search_query = self.spec_mod.search_query[:-1]; self.dirty = True; return
            if code == ecodes.KEY_ESC and val == 1:
                self.spec_mod.search_query = ""; self.spec_mod.search_mode = False
                self.keys.text_mode = False; self.dirty = True; return
            self.spec_mod.handle_key(code, val); self.dirty = True; return

        if self.vault_open and self.vault_search_mode:
            self._handle_vault_key(code, val); self.dirty = True; return

        # 2. GLOBAL KEY 9: Short = Toggle Vault from ANY screen, Hold = Jump to Home
        if code == ecodes.KEY_9:
            if hold:
                self.vault_open = False; self.nav_stack.clear()
                self.unload_views(); self.screen = "home"
            elif short:
                self.vault_open = not self.vault_open
                self.vault_detail = False
                if self.vault_open and not self.flagged and self.pinned:
                    self.vault_tab = 1
            self.dirty = True; return

        if self.vault_open:
            self._handle_vault_key(code, val); self.dirty = True; return

        if self.busy: return

        # 3. Screen-specific back handling (overlays first, then funnel step-back)
        if self.screen == "radar" and self.radar_mod and back:
            if self.radar_mod.cal_mode: self.radar_mod.cal_mode = False; self.dirty = True; return
            if self.radar_mod.router_picker: self.radar_mod.router_picker = False; self.dirty = True; return
            if self.radar_mod.show_profile: self.radar_mod.show_profile = False; self.dirty = True; return

        if self.screen == "home":
            if back: self.running = False; return
            if (code == ecodes.KEY_3 and hold) or (code == ecodes.KEY_U and short):
                self.toggle_units(); self.dirty = True; return
            idx = self.home_idx
            if left:
                if idx in (0, 1): self.home_idx = 1 - idx
                elif idx in (2, 3, 4): self.home_idx = 2 + ((idx - 2 - 1) % 3)
                else: self.home_idx = 5 + ((idx - 5 - 1) % 3)
            elif right:
                if idx in (0, 1): self.home_idx = 1 - idx
                elif idx in (2, 3, 4): self.home_idx = 2 + ((idx - 2 + 1) % 3)
                else: self.home_idx = 5 + ((idx - 5 + 1) % 3)
            elif down:
                if idx == 0: self.home_idx = 2
                elif idx == 1: self.home_idx = 4
                elif idx in (2, 3, 4): self.home_idx = idx + 3
                elif idx in (5, 6): self.home_idx = 0
                else: self.home_idx = 1
            elif up:
                if idx == 0: self.home_idx = 5
                elif idx == 1: self.home_idx = 7
                elif idx in (2, 3): self.home_idx = 0
                elif idx == 4: self.home_idx = 1
                else: self.home_idx = idx - 3
            elif ok_s:
                self.nav_stack.clear()
                if idx == 0:
                    # Dedicated RADAR button: Flagged-first if user has flagged signals, else ALL
                    self.isolated = False; self.sync_scan_targets()
                    self.open_screen("radar", radar_layer=("FLAGGED" if self.flagged else "ALL"), radar_view=0)
                elif idx == 1:
                    # Dedicated SPECTRUM button: Flagged-first if flagged & not demo, else ALL
                    self.isolated = False; self.sync_scan_targets()
                    use_flg = bool(self.flagged) and not self.c5.demo_mode
                    self.open_screen("spectrum", spec_pane=7, flagged_only=use_flg)
                elif idx == 2: self.open_screen("funnel_surv")
                elif idx == 3: self.open_screen("funnel_dev")
                elif idx == 4:
                    self.isolated = False; self.sync_scan_targets()
                    self.open_screen("radar", radar_layer="BIO", radar_view=2)
                elif idx == 5: self.open_screen("funnel_radios")
                elif idx == 6: self.open_screen("funnel_tools")
                elif idx == 7: self.vault_open = True
            self.dirty = True; return

        if back:
            self.go_back(); return

        # 4. Delegate active full modules
        if self.screen == "spectrum" and self.spec_mod:
            self.spec_mod.handle_key(code, val); self.dirty = True; return
        if self.screen == "radar" and self.radar_mod:
            self.radar_mod.handle_key(code, val); self.dirty = True; return

        # Global m/ft toggle on all menu screens
        if (code == ecodes.KEY_3 and hold) or (code == ecodes.KEY_U and short):
            self.toggle_units(); self.dirty = True; return

        # 5. Funnel Menus (3x2 grid nav)
        if self.screen in ("funnel_surv", "funnel_dev", "funnel_radios", "funnel_tools"):
            if left:  self.funnel_idx = (self.funnel_idx - 1) % 6
            elif right: self.funnel_idx = (self.funnel_idx + 1) % 6
            elif up or down: self.funnel_idx = (self.funnel_idx + 3) % 6
            elif self.screen == "funnel_surv":
                code_c, _, _, _, cats = SURV_CARDS[self.funnel_idx]
                if ok_s:
                    self.isolated = False; self.sync_scan_targets()
                    self.open_screen("spectrum", spec_pane=8, dev_filter_code=code_c, flagged_only=False)
                elif ok_h or (code == ecodes.KEY_H and short):
                    hits = self._surv_hits(cats)
                    if hits: self.set_single_target(hits[0]); self.jump_to_hunt(hunt_view=1)
                    else: self.notify("No active hit in category")
                elif code == ecodes.KEY_J and short:
                    self.isolated = False; self.sync_scan_targets()
                    self.open_screen("radar", radar_layer=code_c, radar_view=0)
                elif code == ecodes.KEY_4 and short:
                    hits = self._surv_hits(cats)
                    if hits: self.toggle_flag(hits[0])
                    else: self.notify("No hit to flag")
            elif self.screen == "funnel_dev":
                code_c = DEV_CARDS[self.funnel_idx][0]
                if ok_s:
                    self.isolated = False; self.sync_scan_targets()
                    self.open_screen("spectrum", spec_pane=8, dev_filter_code=code_c, flagged_only=False)
                elif code == ecodes.KEY_J and short:
                    self.isolated = False; self.sync_scan_targets()
                    lay = code_c if code_c in ("DRONE", "ALL") else "ALL"
                    self.open_screen("radar", radar_layer=lay, radar_view=0)
            elif self.screen == "funnel_radios":
                code_r = RADIO_CARDS[self.funnel_idx][0]
                if code == ecodes.KEY_R and short:
                    self.start_worker("Probing radios...", self._reprobe_hw)
                elif ok_s:
                    if code_r == "C5":
                        if not self.hw.caps.get("esp32c5"):
                            self.c5.demo_mode = True
                            self.notify("No C5 USB — Demo Mode ON")
                        self.open_screen("spectrum", spec_pane=7, spec_source="C5", flagged_only=False)
                    elif code_r == "IR":
                        self.notify(f"IR: {self.hw.caps.get('ir_dev') or 'No /dev/lirc*'}")
                    else:
                        self.open_screen("spectrum", spec_pane=7, spec_source=code_r, flagged_only=False)
            elif self.screen == "funnel_tools":
                if ok_s:
                    self.open_screen(TOOL_CARDS[self.funnel_idx][0])
            self.dirty = True; return

        # 6. Utility & Tool Screens
        if self.screen == "map_cache":
            if ok_s or (code == ecodes.KEY_7 and (short or hold)):
                self._cache_map_area()
            elif code == ecodes.KEY_J and short:
                self.open_screen("radar", radar_layer=("FLAGGED" if self.flagged else "ALL"), radar_view=1)
        elif self.screen == "sniff":
            if code == ecodes.KEY_1 and short:
                self.ifaces = get_wifi_ifaces(); self.iface_idx = (self.iface_idx + 1) % len(self.ifaces)
                self.iface_mode = get_iface_mode(self.iface); self.notify(f"IF: {self.iface} ({self.iface_mode})")
            elif ok_s: self.toggle_sniff()
            elif code == ecodes.KEY_M and short: self.start_worker("Switching mode...", self.toggle_monitor_iface)
        elif self.screen == "lan":
            cur = self.lan_list if self.lan_mode == 0 else (self.port_results if self.lan_mode == 1 else self.mdns_results)
            if up and cur: self.list_idx = (self.list_idx - 1) % len(cur)
            elif down and cur: self.list_idx = (self.list_idx + 1) % len(cur)
            elif code in (ecodes.KEY_Q, ecodes.KEY_E, ecodes.KEY_T) and short:
                self.lan_mode = (self.lan_mode + (-1 if code == ecodes.KEY_Q else 1)) % 3; self.list_idx = 0
            elif code == ecodes.KEY_R and short: self.start_worker("Running LAN audit...", self.run_lan_audit)
        elif self.screen == "shield":
            if code == ecodes.KEY_1 and short:
                self.ifaces = get_wifi_ifaces(); self.iface_idx = (self.iface_idx + 1) % len(self.ifaces)
                self.iface_mode = get_iface_mode(self.iface); self.notify(f"IF: {self.iface} ({self.iface_mode})")
            elif up: self.shield_idx = (self.shield_idx - 1) % 4
            elif down: self.shield_idx = (self.shield_idx + 1) % 4
            elif ok_s:
                if self.shield_idx == 0: self.start_worker("Updating firewall...", self.toggle_stealth)
                elif self.shield_idx == 1: self.start_worker("Switching mode...", self.toggle_monitor_iface)
                elif self.shield_idx == 2: self.start_worker("Randomizing MAC...", self.randomize_mac)
                elif self.shield_idx == 3: self.notify(f"{self.iface} UP" if ensure_iface_up(self.iface) else "UP failed")
        elif self.screen == "settings":
            if up: self.settings_idx = (self.settings_idx - 1) % 4
            elif down: self.settings_idx = (self.settings_idx + 1) % 4
            elif code == ecodes.KEY_R and short: self.start_worker("Probing hardware...", self._reprobe_hw)
            elif ok_s:
                if self.settings_idx == 0: self.toggle_units()
                elif self.settings_idx == 1:
                    self.c5.demo_mode = not self.c5.demo_mode
                    self.notify("ESP32-C5 Demo ON" if self.c5.demo_mode else "ESP32-C5 Demo OFF")
                elif self.settings_idx == 2:
                    self.cfg["geiger_default"] = not self.cfg.get("geiger_default", False); self.save_cfg()
                    self.notify(f"Geiger: {'ON' if self.cfg['geiger_default'] else 'OFF'}")
                elif self.settings_idx == 3: self.start_worker("Probing hardware...", self._reprobe_hw)
        elif self.screen == "system":
            if code == ecodes.KEY_R and short: self.refresh_system(); self.notify("Refreshed")
            elif code == ecodes.KEY_0 and hold: self.restore_ignored()
        self.dirty = True

    def _reprobe_hw(self):
        self.hw.refresh(); self.compass.probe(); self.ifaces = get_wifi_ifaces(); self.iface_mode = get_iface_mode(self.iface)
        if self.hw.caps.get("gps") and not self.gps.running:
            self.gps.start(self.hw.caps.get("gps_dev", ""))
            self.store.gps_provider = lambda: (self.gps.fix, self.gps.lat, self.gps.lon)
        if self.hw.caps.get("esp32c5") and not self.c5.running:
            self.c5.start(self.hw.caps.get("c5_dev", ""))
        self.scan_mgr.stop()
        self.scan_mgr = ScanManager(self.store, self.hw.caps)
        self.scan_mgr.start(enable_subg=bool(self.hw.caps.get("subghz")))
        self.notify(f"Probed: {self.hw.band_label()}")

    def run(self):
        last_tick, last_spec = 0.0, 0.0
        try:
            while self.running:
                now = time.monotonic()
                if self.spec_mod and not self.note_edit_active and (now - last_spec >= 0.10):
                    self.spec_mod.tick()
                    last_spec = now
                    self.dirty = True
                if (self.busy or (self.screen == "sniff" and self.sniff_proc) or
                    (self.screen in ("funnel_surv", "funnel_dev") and now - last_tick > 0.6) or
                    (now - last_tick > 1.0)):
                    self.dirty = True; last_tick = now
                    if self.screen == "system": self.refresh_system()
                if self.dirty: self.render()
                poll_t = 0.025 if (self.radar_mod or self.note_edit_active) else (0.04 if (self.spec_mod or self.busy) else 0.08)
                for code, val in self.keys.poll(poll_t):
                    self.handle_key(code, val)
        finally:
            self.unload_views()
            self.scan_mgr.stop()
            self.c5.stop()
            self.gps.stop()
            if self.sniff_proc and self.sniff_proc.poll() is None: self.sniff_proc.terminate()
            self.compass.close(); self.keys.close(); self.fb.close()

def main():
    try: WaveHunterApp().run()
    except Exception:
        with open(LOG_FILE, "w") as f: traceback.print_exc(file=f)
        sys.exit(1)

if __name__ == "__main__":
    main()