#!/usr/bin/env python3
"""Wave Hunter v1.0 — Passive Multi-Sensor RF Spectrum, Origin Radar & BioRadar Suite."""
import concurrent.futures, datetime, json, os, re, shutil, signal, socket
import subprocess, sys, threading, time, traceback
from PIL import Image, ImageDraw
from evdev import ecodes

from signatures import RADAR_LAYERS, oui_lookup
from scanners import (
    DeviceStore, ScanManager, run_cmd, get_wifi_ifaces, get_iface_mode,
    ensure_iface_up, get_default_net, do_lan_scan,
)
from core import (
    LOG_FILE, CFG_FILE, CAP_DIR, W, H,
    C_BG, C_BAR, C_CARD, C_CARD_SEL, C_BORDER, C_CYAN, C_GREEN, C_AMBER, C_RED,
    C_PURPLE, C_BLUE, C_TEAL, C_PINK, C_ORANGE, C_ALIEN_HI, C_TEXT, C_MUTED,
    F_XS, F_XS_B, F_SM, F_SM_B, F_MD, F_MD_B, F_LG_B, F_MONO,
    Framebuffer, Keypad, HardwareProbe, CompassSensor, PcapMonitor,
    free_ram, draw_loading_screen, get_iface_state, set_iface_mode,
    check_stealth_active, fmt_dist,
)
from spectrum import WaveSpectrum
from radar import WaveRadar

class WaveHunterApp:
    ALL_MODULES = [
        ("Spectrum",   "7/8/9",    C_CYAN,        "spectrum",   "wifi"),
        ("WaveRadar",  "M314/HUD", C_GREEN,       "radar",      "wifi"),
        ("Categories", "RadarLay", C_PINK,        "categories", "wifi"),
        ("Profiles",   "Pin/Tgt",  C_AMBER,       "profiles",   None),
        ("Sniff",      "PCAP",     C_RED,         "sniff",      "wifi"),
        ("LAN Audit",  "Ports",    C_TEAL,        "lan",        None),
        ("Shield",     "Stealth",  C_BLUE,        "shield",     None),
        ("Settings",   "m/ft/HW",  (185,205,230), "settings",   None),
        ("System",     "Status",   (140,195,255), "system",     None),
        ("GPS Drive",  "NMEA",     C_GREEN,       "gps",        "gps"),
        ("LoRa Mesh",  "Nodes",    C_ORANGE,      "lora",       "lora"),
        ("Sub-GHz",    "SDR/ISM",  C_PINK,        "subghz",     "subghz"),
        ("NFC/RFID",   "Tags",     C_BLUE,        "nfc",        "nfc"),
        ("IR Bench",   "LIRC",     C_AMBER,       "ir",         "ir"),
    ]

    def __init__(self):
        os.makedirs(CAP_DIR, exist_ok=True)
        self.cfg = self._load_cfg()
        self.use_feet = bool(self.cfg.get("use_feet", False))
        self.pinned = set(k.upper() for k in self.cfg.get("pinned", []))
        self.flagged = set(k.upper() for k in self.cfg.get("flagged", []))
        self.profiles = self.cfg.get("profiles", {})
        self.global_targets = list(self.cfg.get("global_targets", []))
        self.target_idx = 0
        self.isolated = False

        self.fb = Framebuffer()
        draw_loading_screen(self.fb, "WAVE HUNTER v1.0", "Probing sensors & starting scanners...", 0.35)
        self.hw = HardwareProbe()
        self.compass = CompassSensor()
        self.keys = Keypad()

        self.ifaces = get_wifi_ifaces()
        self.iface_idx, self.iface_mode = 0, get_iface_mode(self.ifaces[0])
        self.stealth = check_stealth_active()

        # Quartermaster-grade shared parallel DeviceStore & ScanManager
        self.store = DeviceStore()
        self.scan_mgr = ScanManager(self.store, self.hw.caps)
        self.scan_mgr.start(enable_subg=bool(self.hw.caps.get("subghz")))

        self.running, self.screen, self.grid_idx, self.list_idx, self.dirty = True, "home", 0, 0, True
        self.busy, self.busy_msg, self.toast, self.toast_until = False, "", "", 0.0

        self.spec_mod = None
        self.radar_mod = None

        self.sniff_proc = self.pcap_mon = None
        self.sniff_file, self.sniff_start, self.sniff_err = "", 0.0, ""
        self.lan_mode, self.lan_list, self.port_results, self.mdns_results = 0, [], [], []
        self.shield_idx, self.settings_idx, self.sys_data = 0, 0, {}
        self.prof_detail = False

    def _load_cfg(self):
        d = {"show_all_tools":False,"geiger_default":False,"use_feet":False,"pinned":[],"flagged":[],"profiles":{},"global_targets":[]}
        try:
            if os.path.exists(CFG_FILE): d.update(json.load(open(CFG_FILE)))
        except Exception: pass
        return d

    def save_cfg(self):
        self.cfg["use_feet"] = self.use_feet
        self.cfg["pinned"] = sorted(self.pinned)
        self.cfg["flagged"] = sorted(self.flagged)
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

    def _make_target_dict(self, dev):
        mac = (dev.get("mac") or dev.get("ip") or "").upper()
        stored = self.store.get(mac) or dev
        return {
            "type": stored.get("type", dev.get("type", "WIFI")),
            "mac": mac,
            "name": stored.get("ssid") or dev.get("name") or mac,
            "ip": stored.get("ip", dev.get("ip", "")),
            "freq": float(stored.get("freq") or dev.get("freq") or 2412.0),
            "band": stored.get("band") or dev.get("band", "2.4"),
            "chan": int(stored.get("chan") or dev.get("chan") or 0),
            "sec": stored.get("sec", dev.get("sec", "")),
            "vendor": stored.get("vendor") or dev.get("vendor") or oui_lookup(mac),
            "cls": stored.get("cls") or dev.get("cls", "RF"),
            "dbm": stored.get("dbm", dev.get("dbm")),
            "ports": list(stored.get("ports") or dev.get("ports") or []),
            "guess": stored.get("guess") or dev.get("guess", ""),
            "evidence": list(stored.get("evidence") or dev.get("evidence") or []),
        }

    def toggle_target(self, dev):
        if not dev: return
        mac = (dev.get("mac") or dev.get("ip") or "").upper()
        if not mac: return
        idx = next((i for i, t in enumerate(self.global_targets) if (t.get("mac") or "").upper() == mac), -1)
        if idx >= 0:
            self.global_targets.pop(idx)
            if not self.global_targets:
                self.isolated = False
            self.sync_scan_targets(); self.save_cfg()
            self.notify(f"Target removed ({len(self.global_targets)} left)")
        else:
            self.flagged.add(mac)
            td = self._make_target_dict(dev)
            self.global_targets.append(td)
            self.target_idx = len(self.global_targets) - 1
            self.isolated = True
            self.sync_scan_targets(); self.save_cfg()
            self.notify(f"ISO LOCK #{len(self.global_targets)}: {td['name'][:12]}")

    def toggle_flag(self, dev):
        if not dev: self.notify("No signal selected"); return
        k = (dev.get("mac") or dev.get("ip") or "").upper()
        if not k: return
        if k in self.flagged:
            self.flagged.remove(k)
            self.global_targets = [t for t in self.global_targets if (t.get("mac") or "").upper() != k]
            if not self.global_targets: self.isolated = False
            self.sync_scan_targets(); self.save_cfg()
            self.notify(f"Unflagged: {(dev.get('ssid') or dev.get('name') or k)[:14]}")
        else:
            self.flagged.add(k); self.save_cfg()
            self.notify(f"Flagged: {(dev.get('ssid') or dev.get('name') or k)[:14]}")

    def toggle_pin(self, dev):
        if not dev: self.notify("No signal selected"); return
        k = (dev.get("mac") or dev.get("ip") or "").upper()
        if not k: return
        if k in self.pinned:
            self.pinned.remove(k); self.save_cfg(); self.notify("Unpinned")
        else:
            td = self._make_target_dict(dev)
            self.save_profile({
                "id": td["name"][:12], "name": td["name"], "mac": td["mac"], "source": "Spectrum",
                "type": td["type"], "freq": td["freq"], "band": td["band"], "chan": td["chan"],
                "vendor": td["vendor"], "dbm": td["dbm"], "evidence": td["evidence"], "bt_devs": [],
            })

    def save_profile(self, prof):
        k = (prof.get("mac") or prof.get("id") or "").upper()
        if not k: return
        self.pinned.add(k)
        self.profiles[k] = prof
        self.save_cfg()
        self.notify(f"Saved Profile: {prof.get('name', k)[:14]}")

    @property
    def iface(self): return self.ifaces[self.iface_idx % len(self.ifaces)]

    def dongle_iface(self):
        def_if = get_default_net()[0]
        for ifn in self.ifaces:
            if ifn != def_if: return ifn
        return self.ifaces[0]

    def visible_modules(self):
        if self.cfg.get("show_all_tools"): return list(self.ALL_MODULES)
        return [m for m in self.ALL_MODULES if m[4] is None or self.hw.caps.get(m[4], False)]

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
        self.save_cfg()
        free_ram()

    def open_screen(self, target, radar_layer=None, spec_pane=7):
        self.unload_views()
        self.screen, self.list_idx, self.prof_detail, self.dirty = target, 0, False, True
        if target == "spectrum":
            self.spec_mod = WaveSpectrum(self)
            self.spec_mod.pane = spec_pane
            self.spec_mod.start()
        elif target == "radar":
            self.radar_mod = WaveRadar(self)
            if radar_layer: self.radar_mod.set_layer(radar_layer)
            self.radar_mod.start()
        elif target == "lan" and not self.lan_list:
            self.start_worker("Scanning LAN...", self.run_lan_audit)
        elif target == "system":
            self.refresh_system()

    def jump_to_radar(self, layer_code=None):
        self.open_screen("radar", radar_layer=layer_code)

    def jump_to_hunt(self):
        self.open_screen("spectrum", spec_pane=9)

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

    def draw_header(self, d, title, pill=None):
        d.rectangle((0,0,W,20), fill=C_BAR); d.line((0,20,W,20), fill=C_BORDER)
        d.text((6,4), title[:24], fill=C_CYAN, font=F_MD_B)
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

    def _icon(self, d, k, cx, cy, col):
        if k == "spectrum":
            for i, bh in enumerate((6,14,17,9,13)): d.rectangle((cx-10+i*5, cy+8-bh, cx-7+i*5, cy+8), fill=col)
        elif k == "radar":
            d.pieslice((cx-10,cy-6,cx+10,cy+14), 210, 330, outline=col, width=2); d.ellipse((cx-2,cy-1,cx+2,cy+3), fill=C_ALIEN_HI)
        elif k == "categories":
            d.ellipse((cx-8,cy-8,cx+8,cy+8), outline=col, width=2); d.line((cx-8,cy,cx+8,cy), fill=col); d.line((cx,cy-8,cx,cy+8), fill=col)
        elif k == "profiles":
            d.ellipse((cx-5,cy-7,cx+5,cy+1), outline=col, width=2); d.arc((cx-9,cy+1,cx+9,cy+12), 180, 360, fill=col, width=2)
        elif k == "sniff":
            d.ellipse((cx-7,cy-7,cx+7,cy+7), outline=col, width=2); d.ellipse((cx-3,cy-3,cx+3,cy+3), fill=C_RED if self.sniff_proc else col)
        elif k == "shield":
            d.polygon([(cx,cy-8),(cx+7,cy-5),(cx+6,cy+3),(cx,cy+8),(cx-6,cy+3),(cx-7,cy-5)], outline=col, fill=col if self.stealth else None)
        else:
            d.rounded_rectangle((cx-7,cy-7,cx+7,cy+7), radius=2, outline=col, width=2); d.rectangle((cx-3,cy-3,cx+3,cy+3), fill=col)

    def render(self):
        img = Image.new("RGB", (W, H), C_BG)
        d = ImageDraw.Draw(img)

        if self.screen == "spectrum" and self.spec_mod:
            self.spec_mod.render(img, d)
        elif self.screen == "radar" and self.radar_mod:
            self.radar_mod.render(img, d)
        elif self.screen == "home":
            mods = self.visible_modules(); self.grid_idx = min(self.grid_idx, max(0, len(mods)-1))
            pg, pgs = self.grid_idx // 9, max(1, (len(mods)+8)//9)
            self.draw_header(d, f"WAVE HUNTER [{pg+1}/{pgs}]")
            for sl, (ttl, sub, col, k, req) in enumerate(mods[pg*9:(pg+1)*9]):
                idx = pg*9 + sl; r, c = divmod(sl, 3); x1, y1 = 8+c*103, 24+r*45
                sel = (idx == self.grid_idx); ok = (req is None or self.hw.caps.get(req, False)); ec = col if ok else C_MUTED
                d.rounded_rectangle((x1,y1,x1+98,y1+40), radius=6, fill=C_CARD_SEL if sel else C_CARD, outline=ec if sel else C_BORDER, width=2 if sel else 1)
                self._icon(d, k, x1+17, y1+20, ec); d.text((x1+33,y1+8), ttl[:10], fill=C_TEXT if ok else C_MUTED, font=F_SM_B)
                st = "NO HW" if not ok else (f"{len(self.profiles)} SAV" if k=="profiles" else ("ON" if (k=="shield" and self.stealth) else ("REC" if (k=="sniff" and self.sniff_proc) else sub)))
                d.text((x1+33,y1+22), st[:10], fill=ec if sel else C_MUTED, font=F_XS)
            self.draw_footer(d, [("ZCXF","Nav"),("ENT","Open"),("U","m/ft"),("ESC","Exit")])

        elif self.screen == "categories":
            self.draw_header(d, "RADAR CATEGORY LAYERS")
            snap = self.store.snapshot(max_age=60.0)
            rows = []
            for code, name, col in RADAR_LAYERS:
                if code == "BIO": cnt_s = "LIVE"
                elif code == "ALL": cnt_s = f"{len(snap)} sigs"
                elif code == "ALERTS": cnt_s = f"{sum(1 for x in snap if x.get('alert'))} hits"
                elif code == "ALPR": cnt_s = f"{sum(1 for x in snap if x.get('category') in ('ALPR','AXON'))} hits"
                else: cnt_s = f"{sum(1 for x in snap if x.get('category') == code)} hits"
                rows.append((code, name, col, cnt_s))
            self.draw_list(d, rows, lambda dd, it, y, s: self._draw_pair(dd, f"[{it[0]}] {it[1]}", f"Active: {it[3]}  — ENTER to hunt on Radar", it[2], y, s))
            self.draw_footer(d, [("F/X","Pick"),("ENT","Open Radar"),("U","m/ft"),("ESC","Back")])

        elif self.screen == "profiles":
            profs = list(self.profiles.values())
            self.draw_header(d, f"SAVED PROFILES ({len(profs)})")
            if not profs:
                d.text((34,66), "No pinned profiles yet.", fill=C_TEXT, font=F_MD_B)
                d.text((34,86), "Press 5/P in Spectrum or Radar", fill=C_MUTED, font=F_SM)
            elif self.prof_detail:
                p = profs[self.list_idx % len(profs)]
                d.rounded_rectangle((8,23,W-8,H-21), radius=7, fill=C_CARD, outline=C_AMBER, width=2)
                d.text((14,28), f"{p.get('id','')} — {p.get('name','')[:14]} [{p.get('source','')}]", fill=C_AMBER, font=F_SM_B)
                d.text((14,44), f"MAC:{p.get('mac','')[:17]}  DIST:~{fmt_dist(p.get('dist'), self.use_feet)}", fill=C_CYAN, font=F_XS_B)
                d.text((14,58), f"EVIDENCE: {', '.join(p.get('evidence') or [])[:32] or 'Pinned'}", fill=C_GREEN, font=F_XS_B)
                d.text((14,74), "ATTACHED BLE / DETAILS:", fill=C_MUTED, font=F_XS_B)
                bts = p.get("bt_devs", [])
                if not bts: d.text((14,88), f"Vendor: {p.get('vendor','') or 'Unknown'}  Ch:{p.get('chan',0)}", fill=C_MUTED, font=F_MONO)
                for i, b in enumerate(bts[:3]): d.text((14,88+i*14), f"- {b.get('name','')[:12]} {b.get('mac','')}", fill=C_TEXT, font=F_MONO)
            else:
                self.draw_list(d, profs, lambda dd, it, y, s: self._draw_pair(dd, f"{it.get('name','')[:16]} ({it.get('source','')})", f"{it.get('mac','')} {it.get('vendor','')[:10]}", C_AMBER, y, s))
            self.draw_footer(d, [("ENT","Lock+Rdr"),("I","Detail"),("D","Del"),("ESC","Back")])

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
            self.draw_footer(d, [("ENT","Start/Stop"),("1","Iface"),("M","Mon/Mgd"),("ESC","Back")])

        elif self.screen == "lan":
            self.draw_header(d, f"LAN AUDIT [{['HOSTS','PORTS','mDNS'][self.lan_mode]}]")
            cur = self.lan_list if self.lan_mode == 0 else (self.port_results if self.lan_mode == 1 else self.mdns_results)
            if not cur and not self.busy: d.text((54,72), "Press R to run LAN audit", fill=C_MUTED, font=F_MD)
            elif self.lan_mode == 0: self.draw_list(d, cur, lambda dd, it, y, s: self._draw_pair(dd, it["ip"], f"{it['mac']} {it['vendor']}", C_GREEN, y, s))
            elif self.lan_mode == 1: self.draw_list(d, cur, lambda dd, it, y, s: self._draw_pair(dd, f"{it[0]}:{it[1]}", it[2] or "open", C_TEAL, y, s))
            else: self.draw_list(d, cur, lambda dd, it, y, s: self._draw_pair(dd, it[0], it[1], C_CYAN, y, s))
            self.draw_footer(d, [("T","Mode"),("R","Run"),("ESC","Back")])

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
            self.draw_footer(d, [("F/X","Nav"),("ENT","Run"),("1","Iface"),("ESC","Back")])

        elif self.screen == "settings":
            self.draw_header(d, "SETTINGS & SENSORS")
            sa = self.cfg.get("show_all_tools", False)
            opts = [("Distance Units","FEET (ft)" if self.use_feet else "METERS (m)",C_GREEN),
                    ("Tool Mode","ALL TOOLS ON" if sa else "SMART AUTO-HW",C_AMBER if sa else C_CYAN),
                    ("Geiger Audio Default","ON" if self.cfg.get("geiger_default") else "OFF",C_PURPLE),
                    ("Re-Probe Hardware",self.hw.band_label(),C_CYAN)]
            for i, (lb, vl, cl) in enumerate(opts):
                y = 23+i*21; s = (i == self.settings_idx)
                d.rounded_rectangle((8,y,W-8,y+19), radius=4, fill=C_CARD_SEL if s else C_CARD, outline=cl if s else C_BORDER)
                d.text((15,y+4), lb, fill=C_TEXT, font=F_XS_B if s else F_XS); d.text((W-108,y+4), vl[:15], fill=cl, font=F_XS_B)
            d.text((10,108), f"SENSORS (CAM:{'Y' if self.hw.caps.get('cam') else '-'} GPS:{'Y' if self.hw.caps.get('gps') else '-'}):", fill=C_MUTED, font=F_XS_B)
            for idx, (lb, ok) in enumerate([("2.4G",self.hw.caps["wifi_24"]),("5G",self.hw.caps["wifi_5"]),("6G",self.hw.caps["wifi_6"]),
                ("MON",self.hw.caps["monitor"]),("BLE",self.hw.caps["ble"]),("GPS",self.hw.caps["gps"]),("LoRa",self.hw.caps["lora"]),
                ("SubG",self.hw.caps["subghz"]),("NFC",self.hw.caps["nfc"]),("IMU",self.hw.caps["imu"])]):
                r, c = divmod(idx, 5); px, py = 8+c*61, 120+r*15
                d.rounded_rectangle((px,py,px+56,py+13), radius=3, fill=(18,48,36) if ok else C_CARD, outline=C_GREEN if ok else C_BORDER)
                d.text((px+5,py+1), f"{lb}:{'Y' if ok else '-'}", fill=C_GREEN if ok else C_MUTED, font=F_XS_B)
            self.draw_footer(d, [("F/X","Nav"),("ENT","Toggle"),("R","Probe"),("ESC","Back")])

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
            d.text((14,79), f"IFACES ({self.hw.band_label()})  SIGS:{self.store.count()}", fill=C_MUTED, font=F_XS_B)
            for i, (ifn, ip, md) in enumerate(s.get("ifaces",[])): d.text((14,94+i*16), f"{ifn:<10} {ip:<15} {md}", fill=C_TEXT, font=F_MONO)
            self.draw_footer(d, [("R","Refresh"),("1","Iface"),("ESC","Back")])

        else:
            self.draw_header(d, self.screen.upper())
            d.text((20,72), f"Use Spectrum (1=Radio) for {self.screen.upper()}", fill=C_CYAN, font=F_MD_B)
            self.draw_footer(d, [("ESC","Back")])

        if self.busy:
            d.rounded_rectangle((44,58,W-44,112), radius=8, fill=C_BAR, outline=C_CYAN, width=2)
            d.text((58,72), self.busy_msg[:28], fill=C_TEXT, font=F_MD_B)
        self.fb.present(img); self.dirty = False

    def handle_key(self, code, val):
        up, down = code in (ecodes.KEY_UP, ecodes.KEY_F), code in (ecodes.KEY_DOWN, ecodes.KEY_X)
        left, right = code in (ecodes.KEY_LEFT, ecodes.KEY_Z), code in (ecodes.KEY_RIGHT, ecodes.KEY_C)
        ok = code in (ecodes.KEY_ENTER, ecodes.KEY_KPENTER, ecodes.KEY_SPACE) and val == 1
        back = code in (ecodes.KEY_ESC, ecodes.KEY_BACKSPACE) and val == 1

        if self.screen == "home":
            mods = self.visible_modules(); n = len(mods)
            if left: self.grid_idx = (self.grid_idx - 1) % n
            elif right: self.grid_idx = (self.grid_idx + 1) % n
            elif up: self.grid_idx = (self.grid_idx - 3) % n
            elif down: self.grid_idx = (self.grid_idx + 3) % n
            elif val == 1 and code == ecodes.KEY_U: self.toggle_units()
            elif ok: self.open_screen(mods[self.grid_idx][3])
            elif back: self.running = False
            self.dirty = True; return

        if self.screen == "spectrum" and self.spec_mod and self.spec_mod.search_mode:
            if code == ecodes.KEY_BACKSPACE and val == 1:
                self.spec_mod.search_query = self.spec_mod.search_query[:-1]; self.dirty = True; return
            if code == ecodes.KEY_ESC and val == 1:
                self.spec_mod.search_query = ""; self.spec_mod.search_mode = False; self.dirty = True; return

        if self.screen == "radar" and self.radar_mod and back:
            if self.radar_mod.cal_mode: self.radar_mod.cal_mode = False; self.dirty = True; return
            if self.radar_mod.router_picker: self.radar_mod.router_picker = False; self.dirty = True; return
            if self.radar_mod.show_profile: self.radar_mod.show_profile = False; self.dirty = True; return
        if self.screen == "profiles" and self.prof_detail and back:
            self.prof_detail = False; self.dirty = True; return

        if back:
            self.unload_views(); self.screen = "home"; self.dirty = True; return
        if self.busy: return

        if self.screen == "spectrum" and self.spec_mod:
            self.spec_mod.handle_key(code, val); self.dirty = True; return
        if self.screen == "radar" and self.radar_mod:
            self.radar_mod.handle_key(code, val); self.dirty = True; return

        if val == 1 and code == ecodes.KEY_U:
            self.toggle_units(); self.dirty = True; return

        if val == 1 and code in (ecodes.KEY_1, ecodes.KEY_I) and self.screen not in ("profiles",):
            self.ifaces = get_wifi_ifaces(); self.iface_idx = (self.iface_idx + 1) % len(self.ifaces)
            self.iface_mode = get_iface_mode(self.iface); self.notify(f"IF: {self.iface} ({self.iface_mode})")
        elif self.screen == "categories":
            if up: self.list_idx = (self.list_idx - 1) % len(RADAR_LAYERS)
            elif down: self.list_idx = (self.list_idx + 1) % len(RADAR_LAYERS)
            elif ok:
                self.isolated = False
                self.sync_scan_targets()
                self.open_screen("radar", radar_layer=RADAR_LAYERS[self.list_idx][0])
        elif self.screen == "profiles":
            profs = list(self.profiles.items())
            if up and profs: self.list_idx = (self.list_idx - 1) % len(profs)
            elif down and profs: self.list_idx = (self.list_idx + 1) % len(profs)
            elif val == 1 and code == ecodes.KEY_I and profs: self.prof_detail = not self.prof_detail
            elif val == 1 and code == ecodes.KEY_D and profs:
                k, _ = profs[self.list_idx % len(profs)]
                self.profiles.pop(k, None); self.pinned.discard(k); self.save_cfg(); self.notify("Deleted profile")
            elif ok and profs:
                _, p = profs[self.list_idx % len(profs)]
                self.global_targets = [self._make_target_dict(p)]
                self.target_idx = 0; self.isolated = True; self.sync_scan_targets(); self.save_cfg()
                self.open_screen("radar", radar_layer="ALL")
        elif self.screen == "sniff":
            if ok: self.toggle_sniff()
            elif val == 1 and code == ecodes.KEY_M: self.start_worker("Switching mode...", self.toggle_monitor_iface)
        elif self.screen == "lan":
            cur = self.lan_list if self.lan_mode == 0 else (self.port_results if self.lan_mode == 1 else self.mdns_results)
            if up and cur: self.list_idx = (self.list_idx - 1) % len(cur)
            elif down and cur: self.list_idx = (self.list_idx + 1) % len(cur)
            elif val == 1 and code == ecodes.KEY_T: self.lan_mode = (self.lan_mode + 1) % 3; self.list_idx = 0
            elif val == 1 and code == ecodes.KEY_R: self.start_worker("Running LAN audit...", self.run_lan_audit)
        elif self.screen == "shield":
            if up: self.shield_idx = (self.shield_idx - 1) % 4
            elif down: self.shield_idx = (self.shield_idx + 1) % 4
            elif ok:
                if self.shield_idx == 0: self.start_worker("Updating firewall...", self.toggle_stealth)
                elif self.shield_idx == 1: self.start_worker("Switching mode...", self.toggle_monitor_iface)
                elif self.shield_idx == 2: self.start_worker("Randomizing MAC...", self.randomize_mac)
                elif self.shield_idx == 3: self.notify(f"{self.iface} UP" if ensure_iface_up(self.iface) else "UP failed")
        elif self.screen == "settings":
            if up: self.settings_idx = (self.settings_idx - 1) % 4
            elif down: self.settings_idx = (self.settings_idx + 1) % 4
            elif val == 1 and code == ecodes.KEY_R: self.start_worker("Probing hardware...", self._reprobe_hw)
            elif ok:
                if self.settings_idx == 0: self.toggle_units()
                elif self.settings_idx == 1:
                    self.cfg["show_all_tools"] = not self.cfg.get("show_all_tools", False); self.save_cfg()
                    self.notify("All Tools UNLOCKED" if self.cfg["show_all_tools"] else "Smart Auto-HW ON")
                elif self.settings_idx == 2:
                    self.cfg["geiger_default"] = not self.cfg.get("geiger_default", False); self.save_cfg()
                    self.notify(f"Geiger: {'ON' if self.cfg['geiger_default'] else 'OFF'}")
                elif self.settings_idx == 3: self.start_worker("Probing hardware...", self._reprobe_hw)
        elif self.screen == "system" and val == 1 and code == ecodes.KEY_R: self.refresh_system(); self.notify("Refreshed")
        self.dirty = True

    def _reprobe_hw(self):
        self.hw.refresh(); self.compass.probe(); self.ifaces = get_wifi_ifaces(); self.iface_mode = get_iface_mode(self.iface)
        self.scan_mgr.stop()
        self.scan_mgr = ScanManager(self.store, self.hw.caps)
        self.scan_mgr.start(enable_subg=bool(self.hw.caps.get("subghz")))
        self.notify(f"Probed: {self.hw.band_label()}")

    def run(self):
        last_tick, last_spec = 0.0, 0.0
        try:
            while self.running:
                now = time.monotonic()
                if self.spec_mod and (now - last_spec >= 0.10):
                    self.spec_mod.tick()
                    last_spec = now
                    self.dirty = True
                if self.busy or (self.screen == "sniff" and self.sniff_proc) or (now - last_tick > 1.0):
                    self.dirty = True; last_tick = now
                    if self.screen == "system": self.refresh_system()
                if self.dirty: self.render()
                poll_t = 0.025 if self.radar_mod else (0.04 if (self.spec_mod or self.busy) else 0.10)
                for code, val in self.keys.poll(poll_t):
                    self.handle_key(code, val)
        finally:
            self.unload_views()
            self.scan_mgr.stop()
            if self.sniff_proc and self.sniff_proc.poll() is None: self.sniff_proc.terminate()
            self.compass.close(); self.keys.close(); self.fb.close()

def main():
    try: WaveHunterApp().run()
    except Exception:
        with open(LOG_FILE, "w") as f: traceback.print_exc(file=f)
        sys.exit(1)

if __name__ == "__main__":
    main()
