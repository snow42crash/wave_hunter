#!/usr/bin/env python3
"""Wave Hunter — Quartermaster-grade parallel multi-radio & continuous BLE passive scanner."""
import collections, concurrent.futures, datetime, json, os, re, select, shutil
import socket, struct, subprocess, threading, time
from signatures import (
    PORT_HINTS, oui_lookup, classify_device, is_ble_human_signature,
)

# Valid US Wi-Fi channels (skip disabled 12-14 on 2.4 GHz)
CH_24 = list(range(1, 12))
CH_5  = [36,40,44,48,52,56,60,64,100,104,108,112,116,120,124,128,132,136,140,144,149,153,157,161,165]
CH_6  = [1,5,9,13,17,21,25,29,33,37,45,53,61,69,77,85,93,101,109,117,133,149,165,181,197]

SIGHTING_LOG = "/root/captures/wave_hunter_sightings.jsonl"

def run_cmd(cmd, timeout=8):
    try:
        return subprocess.run(cmd, capture_output=True, text=True, timeout=timeout)
    except Exception as e:
        return subprocess.CompletedProcess(cmd, 1, "", str(e))

def freq_to_band_chan(freq):
    if 2412 <= freq <= 2472: return "2.4", (freq - 2407) // 5
    if freq == 2484: return "2.4", 14
    if 5170 <= freq <= 5895: return "5", (freq - 5000) // 5
    if 5955 <= freq <= 7115: return "6", (freq - 5950) // 5
    return "2.4", 0

def chan_to_freq(band, ch):
    if band == "2.4": return 2484 if ch == 14 else 2407 + ch * 5
    if band == "5": return 5000 + ch * 5
    if band == "6": return 5950 + ch * 5
    return 2412

def get_wifi_ifaces():
    ifaces = re.findall(r"Interface\s+(\S+)", run_cmd(["iw", "dev"], timeout=3).stdout)
    if not ifaces:
        ifaces = [
            l.split(":")[1].strip().split("@")[0]
            for l in run_cmd(["ip", "-o", "link", "show"], timeout=3).stdout.splitlines()
            if "wlan" in l
        ]
    return sorted(set(ifaces)) or ["wlan0"]

def get_iface_mode(iface):
    m = re.search(r"type\s+(\S+)", run_cmd(["iw", "dev", iface, "info"], timeout=3).stdout)
    return m.group(1) if m else "n/a"

def ensure_iface_up(iface):
    try:
        if int(open(f"/sys/class/net/{iface}/flags").read().strip(), 16) & 0x1:
            return True
    except Exception:
        pass
    if run_cmd(["ip", "link", "set", iface, "up"], timeout=4).returncode == 0:
        time.sleep(0.15)
        return True
    return False

def get_default_net():
    m_gw = re.search(r"default via\s+(\d+\.\d+\.\d+\.\d+)\s+dev\s+(\S+)", run_cmd(["ip", "-4", "route", "show", "default"], timeout=3).stdout)
    gw, dev = (m_gw.group(1), m_gw.group(2)) if m_gw else ("", get_wifi_ifaces()[0])
    m_c = re.search(r"inet\s+(\d+\.\d+\.\d+\.\d+/\d+)", run_cmd(["ip", "-4", "-o", "addr", "show", "dev", dev], timeout=3).stdout)
    return dev, gw, (m_c.group(1) if m_c else "")

# ==================== RAW 802.11 RADIOTAP + VENDOR IE PARSER ====================
def parse_radiotap_80211(pkt):
    """Extract (freq, dbm, mac, ssid, is_probe, sec, remote_id) from raw 802.11 Radiotap."""
    n = len(pkt)
    if n < 32: return None
    it_len = struct.unpack_from("<H", pkt, 2)[0]
    if it_len < 8 or it_len + 24 > n: return None

    off = 4
    present = struct.unpack_from("<I", pkt, off)[0]
    first_present = present
    while (present & 0x80000000) and off + 8 <= it_len:
        off += 4
        present = struct.unpack_from("<I", pkt, off)[0]
    off += 4

    freq, dbm = 0, None
    for bit, size, align in ((0,8,8),(1,1,1),(2,1,1),(3,4,2),(4,2,2),(5,1,1)):
        if first_present & (1 << bit):
            rem = off % align
            if rem: off += (align - rem)
            if off + size > it_len: break
            if bit == 3: freq = struct.unpack_from("<H", pkt, off)[0]
            elif bit == 5: dbm = struct.unpack_from("<b", pkt, off)[0]
            off += size
    if dbm is None or dbm < -110 or dbm > -5: return None

    m0 = it_len
    fc = struct.unpack_from("<H", pkt, m0)[0]
    ftype, fsub = (fc >> 2) & 0x3, (fc >> 4) & 0xF
    if ftype not in (0, 2): return None
    mac = ":".join(f"{b:02X}" for b in pkt[m0+10:m0+16])
    if mac in ("FF:FF:FF:FF:FF:FF", "00:00:00:00:00:00"): return None

    ssid, is_probe, sec, remote_id = "", False, "", False
    if ftype == 0:
        if fsub in (8, 5):  # Beacon / Probe Resp
            ie_off = m0 + 36
            cap = struct.unpack_from("<H", pkt, m0 + 34)[0] if m0 + 36 <= n else 0
            sec = "WEP" if (cap & 0x0010) else "OPEN"
        elif fsub == 4:     # Probe Request
            ie_off = m0 + 24
            is_probe = True
            sec = "PROBE"
        else:
            ie_off = n

        # Walk Information Elements (SSID, RSN, Vendor Specific 0xDD for Remote ID FA:0B:BC)
        while ie_off + 2 <= n:
            eid, elen = pkt[ie_off], pkt[ie_off + 1]
            ie_off += 2
            if ie_off + elen > n: break
            if eid == 0 and 0 < elen <= 32:
                ssid = pkt[ie_off:ie_off+elen].decode("utf-8", errors="ignore").strip()
            elif eid == 48:
                sec = "WPA2/3"
            elif eid == 221 and elen >= 4:
                oui3 = pkt[ie_off:ie_off+3]
                if oui3 == b"\xFA\x0B\xBC":
                    remote_id = True
                elif oui3 == b"\x00\x50\xF2" and pkt[ie_off+3] == 1 and sec in ("OPEN", "WEP"):
                    sec = "WPA"
            ie_off += elen

    return freq, dbm, mac, ssid, is_probe, sec, remote_id

def scan_wifi_managed(iface, freq_mhz=None):
    ensure_iface_up(iface)
    aps = {}
    cmd = ["iw", "dev", iface, "scan"] + (["freq", str(int(freq_mhz))] if freq_mhz else [])
    r = run_cmd(cmd, timeout=7)
    raw = r.stdout
    if r.returncode != 0 or not raw.strip():
        r2 = run_cmd(["iw", "dev", iface, "scan", "dump"], timeout=3)
        if r2.stdout.strip(): raw = r2.stdout
    cur = None
    for ln in raw.splitlines():
        s = ln.strip()
        if s.startswith("BSS "):
            if cur and cur["mac"] and (cur["mac"] not in aps or cur["dbm"] > aps[cur["mac"]]["dbm"]):
                aps[cur["mac"]] = cur
            mb = re.search(r"BSS\s+([0-9a-f:]{17})", s, re.I)
            mac = mb.group(1).upper() if mb else ""
            cur = {"type":"WIFI","mac":mac,"ssid":"<hidden>","ip":"","dbm":-90,"freq":2412,"band":"2.4","chan":1,"sec":"OPEN","vendor":oui_lookup(mac),"iface":iface,"remote_id":False}
        elif cur is not None:
            if s.startswith("freq:"):
                try: cur["freq"] = int(float(s.split(":",1)[1].strip())); cur["band"], cur["chan"] = freq_to_band_chan(cur["freq"])
                except Exception: pass
            elif s.startswith("signal:"):
                m = re.search(r"(-\d+(?:\.\d+)?)", s)
                if m: cur["dbm"] = int(float(m.group(1)))
            elif s.startswith("SSID:"):
                v = s.split("SSID:",1)[1].strip()
                if v: cur["ssid"] = v
            elif "RSN:" in s: cur["sec"] = "WPA2/3"
            elif "WPA:" in s and cur["sec"] == "OPEN": cur["sec"] = "WPA"
            elif "WEP" in s and cur["sec"] == "OPEN": cur["sec"] = "WEP"
            elif "fa:0b:bc" in s.lower(): cur["remote_id"] = True
    if cur and cur["mac"] and (cur["mac"] not in aps or cur["dbm"] > aps[cur["mac"]]["dbm"]):
        aps[cur["mac"]] = cur
    return list(aps.values())

def do_lan_scan():
    dev, gw, _ = get_default_net()
    hosts = {}
    for ln in run_cmd(["ip", "-4", "neigh", "show"], timeout=3).stdout.splitlines():
        p = ln.split()
        if len(p) >= 5 and p[3] == "lladdr":
            hosts[p[0]] = p[4].upper()
    if shutil.which("arp-scan"):
        for ln in run_cmd(["arp-scan", "--interface", dev, "--localnet", "-q", "-x"], timeout=9).stdout.splitlines():
            p = ln.split()
            if len(p) >= 2 and re.match(r"\d+\.\d+\.\d+\.\d+", p[0]):
                hosts[p[0]] = p[1].upper()
    return [
        {"type":"LAN","mac":m,"ssid":ip,"ip":ip,"dbm":None,"freq":0,"band":"","chan":0,
         "sec":"GW" if ip==gw else "HOST","vendor":oui_lookup(m),"iface":dev}
        for ip, m in sorted(hosts.items(), key=lambda x: tuple(int(o) for o in x[0].split(".")))
    ]

def probe_device_ports(ip):
    """Fast concurrent TCP port probe returning (open_ports, best_guess)."""
    if not ip: return [], ""
    open_p, guess = [], ""
    def _chk(row):
        port, lbl, _ = row
        try:
            with socket.create_connection((ip, port), timeout=0.35):
                return (port, lbl)
        except Exception:
            return None
    with concurrent.futures.ThreadPoolExecutor(max_workers=len(PORT_HINTS)) as ex:
        for res in ex.map(_chk, PORT_HINTS):
            if res:
                open_p.append(res[0])
                if not guess: guess = res[1]
    return open_p, guess

# ==================== UNIFIED THREAD-SAFE DEVICE STORE ====================
class DeviceStore:
    def __init__(self):
        self._lock = threading.RLock()
        self._devs = {}          # key (UPPER MAC or ID) -> unified device dict
        self._logged_ts = {}     # key -> last time logged to jsonl
        self.total_frames = 0

    def upsert(self, data):
        now = time.monotonic()
        key = (data.get("mac") or data.get("ip") or "").upper().strip()
        if not key: return None
        with self._lock:
            self.total_frames += 1
            cur = self._devs.get(key)
            if cur is None:
                cur = {
                    "type": data.get("type", "WIFI"),
                    "mac": key,
                    "ssid": data.get("ssid") or key,
                    "ip": data.get("ip", ""),
                    "dbm": data.get("dbm"),
                    "freq": float(data.get("freq") or 2412.0),
                    "band": data.get("band", "2.4"),
                    "chan": int(data.get("chan") or 0),
                    "sec": data.get("sec", ""),
                    "vendor": data.get("vendor") or oui_lookup(key),
                    "iface": data.get("iface", ""),
                    "ble_cids": list(data.get("ble_cids") or []),
                    "ble_uuids": list(data.get("ble_uuids") or []),
                    "apple_types": list(data.get("apple_types") or []),
                    "remote_id": bool(data.get("remote_id", False)),
                    "ports": list(data.get("ports") or []),
                    "guess": data.get("guess", ""),
                    "first_seen": now,
                    "ts": now,
                    "seen_count": 1,
                    "rssi_hist": collections.deque(maxlen=16),
                    "snooze_until": 0.0,
                    "ignored": False,
                    "follower": False,
                }
                if cur["dbm"] is not None:
                    cur["rssi_hist"].append(int(cur["dbm"]))
                self._devs[key] = cur
            else:
                cur["ts"] = now
                cur["seen_count"] += 1
                # Preserve non-generic SSID / name
                new_ssid = data.get("ssid", "")
                if new_ssid and new_ssid not in ("<hidden>", "<probe>", "BLE Device", key):
                    cur["ssid"] = new_ssid
                if data.get("ip"): cur["ip"] = data["ip"]
                if data.get("dbm") is not None:
                    cur["dbm"] = int(data["dbm"])
                    cur["rssi_hist"].append(cur["dbm"])
                if data.get("freq"): cur["freq"] = float(data["freq"])
                if data.get("band"): cur["band"] = data["band"]
                if data.get("chan"): cur["chan"] = int(data["chan"])
                if data.get("sec") and data["sec"] not in ("MON", ""): cur["sec"] = data["sec"]
                if data.get("vendor") and not cur["vendor"]: cur["vendor"] = data["vendor"]
                if data.get("remote_id"): cur["remote_id"] = True
                if data.get("ports"):
                    cur["ports"] = sorted(set(cur["ports"]) | set(data["ports"]))
                if data.get("guess"): cur["guess"] = data["guess"]
                for fld in ("ble_cids", "ble_uuids", "apple_types"):
                    for v in (data.get(fld) or []):
                        if v not in cur[fld]: cur[fld].append(v)

                # Follower detection: BLE or probe device persisting > 90s with >= 6 sightings
                if (cur["type"] == "BLE" or cur["sec"] == "PROBE") and cur["seen_count"] >= 6 and (now - cur["first_seen"]) >= 90.0:
                    cur["follower"] = True

            # Re-run evidence-graded classification
            cat, alert, conf, ev, col, is_iot = classify_device(cur)
            cur["category"] = cat
            cur["cls"] = alert or cat
            cur["alert"] = alert
            cur["confidence"] = conf
            cur["evidence"] = ev
            cur["acol"] = col
            cur["is_iot"] = is_iot

            # Append high-confidence recon sightings to persistent JSONL log (max 1/min per MAC)
            if alert and conf in ("HIGH", "MED") and (now - self._logged_ts.get(key, -999.0)) >= 60.0:
                self._logged_ts[key] = now
                self._log_sighting(cur)
            return cur

    def _log_sighting(self, dev):
        try:
            os.makedirs(os.path.dirname(SIGHTING_LOG), exist_ok=True)
            rec = {
                "time": datetime.datetime.now().isoformat(timespec="seconds"),
                "mac": dev["mac"], "name": dev["ssid"], "type": dev["type"],
                "category": dev["category"], "confidence": dev["confidence"],
                "evidence": dev["evidence"], "dbm": dev["dbm"], "freq": dev["freq"],
                "vendor": dev["vendor"],
            }
            with open(SIGHTING_LOG, "a") as f:
                f.write(json.dumps(rec) + "\n")
        except Exception:
            pass

    def snapshot(self, max_age=None):
        now = time.monotonic()
        with self._lock:
            if max_age is None:
                return [dict(d) for d in self._devs.values()]
            return [dict(d) for d in self._devs.values() if (now - d["ts"]) <= max_age]

    def get(self, mac):
        with self._lock:
            d = self._devs.get((mac or "").upper())
            return dict(d) if d else None

    def set_ignored(self, mac, ignored=True):
        with self._lock:
            d = self._devs.get((mac or "").upper())
            if d: d["ignored"] = ignored

    def snooze(self, mac, secs=300.0):
        with self._lock:
            d = self._devs.get((mac or "").upper())
            if d: d["snooze_until"] = time.monotonic() + secs

    def clear_ignored(self):
        with self._lock:
            for d in self._devs.values():
                d["ignored"] = False
                d["snooze_until"] = 0.0

    def count(self):
        with self._lock:
            return len(self._devs)

    def clear(self):
        with self._lock:
            self._devs.clear()

# ==================== PARALLEL QUARTERMASTER-STYLE SCAN MANAGER ====================
class ScanManager:
    """Runs concurrent Wi-Fi (monitor + managed), continuous passive BLE (btmon), LAN, and Sub-GHz threads."""
    def __init__(self, store, hw_caps):
        self.store = store
        self.caps = hw_caps
        self.running = False
        self.target_channels = []     # Optional channel lock list for isolated hunting
        self.active_band = "2.4"      # Hint for monitor-mode hopping
        self.subg_freq = "433.92M"
        self.on_radiotap_cb = None    # Optional callback(freq, dbm, mac, ssid) for BioRadar
        self._procs = []
        self._threads = []

    def start(self, enable_subg=False):
        if self.running: return
        self.running = True
        ifaces = get_wifi_ifaces()
        for ifn in ifaces:
            if get_iface_mode(ifn) == "monitor":
                t = threading.Thread(target=self._monitor_loop, args=(ifn,), daemon=True)
            else:
                t = threading.Thread(target=self._managed_wifi_loop, args=(ifn,), daemon=True)
            self._threads.append(t); t.start()

        if self.caps.get("ble"):
            t = threading.Thread(target=self._ble_continuous_loop, daemon=True)
            self._threads.append(t); t.start()

        t_lan = threading.Thread(target=self._lan_loop, daemon=True)
        self._threads.append(t_lan); t_lan.start()

        if enable_subg and self.caps.get("subghz") and shutil.which("rtl_433"):
            t_sg = threading.Thread(target=self._subghz_loop, daemon=True)
            self._threads.append(t_sg); t_sg.start()

    def stop(self):
        self.running = False
        for p in list(self._procs):
            if p and p.poll() is None:
                try: p.terminate()
                except Exception: pass
        self._procs.clear()
        self._threads.clear()

    def _spawn(self, cmd, **kw):
        p = subprocess.Popen(cmd, **kw)
        self._procs.append(p)
        return p

    # ---- 1. Monitor-Mode Raw 802.11 Radiotap Thread ----
    def _monitor_loop(self, iface):
        ensure_iface_up(iface)
        sock = None
        try:
            sock = socket.socket(socket.AF_PACKET, socket.SOCK_RAW, socket.htons(0x0003))
            sock.bind((iface, 0))
            sock.setblocking(False)
        except Exception:
            return

        iface_bands = self.caps.get("iface_bands", {}).get(iface, ["2.4"])
        hop_i, last_hop = 0, 0.0
        try:
            while self.running:
                now = time.monotonic()
                if self.target_channels:
                    chs = list(self.target_channels)
                else:
                    chs = []
                    if "2.4" in iface_bands: chs.extend(CH_24)
                    if "5" in iface_bands and self.active_band in ("5", "MIX"): chs.extend(CH_5)
                    if "6" in iface_bands and self.active_band in ("6", "MIX"): chs.extend(CH_6)
                    if not chs: chs = CH_24

                # Beacon-safe dwell (160 ms > 102.4 ms beacon interval)
                if now - last_hop >= 0.16:
                    ch = chs[hop_i % len(chs)]
                    run_cmd(["iw", "dev", iface, "set", "channel", str(ch)], timeout=1)
                    hop_i += 1
                    last_hop = now

                if select.select([sock], [], [], 0.03)[0]:
                    for _ in range(60):
                        try: pkt = sock.recv(2048)
                        except BlockingIOError: break
                        parsed = parse_radiotap_80211(pkt)
                        if not parsed: continue
                        freq, dbm, mac, ssid, is_p, sec, rid = parsed
                        bp, chp = freq_to_band_chan(freq)
                        self.store.upsert({
                            "type": "WIFI", "mac": mac, "ssid": ssid or ("<probe>" if is_p else "<hidden>"),
                            "dbm": dbm, "freq": freq, "band": bp, "chan": chp,
                            "sec": sec or "MON", "iface": iface, "remote_id": rid,
                        })
                        if self.on_radiotap_cb:
                            try: self.on_radiotap_cb(freq, dbm, mac, ssid)
                            except Exception: pass
        finally:
            if sock:
                try: sock.close()
                except Exception: pass

    # ---- 2. Managed Wi-Fi Parallel Thread (SSH-safe wlan0) ----
    def _managed_wifi_loop(self, iface):
        while self.running:
            if get_iface_mode(iface) != "monitor":
                for ap in scan_wifi_managed(iface):
                    if not self.running: break
                    self.store.upsert(ap)
            for _ in range(30):
                if not self.running: break
                time.sleep(0.1)

    # ---- 3. Continuous Passive BLE HCI Advertisement Parser (btmon + bluetoothctl) ----
    def _ble_continuous_loop(self):
        # Keep BlueZ scanning continuously without restarting every 2s
        bt_ctl = None
        bt_mon = None
        try:
            if shutil.which("bluetoothctl"):
                bt_ctl = self._spawn(
                    ["bluetoothctl"], stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                    stderr=subprocess.DEVNULL, text=True, bufsize=1,
                )
                try:
                    bt_ctl.stdin.write("power on\nscan on\n")
                    bt_ctl.stdin.flush()
                except Exception:
                    pass

            if shutil.which("btmon"):
                cmd = (["stdbuf", "-oL", "btmon"] if shutil.which("stdbuf") else ["btmon"])
                bt_mon = self._spawn(cmd, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, text=True, bufsize=1)
                self._parse_btmon(bt_mon)
            elif bt_ctl is not None:
                self._parse_btctl(bt_ctl)
        except Exception:
            pass
        finally:
            if bt_ctl and bt_ctl.poll() is None:
                try:
                    bt_ctl.stdin.write("scan off\nquit\n"); bt_ctl.stdin.flush()
                except Exception: pass
                try: bt_ctl.terminate()
                except Exception: pass
            if bt_mon and bt_mon.poll() is None:
                try: bt_mon.terminate()
                except Exception: pass

    def _parse_btmon(self, proc):
        """Stream HCI LE Advertising Reports for MAC, RSSI, Name, Company ID, UUIDs & Apple Continuity."""
        cur = None
        re_addr = re.compile(r"Address:\s+([0-9A-F:]{17})", re.I)
        re_rssi = re.compile(r"RSSI:\s+(-?\d+)\s+dBm", re.I)
        re_name = re.compile(r"Name\s+\((?:complete|short)\):\s+(.+)", re.I)
        re_cid  = re.compile(r"Company:\s+.*?\((0x[0-9a-f]{4}|\d+)\)", re.I)
        re_uuid = re.compile(r"\(0x([0-9a-f]{4})\)", re.I)
        re_data = re.compile(r"Data(?:\[\d+\])?:\s+([0-9a-f ]+)", re.I)

        def _flush(pkt):
            if not pkt or not pkt.get("mac"): return
            self.store.upsert({
                "type": "BLE", "mac": pkt["mac"], "ssid": pkt.get("name") or "BLE Device",
                "dbm": pkt.get("rssi", -82), "freq": 2402.0, "band": "BLE", "chan": 37,
                "sec": "BLE", "iface": "hci0", "ble_cids": pkt.get("cids", []),
                "ble_uuids": pkt.get("uuids", []), "apple_types": pkt.get("apple", []),
            })

        while self.running and proc.poll() is None:
            if not select.select([proc.stdout], [], [], 0.2)[0]: continue
            ln = proc.stdout.readline()
            if not ln: break
            s = ln.strip()
            if s.startswith(("LE Advertising Report", "LE Extended Advertising Report")) or "HCI Event:" in s:
                _flush(cur)
                cur = {"mac": "", "name": "", "rssi": -82, "cids": [], "uuids": [], "apple": [], "last_cid": None}
                continue
            if cur is None: continue

            ma = re_addr.search(s)
            if ma:
                if cur["mac"]: _flush(cur); cur = {"mac": "", "name": "", "rssi": -82, "cids": [], "uuids": [], "apple": [], "last_cid": None}
                cur["mac"] = ma.group(1).upper(); continue
            mr = re_rssi.search(s)
            if mr: cur["rssi"] = int(mr.group(1)); continue
            mn = re_name.search(s)
            if mn: cur["name"] = mn.group(1).strip(); continue
            mc = re_cid.search(s)
            if mc:
                val = mc.group(1)
                cid = int(val, 16) if val.lower().startswith("0x") else int(val)
                cur["last_cid"] = cid
                if cid not in cur["cids"]: cur["cids"].append(cid)
                continue
            if "UUID" in s or "Service" in s:
                for u in re_uuid.findall(s):
                    uu = u.upper()
                    if uu not in cur["uuids"]: cur["uuids"].append(uu)
                continue
            md = re_data.search(s)
            if md and cur.get("last_cid") == 0x004C:
                hex_b = md.group(1).replace(" ", "")
                if len(hex_b) >= 2:
                    try:
                        atype = int(hex_b[:2], 16)
                        if atype not in cur["apple"]: cur["apple"].append(atype)
                    except ValueError:
                        pass
        _flush(cur)

    def _parse_btctl(self, proc):
        re_dev = re.compile(r"Device\s+([0-9A-F:]{17})\s*(.*)", re.I)
        re_rssi = re.compile(r"RSSI:\s*(?:0x[0-9a-f]+\s*\()?(-?\d+)", re.I)
        while self.running and proc.poll() is None:
            if not select.select([proc.stdout], [], [], 0.25)[0]: continue
            ln = proc.stdout.readline()
            if not ln: break
            m = re_dev.search(ln)
            if not m: continue
            mac, tail = m.group(1).upper(), m.group(2).strip()
            rec = {"type": "BLE", "mac": mac, "freq": 2402.0, "band": "BLE", "chan": 37, "sec": "BLE", "iface": "hci0"}
            mr = re_rssi.search(tail)
            if mr: rec["dbm"] = int(mr.group(1))
            elif tail and not tail.startswith(("Manufacturer", "Service", "TxPower", "UUIDs", "Icon", "Paired", "Connected")):
                rec["ssid"] = tail
            self.store.upsert(rec)

    # ---- 4. Periodic LAN ARP Thread ----
    def _lan_loop(self):
        while self.running:
            for host in do_lan_scan():
                if not self.running: break
                self.store.upsert(host)
            for _ in range(120):
                if not self.running: break
                time.sleep(0.1)

    # ---- 5. Optional Sub-GHz rtl_433 Thread ----
    def _subghz_loop(self):
        proc = None
        try:
            proc = self._spawn(
                ["rtl_433", "-f", self.subg_freq, "-F", "json", "-M", "level"],
                stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, text=True,
            )
            while self.running and proc.poll() is None:
                if not select.select([proc.stdout], [], [], 0.25)[0]: continue
                ln = proc.stdout.readline().strip()
                if not ln.startswith("{"): continue
                try:
                    j = json.loads(ln)
                    freq_val = float(re.sub(r"[^\d.]", "", self.subg_freq) or 433.92)
                    self.store.upsert({
                        "type": "SUBG", "mac": f"ISM:{j.get('id','0')}",
                        "ssid": str(j.get("model", "ISM RF"))[:18],
                        "dbm": int(float(j.get("rssi", -60))), "freq": freq_val,
                        "band": self.subg_freq, "chan": 0, "sec": str(j.get("protocol", "")),
                        "vendor": "ISM RF", "iface": "sdr0",
                    })
                except Exception:
                    pass
        finally:
            if proc and proc.poll() is None:
                try: proc.terminate()
                except Exception: pass
