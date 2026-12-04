#!/usr/bin/env python3
"""Wave Hunter v2.0.1 — Full IEEE OUI loader, evidence-graded RF/BLE signatures & SnitchZero tips."""
import os, re

C_CYAN   = (0, 228, 255)
C_GREEN  = (48, 230, 132)
C_AMBER  = (255, 186, 48)
C_RED    = (255, 76, 98)
C_PURPLE = (180, 124, 255)
C_BLUE   = (88, 168, 255)
C_TEAL   = (44, 212, 191)
C_PINK   = (255, 112, 184)
C_ORANGE = (255, 138, 62)

RADAR_LAYERS = [
    ("BIO",     "BioRadar (Living)",   C_GREEN),
    ("FLAGGED", "Flagged Signals",     C_RED),
    ("ALL",     "All RF Signals",      C_CYAN),
    ("ALERTS",  "All Recon Alerts",    C_RED),
    ("SKIM",    "Card Skimmers",       C_RED),
    ("TRACK",   "AirTags & Trackers",  C_PURPLE),
    ("GLASS",   "Meta Smart Glasses",  C_PINK),
    ("ALPR",    "Flock / ALPR / Axon", C_RED),
    ("CAM",     "Cameras & Hidden",    C_AMBER),
    ("MIC",     "Mics & Listeners",    C_ORANGE),
    ("DRONE",   "Drones & RemoteID",   C_CYAN),
]

CATEGORY_COLORS = {
    "ALPR": C_RED, "AXON": C_RED, "SKIM": C_RED,
    "GLASS": C_PINK, "CAM": C_AMBER, "MIC": C_ORANGE,
    "TRACK": C_PURPLE, "DRONE": C_CYAN, "IOT": C_TEAL,
    "WIFI": C_CYAN, "BLE": C_PURPLE, "LAN": C_GREEN,
    "SUBG": C_PINK, "LORA": C_ORANGE, "NFC": C_BLUE,
    "FLAGGED": C_RED, "BIO": C_GREEN,
}

CATEGORY_TIPS = {
    "SKIM":  "Pump/ATM: check card bezel, tug gently; use tap-to-pay.",
    "TRACK": "Car: wheel wells, bumpers, under seats, bag linings.",
    "GLASS": "Check glasses frame thickness & small LED near lens.",
    "ALPR":  "Utility poles, road signs, patrol vehicles. Newer units silent.",
    "AXON":  "Patrol vehicles or body-worn cameras broadcasting nearby.",
    "CAM":   "Check clocks, vents, USB chargers, eaves, HomeBase hidden Wi-Fi.",
    "MIC":   "Check smart speakers, USB adapters, clip-on BLE recorders.",
    "DRONE": "Scan skyline & nearby vehicles for operator/controller.",
    "BIO":   "Hold steady to let RF baseline settle; 0 ignores self-echo.",
    "ALL":   "Hold on chest and turn slowly in place to sweep peak bearing.",
}

# Curated high-priority OUI table (overrides generic IEEE text with crisp tags)
OUI_VENDORS = {
    # Skimmer / Classic BT Serial Modules
    "00:06:66": "RovingNet/RN41", "00:14:03": "HC-05/Serial", "98:D3:31": "HC-05/Serial",
    "98:D3:32": "HC-05/Serial",   "20:16:04": "HC-05/Serial", "00:18:E4": "HC-05/Serial",
    # Flock / ALPR / Law Enforcement
    "58:8E:81": "Flock/ALPR", "CC:CC:CC": "Flock/ALPR", "B4:1E:52": "Flock/ALPR",
    "70:C9:4E": "Flock/ALPR", "D4:11:D6": "Flock/ALPR", "EC:1B:BD": "Flock/ALPR",
    "00:25:DF": "Axon Body",  "00:25:DC": "Axon Dash",  "00:1D:63": "Axon/Taser",
    # Smart Glasses & Eyewear
    "78:C5:E5": "Meta/RayBan", "D4:D6:59": "Meta/RayBan", "48:05:E2": "Luxottica",
    "2C:26:17": "Meta/Oculus", "80:69:1A": "Meta/RayBan", "90:03:B7": "Snap/Spec",
    # Eufy / Anker (Smart Innovation LLC — all 5 registered MA-L blocks)
    "04:17:B6": "Eufy/Anker",  "10:2C:B1": "Eufy/Anker",  "2C:8D:48": "Eufy/Anker",
    "8C:85:80": "Eufy/Anker",  "90:BF:D9": "Eufy/Anker",
    # Arlo / Ring / Wyze / Nest / Reolink / Hikvision / Dahua / Axis / Blink / Tapo / Lorex
    "B0:39:56": "Arlo Cam",    "9C:3D:CF": "Arlo Cam",    "A4:11:62": "Arlo Cam",
    "28:B3:71": "Arlo Cam",    "18:B4:30": "Nest Cam",    "64:16:66": "Nest Cam",
    "F4:F5:D8": "Google/Nest", "2C:AA:8E": "Wyze Cam",    "7C:78:B2": "Wyze Cam",
    "D0:3F:27": "Wyze Cam",    "34:3E:A4": "Ring Cam",    "54:E0:19": "Ring Cam",
    "9C:76:13": "Ring Cam",    "B0:09:DA": "Ring Cam",    "90:48:6C": "Ring Cam",
    "EC:71:DB": "Reolink",     "9C:8E:CD": "Amcrest",     "C0:56:E3": "Hikvision",
    "BC:AD:28": "Hikvision",   "44:19:B6": "Hikvision",   "54:C4:15": "Hikvision",
    "3C:EF:8C": "Dahua",       "E0:50:8B": "Dahua",       "A0:BD:1D": "Dahua",
    "00:40:8C": "Axis Cam",    "AC:CC:8E": "Axis Cam",    "F4:B8:5E": "Blink Cam",
    "B8:2C:A0": "Tapo Cam",    "00:12:17": "Foscam",      "00:62:6E": "Lorex Cam",
    # Smart Speakers, Microphones & Always-Listening Audio
    "00:0E:58": "Sonos",       "5C:AA:FD": "Sonos",       "78:28:CA": "Sonos",
    "94:9F:3E": "Sonos",       "B8:E9:37": "Sonos",       "34:7E:5C": "Sonos",
    "F0:F0:A4": "Amazon Echo", "74:C2:46": "Amazon Echo", "44:65:0D": "Amazon Echo",
    "68:54:FD": "Amazon Echo", "A0:02:DC": "Amazon Echo", "FC:65:DE": "Amazon Echo",
    "50:DC:E7": "Amazon Echo", "38:F7:3D": "Amazon Echo", "48:D6:D5": "Google Home",
    "54:60:09": "Google Home", "A4:77:33": "Google Home", "20:DF:B9": "Google Home",
    "00:02:5B": "Rode/Audio",  "00:1B:66": "Sennheiser",  "00:18:09": "Sony Audio",
    "2C:41:A1": "Bose Audio",  "04:52:C7": "Bose Audio",
    # Drones
    "60:60:1F": "DJI Drone",   "34:D2:62": "DJI Drone",   "48:1C:B9": "DJI Drone",
    "E4:7A:2C": "DJI Drone",   "04:A8:5A": "DJI Drone",   "A0:14:3D": "Parrot",
    "90:3A:E6": "Parrot",      "EC:5B:CD": "Autel Drone", "38:1D:14": "Skydio",
    # Consumer / IoT / Networking
    "98:01:A7": "Apple",       "AC:BC:32": "Apple",       "F0:18:98": "Apple",
    "28:6A:BA": "Apple",       "D8:BB:2C": "Apple",       "A4:83:E7": "Apple",
    "8C:85:90": "Apple",       "00:1A:11": "Google",      "3C:5A:B4": "Google",
    "8C:F5:A3": "Samsung",     "CC:07:AB": "Samsung",     "D0:22:BE": "Samsung",
    "74:AC:B9": "Ubiquiti",    "78:8A:20": "Ubiquiti",    "F0:9F:C2": "Ubiquiti",
    "24:5A:4C": "Ubiquiti",    "80:2A:A8": "Ubiquiti",    "68:D7:9A": "Ubiquiti",
    "E4:38:83": "Ubiquiti",    "DC:A6:32": "RaspberryPi", "B8:27:EB": "RaspberryPi",
    "E4:5F:01": "RaspberryPi", "28:CD:C1": "RaspberryPi", "2C:CF:67": "RaspberryPi",
    "F0:40:AF": "M5/CM0",      "9C:EF:D5": "MediaTek",    "00:0C:E7": "MediaTek",
    "E8:9F:80": "Espressif",   "24:6F:28": "Espressif",   "30:AE:A4": "Espressif",
    "7C:9E:BD": "Espressif",   "A4:CF:12": "Espressif",   "D8:F1:5B": "Espressif",
    "CC:40:D0": "Netgear",     "C0:25:E9": "TP-Link",     "50:C7:BF": "TP-Link",
    "B0:BE:76": "TP-Link",     "98:DA:C4": "TP-Link",     "B4:E6:2D": "Tuya IoT",
    "50:8A:06": "Tuya IoT",    "34:CE:00": "Xiaomi",      "64:09:80": "Xiaomi",
}

# Load full local IEEE OUI database (arp-scan / ieee-data) once at import (~35k vendors)
_SYS_OUI = {}
def _load_system_oui():
    paths = (
        "/usr/share/arp-scan/ieee-oui.txt",
        "/usr/share/ieee-data/oui.txt",
        "/var/lib/ieee-data/oui.txt",
    )
    for p in paths:
        if not os.path.exists(p): continue
        try:
            with open(p, "r", errors="ignore") as f:
                for ln in f:
                    if "\t" in ln and len(ln) >= 8 and ln[6] == "\t":
                        hx = ln[:6].upper()
                        if all(c in "0123456789ABCDEF" for c in hx):
                            pfx = f"{hx[0:2]}:{hx[2:4]}:{hx[4:6]}"
                            if pfx not in _SYS_OUI:
                                _SYS_OUI[pfx] = ln.split("\t", 1)[1].strip()[:26]
                    elif "(hex)" in ln:
                        m = re.match(r"^\s*([0-9A-Fa-f]{2})-([0-9A-Fa-f]{2})-([0-9A-Fa-f]{2})\s+\(hex\)\s+(.+)$", ln)
                        if m:
                            pfx = f"{m.group(1)}:{m.group(2)}:{m.group(3)}".upper()
                            if pfx not in _SYS_OUI:
                                _SYS_OUI[pfx] = m.group(4).strip()[:26]
            if _SYS_OUI: break
        except Exception:
            pass
_load_system_oui()

BLE_COMPANY_IDS = {
    0x004C: ("Apple",          None),
    0x0075: ("Samsung",        None),
    0x00E0: ("Google",         None),
    0x0006: ("Microsoft",      None),
    0x01AB: ("Meta Platforms", "GLASS"),
    0x058E: ("Meta Tech",      "GLASS"),
    0x0D53: ("Luxottica/Meta", "GLASS"),
    0x03C2: ("Snap Inc",       "GLASS"),
    0x0171: ("Amazon",         "MIC"),
    0x05A7: ("Sonos",          "MIC"),
    0x07D0: ("Tile",           "TRACK"),
    0x08AA: ("DJI",            "DRONE"),
    0x09C8: ("XREAL",          "GLASS"),
    0x02E5: ("Espressif",      "IOT"),
    0x0059: ("Nordic Semi",    "IOT"),
}

BLE_SERVICE_UUIDS = {
    "FEED": ("TRACK", "Tile Tracker",       "HIGH"),
    "FE33": ("TRACK", "Chipolo Tracker",    "HIGH"),
    "FD5A": ("TRACK", "Samsung SmartTag",   "HIGH"),
    "FEAA": ("TRACK", "Google/Eddystone",   "MED"),
    "FCF1": ("TRACK", "Google Find Hub",    "HIGH"),
    "FE2C": ("TRACK", "Google FastPair/Hub","MED"),
    "FFFA": ("DRONE", "ASTM RemoteID",      "HIGH"),
    "1108": ("MIC",   "BT Headset/Mic",     "MED"),
    "110B": ("MIC",   "BT Audio Sink",      "LOW"),
    "111E": ("MIC",   "BT Handsfree Mic",   "MED"),
    "184E": ("MIC",   "LE Audio Stream",    "MED"),
    "1853": ("MIC",   "LE Audio Mic",       "MED"),
    "1101": ("SKIM",  "BT Serial SPP",      "MED"),
}

# Vendor substring rules (matches full IEEE OUI vendor strings automatically!)
VENDOR_SUBSTR_RULES = [
    ("ALPR",  "HIGH", ("flock safety", "flock group", "vigilant solutions")),
    ("AXON",  "HIGH", ("axon enterprise", "taser international")),
    ("GLASS", "HIGH", ("luxottica", "essilorluxottica", "snap inc")),
    ("CAM",   "HIGH", (
        "smart innovation", "anker innovation", "eufy", "arlo technologies", "ring llc",
        "wyze labs", "hikvision", "dahua", "reolink", "amcrest", "axis communications",
        "ezviz", "imou", "foscam", "lorex", "swann", "verkada", "hanwha", "vivotek",
        "mobotix", "pelco", "blink", "nest labs", "dropcam", "flir systems", "canary",
    )),
    ("MIC",   "MED",  ("sonos", "rode microphones", "sennheiser", "shure")),
    ("DRONE", "HIGH", ("sz dji", "dji technology", "autel robotics", "skydio", "parrot")),
    ("SKIM",  "MED",  ("roving networks",)),
]

RECON_RULES = [
    ("SKIM", "HIGH",
     ("hc-05", "hc-06", "rn-41", "rn41", "rnbt-", "rnbt", "linvor", "spp-ca", "bt05", "jdv-", "hc05", "hc06"),
     ("RovingNet/RN41", "HC-05/Serial")),
    ("ALPR", "HIGH",
     ("flock", "alpr", "vigilant", "motorola-lpr", "plate", "lpr-", "penguin", "fsl-", "falcon-lpr"),
     ("Flock/ALPR",)),
    ("AXON", "HIGH",
     ("axon", "taser", "body3", "body4", "fleet3", "signal-sidearm", "axon-body"),
     ("Axon Body", "Axon Dash", "Axon/Taser")),
    ("GLASS", "HIGH",
     ("ray-ban", "rayban", "rb meta", "meta glass", "oakley meta", "oakley", "spectacles", "xreal", "vuzix"),
     ("Meta/RayBan", "Luxottica", "Snap/Spec")),
    ("CAM", "HIGH",
     ("eufy", "homebase", "solocam", "indoorcam", "t8010", "t8030", "t811", "t812", "t813", "t814",
      "t815", "t816", "t817", "t820", "t821", "t840", "t841", "t842", "t844", "t850",
      "ring", "wyze", "arlo", "reolink", "hikvision", "dahua", "lorex", "blink", "ezviz", "imou",
      "amcrest", "ipc-", "ipcam", "nest", "tapo", "esp32-cam", "spycam", "yi-cam", "v380",
      "hdwificam", "lookcam", "mini-cam", "p2pcam", "camhi", "tuya-cam", "foscam", "axis", "rtsp"),
     ("Eufy/Anker", "Nest Cam", "Wyze Cam", "Ring Cam", "Arlo Cam", "Reolink", "Amcrest",
      "Hikvision", "Dahua", "Axis Cam", "Blink Cam", "Tapo Cam", "Foscam", "Lorex Cam")),
    ("MIC", "MED",
     ("echo", "alexa", "homepod", "sonos", "google home", "nest audio", "nest mini",
      "dji mic", "rode", "hollyland", "plaud", "limitless", "pendant", "voice rec",
      "dictaphone", "mic-", "wireless mic", "lavalier", "zoom h", "tascam", "shure"),
     ("Sonos", "Amazon Echo", "Google Home", "Rode/Audio", "Sennheiser")),
    ("TRACK", "HIGH",
     ("airtag", "smarttag", "tile", "chipolo", "findmy", "find hub", "pebblebee", "smarttrack", "nutale", "itag"),
     ()),
    ("DRONE", "HIGH",
     ("dji-", "mavic", "mini3", "mini4", "avata", "air3", "autel", "skydio", "parrot", "anafi", "rid-", "fpv", "holystone"),
     ("DJI Drone", "Autel Drone", "Skydio", "Parrot")),
]

IOT_VENDORS = {
    "Espressif", "Tuya IoT", "Xiaomi", "Eufy/Anker", "Wyze Cam", "Ring Cam", "Nest Cam",
    "Arlo Cam", "Reolink", "Amcrest", "Hikvision", "Dahua", "Axis Cam",
    "Blink Cam", "Tapo Cam", "Foscam", "Lorex Cam", "Sonos", "Amazon Echo", "Google Home",
}

BLE_HUMAN_KWS = (
    "iphone", "ipad", "watch", "airpods", "galaxy", "pixel", "buds", "garmin",
    "fitbit", "whoop", "oura", "airtag", "smarttag", "tile", "bose", "sony",
    "jbl", "beats", "ray-ban", "meta", "plaud", "rode", "dji mic",
)

PORT_HINTS = [
    (554,   "IP Camera (RTSP)", "CAM"),
    (8554,  "IP Camera (RTSP)", "CAM"),
    (10280, "Eufy Cam/Base",    "CAM"),
    (12306, "Eufy Local Ctrl",  "CAM"),
    (12308, "Eufy Local Stream","CAM"),
    (37777, "Dahua NVR/Cam",    "CAM"),
    (9000,  "Reolink/IP Cam",   "CAM"),
    (8000,  "Hikvision/Cam",    "CAM"),
    (62078, "iPhone/iOS",       None),
    (3389,  "Windows PC",       None),
    (445,   "Windows/SMB",      None),
    (9100,  "Printer",          None),
    (1883,  "IoT/MQTT",         "IOT"),
    (1400,  "Sonos Speaker",    "MIC"),
    (22,    "Linux/SBC",        None),
    (53,    "Router/DNS",       None),
    (8080,  "Web/Cam UI",       None),
    (80,    "Web/Router",       None),
    (443,   "Web/TLS",          None),
]

CONF_RANK = {"": 0, "LOW": 1, "MED": 2, "HIGH": 3}

def oui_lookup(mac):
    if not mac or len(mac) < 8: return ""
    pfx = mac.upper()[:8]
    return OUI_VENDORS.get(pfx) or _SYS_OUI.get(pfx, "")

def get_tip(cat):
    return CATEGORY_TIPS.get(cat or "ALL", CATEGORY_TIPS["ALL"])

def proximity_band(dist_m, use_feet=False):
    if dist_m is None:
        return "UNKNOWN", "--", (132, 150, 174)
    if dist_m < 1.2:
        return "VERY CLOSE", ("< 4 ft" if use_feet else "< 1 m"), C_RED
    if dist_m < 3.5:
        return "NEAR", ("~4-11 ft" if use_feet else "~1-3 m"), C_AMBER
    if dist_m < 10.5:
        return "SAME ROOM", ("~11-35 ft" if use_feet else "~3-10 m"), C_GREEN
    return "FAR", ("> 35 ft" if use_feet else "> 10 m"), C_CYAN

def confidence_pct(conf, evidence):
    base = {"HIGH": 78, "MED": 52, "LOW": 30}.get(conf or "", 0)
    if not base: return 0
    return min(98, base + max(0, len(evidence or []) - 1) * 9)

def is_ble_human_signature(dev):
    name = (dev.get("ssid") or "").lower()
    vend = (dev.get("vendor") or "").lower()
    cids = dev.get("ble_cids") or []
    if 0x004C in cids or 0x0075 in cids or 0x01AB in cids or 0x058E in cids:
        return True
    return any(k in name for k in BLE_HUMAN_KWS) or any(v in vend for v in ("apple", "samsung", "meta", "luxottica"))

def classify_device(dev):
    """Evidence-graded classifier returning (category, alert, confidence, evidence, color, is_iot)."""
    name = (dev.get("ssid") or "").lower()
    vendor = dev.get("vendor") or oui_lookup(dev.get("mac", ""))
    if vendor and not dev.get("vendor"):
        dev["vendor"] = vendor
    vend_l = vendor.lower()
    typ = dev.get("type", "WIFI")
    cids = dev.get("ble_cids") or []
    uuids = [u.upper() for u in (dev.get("ble_uuids") or [])]
    apple_types = dev.get("apple_types") or []
    ports = dev.get("ports") or []

    cat = None
    conf = ""
    ev = []

    def _bump(new_cat, new_conf, reason):
        nonlocal cat, conf
        if reason not in ev:
            ev.append(reason)
        if cat is None or CONF_RANK[new_conf] > CONF_RANK[conf]:
            cat, conf = new_cat, new_conf

    if dev.get("remote_id"):
        _bump("DRONE", "HIGH", "IE:RemoteID FA:0B:BC")

    if 0x12 in apple_types:
        _bump("TRACK", "HIGH", "Apple Find My (0x12)")
    elif 0x07 in apple_types and not cat:
        ev.append("Apple Audio (0x07)")

    for u in uuids:
        if u in BLE_SERVICE_UUIDS:
            uc, ul, uconf = BLE_SERVICE_UUIDS[u]
            _bump(uc, uconf, f"Service {u}: {ul}")

    for cid in cids:
        if cid in BLE_COMPANY_IDS:
            cname, ccat = BLE_COMPANY_IDS[cid]
            if not vendor:
                vendor = cname; vend_l = cname.lower(); dev["vendor"] = cname
            if ccat:
                _bump(ccat, "HIGH" if ccat in ("GLASS", "TRACK", "DRONE") else "MED", f"CID: {cname}")

    # Full IEEE OUI vendor substring rules
    if vend_l:
        for v_cat, v_conf, subs in VENDOR_SUBSTR_RULES:
            if any(s in vend_l for s in subs):
                _bump(v_cat, v_conf, f"OUI: {vendor[:16]}")
                break

    for r_cat, r_conf, kws, vends in RECON_RULES:
        if vendor in vends:
            _bump(r_cat, r_conf, f"OUI: {vendor}")
        for kw in kws:
            if kw in name:
                _bump(r_cat, r_conf, f"Name: {kw}")
                break

    for port, plbl, pcat in PORT_HINTS:
        if port in ports and pcat:
            _bump(pcat, "HIGH" if port in (554, 8554, 10280, 12306, 12308, 37777, 1400) else "MED", f"Port {port}: {plbl}")

    if dev.get("follower"):
        fmin = max(1, int(dev.get("follow_mins", 2)))
        fplc = max(1, int(dev.get("follow_places", 1)))
        ftxt = f"Following {fmin}m across {fplc} places" if fplc > 1 else f"Following {fmin}m"
        if not cat:
            _bump("TRACK", "MED", ftxt)
        elif ftxt not in ev:
            ev.append(ftxt)

    is_iot = (cat in ("CAM", "MIC", "IOT")) or (vendor in IOT_VENDORS) or any(
        k in name or k in vend_l for k in ("esp_", "espressif", "tasmota", "shelly", "tuya", "smart", "bulb", "plug", "sensor")
    )

    alert = cat if cat in ("ALPR", "AXON", "GLASS", "CAM", "MIC", "TRACK", "DRONE", "SKIM") else None
    if not cat:
        cat = "IOT" if is_iot else (typ or "WIFI")
    col = CATEGORY_COLORS.get(cat, C_CYAN)
    return cat, alert, conf, ev[:4], col, is_iot

def matches_radar_layer(dev, layer, flagged_set=None):
    if layer == "FLAGGED":
        k = (dev.get("mac") or dev.get("ip") or "").upper()
        return bool(flagged_set and k in flagged_set)
    if layer == "ALL":
        return True
    if layer == "ALERTS":
        return bool(dev.get("alert"))
    cat = dev.get("category") or dev.get("cls") or ""
    if layer == "ALPR":
        return cat in ("ALPR", "AXON")
    return cat == layer