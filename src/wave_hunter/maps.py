#!/usr/bin/env python3
"""Wave Hunter v2.0 — Chunky offline dark-slate map cache (10-mile radius) + precision RF location math."""
import collections, concurrent.futures, datetime, io, json, math, os, threading, time, urllib.request
import numpy as np
from PIL import Image, ImageDraw
from core import RESAMPLE_NEAREST, C_BG, C_BORDER, C_CYAN, C_GREEN, C_AMBER, C_MUTED, F_XS, gps_dist_bearing

MAP_CACHE_DIR = "/var/cache/wave-hunter/maps"
MAP_META_FILE = os.path.join(MAP_CACHE_DIR, "meta.json")
TILE_SIZE = 256

# 4 chunky zoom tiers from ~10-mile radius down to city block (68 tiles total per cached area)
# (zoom_level, half_grid_radius, label_ft, label_m)
MAP_ZOOM_TIERS = [
    (11, 1, "10 mi",  "16 km"),   # 3x3 = 9 tiles
    (13, 2, "2.5 mi", "4 km"),    # 5x5 = 25 tiles
    (15, 2, "0.6 mi", "1 km"),    # 5x5 = 25 tiles
    (16, 1, "Block",  "Block"),   # 3x3 = 9 tiles
]

def latlon_to_tile_f(lat, lon, zoom):
    lat = max(-85.0511, min(85.0511, float(lat)))
    n = 2.0 ** zoom
    x = (float(lon) + 180.0) / 360.0 * n
    rad = math.radians(lat)
    y = (1.0 - math.log(math.tan(rad) + 1.0 / math.cos(rad)) / math.pi) / 2.0 * n
    return x, y

def meters_per_pixel(lat, zoom):
    return 156543.03392 * math.cos(math.radians(float(lat))) / (2.0 ** zoom)

def cardioid_bearing(sector_dbm):
    """Fit a smooth 360-deg body-shielded cardioid peak bearing across compass sectors (0..35).
    Returns (peak_deg, confidence_0_to_1) or (None, 0.0)."""
    if not sector_dbm or len(sector_dbm) < 3:
        return None, 0.0
    vals = list(sector_dbm.values())
    floor_db = min(vals)
    cx = cy = wsum = 0.0
    for sec, dbm in sector_dbm.items():
        ang = math.radians((sec * 10.0) % 360.0)
        # Power-weighted excess above minimum (rewards clear front-to-back body attenuation)
        w = max(0.05, 10.0 ** ((float(dbm) - floor_db) / 14.0) - 0.9)
        cx += w * math.cos(ang)
        cy += w * math.sin(ang)
        wsum += w
    if wsum <= 1e-6:
        return None, 0.0
    mag = math.hypot(cx, cy)
    peak_deg = (math.degrees(math.atan2(cy, cx)) + 360.0) % 360.0
    conf = min(1.0, (mag / wsum) * min(1.0, len(sector_dbm) / 8.0))
    return peak_deg, conf

def trilaterate_gps(pts):
    """Weighted least-squares walk-path trilateration from >=3 (lat, lon, dbm, dist_m) samples.
    Returns (est_lat, est_lon, err_m) or None."""
    if not pts or len(pts) < 3:
        return None
    lat0 = sum(p[0] for p in pts) / len(pts)
    lon0 = sum(p[1] for p in pts) / len(pts)
    m_per_lat = 111132.0
    m_per_lon = max(1000.0, 111320.0 * math.cos(math.radians(lat0)))

    loc = []
    for lat, lon, dbm, d_m in pts:
        x = (lon - lon0) * m_per_lon
        y = (lat - lat0) * m_per_lat
        w = max(0.08, 10.0 ** ((float(dbm) + 95.0) / 22.0))
        r = max(0.5, float(d_m))
        loc.append((x, y, w, r))

    # Require at least 2.0m physical walk baseline to avoid degenerate collapse
    max_span = max(math.hypot(a[0] - b[0], a[1] - b[1]) for a in loc for b in loc)
    if max_span < 2.0:
        return None

    tw = sum(p[2] for p in loc)
    ex = sum(p[0] * p[2] for p in loc) / tw
    ey = sum(p[1] * p[2] for p in loc) / tw

    # Damped iterative circle intersection refinement
    for _ in range(18):
        gx = gy = 0.0
        for xi, yi, wi, ri in loc:
            dx, dy = ex - xi, ey - yi
            dist = math.hypot(dx, dy) + 1e-4
            err = dist - ri
            gx += wi * err * (dx / dist)
            gy += wi * err * (dy / dist)
        ex -= 0.45 * (gx / tw)
        ey -= 0.45 * (gy / tw)

    rms = math.sqrt(sum(wi * (math.hypot(ex - xi, ey - yi) - ri) ** 2 for xi, yi, wi, ri in loc) / tw)
    return lat0 + (ey / m_per_lat), lon0 + (ex / m_per_lon), round(rms, 1)

def stylize_chunky_tile(pil_img):
    """Convert an OSM map tile into a chunky, high-contrast dark-slate radar tile."""
    # Downsample to 128x128 for chunky retro crispness & tiny cache footprint
    small = pil_img.convert("RGB").resize((128, 128), Image.Resampling.BILINEAR if hasattr(Image, "Resampling") else Image.BILINEAR)
    arr = np.asarray(small, dtype=np.int16)
    r, g, b = arr[:, :, 0], arr[:, :, 1], arr[:, :, 2]
    lum = (r + g + b) // 3

    out = np.empty((128, 128, 3), dtype=np.uint8)
    out[:, :] = (11, 17, 25)  # Base dark land

    # Buildings / medium dark greys
    bldg = (lum >= 175) & (lum <= 228) & (np.abs(r - g) < 14) & (np.abs(g - b) < 14)
    out[bldg] = (20, 30, 42)

    # Parks / forests (greenish)
    park = (g > r + 7) & (g > b + 6) & (lum > 140)
    out[park] = (10, 29, 25)

    # Water (bluish)
    water = (b > r + 14) & (b > g + 4) & (lum > 120)
    out[water] = (6, 20, 38)

    # Local streets (pure white or bright neutral lines on OSM)
    street = (lum >= 240) & (np.abs(r - g) < 12) & (np.abs(g - b) < 12)
    out[street] = (44, 96, 114)

    # Highways / arterials (yellow, orange, salmon/red on OSM)
    hwy = ((r > b + 28) & (r > 185) & (g > 110))
    out[hwy] = (148, 114, 42)

    # Dark labels / railways / outlines
    dark_line = (lum < 125)
    out[dark_line] = (32, 54, 68)

    return Image.fromarray(out, mode="RGB").resize((TILE_SIZE, TILE_SIZE), RESAMPLE_NEAREST)

class OfflineMapEngine:
    """Lag-free local tile cache & radar-overlay renderer (10-mile radius)."""
    def __init__(self):
        self.meta = self._load_meta()
        self._tile_lru = collections.OrderedDict()
        self._lock = threading.Lock()
        self.downloading = False
        self.dl_status = ""

    def _load_meta(self):
        try:
            if os.path.exists(MAP_META_FILE):
                return json.load(open(MAP_META_FILE))
        except Exception:
            pass
        return {}

    def _save_meta(self):
        try:
            os.makedirs(MAP_CACHE_DIR, exist_ok=True)
            json.dump(self.meta, open(MAP_META_FILE, "w"), indent=2)
        except Exception:
            pass

    def _tile_path(self, z, x, y):
        return os.path.join(MAP_CACHE_DIR, str(z), str(x), f"{y}.png")

    def has_cache(self):
        return bool(self.meta.get("center_lat") is not None and self.meta.get("tile_count", 0) > 0)

    def distance_from_cache_miles(self, lat, lon):
        if not self.has_cache():
            return None
        d_m, _ = gps_dist_bearing(self.meta["center_lat"], self.meta["center_lon"], lat, lon)
        return d_m / 1609.344

    def is_outside_cache(self, lat, lon):
        dm = self.distance_from_cache_miles(lat, lon)
        return True if dm is None else (dm > float(self.meta.get("radius_mi", 10.0)))

    def _get_tile(self, z, x, y):
        key = (z, x, y)
        with self._lock:
            if key in self._tile_lru:
                self._tile_lru.move_to_end(key)
                return self._tile_lru[key]
        p = self._tile_path(z, x, y)
        if not os.path.exists(p):
            return None
        try:
            im = Image.open(p).convert("RGB")
            with self._lock:
                self._tile_lru[key] = im
                if len(self._tile_lru) > 36:
                    self._tile_lru.popitem(last=False)
            return im
        except Exception:
            return None

    def download_area(self, lat, lon, progress_cb=None):
        """Cache chunky 10-mile radius dark tiles around (lat, lon) across all 4 zoom tiers."""
        if self.downloading:
            return False, "Already loading area"
        self.downloading = True
        os.makedirs(MAP_CACHE_DIR, exist_ok=True)

        jobs = []
        for z, rad, _, _ in MAP_ZOOM_TIERS:
            txf, tyf = latlon_to_tile_f(lat, lon, z)
            cx, cy = int(txf), int(tyf)
            n = 1 << z
            for dx in range(-rad, rad + 1):
                for dy in range(-rad, rad + 1):
                    tx = (cx + dx) % n
                    ty = max(0, min(n - 1, cy + dy))
                    jobs.append((z, tx, ty))

        ok_cnt = 0
        total = len(jobs)

        def _fetch(job):
            z, tx, ty = job
            out_p = self._tile_path(z, tx, ty)
            if os.path.exists(out_p):
                return True
            os.makedirs(os.path.dirname(out_p), exist_ok=True)
            url = f"https://tile.openstreetmap.org/{z}/{tx}/{ty}.png"
            req = urllib.request.Request(url, headers={"User-Agent": "WaveHunter-CardputerZero/2.0 (offline-cache)"})
            try:
                with urllib.request.urlopen(req, timeout=6) as resp:
                    raw = resp.read()
                im = Image.open(io.BytesIO(raw))
                stylized = stylize_chunky_tile(im)
                stylized.save(out_p, format="PNG", optimize=True)
                return True
            except Exception:
                return False

        try:
            with concurrent.futures.ThreadPoolExecutor(max_workers=2) as ex:
                for i, res in enumerate(ex.map(_fetch, jobs), 1):
                    if res: ok_cnt += 1
                    self.dl_status = f"Tiles {i}/{total} ({ok_cnt} ok)"
                    if progress_cb: progress_cb(i, total, ok_cnt)
            if ok_cnt > 0:
                self.meta = {
                    "center_lat": round(float(lat), 5),
                    "center_lon": round(float(lon), 5),
                    "radius_mi": 10.0,
                    "tile_count": ok_cnt,
                    "cached_at": datetime.datetime.now().strftime("%Y-%m-%d %H:%M"),
                }
                self._save_meta()
                with self._lock: self._tile_lru.clear()
                return True, f"Cached {ok_cnt}/{total} tiles"
            return False, "Offline? 0 tiles fetched"
        finally:
            self.downloading = False
            self.dl_status = ""

    def render_view(self, lat, lon, zoom_idx, width, height, use_feet=False):
        """Render chunky map background centered at (lat, lon).
        Returns (PIL.Image, zoom_label, m_per_px, has_tiles, project_fn)."""
        z, _, lbl_ft, lbl_m = MAP_ZOOM_TIERS[zoom_idx % len(MAP_ZOOM_TIERS)]
        z_lbl = lbl_ft if use_feet else lbl_m
        mpp = meters_per_pixel(lat, z)
        txf, tyf = latlon_to_tile_f(lat, lon, z)
        cx_t, cy_t = int(txf), int(tyf)
        off_x = (txf - cx_t) * TILE_SIZE
        off_y = (tyf - cy_t) * TILE_SIZE

        canvas = Image.new("RGB", (width, height), (9, 14, 21))
        n = 1 << z
        tiles_drawn = 0
        for dx in (-1, 0, 1):
            for dy in (-1, 0, 1):
                tx = (cx_t + dx) % n
                ty = cy_t + dy
                if ty < 0 or ty >= n: continue
                tile = self._get_tile(z, tx, ty)
                if tile is not None:
                    px = int(width // 2 - off_x + dx * TILE_SIZE)
                    py = int(height // 2 - off_y + dy * TILE_SIZE)
                    canvas.paste(tile, (px, py))
                    tiles_drawn += 1

        if tiles_drawn == 0:
            # Chunky tactical fallback grid when outside cached area or before first cache
            d = ImageDraw.Draw(canvas)
            step = 24
            for gx in range(0, width, step):
                d.line((gx, 0, gx, height), fill=(16, 28, 38))
            for gy in range(0, height, step):
                d.line((0, gy, width, gy), fill=(16, 28, 38))

        def _project(t_lat, t_lon):
            px_f, py_f = latlon_to_tile_f(t_lat, t_lon, z)
            sx = int(width // 2 + (px_f - txf) * TILE_SIZE)
            sy = int(height // 2 + (py_f - tyf) * TILE_SIZE)
            return sx, sy

        return canvas, z_lbl, mpp, (tiles_drawn > 0), _project