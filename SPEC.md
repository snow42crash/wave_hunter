# Wave Hunter — Product & Technical Specification

Passive RF spectrum analyzer, multi-sensor device discovery, and origin-finding suite for the M5Stack CardputerZero (Raspberry Pi CM0 / Kali Linux).

## Core Requirements
- **App / Package Name:** `wave-hunter` (replaces `kali-arsenal-cp0`)
- **Radar Zoom:** Adjustable range rings (`3m/5m/10m/15m/30m/60m` or `10ft/20ft/35ft/50ft/100ft/200ft`).
- **Units Toggle:** Global switch between **Meters (`m`)** and **Feet (`ft`)**.
- **All Sensors:** Dual Wi-Fi (`wlan0` + USB `wlan1` monitor/managed), continuous raw BLE HCI passive scanning, Sub-GHz/SDR, LoRa, NFC, IR, BMI270+BMM150 tilt-compensated IMU (`BACK-AIM` / `FLAT/FLOOR` + forward calibration), raw YUV420 IMX219 camera HUD overlay (`K`), and GPS (`gpsd`/NMEA).
- **Quartermaster-Grade Parallel Discovery:** Dedicated concurrent threads per Wi-Fi adapter + continuous passive BLE advertisement parser + LAN ARP + optional Sub-GHz/LoRa/NFC.
- **SquatchWatch Terminal-Mode Classification (No Cartoon Game):** Confidence-graded (`HIGH`/`MED`/`LOW`) evidence matching (OUI, BLE Company ID, Service UUID, Apple Continuity, Wi-Fi Remote ID IE `FA:0B:BC`, open ports), persistent sighting log, Watch/Snooze/Ignore, follower warnings.
- **Wireless Wizard Multi-Radio Suite:** Full-width continuous GHz scroll waterfall/spectrogram, span zoom, Split-2/Split-3 multi-signal views, NFC/LoRa/Sub-GHz/IR utilities.
- **Category Radar Layers:** Filter and display specific categories directly on the radar:
  - BioRadar (living presence)
  - Flock / ALPR & Axon
  - Meta Glasses / Smart Eyewear
  - Cameras & Hidden Cameras (IP cams, doorbells, ESP32-CAM, RTSP `:554`)
  - Microphones & Listeners (smart speakers/always-listening mics, BLE audio mics, HC-05/06)
  - Trackers (AirTag/FindMy, SmartTag, Tile, Chipolo)
  - Drones (DJI, Autel, Skydio, Parrot, Remote ID)
- **Target Locking & Dual Tracking:** Lock from **Device List** or **Spectrogram crosshair**; track on both **Radar** and **Signal Strength (Hunt/Geiger)**.
- **Target Isolation:** Locking a target hides all other targets across Radar, Spectrogram, and List until Wide Net is restored.
