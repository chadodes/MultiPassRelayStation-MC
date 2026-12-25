# Multipass Relay Station (MeshCore)

**A dual-radio MeshCore profile bridge for the LilyGO T-LoRa Dual.**
One station, two LoRa radios, two MeshCore radio profiles — merged
into a single logical mesh. By default it bridges the **Canada**
profile (910.525 MHz) and the **Private Fast** profile (918.0 MHz),
but each radio can run any of the 32 MeshCore community presets.

It's the MeshCore sibling of the
[Multipass Relay Station (Meshtastic)](https://github.com/chadodes/MultiPassRelayStation-MT)
(the LongFast ⇄ LongTurbo bridge): same hardware, same dashboard,
same Home Assistant feed, same over-the-air updates and MeshToys
marketplace — a protocol core built for MeshCore's flood routing,
path hashes, and packet-hash dedup. Both stations are
[MeshToys](https://meshtoys.shop) bases: either can download, verify,
install, and boot the other — and every other toy in the catalog —
from its own dashboard, no serial cable required.

<!-- TODO screenshot: docs/images/dashboard.png — full dashboard at
     meshtoy.local: header pills, both per-radio cards (Canada /
     Private Fast), and the live terminal with decoded adverts and a
     Public-channel message. Crop or blur anything private (no LAN
     IPs, SSIDs, coordinates, or identity hashes). -->
![Multipass Relay Station (MeshCore) dashboard](docs/images/dashboard.png)

## How it works

- **Flood bridging with one global seen-table.** MeshCore flood
  packets carry a path of repeater hashes and are deduped
  network-wide by a SHA-256 packet hash that ignores the path — so
  one seen-table across both radios bridges two profiles without
  loops. First sighting of a packet → repeat it on its own profile
  and re-flood it on the other, with the station's hash appended (in
  the packet's own hash size — Canada flood traffic uses 3-byte
  hashes); anything already seen, or already carrying the station's
  hash, is dropped. That single rule is the repeater, the bridge,
  and the loop prevention.
- **Good citizen.** Per-side TX airtime cap (6 s/min), per-direction
  bridge rate limit (20/min), airtime-aware repeat delays, and
  repeat suppression: hearing a packet again cancels its still-queued
  same-side repeat, but never its bridge copy.
- **Relaying never decrypts.** Adverts decode for the dashboard
  terminal; Public-channel text decrypts with MeshCore's published
  public-channel key; private channels and DMs stay opaque and are
  forwarded untouched.
- **Its own identity.** The station has a real Ed25519 identity,
  generated on first boot and kept in NVS (never in this repo), and
  signs its own adverts on both profiles.
- **Standalone firmware.** Written directly on RadioLib — not a
  MeshCore fork (MeshCore is single-radio). It speaks just enough of
  the protocol to relay, decode for display, and originate its own
  packets.

## The dashboard

The station serves a live web dashboard on the LAN at
**http://meshtoy.local** (stats are open; controls sit behind a
4-digit code, default `1234`):

- **Per-radio cards** — profile and radio parameters, received /
  transmitted / bridged counters, noise floor, channel utilisation,
  last packet detail (RSSI / SNR), and noise-floor history graphs.
- **Live Traffic terminal** — a retro green terminal decoding mesh
  traffic in real time: adverts (name and node type) and
  Public-channel messages, with local-time stamps. Valid UTF-8
  passes through, so emoji and accented names render as themselves
  instead of dots; a private channel whose hash collides with the
  Public channel is labelled `chan 0x11 (not public)` rather than
  being mis-decoded. An optional two-tone chime sounds on incoming
  messages.
- **Messaging** — send a broadcast text on the Public channel as the
  station, on both profiles at once.
- **Identity** — the station advertises itself (signed Ed25519
  advert, repeater type) on both profiles shortly after boot/NTP
  sync and hourly, under a name you choose, plus a "Send advert now"
  button.
- **Settings (code-protected)** — station name, per-radio preset
  dropdowns (all 32 MeshCore community presets, with frequency / BW /
  SF / CR and path-hash size shown), per-radio TX-power "gain knobs"
  (−9 to +22 dBm), and a live Forwarding ON/OFF switch. Saved to NVS;
  radio changes apply on reboot.
- **Marketplace & firmware update** — browse the
  [MeshToys catalog](https://meshtoys.shop), download a toy over
  WiFi, and install it into the idle app slot (size, SHA-256, image
  structure, and identity marker all verified first), or upload an
  app image directly. Revert flips back to the other slot. Upgrades
  never touch the BOOT button or the station identity.

<!-- TODO screenshot: docs/images/terminal-utf8.png — close-up of the
     Live Traffic terminal showing a decoded advert whose name
     contains an emoji (and/or accented characters) rendering
     correctly, plus a decoded Public-channel message. No LAN IPs,
     SSIDs, coordinates, or identity hashes in frame. -->
![Live terminal — adverts and Public-channel text, UTF-8 names intact](docs/images/terminal-utf8.png)

*Adverts and Public-channel messages decode in the terminal; emoji
and accented names render as themselves.*

<!-- TODO screenshot: docs/images/settings-presets.png — settings
     unlocked (PIN entered), one radio's preset dropdown open showing
     the 32 community presets with frequency/BW/SF/CR notes, and the
     per-radio TX-power gain knobs (−9..+22 dBm) visible. -->
![Settings unlocked — preset dropdowns and TX-power gain knobs](docs/images/settings-presets.png)

<!-- TODO screenshot: docs/images/marketplace.png — the Marketplace
     card (settings unlocked) with the catalog refreshed, showing
     running / installed / update-available states across several
     toys. Crop or blur anything private. -->
![The MeshToys marketplace card in the dashboard](docs/images/marketplace.png)

## Radio presets

Each radio independently picks from **32 presets**: the original six
profiles (Canada, Manitoba, Edmonton, NEO CR8, SCARCS, Private Fast)
plus the full MeshCore community preset list (Australia variants,
Brazil, Costa Rica, EU/UK, EU 433, Hungary, Netherlands, New Zealand,
Portugal, Slovakia, Switzerland, Thailand, USA, USA – Southern
California at 927.875 MHz, Vietnam, and more). Defaults:

| Radio | Preset | Frequency | BW | SF | CR |
|-------|--------|-----------|----|----|----|
| 1 | Canada | 910.525 MHz | 62.5 kHz | 7 | 4/5 |
| 2 | Private Fast | 918.0 MHz | 250 kHz | 7 | 4/5 |

Originated packets use each side's preset path-hash size when the
preset specifies one; repeats and bridges keep the hash size of the
packet being relayed. Note the 433/868 MHz presets: the LR1121 tunes
there, but this board's antenna/PA path is built for 915 MHz, and
band legality is the operator's call.

**TX power** is per-radio, −9 to +22 dBm in Settings (default
+22 dBm). Turn it down if your supply is marginal: 11 dBm is proven
stable on serial-adapter power that browns out at 22 dBm, while a
real, solid 5 V supply runs the full 22 dBm.

## Wi-Fi setup

Three ways on to the network, none of them compiled in:

- **Improv Wi-Fi over serial** — the
  [meshtoys.shop flasher](https://meshtoys.shop/flash.html) offers
  Wi-Fi setup in the browser right after install (or use
  improv-wifi.com/serial any time).
- **Serial `w` scan-and-pick** — at 115200 baud, press `w`: the
  station scans, you pick a network by number or type an SSID, then
  enter the password.
- **Credential escrow** — the station mirrors its working Wi-Fi
  credentials into a shared on-device escrow, so the next MeshToys
  firmware you boot (the Meshtastic station, a scanner, the
  companion…) joins your network by itself, and vice versa.

New credentials from Improv or `w` are **tried first and saved only
after a successful connect** (own settings plus escrow); on failure
the previous credentials are restored and reconnected, so a typo
can't strand the board off-network.

## Hardware notes

**Get the board:** [T-LoRa Dual at LilyGO](https://www.lilygo.cc/3cbm9h) — *affiliate link: buying through it supports this project at no extra cost to you.*

**Board docs:** [LilyGO T-LoRa Dual wiki](https://wiki.lilygo.cc/products/t-lora-series/t-lora-dual/) — official pinout, specs, and schematic.

- **Board:** LilyGO T-LoRa Dual — ESP32-PICO-D4 with **two Semtech
  LR1121** radios on one SPI bus, an AT2401 FEM per radio, and a
  WS2812 status LED (blink count = radio, green = RX, red = TX).
  Antennas on before power.
- **High-power PA only.** The board's antenna path is wired to the
  LR1121's HP PA; the LP PA is unrouted. Firmware must force the
  high-power PA (> 14 dBm) — this build always does, at every TX
  power setting.
- **LDO, not DC-DC.** The board is LDO-designed; DC-DC regulator
  mode wedges the radios. Firmware forces LDO mode.
- **Power matters.** High-power TX pulls hard bursts — use a solid
  5 V supply with short leads. Thin USB leads brown out at 22 dBm;
  drop the per-radio TX power (11 dBm is proven on adapter power)
  if that's all you have.
- **Flashing** is over the 4-pin 3.3 V TTL UART (no USB on the
  board, no auto-reset): hold BOOT while powering up, then flash the
  factory image at `0x0` with esptool at 460800 baud — or use the
  [meshtoys.shop web flasher](https://meshtoys.shop/flash.html),
  which walks the same steps in the browser (hold BOOT & connect →
  Install → unplug/replug to power-cycle → Connect again → set up
  Wi-Fi → Visit Device). A factory install resets NVS settings
  (Wi-Fi, MQTT, PIN, and the station identity); the shared
  filesystem is not touched. Day-to-day upgrades go through the
  dashboard marketplace/OTA instead and preserve everything.

Serial console keys (115200 baud): `1` / `2` / `b` listen on Radio 1 /
Radio 2 / both · `s` stats · `c` clear the seen-table · `r`
forwarding on/off · `w` WiFi setup (scan + pick) · `m` MQTT setup ·
`h` help. Improv Wi-Fi provisioning packets are accepted on the same
port.

## Firmware

Current release: **0.9.5** (2026-12-24) — see
[Releases](https://github.com/chadodes/MultiPassRelayStation-MC/releases)
for the factory and app bins, and the
[MeshToys catalog](https://meshtoys.shop) (`toys.json` is
authoritative for the app image's size and SHA-256). Recent revs:
0.9.1 added the full 32-preset community list; 0.9.2 added Improv
Wi-Fi and the `w` scan-and-pick prompt; 0.9.3 added the per-radio
TX-power knobs; 0.9.4 made Wi-Fi credentials save-after-connect;
0.9.5 fixed UTF-8 in terminal names/Public text and the
`chan 0x11 (not public)` hash-collision label.

Each stage of the build is a self-contained PlatformIO project in
its own folder (`stage-a-sniffer/` … `stage-e-package/`, the current
firmware), with its own README. `SPEC.md` carries the full design
and the stage-by-stage build log.

**Building:** PlatformIO with the pioarduino platform (55.03.312),
RadioLib, Adafruit NeoPixel, PubSubClient, and the Crypto library
(Ed25519/SHA-256/AES). Pin RadioLib 7.8.1 for an exact match with
the shipped builds.

## Home Assistant via MQTT

The station publishes its health and traffic stats (per-side
RX/TX/bridged counters, noise floor, channel utilisation, forwarding
state, uptime, seen-table size, last decoded Public message) to Home
Assistant via MQTT discovery, with Last-Will availability so a dead
station goes unavailable in HA within seconds — the hook for a
silence alert. Set the broker with the serial `m` prompt; credentials
never live in the repo.

## If you like this project, you may also like my other projects

- **[Multipass Relay Station (Meshtastic)](https://github.com/chadodes/MultiPassRelayStation-MT)** —
  the Meshtastic sibling: bridges LongFast ⇄ LongTurbo on the same
  board, same dashboard and marketplace.
- **[MeshToys](https://meshtoys.shop)** — the firmware marketplace
  both stations shop from: companion, scanners, and the repeater +
  companion toy for this board, installable over WiFi from the
  dashboard ([catalog repo](https://github.com/chadodes/MeshToys)).
- **[MeshCore for the T-LoRa Dual](https://github.com/chadodes/TLoRa-Dual-MeshCore)** —
  the companion and repeater + companion toys' home repo.

## Firmware revisions and bin naming

Release bins are named `multipassmc-stage-<x>-v<rev>.bin` (factory
image, flash at `0x0`) and `multipassmc-stage-<x>-v<rev>-app.bin`
(app-only image for OTA/marketplace), and the same revision prints
in the firmware's boot banner. The minor number is the stage:
A = 0.1, B = 0.2, C = 0.3, D = 0.4, E = 0.5 onward; the patch number
bumps for every build handed over within a stage. Named bins live
next to the source and on the Releases page.

---

Designed by Chad Ringström, 2026 · Niverville, Manitoba
