# MultipassRelayStation-MC — SPEC v0.1 (DRAFT)

Drafted 2026-12-05 (Chad's ask: "Build all of what we built, but
make it for MeshCore"). Status: draft for Chad's review. The
Meshtastic sibling project (MultipassRelayStation, rev 0.9.1) is
the reference implementation for everything except the radio
protocol core.

## 1. Concept

A standalone RadioLib firmware (not a MeshCore fork — MeshCore
firmware is single-radio) that turns a LilyGO T-LoRa Dual into a
dual-radio MeshCore relay station. It listens on two MeshCore
radio profiles at once and merges the two flood meshes: every
flood packet heard on one profile is repeated on its own profile
(standard MeshCore repeater behaviour) and re-flooded on the
other profile, so two MeshCore islands that cannot hear each
other — different frequency / bandwidth / spreading factor —
behave as one mesh. A web dashboard, a Home Assistant MQTT feed,
and over-the-air updates complete the station, exactly as on the
Meshtastic version.

## 2. MeshCore protocol facts (from Chad's MeshCore source tree)

- Packet wire format: `[header][transport codes?][path_len]
  [path][payload]`. Header byte: bits 0–1 route type
  (0 transport flood, 1 flood, 2 direct, 3 transport direct),
  bits 2–5 payload type (0 REQ, 1 RESPONSE, 2 TXT_MSG, 3 ACK,
  4 ADVERT, 5 GRP_TXT, 6 GRP_DATA, 7 ANON_REQ, 8 PATH, 9 TRACE,
  10 MULTIPART, 11 CONTROL, 15 RAW_CUSTOM), bits 6–7 version.
- Path: a `path_len` byte (top 2 bits = hash size − 1, low 6
  bits = hop count) followed by that many hash bytes. Flood
  repeaters append their own hash — the first bytes of their
  Ed25519 public key, **in the packet's own hash size**. Bench
  evidence (2026-12-05): the MeshCore app's Canada preset
  sends flood traffic with **3-byte** hashes (Edmonton's
  convention is in fact the app preset's), while DIRECT
  adverts use 1-byte. Max path 64 bytes.
- Dedup: every node keeps a seen-table of packet hashes —
  SHA-256 over (payload-type byte ‖ payload). The hash does NOT
  cover the path, so the same packet arriving by different
  routes dedups cleanly. This is what makes a cross-profile
  bridge natural: one global seen-table serves both radios.
- Flood rules (standard repeater): on a flood packet — if the
  packet hash was seen, drop; if my hash is already in the
  path, drop; otherwise append my hash and retransmit after a
  short randomised / airtime-aware delay.
- Adverts (type 4) are self-describing: pubkey + timestamp +
  signature + app data (node name, position, features) — fully
  decodable by anyone.
- Group text (type 5) on the public channel is encrypted with
  MeshCore's published public-channel key, so the station can
  decode public-channel chatter for its terminal, exactly like
  the Meshtastic default-PSK story. Private channels and DMs
  stay opaque and are never decrypted by the bridge (relaying
  never needs decryption anyway — same design rule as the
  Meshtastic station).

## 3. The bridge rule

One station identity (one Ed25519 keypair, §5) → one path hash
byte, used on both profiles.

On receiving a FLOOD or TRANSPORT_FLOOD packet on either radio:

1. If the packet hash is in the seen-table → drop (DUP).
2. If the station's hash is already in the path → drop
   (loop prevention, MeshCore's own rule).
3. Otherwise insert into the seen-table, then queue two
   transmissions, each with the station's hash appended to the
   path and MeshCore-style TX delays:
   - a same-profile repeat (the ordinary repeater job), and
   - a cross-profile bridge copy on the other radio.
   The bridge copy goes first (same priority call as the
   Meshtastic station).

DIRECT packets are not bridged in v1: a direct route names its
hops, and re-homing one onto another profile is a separate
problem. This matches a standard repeater, which also only
repeats flood traffic.

Guards (carried over): per-side TX airtime budget and a
bridges-per-minute cap, both visible on the dashboard.

## 4. Radio profiles

Profiles are selectable per radio from the web settings (the
Meshtastic station's preset system, translated). Defaults:

- Side A: Chad's CA/US community profile — 910.525 MHz,
  BW 62.5 kHz, SF7, CR 4/5, 22 dBm (the settings his MeshCore
  nodes already run).
- Side B: **Private Fast** (decided 2026-12-05) — Chad's own
  local profile for his own nodes: 918.0 MHz, BW 250 kHz, SF7,
  CR 4/5, 22 dBm. ~4x the airtime speed of Side A in exchange
  for ~6 dB of link budget — the right trade for local nodes.
  918.0 sits in the quiet gap between the LoRaWAN US915
  uplink block (ends 914.9) and downlink block (starts 923.3),
  ~7.5 MHz clear of Side A (two radios in one box) and clear
  of the Meshtastic station's 906.875 / 908.750.

Community profiles (research 2026-12-05): Canadian MeshCore
communities have converged on the one USA/Canada preset —
Edmonton, Montreal, BC Interior, Ottawa/Toronto/Quinte all
publish 910.525 / 62.5 / SF7 / CR5. They differ in conventions,
not radio settings: Edmonton uses 3-byte path hashes, one
Ontario group recommends CR8 (a receiver adapts to CR from the
LoRa header, so no separate side is needed), and one community
publishes 909.000 MHz. The settings page therefore also ships
a **community profile table** (radio params + path-hash size +
region scope per entry: Manitoba, Edmonton, SCARCS 909.000,
NEO CR8, Private Fast) — a "province switcher" that adopts a
community's conventions wholesale. All Canadian options live
in 902–928 MHz, so the stock antennas cover every profile.

Board rules carry over unchanged: LR1121 high-power PA only
(force HP PA / >14 dBm), LDO regulator mode (never DCDC on
this board), FEM pins as on the Meshtastic build, one shared
SPI bus.

## 5. Identity

First boot generates an Ed25519 keypair, persisted in NVS; the
private key never leaves the device and is never in this repo.
The station advertises itself (signed adverts) on both profiles
shortly after boot and hourly — the MeshCore analog of the
Meshtastic station's nodeinfo beacons. Station name is set in
web settings (defaults "Multipass Relay MC" / "MPMC").

## 6. What carries over from the Meshtastic station

- The whole dashboard: protocol badge pair in the header
  (Chad's design, 2026-12-05 — the running protocol glows lime,
  the other sits dimmed; on this build MESHCORE glows and
  MESHTASTIC is dimmed, the mirror of the Meshtastic station's
  rev 0.9.2), KPI cards, per-radio counters, noise
  floor + 24 h history graphs (1h/6h/12h/24h), channel
  utilisation, the retro terminal, settings behind the 4-digit
  code (profiles, TX power knobs, RX boost), forwarding ON/OFF,
  web messaging (public channel), heap percentage, footer
  credit.
- MQTT for Home Assistant: same topic shape under
  `multipassmc/`, discovery-published entities, last-message
  and last-position (from decoded adverts with position),
  Last-Will availability.
- OTA updates with revert (dual app slots, code-gated
  `/update` + `/revert`), app-only cable flashes at 0x10000
  as the recovery path, serial console (`s` stats, `w` WiFi,
  `m` MQTT, `p` PIN reset, `r` forwarding, `h` help) and the
  companion serial setup script.
- LED language: blink count = radio, green RX / red TX, one
  white blink at boot.

## 7. What is new code

- MeshCore packet parse/serialise (header, transport codes,
  path handling) — ported concepts from Chad's MeshCore tree
  (`src/Packet.h`, Dispatcher/Mesh sources), reimplemented
  standalone with RadioLib like the Meshtastic station.
- Packet-hash seen-table (SHA-256 based, 256 entries, 5-min
  expiry — same sizing as the Meshtastic station).
- Advert decoder (name/position/features) and public-channel
  GRP_TXT decryption for the terminal (AES-128 + HMAC per
  MeshCore's scheme, public key only).
- Ed25519 keygen/signing for adverts and originated messages
  (crypto from the same open-source implementations MeshCore
  uses, vendored into the project).
- MeshCore TX-delay model (randomised + airtime-aware) in
  place of the Meshtastic station's fixed windows.

## 8. Staged plan (mirrors the Meshtastic build)

- **Stage A** — MeshCore sniffer: both radios RX, serial log of
  parsed packets (route, type, path, lengths, RSSI/SNR).
- **Stage B** — dual RX + packet-hash seen-table (NEW/DUP over
  serial, LED language live).
- **Stage C** — single-profile MeshCore repeater on Radio 1
  (path append, TX delays, counters).
- **Stage D** — the bridge: cross-profile flood relay +
  guards. Bench acceptance with Chad's MeshCore nodes.
- **Stage E** — the package: dashboard, decode (adverts +
  public channel), settings/profiles, web messaging, MQTT/HA,
  OTA. Revisions then follow the Meshtastic station's scheme.

Bin naming: `multipassmc-stage-<x>-v<rev>.bin`; the rev is
printed in the boot banner. Stage A starts at v0.1.0.

## 8a. Future: protocol switching

Chad's end goal (2026-12-05) is switching a station between
Meshtastic and MeshCore duty. A combined dual-stack image
will not fit a 1,280 KiB app slot, but both firmwares share
the board and partition table — so the plausible route is an
OTA slot-swap: upload the other protocol's firmware to the
idle slot from either dashboard and reboot into it, with
WiFi/MQTT settings carried in a shared NVS layout. The header
badge pair (§6) is the visible placeholder for that switch.
Not scheduled; recorded so the design stays possible.

## 9. Hardware

Same board, same everything: LilyGO T-LoRa Dual (ESP32-PICO-D4
+ 2× LR1121), bench-verified pin map and power rules from the
Meshtastic project (HP PA only, LDO mode, solid 5 V — thin
leads brown out at 22 dBm). Flashing via the CH343 adapter on
COM4; app-only upgrades at 0x10000 once OTA exists.

## 10. Open questions for Chad

1. ~~Side B's default profile~~ — ANSWERED 2026-12-05:
   Private Fast (see §4).
2. Flood-only bridging in v1 (direct routes left alone) —
   matches repeater behaviour. Working assumption: yes;
   Chad to object if not.
3. Repo stays public like the others, with the same rule:
   no credentials, no private keys, ever.

---

Designed by Chad Ringström, 2026 · Niverville, Manitoba

**Update (Dec 5, 2026):** the slot-swap switcher shipped — MC v0.7.0 + Meshtastic v0.10.0, using the shared SPIFFS partition as an on-board partner-image store (fully offline, no NAS). See the stage-e READMEs.
