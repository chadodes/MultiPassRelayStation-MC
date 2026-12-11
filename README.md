# MultipassRelayStation-MC

**One station, two MeshCore meshes.** A standalone firmware for
the LilyGO T-LoRa Dual (ESP32-PICO-D4 + two LR1121 radios) that
listens on two MeshCore radio profiles at once and merges their
flood traffic — every flood packet heard on one profile is
repeated there and re-flooded on the other, so two MeshCore
islands that can't hear each other behave as one mesh.

It's the MeshCore sibling of
[MultipassRelayStation](https://github.com/chadodes/MultipassRelayStation)
(the Meshtastic LongFast ⇄ LongTurbo bridge): same hardware,
same dashboard, same Home Assistant feed, same over-the-air
updates — a new protocol core built for MeshCore's flood
routing, path hashes, and packet-hash dedup.

## Status

**Spec v0.1 drafted 2026-12-05** — see [SPEC.md](SPEC.md).
Build follows the same staged path as the Meshtastic station:
sniffer → seen-table → repeater → bridge → dashboard/MQTT/OTA
package. Nothing flashed yet.

## How it works (the short version)

- MeshCore flood packets carry a path of 1-byte repeater hashes
  and are deduped network-wide by a SHA-256 packet hash that
  ignores the path — so one global seen-table lets the station
  bridge two radio profiles without loops: first sighting of a
  packet → repeat it on its own profile and re-flood it on the
  other, with the station's hash appended; anything already
  seen, or already carrying the station's hash, is dropped.
- Relaying never decrypts. Adverts decode for the dashboard
  terminal; public-channel text decrypts with MeshCore's
  published public-channel key; private traffic stays opaque.
- The station has its own Ed25519 identity (generated on first
  boot, kept in NVS, never in this repo) and signs its own
  adverts on both profiles.

## Hardware notes

**Get the board:** [T-LoRa Dual at LilyGO](https://www.lilygo.cc/3cbm9h) — *affiliate link: buying through it supports this project at no extra cost to you.*

**Board docs:** [LilyGO T-LoRa Dual wiki](https://wiki.lilygo.cc/products/t-lora-series/t-lora-dual/) — official pinout, specs, and schematic.

LilyGO T-LoRa Dual (the ESP32-PICO-D4 / dual-LR1121 version):
the antenna path is wired to the LR1121's high-power PA only
(force HP PA, >14 dBm), and the board is LDO-designed — DCDC
regulator mode wedges the radios. Feed it a solid 5 V; thin
USB leads brown out at 22 dBm. Full details in the SPEC.

## Credit

Designed by Chad Ringström, 2026 · Niverville, Manitoba

