# Stage E — the package (v0.7.0)

Everything the Meshtastic station grew, rebuilt on the
MeshCore core: WiFi dashboard, decoded terminal, settings,
web messaging, originated adverts, MQTT for Home Assistant,
and OTA updates. The bridge itself (Stage D) is unchanged
underneath.

**Flash this stage app-only at 0x10000** — the identity
(B4539D…) and NVS survive. The factory image is for fresh
boards / recovery only (it wipes NVS, identity included).

## Dashboard — http://multipassmc.local

Same Opus-styled page as the Meshtastic station, badges
flipped: **MESHCORE glowing**, MESHTASTIC dimmed. Header
pills (forwarding, 1-second uptime, heap %, seen/TX queue,
WiFi, MQTT, OTA slot), per-side KPI cards (profile + params,
RX/TX/bridged, noise floor, channel utilisation, last
packet), the retro terminal, and per-radio noise-floor
history graphs (1h/6h/12h/24h).

The terminal decodes what the protocol lets it: adverts
(name + node type from the app data) and **Public channel
messages**, decrypted on-device with MeshCore's published
public-channel key (AES-128-ECB + truncated HMAC-SHA256,
ported from MeshCore's own Utils). Private channels and DMs
stay opaque; relaying never decrypts.

## Settings (4-digit code, default 1234)

Station name (used in adverts and as the message sender),
per-radio **community profile table** — Canada, Manitoba,
Edmonton (Canada air params; their differences are
conventions), NEO CR8, SCARCS 909.0, Private Fast — and a
live forwarding ON/OFF switch. Saving profiles reboots the
station. Serial: `w` WiFi prompt, `m` MQTT prompt, `r`
forwarding toggle (1/2/b/s/c/h as before).

## Originated traffic

- **Web messaging**: broadcast on the Public channel from
  both profiles at once, as "<station name>: <text>".
- **Adverts**: signed Ed25519 adverts (type=repeater, name
  flag) ~30 s after NTP sync, then hourly, plus a "Send
  advert now" button. Gated on NTP — MeshCore adverts carry
  real timestamps.

## MQTT / Home Assistant

Topics under `multipassmc/` (`state` every 30 s retained,
`availability` with LWT, `last_message` for decoded public
texts). Discovery publishes 13 sensors (per-side RX/TX/
bridged, noise, utilisation, heap, seen table, last public
message) as one device. Broker is set with the serial `m`
prompt — credentials never live in the repo.

## OTA

Firmware Update card behind the settings code: upload the
**-app.bin**, it writes the idle slot, verifies, reboots
into it; Revert flips back when the other slot holds a valid
image. From here on, upgrades never touch the (broken) BOOT
button or the identity.

## Test result — 2026-12-05

PASSED on the bench. App-flash at 0x10000 preserved the
identity (boot: pubkey B4539DD5… loaded, not regenerated).
WiFi via the `w` prompt, NTP synced, dashboard live at
multipassmc.local with the MESHCORE badge lit. The hourly
advert fired on both profiles (TX origin, len 115) and a web
message ("hello mesh") went out on both (len 37); seen-table
tracked both. OTA card correctly reported app0 running with
a valid fallback in app1 (Stage D 0.4.0).

Two cosmetic bugs found in Chad's screenshots, fixed in
**0.5.1** (the first OTA payload): the KPI sub-row read
"new undefined" (page JS used sd.newPkt, the JSON field is
"new"), and terminal timestamps were UTC (configTime
overwrites the TZ env — the Manitoba TZ is now asserted
after it). Still open: MQTT broker setup via the `m` prompt.

## v0.6.0 — Meshtastic-station look and feel

Chad asked for the same look as the Meshtastic station's
dashboard. The page is now built from that page's own
stylesheet and card markup: logo block and subtitle, the
protocol badges top-right in the header (same spot — MESHCORE
glows here), centred pill row, five-KPI radio cards with the
noise bar, per-card noise history graph and utilisation bar
inside each card, the terminal with its prompt line and chime
toggle, and the same Messaging / Settings / Firmware cards.
Only the knobs stayed behind (MeshCore profiles are fixed at
22 dBm). /json gained parsed / parseFail / crcFail / guard /
suppressed / deferred per side for the card sub-lines.

## v0.7.0 — on-device protocol switcher

Built with the Meshtastic station's 0.10.0. Each firmware
carries a marker string ("multipass-proto:meshcore rev:0.7.0");
the dashboard's Firmware card can now store the partner
station's app image in the board's SPIFFS partition (the
1,408 KiB spiffs slot both builds share) and switch protocols
with one tap — no internet, no NAS, nothing to carry. Switch
logic: partner marker found in the other app slot → boot flip;
else a stored partner image → flash it into the other slot;
else a valid older build in the other slot → boot it. Storing
validates the upload (standalone app image segment walk +
partner marker), so factory images are refused. The store
also restores one-tap switching after a normal update
overwrites the partner's slot.
Rev 0.8.1: loader hostname is now meshtoy.local (mDNS + DHCP), per MeshToys spec 6.5.
Rev 0.8.2: marketplace staging fix - the store holds one image, so a download now frees the stored partner first (the 1,408 KiB store cannot hold both), and stream writes are checked byte-for-byte.
Rev 0.8.3: marketplace marker scan rewritten as a binary-safe memcmp scan (the String-based scan could not see past NUL bytes, so downloads failed the identity check), and all marker scanners now require a plausible version after the marker so a firmware cannot match its own embedded search string.
