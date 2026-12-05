# Stage C — MeshCore repeater, Radio 1 (v0.3.0)

The station transmits for the first time. Radio 1 (Canada
profile) is a live MeshCore repeater: every **NEW flood**
packet (route FLOOD or TRANSPORT_FLOOD) gets the station's
hash appended to its path and is retransmitted after an
airtime-aware delay (packet airtime + a random 50–300 ms).
Radio 2 keeps listening (Stage D adds its transmitter and the
bridge).

The append respects the packet's **own hash size** — the
Stage B bench test showed the Canada preset's flood traffic
carries 3-byte path hashes, so a 3-byte packet gets the
station's first 3 pubkey bytes appended; a 1-byte packet gets
1. Rules, per SPEC §3: never repeat a DUP, never repeat a
packet whose path already carries the station's hash, never
grow a path past its limits (count < 63, count × size ≤ 64).

**Identity (SPEC §5):** first boot generates a real Ed25519
keypair (rweather Crypto — the library MeshCore itself uses,
vendored in `lib/Crypto`) and stores the private key in NVS.
Boot prints the public key and its 1-byte / 3-byte path
hashes. The private key is never printed and never leaves
the device.

Counters gain `tx=` / `txBusy=` on the R1 line (single pending
TX slot in this stage; a second NEW flood packet arriving
while one is queued counts as txBusy — Stage D brings the
queue). The LED's red TX blink (×1 for R1) lights up for the
first time.

## Test

Companion on the Canada profile sends a Public message. Expect
on serial: `NEW FLOOD GRP_TXT …` then `-> repeat queued`, then
`R1 TX repeat hash=… path now [3B x 1]`. In the MeshCore app,
the message's path should show the station's hash as the first
hop. The station must never repeat the same packet twice, and
hearing its own repeated packet coming back (via any other
repeater) must read DUP with no further repeat.

## Test result — 2026-12-05

PASSED, confirmed from both ends. Serial: identity generated
(pubkey BC69CBCE…E73F, path hash 1B=BC / 3B=BC69CB), a NEW
FLOOD GRP_TXT (35 B payload) queued and retransmitted as
`path now [3B x 1] len=40` — 37 B in, +3 hash bytes out,
counters exact (rx=1, new=1, tx=1). From the other end, the
MeshCore app showed **"Heard 1 Repeat"** on Chad's test
message: the mesh heard the station's repeat. Stage C closed.
