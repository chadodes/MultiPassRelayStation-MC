# Stage A — MeshCore sniffer (v0.1.0)

RX-only. Both LR1121 radios listen at once; every packet heard
is parsed as a MeshCore packet and printed over serial (115200):
route, payload type, transport codes, path (hash size × hops,
hash bytes), payload length, the MeshCore packet hash (SHA-256
over type-byte ‖ payload, first 8 bytes — the network's dedup
key), RSSI and SNR. Adverts also print the sender's pubkey
prefix and app data (the node name shows up in it). Nothing is
ever transmitted.

| Side | Profile | Settings |
|---|---|---|
| R1 | Canada | 910.525 MHz, BW 62.5 kHz, SF7, CR 4/5 |
| R2 | Private Fast | 918.0 MHz, BW 250 kHz, SF7, CR 4/5 |

Both sides: sync word 0x12 (MeshCore's LR1121 private default),
preamble 32 (MeshCore's `preambleLengthForSF` for SF7), LDO
regulator forced, HP PA selected, TCXO 1.6 V. All values
verified against Chad's MeshCore source tree
(`CustomLR1121.h`, `RadioLibWrappers.h`, `Packet.cpp`).

Serial keys: `1` R1 only · `2` R2 only · `b` both (default) ·
`s` counters · `h` help. Counters also print every 30 s.

## Test

Flash, open the monitor, and make MeshCore traffic:

- **R1 / Canada** — Chad's existing MeshCore nodes (companion,
  repeater) advertise and chat here. Expect ADVERT and GRP_TXT
  lines with growing paths as packets relay.
- **R2 / Private Fast** — silent until a node is set to
  918.0 / 250 / SF7 / CR5 (companion app radio settings) and
  advertises or sends.

Pass = parsed lines with sensible paths and hashes, parseFail
staying at 0 on real traffic.

## Test result — 2026-12-05

PASSED on Side A (Chad's bench): clean boot, both radios init
ok, first traffic parsed 3/3 with parseFail=0, crcFail=0 —
a FLOOD GRP_TXT (51 B, path 0 hops, RSSI −35, SNR 13.3) and
DualBooter's DIRECT + FLOOD adverts (122 B, name decoded from
app data). The two adverts carry different packet hashes
because each advert transmission has its own timestamp and
signature — expected MeshCore behaviour, not a dedup miss.
Side B confirmed the same day: with the companion set to
918.0,250,7,5 the same three packet types arrived on R2
(rx=3, parsed=3, parseFail=0; RSSI ~-54, SNR 11.3 — the wider
bandwidth costs a few dB, as expected). Stage A closed.
