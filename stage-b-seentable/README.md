# Stage B — dual RX + seen-table (v0.2.0)

Everything Stage A does, plus the dedup core of the bridge:
every parsed packet's MeshCore packet hash (SHA-256 over
type-byte ‖ payload, first 8 bytes) is checked against a shared
256-entry seen-table with a 5-minute expiry. First sightings
print **NEW**, repeats print **DUP** — and the table is global
across both radios, because a packet keeps its hash when it
crosses profiles. That one property is what makes the Stage D
bridge loop-proof.

The status LED joins in (same language as the Meshtastic
station): green blinks on RX, blink count = radio (1× R1,
2× R2), one white blink at boot. Red TX blinks are wired in
but can't happen yet — this stage never transmits.

Serial keys: Stage A's `1` / `2` / `b` / `s` / `h`, plus
`c` — clear the seen-table (the next sighting of anything is
NEW again). Stats gain per-side `new=` / `dup=` and a
seen-table occupancy line.

## Test

Best with a repeater on the air: send a Public message from the
companion. The sniffer should hear it twice — direct from the
companion (short path) and again via the repeater (path one
hop longer) — with the **same hash**: first one NEW, second
one DUP. Counters should satisfy rx = new + dup per side, and
pressing `c` then re-hearing a packet makes it NEW again.

## Test result — 2026-12-05

PASSED (NEW path): traffic on both profiles verdicts NEW,
counters reconcile exactly (parsed = new + dup, seen-table
occupancy matches), LED language live. Discovery: the Canada
preset's flood traffic carries **3-byte path hashes** (the
companion's DIRECT adverts use 1-byte) — the parser handles
both, and Stage C's append rule follows the packet's own
hash size. No DUP was observed: with no other repeater on
the air there is nothing to duplicate a packet yet. The DUP
branch and the own-hash rule get their live test in Stage C,
where the station itself repeats.
