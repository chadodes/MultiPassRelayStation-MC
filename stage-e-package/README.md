# Stage D — the bridge (v0.4.0)

Both radios repeat, and the two profiles are bridged. A NEW
flood packet on either side queues two jobs in a shared 6-deep
TX queue: a **bridge copy** on the other radio (due first —
that side has never heard the packet) and a **same-side
repeat**, each after an airtime-aware delay. The appended
packet is identical for both jobs: the station's hash added
in the packet's own hash size, so a Canada 3-byte path stays
3-byte when it crosses to Private Fast.

MeshCore manners, ported faithfully:

- Hearing a packet again **cancels its still-queued same-side
  repeat** (someone else did the job) — counter `suppressed=`.
  Bridge copies are never cancelled.
- Guards: per-side TX airtime cap 6 s per rolling minute and
  a bridge cap of 20/min per direction — counter `guard=`.
- A job whose target radio is mid-reception defers 150 ms
  instead of trampling the packet — counter `defer=`.

Counters per side gain `txBridge`; stats add a TX summary
line (bridges per side, guard / suppressed / defer totals,
queue depth). LED red blinks now fire from both radios.

## Bench acceptance

Two passes with one companion:

1. Companion on **Canada**: send a Public message. Serial
   should show `NEW FLOOD GRP_TXT` → `queued bridge + repeat`
   → `R2 TX bridge …` then `R1 TX repeat …`, both with the
   path grown by the station's hash.
2. Companion on **Private Fast** (918.0,250,7,5): send again.
   Mirror image: `R1 TX bridge`, `R2 TX repeat`.

Pass = both directions cross, paths correct, no packet
repeated twice by the station, counters reconcile
(tx totals = jobs fired; guard/suppressed/defer explained).

## Test result — 2026-12-05

PASSED both directions. Pass 1 (companion on Canada): NEW
FLOOD GRP_TXT → queued bridge + repeat → `R2 TX bridge` then
`R1 TX repeat`, path [3B x 1], len 40. Pass 2 (companion on
Private Fast): mirror image — `R2 TX repeat`, `R1 TX bridge`.
A DualBooter FLOOD advert (122 B) also crossed both ways
(len 127 out); its DIRECT twin was heard but correctly not
bridged. Counters reconciled throughout; guard / suppressed /
defer all 0. (On the Private Fast side the repeat can fire
before the bridge — its airtime is ~4x shorter; both jobs
always fired exactly once.)

**Identity note:** the Stage D flash was a factory image,
which pads NVS blank — the Stage C keypair was wiped and the
station generated a new identity: pubkey **B4539DD5…F325**,
path hash 1B=**B4**, 3B=**B4539D**. The old BC69CB key is
unrecoverable and nothing depended on it. Lesson recorded:
upgrade flashes from Stage E on are **app-only at 0x10000**
so the identity and settings survive.

Cosmetic: the flashed 0.4.0 still prints "stage C (repeater)"
in its boot banner (label only). Fixed in the source tree;
ships with Stage E.
