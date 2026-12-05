/*
  MultipassRelayStation-MC — Stage D: the bridge (SPEC.md §8)
  ---------------------------------------------------------
  Both radios are now live repeaters AND the bridge between
  the two profiles is open (SPEC.md §3): a NEW flood packet on
  either side gets the station's hash appended (in the packet's
  OWN hash size — Canada flood traffic uses 3-byte hashes, as
  the Stage B bench test showed) and is queued twice: a bridge
  copy on the OTHER radio (first) and a same-side repeat, each
  after an airtime-aware delay. A 6-deep TX queue serialises
  the work; guards cap per-side TX airtime (6 s/min) and bridge
  rate (20/min per direction); hearing a packet again cancels
  its still-queued same-side repeat (MeshCore behaviour) but
  never its bridge copy. The station has a real Ed25519 identity
  (SPEC.md §5): generated on first boot, private key in NVS,
  never printed and never in the repo. Both radios listen at
  once (default), or one at a time
  with the '1' / '2' serial commands. Every parsed packet is
  checked against the shared seen-table (SPEC.md §3): the first
  sighting of a packet hash prints NEW, every later sighting
  within 5 minutes prints DUP — the table is global across both
  radios, which is what will make cross-profile dedup work in
  Stage D. The status LED joins in: green blinks, count = radio
  (1 x R1, 2 x R2), one white blink at boot. Every received packet is
  parsed as a MeshCore packet and printed: route, payload type,
  transport codes, path (hash size, hop count, hash bytes),
  payload length, the MeshCore packet hash (SHA-256 over
  type-byte || payload, first 8 bytes — the network dedup key),
  RSSI and SNR.

  Radio parameters, verified 2026-12-05 from Chad's MeshCore
  source tree (~/workspace/lora/MeshCore):
    Side A "Canada"      : 910.525 MHz, BW 62.5 kHz, SF7, CR 4/5
    Side B "Private Fast": 918.0 MHz,   BW 250 kHz,  SF7, CR 4/5
  Both sides: sync word 0x12 (RADIOLIB_LR11X0_LORA_SYNC_WORD_
  PRIVATE — MeshCore never overrides the private default;
  CustomLR1121.h), preamble 32 (preambleLengthForSF: SF<=8 -> 32;
  RadioLibWrappers.h), explicit header + CRC (RadioLib defaults,
  same as the stock MeshCore wrappers).

  Wire format (Packet.cpp readFrom):
    [header][transport codes 4B if route 0/3][path_len][path]
    [payload]
  Header: bits 0-1 route, bits 2-5 payload type, bits 6-7 ver.
  path_len: top 2 bits = hash size - 1, low 6 bits = hop count;
  invalid if hash size would be 4 or count*size > 64.

  Board facts (from the Nov 2026 T-LoRa Dual work):
  - Shared SPI: SCK 25, MOSI 32, MISO 33.
  - Radio 1: CS 27, IRQ 37, RST 26, BUSY 36, FEM TX 14 / RX 10.
  - Radio 2: CS 13, IRQ 34, RST 21, BUSY 39, FEM TX 15 / RX 9.
  - GPIO 9 (RX2 FEM) is a flash pin and is NEVER driven.
  - LDO regulator only: the board has no DC-DC inductor and
    setRegulatorDCDC() wedges the radios (the original TX-fault
    root cause). begin() defaults to LDO; forced explicitly.
  - Antenna path is the LR1121 high-power PA only; output power
    is set with the HP-PA flag even though this stage never TXes.
  - TCXO 1.6 V (proven on this board).

  Serial commands (115200 baud):
    1  listen on Radio 1 / Canada only
    2  listen on Radio 2 / Private Fast only
    b  listen on both radios (default)
    s  print counters now
    c  clear the seen-table (next sighting is NEW again)
    h  print this help

  Flash like the other bench sketches: hold BOOT, power up,
  upload, power-cycle without BOOT. Antennas on before power.
*/

#include <Arduino.h>
#include <RadioLib.h>
#include <SPI.h>
#include "mbedtls/sha256.h"
#include <Adafruit_NeoPixel.h>
#include <Ed25519.h>
#include <Preferences.h>

#define FW_REV "0.4.0"

// ---- Pins ---------------------------------------------------------------
#define LORA_SCK 25
#define LORA_MOSI 32
#define LORA_MISO 33

#define R1_CS 27
#define R1_IRQ 37
#define R1_RST 26
#define R1_BUSY 36

#define R2_CS 13
#define R2_IRQ 34
#define R2_RST 21
#define R2_BUSY 39

#define LED_PIN 5

#define SW1_TX 14
#define SW1_RX 10
#define SW2_TX 15
// SW2_RX is GPIO 9 — flash pin, never driven.

// ---- Per-side config ------------------------------------------------------
struct SideConfig {
  const char *label;  // "CA" / "PF"
  const char *preset; // "Canada" / "Private Fast"
  float freqMHz;
  float bwKhz;
  uint8_t sf;
  uint8_t cr; // coding rate denominator: 5 => 4/5
};

static SideConfig kSideCA = {"CA", "Canada", 910.525f, 62.5f, 7, 5};
static SideConfig kSidePF = {"PF", "Private Fast", 918.0f, 250.0f, 7, 5};

// ---- Radios ---------------------------------------------------------------
SPIClass radioSPI(VSPI);
LR1121 radio1 = new Module(R1_CS, R1_IRQ, R1_RST, R1_BUSY, radioSPI);
LR1121 radio2 = new Module(R2_CS, R2_IRQ, R2_RST, R2_BUSY, radioSPI);

volatile bool flag1 = false;
volatile bool flag2 = false;

#if defined(ESP8266) || defined(ESP32)
ICACHE_RAM_ATTR
#endif
void onRx1(void) { flag1 = true; }
#if defined(ESP8266) || defined(ESP32)
ICACHE_RAM_ATTR
#endif
void onRx2(void) { flag2 = true; }

// ---- Counters -------------------------------------------------------------
struct Counters {
  uint32_t rx = 0;        // packets read
  uint32_t parsed = 0;    // MeshCore framing parsed cleanly
  uint32_t newPkt = 0;    // parsed + first sighting in the seen-table
  uint32_t dup = 0;       // parsed + already in the seen-table
  uint32_t txRepeat = 0;     // same-side repeats transmitted on this side
  uint32_t txBridge = 0;     // bridge copies transmitted on this side
  uint32_t txBusy = 0;       // jobs dropped: TX queue full
  uint32_t txGuard = 0;      // jobs dropped by the airtime / rate guards
  uint32_t txSuppressed = 0; // queued repeats cancelled by a DUP hearing
  uint32_t txDefer = 0;      // TX deferred: target radio was receiving
  uint32_t parseFail = 0; // bad path_len / empty payload
  uint32_t crcFail = 0;
  uint32_t tooShort = 0;  // < 2 bytes, no header to parse
};
static Counters c1, c2;

static bool listen1 = true; // Stage A default: both radios
static bool listen2 = true;

static uint32_t lastStatsMs = 0;

// ---- MeshCore names ---------------------------------------------------------
static const char *routeName(uint8_t r)
{
  switch (r) {
    case 0: return "T-FLOOD";
    case 1: return "FLOOD";
    case 2: return "DIRECT";
    case 3: return "T-DIRECT";
    default: return "?";
  }
}

static const char *typeName(uint8_t t)
{
  switch (t) {
    case 0x00: return "REQ";
    case 0x01: return "RESP";
    case 0x02: return "TXT_MSG";
    case 0x03: return "ACK";
    case 0x04: return "ADVERT";
    case 0x05: return "GRP_TXT";
    case 0x06: return "GRP_DATA";
    case 0x07: return "ANON_REQ";
    case 0x08: return "PATH";
    case 0x09: return "TRACE";
    case 0x0A: return "MULTIPART";
    case 0x0B: return "CONTROL";
    case 0x0F: return "RAW";
    default: return "UNK";
  }
}

// MeshCore Packet::calculatePacketHash: SHA-256 over the payload
// TYPE byte, then the payload (TRACE also mixes in path_len).
// The dedup key is the first 8 bytes (MAX_HASH_SIZE).
static void packetHash(uint8_t type, uint8_t pathLen, const uint8_t *payload,
                       uint16_t payloadLen, uint8_t out8[8])
{
  uint8_t full[32];
  mbedtls_sha256_context ctx;
  mbedtls_sha256_init(&ctx);
  mbedtls_sha256_starts(&ctx, 0);
  mbedtls_sha256_update(&ctx, &type, 1);
  if (type == 0x09) // PAYLOAD_TYPE_TRACE
    mbedtls_sha256_update(&ctx, &pathLen, 1);
  if (payloadLen > 0)
    mbedtls_sha256_update(&ctx, payload, payloadLen);
  mbedtls_sha256_finish(&ctx, full);
  mbedtls_sha256_free(&ctx);
  memcpy(out8, full, 8);
}

// ---- Identity (SPEC.md §5) --------------------------------------------------
// One Ed25519 keypair for the station. Generated on first boot
// (rweather Crypto, the same library MeshCore itself uses) and
// persisted in NVS; the private key never leaves the device.
// The path hash is the public key's first bytes — as many as
// the packet being repeated uses (1 or 3 in the wild).
static uint8_t kPrivKey[32];
static uint8_t kPubKey[32];

static void loadIdentity()
{
  Preferences prefs;
  prefs.begin("multipassmc", false);
  size_t n = prefs.getBytes("privkey", kPrivKey, 32);
  if (n != 32) {
    Ed25519::generatePrivateKey(kPrivKey);
    prefs.putBytes("privkey", kPrivKey, 32);
    Serial.println(F("identity: generated a new Ed25519 keypair (saved to NVS)"));
  }
  prefs.end();
  Ed25519::derivePublicKey(kPubKey, kPrivKey);
  Serial.print(F("identity: pubkey "));
  for (int i = 0; i < 32; i++) {
    if (kPubKey[i] < 0x10)
      Serial.print('0');
    Serial.print(kPubKey[i], HEX);
  }
  Serial.print(F("  path hash 1B="));
  if (kPubKey[0] < 0x10)
    Serial.print('0');
  Serial.print(kPubKey[0], HEX);
  Serial.print(F(" 3B="));
  for (int i = 0; i < 3; i++) {
    if (kPubKey[i] < 0x10)
      Serial.print('0');
    Serial.print(kPubKey[i], HEX);
  }
  Serial.println();
}

static bool pathHasOwnHash(const uint8_t *path, uint8_t hashSize,
                           uint8_t hopCount)
{
  for (uint8_t h = 0; h < hopCount; h++)
    if (memcmp(&path[(size_t)h * hashSize], kPubKey, hashSize) == 0)
      return true;
  return false;
}

// ---- TX queue (Stage D) -----------------------------------------------------
// Six jobs, serialised. Each job is a fully-built packet (path
// already appended) waiting for its due time on its target
// radio. Bridge jobs fire before repeats (earlier due times).
enum TxKind : uint8_t { KIND_REPEAT = 0, KIND_BRIDGE = 1 };
struct TxJob {
  bool active = false;
  uint8_t side = 1; // target radio: 1 or 2
  uint8_t kind = KIND_REPEAT;
  uint8_t buf[264]; // 254 max packet + up to 3 hash bytes + slack
  size_t len = 0;
  uint32_t dueMs = 0;
  uint32_t airMs = 0;
  uint8_t hash[8];
  uint8_t hashSize = 1;
  uint8_t hopsAfter = 0;
};
static TxJob txQueue[6];

static bool enqueueJob(uint8_t side, uint8_t kind, const uint8_t *buf,
                       size_t len, uint32_t dueMs, uint32_t airMs,
                       const uint8_t hash[8], uint8_t hashSize,
                       uint8_t hopsAfter)
{
  for (int i = 0; i < 6; i++) {
    if (txQueue[i].active)
      continue;
    TxJob &j = txQueue[i];
    j.side = side;
    j.kind = kind;
    memcpy(j.buf, buf, len);
    j.len = len;
    j.dueMs = dueMs;
    j.airMs = airMs;
    memcpy(j.hash, hash, 8);
    j.hashSize = hashSize;
    j.hopsAfter = hopsAfter;
    j.active = true;
    return true;
  }
  return false;
}

// MeshCore behaviour: hearing a packet again cancels its
// still-queued SAME-SIDE repeat (someone else already repeated
// it). Bridge copies are never cancelled — the other profile
// has not heard the packet yet.
static bool cancelRepeatFor(const uint8_t hash[8], int sideNum)
{
  bool cancelled = false;
  for (int i = 0; i < 6; i++) {
    TxJob &j = txQueue[i];
    if (j.active && j.kind == KIND_REPEAT && j.side == sideNum &&
        memcmp(j.hash, hash, 8) == 0) {
      j.active = false;
      cancelled = true;
    }
  }
  return cancelled;
}

static int txQueueDepth()
{
  int n = 0;
  for (int i = 0; i < 6; i++)
    if (txQueue[i].active)
      n++;
  return n;
}

// Guards: per-side TX airtime cap over a rolling minute, and a
// per-direction bridge rate cap (SPEC.md §3).
struct AirEntry {
  uint32_t atMs = 0;
  uint16_t airMs = 0;
  uint8_t side = 0;
};
static AirEntry airLog[24];
static uint8_t airHead = 0;
static const uint32_t kAirCapMs = 6000;
static uint32_t bridgeLog[2][20]; // fire times, per source side (index 0/1)
static uint8_t bridgeHead[2] = {0, 0};
static const int kBridgeCapPerMin = 20;

static uint32_t airUsedMs(int side, uint32_t now)
{
  uint32_t sum = 0;
  for (int i = 0; i < 24; i++)
    if (airLog[i].side == side && (uint32_t)(now - airLog[i].atMs) < 60000)
      sum += airLog[i].airMs;
  return sum;
}

static int bridgesLastMinute(int srcSideIdx, uint32_t now)
{
  int n = 0;
  for (int i = 0; i < 20; i++)
    if (bridgeLog[srcSideIdx][i] != 0 &&
        (uint32_t)(now - bridgeLog[srcSideIdx][i]) < 60000)
      n++;
  return n;
}

static LR1121 &radioFor(int side) { return side == 1 ? radio1 : radio2; }
static Counters &countersFor(int side) { return side == 1 ? c1 : c2; }

// ---- Seen-table (SPEC.md §3) ----------------------------------------------
// Ring buffer of the last 256 packet hashes (the 8-byte MeshCore
// dedup key). An entry counts as seen for 5 minutes. ONE table for
// both radios: a packet bridged between profiles keeps its hash,
// so the same table will suppress loops in Stage D.
struct SeenEntry {
  uint8_t hash[8];
  uint32_t seenMs = 0;
  bool used = false;
};
static SeenEntry seenTable[256];
static uint8_t seenHead = 0;    // next insert slot (wraps at 256)
static uint32_t seenStored = 0; // entries currently held, max 256
static const uint32_t kSeenExpiryMs = 5UL * 60UL * 1000UL;

// Returns true if this hash was already seen within the expiry
// window. Otherwise records it as seen now and returns false.
static bool seenCheckAndInsert(const uint8_t hash[8])
{
  uint32_t now = millis();
  for (int i = 0; i < 256; i++) {
    if (seenTable[i].used && memcmp(seenTable[i].hash, hash, 8) == 0 &&
        (uint32_t)(now - seenTable[i].seenMs) < kSeenExpiryMs)
      return true;
  }
  memcpy(seenTable[seenHead].hash, hash, 8);
  seenTable[seenHead].seenMs = now;
  seenTable[seenHead].used = true;
  seenHead++; // uint8_t wraps 255 -> 0 on its own
  if (seenStored < 256)
    seenStored++;
  return false;
}

static void seenClear()
{
  for (int i = 0; i < 256; i++)
    seenTable[i].used = false;
  seenHead = 0;
  seenStored = 0;
}

// ---- Status LED -------------------------------------------------------------
// Blink language (Chad, 2026-12-02, carried from the Meshtastic
// station): blink COUNT = radio (R1 x1, R2 x2), colour = direction
// (green RX, red TX). Stage B never transmits; red is wired in for
// Stage C. One white blink at boot = LED alive. Non-blocking queue
// + state machine, so blinking never stalls packet handling.
static Adafruit_NeoPixel led(1, LED_PIN, NEO_GRB + NEO_KHZ800);

struct LedEvent {
  uint32_t color;
  uint8_t blinks;
};
static LedEvent ledQueue[4];
static uint8_t ledQHead = 0;
static uint8_t ledQTail = 0;
static bool ledActive = false;
static bool ledPhaseOn = false;
static uint8_t ledBlinksLeft = 0;
static uint32_t ledEventColor = 0;
static uint32_t ledNextMs = 0;
static const uint32_t kLedOnMs = 120;
static const uint32_t kLedOffMs = 120;

static void ledQueueEvent(uint32_t color, uint8_t blinks)
{
  uint8_t next = (ledQTail + 1) % 4;
  if (next == ledQHead)
    return; // queue full — a status blink is not worth blocking for
  ledQueue[ledQTail].color = color;
  ledQueue[ledQTail].blinks = blinks;
  ledQTail = next;
}

static void ledEvent(int sideNum, bool isTx)
{
  uint32_t color = isTx ? led.Color(255, 0, 0) : led.Color(0, 255, 0);
  ledQueueEvent(color, (uint8_t)sideNum);
}

static void ledService()
{
  uint32_t now = millis();
  if (!ledActive) {
    if (ledQHead == ledQTail)
      return;
    ledEventColor = ledQueue[ledQHead].color;
    ledBlinksLeft = ledQueue[ledQHead].blinks;
    ledQHead = (ledQHead + 1) % 4;
    ledActive = true;
    ledPhaseOn = true;
    led.setPixelColor(0, ledEventColor);
    led.show();
    ledNextMs = now + kLedOnMs;
    return;
  }
  if ((int32_t)(now - ledNextMs) < 0)
    return;
  if (ledPhaseOn) {
    led.clear();
    led.show();
    ledPhaseOn = false;
    ledBlinksLeft--;
    if (ledBlinksLeft == 0)
      ledActive = false;
    else
      ledNextMs = now + kLedOffMs;
  } else {
    led.setPixelColor(0, ledEventColor);
    led.show();
    ledPhaseOn = true;
    ledNextMs = now + kLedOnMs;
  }
}

static void printHexByte(uint8_t b)
{
  if (b < 0x10)
    Serial.print('0');
  Serial.print(b, HEX);
}

// ---- Stats / help -----------------------------------------------------------
static void printStats()
{
  Serial.println(F("--- counters ---"));
  Serial.print(F("R1 Canada      : rx="));
  Serial.print(c1.rx);
  Serial.print(F(" parsed="));
  Serial.print(c1.parsed);
  Serial.print(F(" new="));
  Serial.print(c1.newPkt);
  Serial.print(F(" dup="));
  Serial.print(c1.dup);
  Serial.print(F(" parseFail="));
  Serial.print(c1.parseFail);
  Serial.print(F(" crcFail="));
  Serial.print(c1.crcFail);
  Serial.print(F(" short="));
  Serial.print(c1.tooShort);
  Serial.print(F(" tx="));
  Serial.print(c1.txRepeat);
  Serial.print(F(" txBusy="));
  Serial.println(c1.txBusy);
  Serial.print(F("R2 Private Fast: rx="));
  Serial.print(c2.rx);
  Serial.print(F(" parsed="));
  Serial.print(c2.parsed);
  Serial.print(F(" new="));
  Serial.print(c2.newPkt);
  Serial.print(F(" dup="));
  Serial.print(c2.dup);
  Serial.print(F(" parseFail="));
  Serial.print(c2.parseFail);
  Serial.print(F(" crcFail="));
  Serial.print(c2.crcFail);
  Serial.print(F(" short="));
  Serial.print(c2.tooShort);
  Serial.print(F(" tx="));
  Serial.print(c2.txRepeat);
  Serial.print(F(" txBusy="));
  Serial.println(c2.txBusy);
  Serial.print(F("seen-table: "));
  Serial.print(seenStored);
  Serial.print(F("/256  txq="));
  Serial.println(txQueueDepth());
  Serial.print(F("tx: R1 bridge="));
  Serial.print(c1.txBridge);
  Serial.print(F(" R2 bridge="));
  Serial.print(c2.txBridge);
  Serial.print(F(" guard="));
  Serial.print(c1.txGuard + c2.txGuard);
  Serial.print(F(" suppressed="));
  Serial.print(c1.txSuppressed + c2.txSuppressed);
  Serial.print(F(" defer="));
  Serial.println(c1.txDefer + c2.txDefer);
}

static void printHelp()
{
  Serial.println(F("commands: 1 = R1/Canada only, 2 = R2/Private Fast only, "
                   "b = both, s = stats, c = clear seen-table, h = help"));
}

// FEM switch: RX only in this stage. TX lines stay LOW throughout.
static void femRx1() { digitalWrite(SW1_TX, LOW); digitalWrite(SW1_RX, HIGH); }
static void femTx1() { digitalWrite(SW1_RX, LOW); digitalWrite(SW1_TX, HIGH); }
static void femTx2() { digitalWrite(SW2_TX, HIGH); /* GPIO 9 untouched */ }
static void femRx2Wrap() { digitalWrite(SW2_TX, LOW); }
static void femRx2() { digitalWrite(SW2_TX, LOW); /* GPIO 9 untouched */ }

static bool beginRadio(LR1121 &radio, const SideConfig &cfg, const char *name)
{
  radio.tcxoVoltage = 1.6f;
  Serial.print(name);
  Serial.print(F(" init ... "));
  ConfigLoRa_t config;
  config.frequency = cfg.freqMHz;
  config.bandwidth = cfg.bwKhz;
  config.spreadingFactor = cfg.sf;
  config.codingRate = cfg.cr;
  config.syncWord = 0x12; // MeshCore: LR1121 private sync word
  config.power = 22;      // HP PA state for later stages; RX-only here
  config.preambleLength = 32; // MeshCore preambleLengthForSF(SF7) = 32
  int state = radio.begin(config);
  if (state != RADIOLIB_ERR_NONE) {
    Serial.print(F("begin FAILED, code "));
    Serial.println(state);
    return false;
  }
  state = radio.setRegulatorLDO();
  if (state != RADIOLIB_ERR_NONE) {
    Serial.print(F("setRegulatorLDO FAILED, code "));
    Serial.println(state);
    return false;
  }
  state = radio.setOutputPower(22, true); // force high-power PA
  if (state != RADIOLIB_ERR_NONE) {
    Serial.print(F("setOutputPower FAILED, code "));
    Serial.println(state);
    return false;
  }
  Serial.println(F("ok"));
  return true;
}

static void startRx(LR1121 &radio, void (*femRx)(), const char *name)
{
  femRx();
  int state = radio.startReceive();
  if (state != RADIOLIB_ERR_NONE) {
    Serial.print(name);
    Serial.print(F(" startReceive FAILED, code "));
    Serial.println(state);
  }
}

// Fire due TX jobs on both radios. Blocking transmit; after
// each one, the Meshtastic-proven cleanup: clear IRQ state,
// re-register the RX action, drop the latched flag, re-arm RX.
static void serviceQueue()
{
  uint32_t now = millis();
  for (int i = 0; i < 6; i++) {
    TxJob &j = txQueue[i];
    if (!j.active || (int32_t)(now - j.dueMs) < 0)
      continue;
    int side = j.side;
    Counters &cnt = countersFor(side);
    volatile bool &flag = (side == 1) ? flag1 : flag2;
    if (flag) { // target radio is mid-reception — defer briefly
      j.dueMs = now + 150;
      cnt.txDefer++;
      continue;
    }
    if (airUsedMs(side, now) + j.airMs > kAirCapMs ||
        (j.kind == KIND_BRIDGE &&
         bridgesLastMinute(2 - side, now) >= kBridgeCapPerMin)) {
      j.active = false;
      cnt.txGuard++;
      continue;
    }
    j.active = false;
    LR1121 &radio = radioFor(side);
    if (side == 1)
      femTx1();
    else
      femTx2();
    int state = radio.transmit(j.buf, j.len);
    if (side == 1)
      femRx1();
    else
      femRx2Wrap();
    radio.clearIrqFlags(RADIOLIB_LR11X0_IRQ_ALL);
    radio.setPacketReceivedAction(side == 1 ? onRx1 : onRx2);
    flag = false;
    radio.startReceive();
    if (state != RADIOLIB_ERR_NONE) {
      Serial.print(side == 1 ? F("R1") : F("R2"));
      Serial.print(F(" TX FAILED, code "));
      Serial.println(state);
      continue;
    }
    airLog[airHead].atMs = now;
    airLog[airHead].airMs = (uint16_t)j.airMs;
    airLog[airHead].side = (uint8_t)side;
    airHead = (airHead + 1) % 24;
    if (j.kind == KIND_BRIDGE) {
      cnt.txBridge++;
      int src = 2 - side; // direction index = source side - 1
      bridgeLog[src][bridgeHead[src]] = now;
      bridgeHead[src] = (bridgeHead[src] + 1) % 20;
    } else {
      cnt.txRepeat++;
    }
    ledEvent(side, true); // red blinks, count = radio
    Serial.print(side == 1 ? F("R1") : F("R2"));
    Serial.print(j.kind == KIND_BRIDGE ? F(" TX bridge hash=") : F(" TX repeat hash="));
    for (uint8_t b = 0; b < 8; b++)
      printHexByte(j.hash[b]);
    Serial.print(F(" path now ["));
    Serial.print(j.hashSize);
    Serial.print(F("B x "));
    Serial.print(j.hopsAfter);
    Serial.print(F("] len="));
    Serial.println(j.len);
  }
}

// Handle one flagged reception. May queue a Radio 1 repeat.
static void handleRx(LR1121 &radio, const SideConfig &cfg, Counters &cnt,
                     const char *side)
{
  uint8_t buf[256];
  size_t len = radio.getPacketLength();
  if (len == 0) {
    // Spurious trigger with an empty buffer — seen right after our
    // own transmissions in the Meshtastic build. Never a real
    // packet: re-arm and return without touching the counters.
    radio.startReceive();
    return;
  }
  if (len > sizeof(buf))
    len = sizeof(buf);
  int state = radio.readData(buf, len);
  float rssi = radio.getRSSI();
  float snr = radio.getSNR();
  if (state == RADIOLIB_ERR_CRC_MISMATCH) {
    cnt.crcFail++;
    Serial.print(side);
    Serial.println(F(" CRC mismatch (packet heard, CRC failed)"));
    return;
  }
  if (state != RADIOLIB_ERR_NONE) {
    Serial.print(side);
    Serial.print(F(" readData FAILED, code "));
    Serial.println(state);
    return;
  }
  cnt.rx++;
  if (len < 2) {
    cnt.tooShort++;
    Serial.print(side);
    Serial.print(F(" too short: "));
    Serial.print(len);
    Serial.println(F(" bytes"));
    return;
  }

  // Parse per Packet::readFrom.
  uint8_t header = buf[0];
  uint8_t route = header & 0x03;
  uint8_t type = (header >> 2) & 0x0F;
  uint8_t ver = (header >> 6) & 0x03;
  size_t i = 1;
  uint16_t tc0 = 0, tc1 = 0;
  bool hasTc = (route == 0 || route == 3);
  if (hasTc) {
    if (len < 6) {
      cnt.parseFail++;
      Serial.print(side);
      Serial.println(F(" parse FAIL: transport route but < 6 bytes"));
      return;
    }
    tc0 = (uint16_t)buf[1] | ((uint16_t)buf[2] << 8);
    tc1 = (uint16_t)buf[3] | ((uint16_t)buf[4] << 8);
    i = 5;
  }
  uint8_t pathLenByte = buf[i++];
  uint8_t hashSize = (pathLenByte >> 6) + 1;
  uint8_t hopCount = pathLenByte & 63;
  bool pathOk = (hashSize != 4) && ((uint16_t)hopCount * hashSize <= 64) &&
                (i + (size_t)hopCount * hashSize < len);
  if (!pathOk) {
    cnt.parseFail++;
    Serial.print(side);
    Serial.print(F(" parse FAIL: path_len=0x"));
    printHexByte(pathLenByte);
    Serial.print(F(" len="));
    Serial.println(len);
    return;
  }
  const uint8_t *path = &buf[i];
  i += (size_t)hopCount * hashSize;
  const uint8_t *payload = &buf[i];
  uint16_t payloadLen = (uint16_t)(len - i);
  cnt.parsed++;

  uint8_t hash8[8];
  packetHash(type, pathLenByte, payload, payloadLen, hash8);
  bool isDup = seenCheckAndInsert(hash8);
  if (isDup)
    cnt.dup++;
  else
    cnt.newPkt++;
  ledEvent(side[1] - '0', false);

  Serial.print(side);
  Serial.print(isDup ? F(" DUP ") : F(" NEW "));
  Serial.print(routeName(route));
  Serial.print(F(" "));
  Serial.print(typeName(type));
  Serial.print(F(" v"));
  Serial.print(ver);
  if (hasTc) {
    Serial.print(F(" tc="));
    if (tc0 < 0x1000) Serial.print('0');
    if (tc0 < 0x100) Serial.print('0');
    if (tc0 < 0x10) Serial.print('0');
    Serial.print(tc0, HEX);
    Serial.print('/');
    if (tc1 < 0x1000) Serial.print('0');
    if (tc1 < 0x100) Serial.print('0');
    if (tc1 < 0x10) Serial.print('0');
    Serial.print(tc1, HEX);
  }
  Serial.print(F(" path["));
  Serial.print(hashSize);
  Serial.print(F("B x "));
  Serial.print(hopCount);
  Serial.print(F("]:"));
  for (uint8_t h = 0; h < hopCount; h++) {
    Serial.print(' ');
    for (uint8_t b = 0; b < hashSize; b++)
      printHexByte(path[(size_t)h * hashSize + b]);
  }
  Serial.print(F(" payload="));
  Serial.print(payloadLen);
  Serial.print(F("B hash="));
  for (uint8_t b = 0; b < 8; b++)
    printHexByte(hash8[b]);

  if (type == 0x04 && payloadLen > 100) {
    // ADVERT: pubkey(32) + timestamp(4) + signature(64) + app data.
    // The node name lives in the app data; print it sanitized.
    Serial.print(F(" adv from "));
    for (uint8_t b = 0; b < 4; b++)
      printHexByte(payload[b]);
    Serial.print(F(".. appdata=\""));
    for (uint16_t k = 100; k < payloadLen; k++) {
      uint8_t ch = payload[k];
      Serial.print((ch >= 0x20 && ch < 0x7F) ? (char)ch : '.');
    }
    Serial.print(F("\""));
  } else if (type == 0x05 && payloadLen >= 3) {
    // GRP_TXT: channel hash byte + 2-byte MAC + ciphertext.
    Serial.print(F(" chanHash=0x"));
    printHexByte(payload[0]);
  }

  Serial.print(F(" rssi="));
  Serial.print(rssi, 1);
  Serial.print(F(" snr="));
  Serial.println(snr, 1);

  // Stage D: a NEW flood packet queues a bridge copy on the
  // other radio (earlier) and a same-side repeat. A DUP cancels
  // a still-queued same-side repeat. Rules as ever: flood
  // routes only, never our own hash already in the path, never
  // past the path limits.
  int sideNum = side[1] - '0';
  if (isDup) {
    if (cancelRepeatFor(hash8, sideNum))
      cnt.txSuppressed++;
  } else if ((route == 0 || route == 1) &&
             !pathHasOwnHash(path, hashSize, hopCount) && hopCount < 63 &&
             ((uint16_t)(hopCount + 1) * hashSize <= 64)) {
    uint8_t out[264];
    size_t pathOff = (size_t)(path - buf);
    size_t insertAt = pathOff + (size_t)hopCount * hashSize;
    memcpy(out, buf, insertAt);
    memcpy(&out[insertAt], kPubKey, hashSize);
    memcpy(&out[insertAt + hashSize], &buf[insertAt], len - insertAt);
    size_t outLen = len + hashSize;
    size_t pathLenOff = hasTc ? 5 : 1;
    out[pathLenOff] = (uint8_t)(((hashSize - 1) << 6) | (hopCount + 1));
    int other = 3 - sideNum;
    uint32_t now = millis();
    uint32_t airOther = radioFor(other).getTimeOnAir(outLen) / 1000;
    uint32_t airOwn = radio.getTimeOnAir(outLen) / 1000;
    if (!enqueueJob(other, KIND_BRIDGE, out, outLen,
                    now + airOther + random(50, 250), airOther, hash8,
                    hashSize, hopCount + 1))
      cnt.txBusy++;
    if (!enqueueJob(sideNum, KIND_REPEAT, out, outLen,
                    now + airOwn + random(300, 700), airOwn, hash8,
                    hashSize, hopCount + 1))
      cnt.txBusy++;
    Serial.print(side);
    Serial.println(F(" -> queued bridge + repeat"));
  }
}

void setup()
{
  Serial.begin(115200);
  delay(300);
  Serial.println();
  Serial.print(F("MultipassRelayStation-MC stage D (bridge) v"));
  Serial.println(F(FW_REV));
  Serial.println(F("Bridge live: NEW flood packets repeat + cross to the other profile."));
  loadIdentity();

  led.begin();
  led.setBrightness(48);
  led.clear();
  led.show();
  ledQueueEvent(led.Color(255, 255, 255), 1); // boot: LED alive

  pinMode(SW1_TX, OUTPUT);
  pinMode(SW1_RX, OUTPUT);
  pinMode(SW2_TX, OUTPUT);
  femRx1();
  femRx2();

  radioSPI.begin(LORA_SCK, LORA_MISO, LORA_MOSI);

  bool ok1 = beginRadio(radio1, kSideCA, "R1 Canada (910.525 / 62.5 / SF7)");
  bool ok2 = beginRadio(radio2, kSidePF, "R2 Private Fast (918.0 / 250 / SF7)");
  if (ok1) {
    radio1.setPacketReceivedAction(onRx1);
    startRx(radio1, femRx1, "R1");
  }
  if (ok2) {
    radio2.setPacketReceivedAction(onRx2);
    startRx(radio2, femRx2, "R2");
  }
  printHelp();
  lastStatsMs = millis();
}

void loop()
{
  ledService();
  serviceQueue();
  if (flag1) {
    flag1 = false;
    if (listen1)
      handleRx(radio1, kSideCA, c1, "R1");
    startRx(radio1, femRx1, "R1");
  }
  if (flag2) {
    flag2 = false;
    if (listen2)
      handleRx(radio2, kSidePF, c2, "R2");
    startRx(radio2, femRx2, "R2");
  }

  if (Serial.available()) {
    char ch = (char)Serial.read();
    if (ch == '1') {
      listen1 = true;
      listen2 = false;
      Serial.println(F("listening: R1 / Canada only"));
    } else if (ch == '2') {
      listen1 = false;
      listen2 = true;
      Serial.println(F("listening: R2 / Private Fast only"));
    } else if (ch == 'b') {
      listen1 = true;
      listen2 = true;
      Serial.println(F("listening: both radios"));
    } else if (ch == 's') {
      printStats();
    } else if (ch == 'c') {
      seenClear();
      Serial.println(F("seen-table cleared"));

    } else if (ch == 'h') {
      printHelp();
    }
  }

  if (millis() - lastStatsMs >= 30000) {
    lastStatsMs = millis();
    printStats();
  }
}
