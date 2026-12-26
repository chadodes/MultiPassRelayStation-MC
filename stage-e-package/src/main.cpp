/*
  MultipassRelayStation-MC — Stage E: the package (SPEC.md §8)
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

  Rev 0.9.1: full MeshCore community radio-preset list
  (api.meshcore.nz config, 2026-12-22) appended after the
  original six profiles; originated packets now use each
  side's preset path-hash size when the preset specifies one.

  Rev 0.9.3: terminal log line breaks — #tlines now carries
  class="line" so its white-space:pre-wrap rule preserves the
  newlines /log already sent (they collapsed to spaces before).
  Also per-radio TX power setting (Settings knobs, -9..+22 dBm,
  NVS txpwr1/txpwr2, default 22 = previous fixed behaviour;
  HP PA still forced) so the board can run on serial-adapter
  power that browns out at 22 dBm (11 dBm proven stable).

  Rev 0.9.2: Wi-Fi provisioning two ways — Improv Wi-Fi over
  serial (improv-wifi.com/serial: send settings, current
  state, device info, scan) sharing UART0 with the existing
  single-char commands, and a scan-and-pick list in the 'w'
  prompt.

  Rev 0.9.5: valid UTF-8 passes through in advert names and
  Public text (emoji/accented names no longer render as dots);
  invalid/control bytes still dotted. Hash-collision label now
  reads "chan 0x11 (not public)".

  Rev 0.9.4: new Wi-Fi credentials (Improv or 'w') are tried
  first and saved (own NVS + meshtoy escrow) only after a
  successful connect; on failure the previous credentials are
  restored and reconnected, nothing bad persisted (first boot:
  nothing persisted). Mirrors the Meshtastic station 0.12.7
  Improv behaviour, extended to 'w'.

  Radio parameters, verified 2026-12-05 from Chad's MeshCore
  source tree (~/workspace/lora/MeshCore):
    Side A "Canada"      : 910.525 MHz, BW 62.5 kHz, SF7, CR 4/5
    Side B "Private Fast": 918.0 MHz,   BW 250 kHz,  SF7, CR 4/5
  Both sides: sync word 0x12 (RADIOLIB_LR11X0_LORA_SYNC_WORD_
  PRIVATE — MeshCore never overrides the private default;
  CustomLR1121.h), preamble per preambleLengthForSF
  (SF<=8 -> 32, else 16; RadioLibWrappers.h), explicit
  header + CRC (RadioLib defaults,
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
    w  Wi-Fi setup: scan, then pick by number or type an SSID
    m  MQTT setup
    h  print this help
  Improv Wi-Fi provisioning packets are accepted on the same port.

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
#include <WiFi.h>
#include <WebServer.h>
#include <ESPmDNS.h>
#include <PubSubClient.h>
#include <Update.h>
#include <SPIFFS.h>
#include "esp_ota_ops.h"
#include "esp_image_format.h"
#include <SHA256.h>
#include <AES.h>

#define FW_REV "0.9.6"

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
  uint8_t hashBytes; // preset path-hash size, 0 = unspecified
  int8_t txPower = 22; // dBm; HP PA forced at init (only routed PA)
};

// Community profile table (SPEC.md §4 — the "province
// switcher"). Indices 0-5 are the original profiles and MUST
// stay put (NVS prof1/prof2 store them); rev 0.9.1 appends
// the MeshCore community presets from api.meshcore.nz
// (2026-12-22) after them, in API order, Canada excepted
// (already index 0). hashBytes is the preset's path-hash
// size (0 = preset does not specify one); it steers only
// packets the station originates — repeats/bridges keep the
// hash size of the packet being relayed. Region scopes are
// a transport-code feature. TX power is per-radio (Settings,
// -9..+22 dBm, default 22), independent of profile, including
// the 433/868 MHz presets: the LR1121
// tunes there but this board's antenna/PA path is built for
// 915 MHz, and band legality is the operator's call.
struct Profile {
  const char *name;
  const char *tag;
  float freqMHz;
  float bwKhz;
  uint8_t sf;
  uint8_t cr;
  uint8_t hashBytes; // 0 = unspecified
  const char *note;
};
static const Profile kProfiles[] = {
    {"Canada", "CA", 910.525f, 62.5f, 7, 5, 3, "Community preset"},
    {"Manitoba", "MB", 910.525f, 62.5f, 7, 5, 3, "Canada air params"},
    {"Edmonton", "ED", 910.525f, 62.5f, 7, 5, 3, "Canada air params"},
    {"NEO CR8", "NEO", 910.525f, 62.5f, 7, 8, 0, "Canada freq, CR 4/8"},
    {"SCARCS", "SC", 909.0f, 62.5f, 7, 5, 0, "Southern Alberta freq"},
    {"Private Fast", "PF", 918.0f, 250.0f, 7, 5, 0, "Chad's own nodes"},
    {"Australia", "AU", 915.800f, 250.0f, 10, 5, 2, "Community preset"},
    {"Australia (Narrow)", "AUN", 916.575f, 62.5f, 7, 7, 2, "Community preset"},
    {"Australia (Mid)", "AUM", 915.075f, 125.0f, 9, 5, 2, "Community preset"},
    {"Australia: SA, WA", "AUSW", 923.125f, 62.5f, 8, 8, 2, "Community preset"},
    {"Australia: QLD", "AUQ", 923.125f, 62.5f, 8, 5, 2, "Community preset"},
    {"Brazil", "BR", 923.125f, 62.5f, 8, 8, 0, "Community preset"},
    {"Costa Rica", "CRI", 910.525f, 125.0f, 11, 5, 0, "Community preset"},
    {"EU/UK (Narrow)", "EUN", 869.618f, 62.5f, 8, 8, 0, "Community preset - check band/antenna"},
    {"EU/UK (Deprecated)", "EUD", 869.525f, 250.0f, 11, 5, 0, "Community preset - check band/antenna"},
    {"Czech Republic (Narrow)", "CZN", 869.432f, 62.5f, 7, 5, 2, "Community preset - check band/antenna"},
    {"EU 433MHz (Long Range)", "EU4L", 433.650f, 250.0f, 11, 5, 0, "Community preset - check band/antenna"},
    {"EU 433MHz (Narrow)", "EU4N", 433.650f, 62.5f, 8, 8, 0, "Community preset - check band/antenna"},
    {"Hungary", "HU", 869.618f, 62.5f, 7, 5, 2, "Community preset - check band/antenna"},
    {"Netherlands", "NL", 869.618f, 62.5f, 7, 5, 0, "Community preset - check band/antenna"},
    {"Netherlands (Limburg)", "NLL", 869.618f, 62.5f, 8, 8, 2, "Community preset - check band/antenna"},
    {"New Zealand (Narrow)", "NZN", 917.375f, 62.5f, 7, 5, 2, "Community preset"},
    {"New Zealand (Gisborne)", "NZG", 917.375f, 250.0f, 11, 5, 1, "Community preset"},
    {"Portugal 433", "PT4", 433.375f, 62.5f, 9, 6, 2, "Community preset - check band/antenna"},
    {"Portugal 868", "PT8", 869.618f, 62.5f, 7, 6, 2, "Community preset - check band/antenna"},
    {"Slovakia", "SK", 869.618f, 62.5f, 7, 5, 2, "Community preset - check band/antenna"},
    {"Switzerland", "CH", 869.618f, 62.5f, 8, 8, 0, "Community preset - check band/antenna"},
    {"Thailand", "TH", 921.000f, 62.5f, 7, 5, 0, "Community preset"},
    {"USA", "US", 910.525f, 62.5f, 7, 5, 0, "Community preset"},
    {"USA - Southern California", "SoCa", 927.875f, 62.5f, 7, 5, 3, "Community preset"},
    {"Vietnam (Narrow)", "VNN", 920.250f, 62.5f, 8, 5, 0, "Community preset"},
    {"Vietnam (Deprecated)", "VND", 920.250f, 250.0f, 11, 5, 0, "Community preset"},
};
static const int kNumProfiles = sizeof(kProfiles) / sizeof(kProfiles[0]);
static int profIdx[2] = {0, 5}; // Canada / Private Fast
static int8_t txPwr[2] = {22, 22}; // dBm per radio (NVS txpwr1/2)
static SideConfig sideCfg[2];
static void rebuildSideCfg()
{
  for (int i = 0; i < 2; i++) {
    const Profile &pr = kProfiles[profIdx[i]];
    sideCfg[i].label = pr.tag;
    sideCfg[i].preset = pr.name;
    sideCfg[i].freqMHz = pr.freqMHz;
    sideCfg[i].bwKhz = pr.bwKhz;
    sideCfg[i].sf = pr.sf;
    sideCfg[i].cr = pr.cr;
    sideCfg[i].hashBytes = pr.hashBytes;
    sideCfg[i].txPower = txPwr[i];
  }
}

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
  uint32_t txOrigin = 0;     // packets originated by the station on this side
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

// ---- Settings, WiFi, MQTT (Stage E) ---------------------------------------
// All runtime settings live in the same NVS namespace as the
// identity. WiFi/MQTT credentials are set via the serial 'w'
// and 'm' prompts — never compiled in, never in the repo.
static String wifiSsid, wifiPass;
static String mqttHost, mqttUser, mqttPass;
static uint16_t mqttPort = 1883;
static String settingsPin = "1234";
static bool forwardOn = true;
static String stationName = "Multipass MC";
static bool wifiUp = false;
static uint32_t lastWifiTryMs = 0;
// Credential trial (0.9.4): wifiSsid/wifiPass hold unproven creds
// while improvPending; wifiOld* is the restore point (RAM only).
// Nothing persists until improvService() sees a connect succeed.
static bool improvPending = false; // trial running (Improv or 'w')
static bool trialImprov = false;   // trial came from Improv RPC
static String wifiOldSsid, wifiOldPass;
static bool timeValid = false;

static void saveSettings()
{
  Preferences prefs;
  prefs.begin("multipassmc", false);
  // During a trial, other settings saves must not leak the
  // unproven creds into NVS: write the restore point instead.
  prefs.putString("ssid", improvPending ? wifiOldSsid : wifiSsid);
  prefs.putString("pass", improvPending ? wifiOldPass : wifiPass);
  prefs.putString("mqhost", mqttHost);
  prefs.putUShort("mqport", mqttPort);
  prefs.putString("mquser", mqttUser);
  prefs.putString("mqpass", mqttPass);
  prefs.putString("setpin", settingsPin);
  prefs.putBool("fwd", forwardOn);
  prefs.putString("name", stationName);
  prefs.putInt("prof1", profIdx[0]);
  prefs.putInt("prof2", profIdx[1]);
  prefs.putChar("txpwr1", txPwr[0]);
  prefs.putChar("txpwr2", txPwr[1]);
  prefs.end();
}

static void loadSettings()
{
  Preferences prefs;
  prefs.begin("multipassmc", true);
  wifiSsid = prefs.getString("ssid", "");
  wifiPass = prefs.getString("pass", "");
  mqttHost = prefs.getString("mqhost", "");
  mqttPort = prefs.getUShort("mqport", 1883);
  mqttUser = prefs.getString("mquser", "");
  mqttPass = prefs.getString("mqpass", "");
  settingsPin = prefs.getString("setpin", "1234");
  forwardOn = prefs.getBool("fwd", true);
  stationName = prefs.getString("name", "Multipass MC");
  profIdx[0] = prefs.getInt("prof1", 0);
  profIdx[1] = prefs.getInt("prof2", 5);
  txPwr[0] = constrain(prefs.getChar("txpwr1", 22), -9, 22);
  txPwr[1] = constrain(prefs.getChar("txpwr2", 22), -9, 22);
  prefs.end();
  if (profIdx[0] < 0 || profIdx[0] >= kNumProfiles)
    profIdx[0] = 0;
  if (profIdx[1] < 0 || profIdx[1] >= kNumProfiles || profIdx[1] == profIdx[0])
    profIdx[1] = (profIdx[0] == 5) ? 0 : 5;
  rebuildSideCfg();
}

// ---- WiFi credential escrow (MeshToys SPEC 6.7) ---------------------------
// The shared NVS namespace "meshtoy" (keys wssid/wpass) lets any
// MeshToys firmware on this board adopt WiFi credentials set by any
// other. This station mirrors its own creds there once connected
// (once per boot) and adopts from it on boot when it has none.
static bool escrowPresent()
{
  Preferences p;
  if (!p.begin("meshtoy", true)) return false;
  bool has = p.getString("wssid", "").length() > 0;
  p.end();
  return has;
}

static void escrowWrite(const String &ssid, const String &pass)
{
  Preferences p;
  if (!p.begin("meshtoy", false)) return;
  p.putString("wssid", ssid);
  p.putString("wpass", pass);
  p.end();
}

static void escrowMirrorOnce()
{
  static bool done = false;
  if (done) return;
  done = true;
  if (wifiSsid.length() == 0) return;
  Preferences p;
  if (!p.begin("meshtoy", false)) return;
  String curS = p.getString("wssid", "");
  String curP = p.getString("wpass", "");
  if (curS != wifiSsid || curP != wifiPass) {
    p.putString("wssid", wifiSsid);
    p.putString("wpass", wifiPass);
    Serial.println(F("Multipass MC: mirrored WiFi credentials into the "
                     "meshtoy escrow"));
  }
  p.end();
}

// Boot adoption: own "multipassmc" creds empty -> try the escrow, then
// the Meshtastic station's namespace ("multipass" wssid/wpass). Adopted
// creds are saved via saveSettings(), so this runs once.
static void adoptWifiCreds()
{
  if (wifiSsid.length() > 0) return;
  String s, p;
  {
    Preferences q;
    if (q.begin("meshtoy", true)) {
      s = q.getString("wssid", "");
      p = q.getString("wpass", "");
      q.end();
    }
  }
  if (!s.length()) {
    Preferences q;
    if (q.begin("multipass", true)) {
      s = q.getString("wssid", "");
      p = q.getString("wpass", "");
      q.end();
    }
  }
  if (!s.length()) return;
  wifiSsid = s;
  wifiPass = p;
  saveSettings();
  Serial.println(F("Multipass MC: adopted WiFi credentials from the "
                   "MeshToys escrow"));
}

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
enum TxKind : uint8_t { KIND_REPEAT = 0, KIND_BRIDGE = 1, KIND_ORIGIN = 2 };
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

static void clearTxQueue()
{
  for (int i = 0; i < 6; i++)
    txQueue[i].active = false;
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

// ---- Wi-Fi scan (shared: 'w' pick list + Improv scan RPC) ------------------
// One deduped, strongest-first list, capped at 15. Blocking scan
// (~seconds); both callers are user/client-initiated provisioning.
struct ScanEnt {
  char ssid[33];
  int16_t rssi;
  bool auth;
};
static ScanEnt scanList[15];
static uint8_t scanCount = 0;

static void collectScan()
{
  scanCount = 0;
  int n = WiFi.scanNetworks(); // enables STA itself if Wi-Fi was off
  for (int i = 0; i < n; i++) {
    String s = WiFi.SSID(i);
    if (!s.length())
      continue; // hidden network: nothing to pick or report
    int16_t rssi = (int16_t)WiFi.RSSI(i);
    bool auth = WiFi.encryptionType(i) != WIFI_AUTH_OPEN;
    int dup = -1;
    for (int j = 0; j < scanCount; j++)
      if (strcmp(scanList[j].ssid, s.c_str()) == 0) {
        dup = j;
        break;
      }
    if (dup >= 0) { // same SSID again: keep the strongest hearing
      if (rssi <= scanList[dup].rssi)
        continue;
      scanList[dup].rssi = rssi;
      scanList[dup].auth = auth;
      while (dup > 0 && scanList[dup].rssi > scanList[dup - 1].rssi) {
        ScanEnt t = scanList[dup];
        scanList[dup] = scanList[dup - 1];
        scanList[--dup] = t;
      }
      continue;
    }
    int pos = 0;
    while (pos < scanCount && scanList[pos].rssi >= rssi)
      pos++;
    if (pos >= 15)
      continue;
    for (int j = (scanCount < 15 ? scanCount : 14); j > pos; j--)
      scanList[j] = scanList[j - 1];
    strncpy(scanList[pos].ssid, s.c_str(), 32);
    scanList[pos].ssid[32] = 0;
    scanList[pos].rssi = rssi;
    scanList[pos].auth = auth;
    if (scanCount < 15)
      scanCount++;
  }
  WiFi.scanDelete();
}

// ---- Improv Wi-Fi over serial (rev 0.9.2) ----------------------------------
// improv-wifi.com/serial, hand-rolled. Packet: "IMPROV" + version 1 +
// type + length + data + checksum (sum of all preceding bytes & 0xFF).
// Types: 0x01 state / 0x02 error (device->client), 0x03 RPC command
// (client->device), 0x04 RPC result. RPCs: 0x01 send Wi-Fi settings,
// 0x02 request current state, 0x03 device info, 0x04 scan networks.
// Anything else (incl. the newer hostname/device-name/network-state
// RPCs) gets error 0x02 unknown-command, which the spec allows.
//
// The parser shares UART0 with the single-char commands and the 'w'/'m'
// line prompts: bytes that are not part of an Improv packet are passed
// through to serialChar() unchanged. A typed SSID/password containing
// "IMPROV" survives because the byte after the header in typed text is
// printable (or CR/LF), never the 0x01 version byte, so the buffered
// header is flushed to the prompt; a partial header typed slowly is
// flushed after a 1 s gap. Once a binary packet is under way its bytes
// are never flushed to the command handler (credentials in particular
// are never echoed to the log or fed to prompts). A framed but invalid
// packet (bad version/type, oversize, bad checksum, stall) is consumed
// to its checksum byte where possible, then answered with error 0x01.
static void serialChar(char ch); // defined with the prompt handlers below
static const char kImprovHdr[] = "IMPROV";
static bool improvSawDown = false;   // link seen down since settings
static uint32_t improvDeadlineMs = 0;

// Start trying new creds (RAM only). A retry mid-trial keeps the
// true restore point. Caller sends Improv state 0x03 first if needed.
static void wifiTrialStart(const String &ssid, const String &pass,
                           bool fromImprov)
{
  if (!improvPending) {
    wifiOldSsid = wifiSsid;
    wifiOldPass = wifiPass;
  }
  wifiSsid = ssid;
  wifiPass = pass;
  improvPending = true;
  trialImprov = fromImprov;
  improvSawDown = false;
  improvDeadlineMs = millis() + 15000;
  WiFi.disconnect();
  wifiUp = false;
  lastWifiTryMs = millis() - 21000; // wifiService connects at once
}

static void improvSend(uint8_t type, const uint8_t *data, uint8_t len)
{
  uint8_t hdr[9];
  memcpy(hdr, kImprovHdr, 6);
  hdr[6] = 0x01;
  hdr[7] = type;
  hdr[8] = len;
  uint8_t sum = 0;
  for (int i = 0; i < 9; i++)
    sum += hdr[i];
  for (int i = 0; i < len; i++)
    sum += data[i];
  Serial.write(hdr, 9);
  if (len)
    Serial.write(data, len);
  Serial.write(sum);
}
static void improvSendState(uint8_t s) { improvSend(0x01, &s, 1); }
static void improvSendError(uint8_t e) { improvSend(0x02, &e, 1); }
static uint8_t improvState()
{
  if (improvPending)
    return 0x03; // provisioning
  return WiFi.status() == WL_CONNECTED ? 0x04 : 0x02; // provisioned / ready
}

// RPC result: command, data length, then length-prefixed strings.
static void improvSendResult(uint8_t cmd, const char *const *strs,
                             uint8_t count)
{
  uint8_t buf[176];
  uint8_t pos = 0;
  buf[pos++] = cmd;
  pos++; // data-length placeholder, filled below
  for (int i = 0; i < count; i++) {
    size_t l = strlen(strs[i]);
    if (l > 60)
      l = 60;
    buf[pos++] = (uint8_t)l;
    memcpy(buf + pos, strs[i], l);
    pos += (uint8_t)l;
  }
  buf[1] = pos - 2;
  improvSend(0x04, buf, pos);
}

static void improvSendUrlResult()
{
  char url[32];
  IPAddress ip = WiFi.localIP();
  snprintf(url, sizeof(url), "http://%u.%u.%u.%u/", ip[0], ip[1], ip[2],
           ip[3]);
  const char *s[] = {url};
  improvSendResult(0x01, s, 1);
}

static void improvRpc(const uint8_t *d, uint8_t len)
{
  improvSendError(0x00); // spec: clear the error state on any RPC
  if (len < 2 || d[1] != len - 2) {
    improvSendError(0x01); // invalid RPC packet
    return;
  }
  const uint8_t *a = d + 2;
  uint8_t alen = len - 2;
  switch (d[0]) {
    case 0x01: { // send Wi-Fi settings: ssid_len, ssid, pass_len, pass
      if (alen < 2 || a[0] == 0 || a[0] > 32 || alen < 1 + a[0] + 1 ||
          a[1 + a[0]] > 64 || alen != 1 + a[0] + 1 + a[1 + a[0]]) {
        improvSendError(0x01);
        return;
      }
      char ssid[33], pass[65];
      memcpy(ssid, a + 1, a[0]);
      ssid[a[0]] = 0;
      memcpy(pass, a + 2 + a[0], a[1 + a[0]]);
      pass[a[1 + a[0]]] = 0;
      // Tried first, saved only after a successful connect
      // (improvService decides; failure restores previous creds).
      improvSendState(0x03); // provisioning, before touching the link
      Serial.println(F("improv: Wi-Fi settings received, connecting"));
      wifiTrialStart(ssid, pass, true);
      return;
    }
    case 0x02: { // request current state
      uint8_t st = improvState();
      improvSendState(st);
      if (st == 0x04)
        improvSendUrlResult(); // as after a successful provisioning
      return;
    }
    case 0x03: { // device info; name must match the flasher manifest
      const char *s[] = {"Multipass Relay Station (MeshCore)", FW_REV,
                         "ESP32-PICO-D4",
                         stationName.length()
                             ? stationName.c_str()
                             : "Multipass Relay Station (MeshCore)"};
      improvSendResult(0x03, s, 4);
      return;
    }
    case 0x04: { // scan: one result per network, then a 0-string one
      collectScan();
      for (int i = 0; i < scanCount; i++) {
        char rssi[8];
        snprintf(rssi, sizeof(rssi), "%d", scanList[i].rssi);
        const char *s[] = {scanList[i].ssid, rssi,
                           scanList[i].auth ? "YES" : "NO"};
        improvSendResult(0x04, s, 3);
      }
      improvSendResult(0x04, nullptr, 0);
      return;
    }
    default:
      improvSendError(0x02); // unknown RPC command
      return;
  }
}

// Parser states: 0 header match, 1 version, 2 type, 3 length,
// 4 data, 5 checksum, 6 discard-to-checksum (framed but invalid).
static uint8_t impState = 0, impMatch = 0, impLen = 0, impSum = 0;
static uint16_t impPos = 0;
static bool impBad = false;
static uint8_t impBuf[128];
static uint32_t impLastMs = 0;

static void impReset()
{
  impState = 0;
  impMatch = 0;
  impPos = 0;
  impBad = false;
}

static void improvFeed(uint8_t b)
{
  impLastMs = millis();
  switch (impState) {
    case 0:
      if (b == (uint8_t)kImprovHdr[impMatch]) {
        if (impMatch == 0)
          impSum = 0;
        impSum += b;
        if (++impMatch == 6)
          impState = 1;
        return;
      }
      if (impMatch == 0) {
        serialChar((char)b);
        return;
      }
      { // typed text that merely starts like the header: hand the
        // buffered prefix to the normal handler, re-scan this byte
        uint8_t m = impMatch;
        impReset();
        for (int i = 0; i < m; i++)
          serialChar(kImprovHdr[i]);
        improvFeed(b);
      }
      return;
    case 1: // version
      if (b == 0x01) {
        impSum += b;
        impState = 2;
      } else if ((b >= 0x20 && b < 0x7f) || b == '\r' || b == '\n') {
        impReset(); // typed "IMPROV..." in a prompt line
        for (int i = 0; i < 6; i++)
          serialChar(kImprovHdr[i]);
        serialChar((char)b);
      } else {
        impBad = true; // binary, wrong version: consume the frame
        impState = 2;
      }
      return;
    case 2: // type: only RPC command (0x03) comes from a client
      if (!impBad && b == 0x03)
        impSum += b;
      else
        impBad = true;
      impState = 3;
      return;
    case 3: // length
      impLen = b;
      impPos = 0;
      if (impBad || b > sizeof(impBuf)) {
        impState = 6;
      } else {
        impSum += b;
        impState = b ? 4 : 5;
      }
      return;
    case 4:
      impBuf[impPos++] = b;
      impSum += b;
      if (impPos >= impLen)
        impState = 5;
      return;
    case 5: {
      uint8_t sum = impSum, len = impLen;
      impReset();
      if (b == sum)
        improvRpc(impBuf, len);
      else
        improvSendError(0x01);
      return;
    }
    default: // 6: swallow data + checksum, then report invalid
      if (++impPos > impLen) {
        impReset();
        improvSendError(0x01);
      }
      return;
  }
}

static void improvService()
{
  // A stalled partial header is typed text (flush it to the prompt);
  // a stalled binary packet is dropped with an invalid-RPC error.
  if ((impState || impMatch) && millis() - impLastMs > 1000) {
    uint8_t st = impState, m = impMatch;
    impReset();
    if (st == 0) {
      for (int i = 0; i < m; i++)
        serialChar(kImprovHdr[i]);
    } else if (st == 1) {
      for (int i = 0; i < 6; i++)
        serialChar(kImprovHdr[i]);
    } else {
      improvSendError(0x01);
    }
  }
  if (!improvPending)
    return;
  if (WiFi.status() != WL_CONNECTED)
    improvSawDown = true; // don't credit the previous link's success
  if (improvSawDown && WiFi.status() == WL_CONNECTED &&
      WiFi.SSID() == wifiSsid && (uint32_t)WiFi.localIP() != 0) {
    improvPending = false; // proven: now it may persist
    wifiOldSsid = "";
    wifiOldPass = "";
    saveSettings();
    escrowWrite(wifiSsid, wifiPass);
    improvSendState(0x04); // provisioned
    if (trialImprov)
      improvSendUrlResult();
    Serial.print(F("Wi-Fi saved: "));
    Serial.println(wifiSsid);
  } else if ((int32_t)(millis() - improvDeadlineMs) >= 0) {
    improvPending = false;
    wifiSsid = wifiOldSsid; // restore; NVS + escrow were untouched
    wifiPass = wifiOldPass;
    wifiOldSsid = "";
    wifiOldPass = "";
    WiFi.disconnect();
    wifiUp = false;
    if (wifiSsid.length())
      lastWifiTryMs = millis() - 21000; // back on the previous network
    if (trialImprov) {
      improvSendError(0x03); // unable to connect
      improvSendState(0x02); // ready to accept new credentials
    }
    Serial.println(F("Wi-Fi connect failed - previous credentials "
                     "restored, nothing saved"));
  }
}

// ---- WiFi + web server lifecycle -------------------------------------------
static void mqttService(); // defined with the MQTT block below
static WebServer webServer(80);
static bool webStarted = false;
static void startWeb(); // defined with the web handlers below
static bool mqttDirty = false;

static void wifiStartAttempt()
{
  if (wifiSsid.length() == 0)
    return;
  WiFi.mode(WIFI_STA);
  WiFi.setHostname("meshtoy");
  WiFi.begin(wifiSsid.c_str(), wifiPass.c_str());
  lastWifiTryMs = millis();
}

static void wifiService()
{
  if (wifiSsid.length() == 0)
    return;
  if (WiFi.status() == WL_CONNECTED) {
    if (!wifiUp) {
      wifiUp = true;
      Serial.print(F("WiFi connected: "));
      Serial.print(WiFi.localIP());
      Serial.print(F("  (http://multipassmc.local)"));
      Serial.println();
      configTime(0, 0, "pool.ntp.org", "time.nist.gov");
      setenv("TZ", "CST6CDT,M3.2.0/2,M11.1.0/2", 1);
      tzset();
      MDNS.begin("meshtoy");
      if (!webStarted) {
        startWeb();
        webStarted = true;
      }
      if (!improvPending) // never mirror unproven trial creds
        escrowMirrorOnce();
      if (!improvPending) // improvService sends state+URL itself
        improvSendState(0x04); // provisioned, for any listening client
    }
    if (!timeValid && time(nullptr) > 1700000000) {
      timeValid = true;
      setenv("TZ", "CST6CDT,M3.2.0/2,M11.1.0/2", 1);
      tzset();
      Serial.println(F("NTP time synced"));
    }
  } else {
    if (wifiUp) {
      wifiUp = false;
      timeValid = false;
      Serial.println(F("WiFi lost - retrying"));
    }
    if (millis() - lastWifiTryMs > 20000)
      wifiStartAttempt();
  }
  if (webStarted)
    webServer.handleClient();
}

// ---- Serial line prompts (WiFi 'w', MQTT 'm') -------------------------------
// Same interaction as the Meshtastic station: line steps do
// not echo; password steps echo '*'. A line ends on LF or CR
// (miniterm's CRLF default sends both; the LF after a CR is
// swallowed, so neither LF-only nor CR-only terminals need the
// other). Press 'w'/'m' alone, without Enter, to start a prompt.
static uint8_t wifiPrompt = 0; // 1 = pick/SSID, 2 = password
static uint8_t mqttPrompt = 0; // 1 host, 2 port, 3 user, 4 pass
static String promptLine;
static String npSsid, npHost, npUser;
static uint16_t npPort = 1883;
static bool promptSwallowLf = false; // LF half of a CRLF Enter

static void wifiPromptPickPrompt()
{
  if (scanCount)
    Serial.print(F("Number, SSID, or blank to cancel: "));
  else
    Serial.print(F("SSID (blank to cancel): "));
}

static void wifiPromptStart()
{
  if (improvPending) {
    Serial.println(F("Wi-Fi setup in progress - try 'w' again shortly"));
    return;
  }
  wifiPrompt = 1;
  promptLine = "";
  promptSwallowLf = false;
  Serial.println(F("\nScanning Wi-Fi networks..."));
  collectScan();
  if (scanCount) {
    for (int i = 0; i < scanCount; i++)
      Serial.printf(" %2d) %s  %d dBm%s\n", i + 1, scanList[i].ssid,
                    scanList[i].rssi, scanList[i].auth ? " *" : "");
    Serial.println(F("(* = password required)"));
  } else {
    Serial.println(F("No networks found."));
  }
  wifiPromptPickPrompt();
}
static void mqttPromptStart()
{
  mqttPrompt = 1;
  promptLine = "";
  promptSwallowLf = false;
  Serial.print(F("\nBroker host/IP: "));
}

// returns true when the char completed a line (LF or CR; the LF
// of a CRLF pair is swallowed so it cannot complete the next line)
static bool promptLineChar(char ch, bool star)
{
  if (ch == '\n') {
    if (promptSwallowLf) {
      promptSwallowLf = false;
      return false;
    }
    Serial.println();
    return true;
  }
  if (ch == '\r') {
    promptSwallowLf = true;
    Serial.println();
    return true;
  }
  promptSwallowLf = false;
  if (ch == 0x08 || ch == 0x7f) {
    if (promptLine.length())
      promptLine.remove(promptLine.length() - 1);
    return false;
  }
  promptLine += ch;
  if (star)
    Serial.print('*');
  return false;
}

static void wifiPromptChar(char ch)
{
  bool star = (wifiPrompt == 2);
  if (!promptLineChar(ch, star))
    return;
  if (wifiPrompt == 1) {
    String line = promptLine;
    promptLine = "";
    if (!line.length()) {
      wifiPrompt = 0;
      Serial.println(F("Wi-Fi setup cancelled."));
      return;
    }
    // With a pick list up, an all-digits line is a list number
    // (so a purely numeric hidden SSID cannot be typed while
    // networks are visible); anything else is a manual SSID,
    // verbatim. With no networks found every line is an SSID.
    bool digits = scanCount > 0;
    for (unsigned i = 0; i < line.length(); i++)
      if (!isdigit((unsigned char)line[i]))
        digits = false;
    if (digits) {
      long pick = line.toInt();
      if (pick < 1 || pick > scanCount) {
        Serial.println(F("No such entry."));
        wifiPromptPickPrompt();
        return;
      }
      npSsid = scanList[pick - 1].ssid;
      Serial.print(F("Selected: "));
      Serial.println(npSsid);
    } else {
      npSsid = line;
    }
    wifiPrompt = 2;
    Serial.print(F("Password (blank = open): "));
    return;
  }
  String pass = promptLine;
  promptLine = "";
  wifiPrompt = 0;
  Serial.print(F("Trying "));
  Serial.print(npSsid);
  Serial.println(F(" - saved only if it connects"));
  wifiTrialStart(npSsid, pass, false);
}

static void mqttPromptChar(char ch)
{
  bool star = (mqttPrompt == 4);
  if (!promptLineChar(ch, star))
    return;
  if (mqttPrompt == 1) {
    npHost = promptLine;
    promptLine = "";
    mqttPrompt = 2;
    Serial.print(F("Port (blank = 1883): "));
    return;
  }
  if (mqttPrompt == 2) {
    npPort = promptLine.length() ? (uint16_t)promptLine.toInt() : 1883;
    promptLine = "";
    mqttPrompt = 3;
    Serial.print(F("Username (blank = none): "));
    return;
  }
  if (mqttPrompt == 3) {
    npUser = promptLine;
    promptLine = "";
    mqttPrompt = 4;
    Serial.print(F("Password (blank = none): "));
    return;
  }
  mqttHost = npHost;
  mqttPort = npPort;
  mqttUser = npUser;
  mqttPass = promptLine;
  promptLine = "";
  mqttPrompt = 0;
  saveSettings();
  mqttDirty = true;
  Serial.println(F("MQTT settings saved - connecting."));
}

static void printHelp()
{
  Serial.println(F("commands: 1 = R1 only, 2 = R2 only, b = both, s = stats, "
                   "c = clear seen-table, r = forwarding on/off, "
                   "w = WiFi setup (scan + pick), m = MQTT setup, h = help"));
  Serial.println(F("Improv Wi-Fi provisioning is also accepted on this port."));
}

// One byte of ordinary (non-Improv) serial input: prompt lines first,
// then the single-char commands. improvFeed() passes through every
// byte that is not part of an Improv packet.
static void serialChar(char ch)
{
  if (wifiPrompt) {
    wifiPromptChar(ch);
  } else if (mqttPrompt) {
    mqttPromptChar(ch);
  } else if (ch == 'w') {
    wifiPromptStart();
  } else if (ch == 'm') {
    mqttPromptStart();
  } else if (ch == 'r') {
    forwardOn = !forwardOn;
    if (!forwardOn)
      clearTxQueue();
    saveSettings();
    Serial.print(F("forwarding "));
    Serial.println(forwardOn ? F("ON") : F("OFF"));
  } else if (ch == '1') {
    listen1 = true;
    listen2 = false;
    Serial.println(F("listening: R1 only"));
  } else if (ch == '2') {
    listen1 = false;
    listen2 = true;
    Serial.println(F("listening: R2 only"));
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
  } else if (ch == '\n') {
    promptSwallowLf = false; // LF half of the CRLF that ended a prompt
  }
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
  config.power = cfg.txPower;
  // MeshCore preambleLengthForSF: SF<=8 -> 32, else 16
  // (matters now that SF9/10/11 presets are selectable).
  config.preambleLength = cfg.sf <= 8 ? 32 : 16;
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
  state = radio.setOutputPower(cfg.txPower, true); // force HP PA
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
    if (j.kind == KIND_ORIGIN) {
      cnt.txOrigin++;
    } else if (j.kind == KIND_BRIDGE) {
      cnt.txBridge++;
      int src = 2 - side; // direction index = source side - 1
      bridgeLog[src][bridgeHead[src]] = now;
      bridgeHead[src] = (bridgeHead[src] + 1) % 20;
    } else {
      cnt.txRepeat++;
    }
    ledEvent(side, true); // red blinks, count = radio
    Serial.print(side == 1 ? F("R1") : F("R2"));
    Serial.print(j.kind == KIND_BRIDGE ? F(" TX bridge hash=")
                   : j.kind == KIND_ORIGIN ? F(" TX origin hash=")
                                           : F(" TX repeat hash="));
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

static void decodeAndLog(const char *side, int sideNum, uint8_t type,
                         const uint8_t *payload, size_t payloadLen,
                         float rssi, float snr);
static void utilAddRx(int side, uint32_t airMs);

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
  utilAddRx(side[1] - '0', radio.getTimeOnAir(len) / 1000);
  if (!isDup)
    decodeAndLog(side, side[1] - '0', type, payload, payloadLen, rssi, snr);

  // Stage D: a NEW flood packet queues a bridge copy on the
  // other radio (earlier) and a same-side repeat. A DUP cancels
  // a still-queued same-side repeat. Rules as ever: flood
  // routes only, never our own hash already in the path, never
  // past the path limits.
  int sideNum = side[1] - '0';
  if (isDup) {
    if (cancelRepeatFor(hash8, sideNum))
      cnt.txSuppressed++;
  } else if (forwardOn && (route == 0 || route == 1) &&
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

// ---- Terminal log ring (Stage E) --------------------------------------------
static String logLines[36];
static uint8_t logHead = 0;
static bool logWrapped = false;

static String clockStamp()
{
  if (!timeValid)
    return String("--:--:--");
  time_t now = time(nullptr);
  struct tm tmv;
  localtime_r(&now, &tmv);
  char buf[16];
  snprintf(buf, sizeof(buf), "%02d:%02d:%02d", tmv.tm_hour, tmv.tm_min,
           tmv.tm_sec);
  return String(buf);
}

static void logPush(const String &line)
{
  logLines[logHead] = clockStamp() + " " + line;
  logHead = (logHead + 1) % 36;
  if (logHead == 0)
    logWrapped = true;
}

// ---- Public channel crypto (MeshCore Utils, ported) --------------------------
// PUBLIC_GROUP_PSK from MeshCore's companion example — the
// published public-channel key, not a secret.
static uint8_t publicSecret[32];
static bool publicSecretReady = false;

static int b64Val(char c)
{
  if (c >= 'A' && c <= 'Z') return c - 'A';
  if (c >= 'a' && c <= 'z') return c - 'a' + 26;
  if (c >= '0' && c <= '9') return c - '0' + 52;
  if (c == '+') return 62;
  if (c == '/') return 63;
  return -1;
}

static void publicSecretInit()
{
  if (publicSecretReady)
    return;
  const char *b64 = "izOH6cXN6mrJ5e26oRXNcg==";
  memset(publicSecret, 0, sizeof(publicSecret));
  int out = 0;
  uint32_t acc = 0;
  int nbits = 0;
  for (const char *c = b64; *c && out < 32; c++) {
    int v = b64Val(*c);
    if (v < 0)
      break;
    acc = (acc << 6) | (uint32_t)v;
    nbits += 6;
    if (nbits >= 8) {
      nbits -= 8;
      publicSecret[out++] = (uint8_t)(acc >> nbits);
    }
  }
  publicSecretReady = true;
}

static uint8_t publicChanHash()
{
  publicSecretInit();
  uint8_t digest[32];
  mbedtls_sha256(publicSecret, 16, digest, 0);
  return digest[0];
}

// AES-128-ECB (zero-padded) + truncated HMAC-SHA256, exactly
// as MeshCore's Utils::encryptThenMAC / MACThenDecrypt.
static int groupEncrypt(const uint8_t *secret, uint8_t *dest,
                        const uint8_t *src, int srcLen)
{
  AES128 aes;
  aes.setKey(secret, 16);
  int encLen = 0;
  const uint8_t *sp = src;
  uint8_t *dp = dest + 2;
  int remaining = srcLen;
  while (remaining >= 16) {
    aes.encryptBlock(dp, sp);
    dp += 16;
    sp += 16;
    remaining -= 16;
    encLen += 16;
  }
  if (remaining > 0) {
    uint8_t tmp[16] = {0};
    memcpy(tmp, sp, remaining);
    aes.encryptBlock(dp, tmp);
    encLen += 16;
  }
  SHA256 sha;
  uint8_t hmac[32];
  sha.resetHMAC(secret, 32);
  sha.update(dest + 2, encLen);
  sha.finalizeHMAC(secret, 32, hmac, 32);
  dest[0] = hmac[0];
  dest[1] = hmac[1];
  return 2 + encLen;
}

static int groupDecrypt(const uint8_t *secret, uint8_t *dest,
                        const uint8_t *src, int srcLen)
{
  if (srcLen <= 2)
    return 0;
  int encLen = srcLen - 2;
  if (encLen % 16 != 0)
    return 0;
  SHA256 sha;
  uint8_t hmac[32];
  sha.resetHMAC(secret, 32);
  sha.update(src + 2, encLen);
  sha.finalizeHMAC(secret, 32, hmac, 32);
  if (hmac[0] != src[0] || hmac[1] != src[1])
    return 0;
  AES128 aes;
  aes.setKey(secret, 16);
  for (int off = 0; off < encLen; off += 16)
    aes.decryptBlock(dest + off, src + 2 + off);
  return encLen;
}

// ---- Noise floor sampling + history ------------------------------------------
static float noiseFloor[2] = {0.0f, 0.0f};
static int8_t nfHist[2][1440];
static int nfHead = 0;
static uint32_t lastNoiseSampleMs = 0, lastNoisePushMs = 0;
static bool noiseInit = false;

static void noiseService()
{
  uint32_t now = millis();
  if (!noiseInit) {
    for (int r = 0; r < 2; r++)
      for (int i = 0; i < 1440; i++)
        nfHist[r][i] = -128;
    noiseInit = true;
  }
  if (now - lastNoiseSampleMs >= 10000) {
    lastNoiseSampleMs = now;
    float v1 = radio1.getRSSI(false, true);
    float v2 = radio2.getRSSI(false, true);
    noiseFloor[0] = noiseFloor[0] == 0.0f ? v1 : noiseFloor[0] * 0.7f + v1 * 0.3f;
    noiseFloor[1] = noiseFloor[1] == 0.0f ? v2 : noiseFloor[1] * 0.7f + v2 * 0.3f;
  }
  if (now - lastNoisePushMs >= 60000) {
    lastNoisePushMs = now;
    for (int r = 0; r < 2; r++)
      nfHist[r][nfHead] = noiseFloor[r] == 0.0f ? (int8_t)-128 : (int8_t)lroundf(noiseFloor[r]);
    nfHead = (nfHead + 1) % 1440;
  }
}

// RX airtime ring for the utilisation estimate (TX airtime
// reuses the guard's airLog via airUsedMs()).
struct RxAirEntry {
  uint32_t atMs = 0;
  uint16_t airMs = 0;
  uint8_t side = 0;
};
static RxAirEntry rxAirLog[24];
static uint8_t rxAirHead = 0;
static void utilAddRx(int side, uint32_t airMs)
{
  rxAirLog[rxAirHead].atMs = millis();
  rxAirLog[rxAirHead].airMs = (uint16_t)airMs;
  rxAirLog[rxAirHead].side = (uint8_t)side;
  rxAirHead = (rxAirHead + 1) % 24;
}
static float utilPercent(int side, uint32_t now)
{
  uint32_t sum = airUsedMs(side, now);
  for (int i = 0; i < 24; i++)
    if (rxAirLog[i].side == side && (uint32_t)(now - rxAirLog[i].atMs) < 60000)
      sum += rxAirLog[i].airMs;
  float pct = (float)sum / 600.0f;
  return pct > 100.0f ? 100.0f : pct;
}

// ---- Terminal decode -----------------------------------------------------------
// Latest decoded event, consumed by the MQTT block.
static String lastEventText;
static uint32_t lastEventMs = 0;
static String lastPkt[2];

static String hexPrefix(const uint8_t *b, int n)
{
  String out;
  for (int i = 0; i < n; i++) {
    char tmp[4];
    snprintf(tmp, sizeof(tmp), "%02X", b[i]);
    out += tmp;
  }
  return out;
}

// Valid UTF-8 passes intact; invalid/control bytes become '.'
static String cleanText(const uint8_t *b, size_t n)
{
  String s;
  for (size_t i = 0; i < n && b[i];) {
    uint8_t c = b[i];
    int l = c < 128 ? 1 : c > 193 && c < 224 ? 2 : c > 223 && c < 240 ? 3
            : c > 239 && c < 245 ? 4 : 0;
    bool ok = l && c >= 32 && c != 127;
    if (ok && l > 1) {
      if (i + l > n) ok = false;
      else {
        for (int k = 1; k < l; k++)
          if ((b[i + k] & 192) != 128) ok = false;
        if (l == 3 && ((c == 224 && b[i + 1] < 160) ||
                       (c == 237 && b[i + 1] > 159))) ok = false;
        if (l == 4 && ((c == 240 && b[i + 1] < 144) ||
                       (c == 244 && b[i + 1] > 143))) ok = false;
      }
    }
    if (ok) { for (int k = 0; k < l; k++) s += (char)b[i + k]; i += l; }
    else { s += '.'; i++; }
  }
  return s;
}

static void decodeAndLog(const char *side, int sideNum, uint8_t type,
                         const uint8_t *payload, size_t payloadLen,
                         float rssi, float snr)
{
  String line = side;
  line += ' ';
  if (type == 4 && payloadLen >= 100) { // ADVERT
    const uint8_t *app = payload + 100;
    size_t appLen = payloadLen - 100;
    uint8_t flags = appLen ? app[0] : 0;
    size_t off = 1;
    if (flags & 0x10) off += 8;
    if (flags & 0x20) off += 2;
    if (flags & 0x40) off += 2;
    String name;
    if ((flags & 0x80) && off < appLen)
      name = cleanText(app + off, appLen - off);
    static const char *kAdvTypes[] = {"node", "chat", "repeater", "room", "sensor"};
    int t = flags & 0x0F;
    line += "ADV ";
    line += hexPrefix(payload, 4);
    line += " '";
    line += name.length() ? name : String("?");
    line += "' (";
    line += (t <= 4) ? kAdvTypes[t] : "node";
    line += ")";
    lastPkt[sideNum - 1] = "ADV '" + name + "'";
  } else if (type == 5 && payloadLen >= 4) { // GRP_TXT
    if (payload[0] == publicChanHash()) {
      uint8_t plain[192];
      int n = groupDecrypt(publicSecret, plain, payload + 1, payloadLen - 1);
      if (n >= 6 && (plain[4] >> 2) == 0) {
        String text = cleanText(plain + 5, n - 5);
        line += "PUBLIC: " + text;
        lastPkt[sideNum - 1] = "PUB " + text;
        lastEventText = text;
        lastEventMs = millis();
      } else {
        line += "GRP_TXT chan 0x11 (not public)";
        lastPkt[sideNum - 1] = "GRP_TXT chan 0x11";
      }
    } else {
      line += "GRP_TXT chan 0x";
      line += hexPrefix(payload, 1);
      lastPkt[sideNum - 1] = "GRP_TXT (private)";
    }
  } else {
    static const char *kTypes[] = {"REQ", "RESP", "TXT", "ACK", "ADV", "GRP_TXT",
                                   "GRP_DATA", "ANON_REQ", "PATH", "TRACE",
                                   "MULTIPART", "CONTROL", "?", "?", "?", "RAW"};
    line += (type <= 15) ? kTypes[type] : "?";
    line += " (";
    line += String((int)payloadLen);
    line += "B)";
    lastPkt[sideNum - 1] = line.substring(3);
  }
  char tail[40];
  snprintf(tail, sizeof(tail), "  rssi %.0f snr %.1f", rssi, snr);
  line += tail;
  logPush(line);
}

// ---- Originated packets (web messages + adverts) -------------------------------
// Originated packets go out on both sides, but each side's
// copy carries that side's preset path-hash size (3 when the
// preset does not specify one — the pre-0.9.1 behaviour, so
// Canada/Private Fast are unchanged). The payload is built
// once; only the path_len byte differs between the variants.
// Each variant's hash goes into the seen-table (for these
// payload types the dedup hash covers type+payload, so the
// variants normally share one hash — inserting both keeps
// that an implementation detail, not an assumption).
static void enqueueOriginBothSides(const uint8_t *pkt, size_t len)
{
  uint32_t now = millis();
  for (int side = 1; side <= 2; side++) {
    uint8_t hb = sideCfg[side - 1].hashBytes;
    if (hb == 0)
      hb = 3;
    uint8_t variant[264];
    memcpy(variant, pkt, len);
    variant[1] = (uint8_t)((hb - 1) << 6); // path: hb-byte hashes, 0 hops
    uint8_t hash8[8];
    packetHash((uint8_t)((variant[0] >> 2) & 0x0F), variant[1], variant + 2,
               (uint16_t)(len - 2), hash8);
    seenCheckAndInsert(hash8);
    uint32_t air = radioFor(side).getTimeOnAir(len) / 1000;
    enqueueJob(side, KIND_ORIGIN, variant, len, now + air + random(50, 250),
               air, hash8, hb, 0);
  }
}

static bool buildGroupTextPacket(const String &text, uint8_t *out,
                                 size_t &outLen)
{
  publicSecretInit();
  uint8_t plain[5 + 41 + 140];
  uint32_t ts = timeValid ? (uint32_t)time(nullptr) : (uint32_t)(millis() / 1000);
  memcpy(plain, &ts, 4);
  plain[4] = 0; // TXT_TYPE_PLAIN
  String body = stationName + ": " + text;
  int bodyLen = body.length();
  if (bodyLen > 150)
    bodyLen = 150;
  memcpy(plain + 5, body.c_str(), bodyLen);
  int plainLen = 5 + bodyLen;
  uint8_t payload[200];
  payload[0] = publicChanHash();
  int encLen = groupEncrypt(publicSecret, payload + 1, plain, plainLen);
  size_t payloadLen = 1 + (size_t)encLen;
  out[0] = (uint8_t)((5 << 2) | 1); // GRP_TXT, FLOOD
  out[1] = 0; // path_len set per side in enqueueOriginBothSides
  memcpy(out + 2, payload, payloadLen);
  outLen = 2 + payloadLen;
  return true;
}

static bool sendGroupText(const String &text)
{
  uint8_t pkt[264];
  size_t len = 0;
  if (!buildGroupTextPacket(text, pkt, len))
    return false;
  enqueueOriginBothSides(pkt, len);
  logPush("WEB -> PUBLIC: " + stationName + ": " + text);
  Serial.print(F("web message sent on both profiles: "));
  Serial.println(text);
  return true;
}

static bool sendAdvert()
{
  if (!timeValid)
    return false;
  uint8_t appdata[48];
  appdata[0] = 0x80 | 2; // NAME flag + ADV_TYPE_REPEATER
  int nameLen = stationName.length();
  if (nameLen > 39)
    nameLen = 39;
  memcpy(appdata + 1, stationName.c_str(), nameLen);
  size_t appLen = 1 + (size_t)nameLen;
  uint8_t payload[32 + 4 + 64 + 48];
  memcpy(payload, kPubKey, 32);
  uint32_t ts = (uint32_t)time(nullptr);
  memcpy(payload + 32, &ts, 4);
  uint8_t msg[32 + 4 + 48];
  memcpy(msg, kPubKey, 32);
  memcpy(msg + 32, &ts, 4);
  memcpy(msg + 36, appdata, appLen);
  Ed25519::sign(payload + 36, kPrivKey, kPubKey, msg, 36 + appLen);
  size_t payloadLen = 36 + 64 + appLen;
  uint8_t pkt[264];
  pkt[0] = (uint8_t)((4 << 2) | 1); // ADVERT, FLOOD
  pkt[1] = 0; // path_len set per side in enqueueOriginBothSides
  memcpy(pkt + 2, payload, payloadLen);
  size_t len = 2 + payloadLen;
  enqueueOriginBothSides(pkt, len);
  logPush("ADV -> sent as '" + stationName + "'");
  Serial.println(F("advert sent on both profiles"));
  return true;
}

static uint32_t nextAdvertMs = 0;
static void advertService()
{
  if (!timeValid)
    return;
  if (nextAdvertMs == 0) {
    nextAdvertMs = millis() + 30000;
    return;
  }
  if ((int32_t)(millis() - nextAdvertMs) >= 0) {
    sendAdvert();
    nextAdvertMs = millis() + 3600000UL;
  }
}

// ---- Web auth + handlers (Stage E) -------------------------------------------
static bool otherSlotValid();
static String sessionToken;
static int pinFailCount = 0;
static uint32_t pinLockoutUntilMs = 0;
static uint32_t rebootDueMs = 0;
static bool mqttUp = false;

static bool settingsAuthed()
{
  if (!webServer.hasHeader("Cookie"))
    return false;
  String cookie = webServer.header("Cookie");
  return sessionToken.length() > 0 &&
         cookie.indexOf("mpauth=" + sessionToken) >= 0;
}

static void handleUnlock()
{
  if ((int32_t)(pinLockoutUntilMs - millis()) > 0) {
    webServer.send(429, "application/json",
                   "{\"error\":\"locked out - try again in a minute\"}");
    return;
  }
  if (webServer.arg("pin") == settingsPin) {
    pinFailCount = 0;
    sessionToken = String((uint32_t)esp_random(), HEX) +
                   String((uint32_t)esp_random(), HEX);
    webServer.sendHeader("Set-Cookie",
                         "mpauth=" + sessionToken + "; Path=/; Max-Age=86400");
    webServer.send(200, "application/json", "{\"ok\":true}");
  } else {
    if (++pinFailCount >= 5) {
      pinLockoutUntilMs = millis() + 60000;
      pinFailCount = 0;
    }
    webServer.send(403, "application/json", "{\"error\":\"wrong code\"}");
  }
}

static String jsonEscape(const String &in)
{
  String out;
  for (size_t i = 0; i < (size_t)in.length(); i++) {
    unsigned char c = in[i];
    if (c == '"' || c == '\\')
      out += '\\';
    if (c >= 32 && c != 127)
      out += (char)c;
  }
  return out;
}


// partner-firmware switch state (protocol switch block below)
static bool pSlotPartner = false, pStored = false;
static String pSlotRev, pStoredRev;
static uint32_t pStoredSize = 0;
static void partnerScan(bool force);

static void handleJson()
{
  String j = "{";
  j += "\"rev\":\"" FW_REV "\",";
  uint32_t up = millis() / 1000;
  j += "\"uptimeSec\":" + String(up) + ",";
  char upBuf[32];
  snprintf(upBuf, sizeof(upBuf), "%ud %02u:%02u:%02u", up / 86400,
           (up / 3600) % 24, (up / 60) % 60, up % 60);
  j += "\"uptime\":\"" + String(upBuf) + "\",";
  j += "\"forwarding\":" + String(forwardOn ? "true" : "false") + ",";
  uint32_t heapFree = ESP.getFreeHeap(), heapTotal = ESP.getHeapSize();
  j += "\"freeHeap\":" + String(heapFree) + ",";
  j += "\"heapTotal\":" + String(heapTotal) + ",";
  j += "\"seen\":" + String(seenStored) + ",";
  j += "\"txq\":" + String(txQueueDepth()) + ",";
  j += "\"wifi\":{\"ssid\":\"" + jsonEscape(wifiSsid) + "\",\"ip\":\"";
  j += wifiUp ? WiFi.localIP().toString() : String("");
  j += "\",\"rssi\":" + String(wifiUp ? WiFi.RSSI() : 0) + "},";
  j += "\"escrow\":" + String(escrowPresent() ? "true" : "false") + ",";
  j += "\"mqtt\":{\"broker\":\"" + jsonEscape(mqttHost) +
       "\",\"connected\":" + String(mqttUp ? "true" : "false") + "},";
  const esp_partition_t *run = esp_ota_get_running_partition();
  j += "\"ota\":{\"slot\":\"" + String(run ? run->label : "?") +
       "\",\"otherValid\":" + String(otherSlotValid() ? "true" : "false") +
       "},";
  partnerScan(false);
  j += "\"partner\":{\"slotPartner\":" +
       String(pSlotPartner ? "true" : "false") + ",\"slotRev\":\"" + pSlotRev +
       "\",\"slotValid\":" + String(otherSlotValid() ? "true" : "false") +
       ",\"stored\":" + String(pStored ? "true" : "false") +
       ",\"storedRev\":\"" + pStoredRev + "\",\"storedSize\":" +
       String(pStoredSize) + "},";
  j += "\"identity\":{\"pub\":\"" + hexPrefix(kPubKey, 4) +
       "\",\"hash1\":\"" + hexPrefix(kPubKey, 1) + "\",\"hash3\":\"" +
       hexPrefix(kPubKey, 3) + "\"},";
  j += "\"settings\":{\"locked\":" +
       String(settingsAuthed() ? "false" : "true") + ",\"name\":\"" +
       jsonEscape(stationName) + "\",\"prof1\":" + String(profIdx[0]) +
       ",\"prof2\":" + String(profIdx[1]) + ",\"t1\":" + String(txPwr[0]) +
       ",\"t2\":" + String(txPwr[1]) + ",\"profiles\":[";
  for (int i = 0; i < kNumProfiles; i++) {
    if (i)
      j += ",";
    j += "{\"name\":\"" + String(kProfiles[i].name) + "\",\"note\":\"" +
         String(kProfiles[i].note) + "\",\"freq\":" +
         String(kProfiles[i].freqMHz, 3) + ",\"bw\":" +
         String(kProfiles[i].bwKhz, 1) + ",\"sf\":" +
         String(kProfiles[i].sf) + ",\"cr\":" + String(kProfiles[i].cr) +
         ",\"hash\":" + String(kProfiles[i].hashBytes) + "}";
  }
  j += "]},";
  j += "\"sides\":[";
  for (int sd = 0; sd < 2; sd++) {
    if (sd)
      j += ",";
    const Counters &c = sd == 0 ? c1 : c2;
    const SideConfig &cfg = sideCfg[sd];
    j += "{\"tag\":\"R" + String(sd + 1) + "\",\"profile\":\"" +
         String(cfg.preset) + "\",\"freq\":" + String(cfg.freqMHz, 3) +
         ",\"bw\":" + String(cfg.bwKhz, 1) + ",\"sf\":" + String(cfg.sf) +
         ",\"cr\":" + String(cfg.cr) + ",\"noise\":" +
         String(noiseFloor[sd], 1) + ",\"util\":" +
         String(utilPercent(sd + 1, millis()), 1) + ",\"rx\":" +
         String(c.rx) + ",\"new\":" + String(c.newPkt) + ",\"dup\":" +
         String(c.dup) + ",\"txRepeat\":" + String(c.txRepeat) +
         ",\"txBridge\":" + String(c.txBridge) + ",\"txOrigin\":" +
         String(c.txOrigin) + ",\"txBusy\":" + String(c.txBusy) +
         ",\"parsed\":" + String(c.parsed) + ",\"parseFail\":" +
         String(c.parseFail) + ",\"crcFail\":" + String(c.crcFail) +
         ",\"txGuard\":" + String(c.txGuard) + ",\"txSuppressed\":" +
         String(c.txSuppressed) + ",\"txDefer\":" + String(c.txDefer) +
         ",\"last\":\"" + jsonEscape(lastPkt[sd]) + "\"}";
  }
  j += "]}";
  webServer.send(200, "application/json", j);
}

static void handleLog()
{
  String out;
  if (logWrapped) {
    for (int i = 0; i < 36; i++)
      out += logLines[(logHead + i) % 36] + "\n";
  } else {
    for (int i = 0; i < logHead; i++)
      out += logLines[i] + "\n";
  }
  webServer.send(200, "text/plain", out);
}

static void handleNoise()
{
  int n = webServer.arg("n").toInt();
  if (n <= 0 || n > 1440)
    n = 360;
  String j = "{\"r1\":[";
  for (int k = 0; k < 2; k++) {
    if (k)
      j += "],\"r2\":[";
    for (int i = 0; i < n; i++) {
      int idx = (nfHead - n + i) % 1440;
      if (idx < 0)
        idx += 1440;
      if (i)
        j += ",";
      j += String((int)nfHist[k][idx]);
    }
  }
  j += "]}";
  webServer.send(200, "application/json", j);
}

static void handleFwd()
{
  if (!settingsAuthed()) {
    webServer.send(403, "application/json", "{\"error\":\"locked\"}");
    return;
  }
  String st = webServer.arg("state");
  if (st == "on" || st == "off") {
    forwardOn = (st == "on");
    if (!forwardOn)
      clearTxQueue();
    saveSettings();
    logPush(forwardOn ? "FWD -> ON (web)" : "FWD -> OFF (web)");
  }
  webServer.send(200, "application/json",
                 "{\"ok\":true,\"forwarding\":" +
                     String(forwardOn ? "true" : "false") + "}");
}

static void handleSettings()
{
  if (!settingsAuthed()) {
    webServer.send(403, "application/json", "{\"error\":\"locked\"}");
    return;
  }
  int p1 = webServer.arg("prof1").toInt();
  int p2 = webServer.arg("prof2").toInt();
  int t1 = webServer.hasArg("t1") ? webServer.arg("t1").toInt() : txPwr[0];
  int t2 = webServer.hasArg("t2") ? webServer.arg("t2").toInt() : txPwr[1];
  if (p1 < 0 || p1 >= kNumProfiles || p2 < 0 || p2 >= kNumProfiles ||
      p1 == p2) {
    webServer.send(400, "application/json",
                   "{\"error\":\"profiles must differ\"}");
    return;
  }
  if (t1 < -9 || t1 > 22 || t2 < -9 || t2 > 22) {
    webServer.send(400, "application/json",
                   "{\"error\":\"TX power -9..22 dBm.\"}");
    return;
  }
  String nm = webServer.arg("name");
  nm.trim();
  if (nm.length() < 1 || nm.length() > 39) {
    webServer.send(400, "application/json",
                   "{\"error\":\"name must be 1-39 chars\"}");
    return;
  }
  String np = webServer.arg("newpin");
  if (np.length()) {
    bool digits = np.length() == 4;
    for (size_t i = 0; i < (size_t)np.length(); i++)
      if (!isDigit(np[i]))
        digits = false;
    if (!digits) {
      webServer.send(400, "application/json",
                     "{\"error\":\"code must be 4 digits\"}");
      return;
    }
    settingsPin = np;
  }
  stationName = nm;
  profIdx[0] = p1;
  profIdx[1] = p2;
  txPwr[0] = t1;
  txPwr[1] = t2;
  rebuildSideCfg();
  saveSettings();
  webServer.send(200, "application/json", "{\"ok\":true}");
  rebootDueMs = millis() + 900; // radios re-init on the new profiles
}

static void handleSend()
{
  if (!settingsAuthed()) {
    webServer.send(403, "application/json", "{\"error\":\"locked\"}");
    return;
  }
  String text = webServer.arg("text");
  text.trim();
  if (text.length() < 1 || text.length() > 130) {
    webServer.send(400, "application/json",
                   "{\"error\":\"message must be 1-130 chars\"}");
    return;
  }
  if (sendGroupText(text))
    webServer.send(200, "application/json", "{\"ok\":true}");
  else
    webServer.send(500, "application/json", "{\"error\":\"send failed\"}");
}

static void handleAdvertNow()
{
  if (!settingsAuthed()) {
    webServer.send(403, "application/json", "{\"error\":\"locked\"}");
    return;
  }
  if (!timeValid) {
    webServer.send(400, "application/json",
                   "{\"error\":\"time not synced yet\"}");
    return;
  }
  if (sendAdvert()) {
    nextAdvertMs = millis() + 3600000UL;
    webServer.send(200, "application/json", "{\"ok\":true}");
  } else {
    webServer.send(500, "application/json", "{\"error\":\"advert failed\"}");
  }
}

// ---- OTA (same pattern as the Meshtastic station) ------------------------------
static const esp_partition_t *otherAppPartition()
{
  const esp_partition_t *cur = esp_ota_get_running_partition();
  if (!cur)
    return nullptr;
  esp_partition_subtype_t want =
      cur->subtype == ESP_PARTITION_SUBTYPE_APP_OTA_0
          ? ESP_PARTITION_SUBTYPE_APP_OTA_1
          : ESP_PARTITION_SUBTYPE_APP_OTA_0;
  return esp_partition_find_first(ESP_PARTITION_TYPE_APP, want, nullptr);
}

static bool otherSlotValid()
{
  const esp_partition_t *o = otherAppPartition();
  if (!o)
    return false;
  esp_image_header_t hdr;
  if (esp_partition_read(o, 0, &hdr, sizeof(hdr)) != ESP_OK)
    return false;
  return hdr.magic == ESP_IMAGE_HEADER_MAGIC;
}

static bool otaError = false;

// ===================== protocol switch (partner firmware) =============
// A standalone app image is self-delimiting: walk the segment table
// and confirm the computed length matches the image size. A factory
// image fails (its first image is the ~40 KB bootloader). Reading
// back from a flash partition - used to verify a direct-to-slot
// download after Update.end().
static bool partitionImageOk(const esp_partition_t *part, uint32_t imgSize)
{
  if (!part || imgSize < 64 || imgSize > part->size) return false;
  uint8_t hdr[24];
  if (esp_partition_read(part, 0, hdr, sizeof(hdr)) != ESP_OK) return false;
  if (hdr[0] != 0xE9) return false;
  int segs = hdr[1];
  if (segs < 1 || segs > 32) return false;
  uint32_t len = 24, off = 24;
  for (int i = 0; i < segs; i++) {
    uint8_t sh[8];
    if (esp_partition_read(part, off, sh, sizeof(sh)) != ESP_OK) return false;
    uint32_t slen = sh[4] | (sh[5] << 8) | (sh[6] << 16) | ((uint32_t)sh[7] << 24);
    len += 8 + slen;
    if (len > imgSize) return false;
    off += 8 + slen;
  }
  len += 1;
  len = (len + 15) & ~15u;
  if (hdr[23]) len += 32;
  return imgSize >= len && imgSize - len <= 64;
}

// Incremental version of the same segment walk, fed chunk by chunk -
// used by the /flash upload so the image structure is fully validated
// BEFORE Update.end() commits the slot.
struct ImgWalk {
  uint8_t hdr[24];
  size_t hdrHave = 0;
  int segsLeft = -1;
  uint8_t sh[8];
  size_t shHave = 0;
  uint32_t segLeft = 0;
  uint32_t computed = 0;
  bool hashAppended = false;
  bool bad = false;

  void feed(const uint8_t *p, size_t n)
  {
    while (n > 0 && !bad) {
      if (segsLeft < 0) {
        size_t take = sizeof(hdr) - hdrHave;
        if (take > n) take = n;
        memcpy(hdr + hdrHave, p, take);
        hdrHave += take; p += take; n -= take;
        if (hdrHave == sizeof(hdr)) {
          if (hdr[0] != 0xE9 || hdr[1] < 1 || hdr[1] > 32) { bad = true; return; }
          segsLeft = hdr[1];
          hashAppended = hdr[23] != 0;
          computed = sizeof(hdr);
        }
      } else if (segLeft > 0) {
        size_t take = segLeft;
        if (take > n) take = n;
        segLeft -= (uint32_t)take; p += take; n -= take;
      } else if (segsLeft > 0) {
        size_t take = sizeof(sh) - shHave;
        if (take > n) take = n;
        memcpy(sh + shHave, p, take);
        shHave += take; p += take; n -= take;
        if (shHave == sizeof(sh)) {
          segLeft = sh[4] | (sh[5] << 8) | (sh[6] << 16) | ((uint32_t)sh[7] << 24);
          computed += 8 + segLeft;
          if (computed > 1310720) { bad = true; return; }
          segsLeft--;
          shHave = 0;
        }
      } else {
        return;
      }
    }
  }

  bool valid(uint32_t received) const
  {
    if (bad || segsLeft != 0 || segLeft != 0 || shHave != 0) return false;
    uint32_t len = computed + 1;
    len = (len + 15) & ~15u;
    if (hashAppended) len += 32;
    return received >= len && received - len <= 64;
  }
};

// Update.end() points the boot config at the freshly written slot.
// Installs here are two-step by design (write, then Switch), so put
// the boot config back on the running firmware right away; /switch
// flips it again when the user asks.
static void restoreBootToRunning()
{
  const esp_partition_t *run = esp_ota_get_running_partition();
  if (run) esp_ota_set_boot_partition(run);
}

// The two Multipass firmwares share this board and partition table.
// Each image carries a marker string ("multipass-proto:<name>
// rev:<rev>"). The idle app slot and the on-board SPIFFS store are
// scanned for the PARTNER's marker, so the dashboard can offer a
// one-tap protocol switch - fully offline: the partner either already
// sits in the other slot (a boot flip) or in the SPIFFS store at
// /partner.bin (flash + boot). A normal update that overwrites the
// partner's slot is healed from the store.
static bool scanFileFor(File &f, const String &prefix, String &revOut);
static const char kProtoMarker[] = "multipass-proto:meshcore rev:" FW_REV;
static const char kPartnerPrefix[] = "multipass-proto:meshtastic rev:";
#define PARTNER_FILE "/partner.bin"
#define PARTNER_TMP "/partner.tmp"

static bool scanPartitionMarker(const esp_partition_t *part, String &revOut)
{
  const size_t mlen = strlen(kPartnerPrefix);
  const size_t CH = 4096, KEEP = 64;
  static uint8_t buf[4096 + 64];
  size_t overlap = 0;
  for (uint32_t off = 0; off < part->size; off += CH) {
    size_t want = part->size - off;
    if (want > CH) want = CH;
    if (esp_partition_read(part, off, buf + overlap, want) != ESP_OK)
      return false;
    size_t total = overlap + want;
    size_t limit = (off + want >= part->size) ? total : (total > KEEP ? total - KEEP : 0);
    for (size_t i = 0; i + mlen <= limit; i++) {
      if (memcmp(buf + i, kPartnerPrefix, mlen) == 0) {
        char v[20];
        size_t n = 0;
        for (size_t k = i + mlen; k < total && n < 19; k++) {
          char c = (char)buf[k];
          if ((c >= '0' && c <= '9') || c == '.') v[n++] = c; else break;
        }
        v[n] = 0;
        if (n > 0 && strchr(v, '.')) { revOut = v; return true; }
      }
    }
    overlap = total > KEEP ? KEEP : total;
    memmove(buf, buf + total - overlap, overlap);
  }
  return false;
}

static bool scanFileMarker(File &f, String &revOut)
{
  const size_t mlen = strlen(kPartnerPrefix);
  const size_t CH = 4096, KEEP = 64;
  static uint8_t buf[4096 + 64];
  size_t overlap = 0;
  uint32_t fsize = f.size();
  f.seek(0);
  while (f.position() < fsize) {
    size_t want = fsize - f.position();
    if (want > CH) want = CH;
    size_t got = f.read(buf + overlap, want);
    if (got == 0) return false;
    size_t total = overlap + got;
    size_t limit = (f.position() >= fsize) ? total : (total > KEEP ? total - KEEP : 0);
    for (size_t i = 0; i + mlen <= limit; i++) {
      if (memcmp(buf + i, kPartnerPrefix, mlen) == 0) {
        char v[20];
        size_t n = 0;
        for (size_t k = i + mlen; k < total && n < 19; k++) {
          char c = (char)buf[k];
          if ((c >= '0' && c <= '9') || c == '.') v[n++] = c; else break;
        }
        v[n] = 0;
        if (n > 0 && strchr(v, '.')) { revOut = v; return true; }
      }
    }
    overlap = total > KEEP ? KEEP : total;
    memmove(buf, buf + total - overlap, overlap);
  }
  return false;
}

// A standalone app image is self-delimiting: walk the segment table
// and confirm the computed length matches the file size. A factory
// image fails (its first image is the ~40 KB bootloader), which keeps
// factory bins out of the partner store.
static bool fileImageOk(File &f, uint32_t fileSize)
{
  if (fileSize < 64 || fileSize > 1300000) return false;
  f.seek(0);
  uint8_t hdr[24];
  if (f.read(hdr, 24) != 24 || hdr[0] != 0xE9) return false;
  int segs = hdr[1];
  if (segs < 1 || segs > 32) return false;
  uint32_t len = 24;
  for (int i = 0; i < segs; i++) {
    uint8_t sh[8];
    if (f.read(sh, 8) != 8) return false;
    uint32_t slen = sh[4] | (sh[5] << 8) | (sh[6] << 16) | ((uint32_t)sh[7] << 24);
    len += 8 + slen;
    if (len > fileSize) return false;
    if (!f.seek(f.position() + slen)) return false;
  }
  len += 1;
  len = (len + 15) & ~15u;
  if (hdr[23]) len += 32;
  return fileSize >= len && fileSize - len <= 64;
}

static uint32_t pScanMs = 0;
static void partnerScan(bool force)
{
  if (!force && pScanMs && millis() - pScanMs < 30000) return;
  pScanMs = millis();
  pSlotPartner = false;
  pStored = false;
  pStoredSize = 0;
  pSlotRev = "";
  pStoredRev = "";
  const esp_partition_t *other = otherAppPartition();
  if (other && otherSlotValid())
    pSlotPartner = scanPartitionMarker(other, pSlotRev);
  if (SPIFFS.exists(PARTNER_FILE)) {
    File f = SPIFFS.open(PARTNER_FILE, "r");
    if (f) {
      pStoredSize = f.size();
      pStored = scanFileMarker(f, pStoredRev);
      if (!pStored) { f.seek(0); pStored = scanFileFor(f, "meshtoy:", pStoredRev); }
      f.close();
    }
  }
}

static void handleSwitch()
{
  if (!settingsAuthed()) {
    webServer.send(403, "application/json", "{\"error\":\"locked\"}");
    return;
  }
  partnerScan(true);
  const esp_partition_t *other = otherAppPartition();
  if (other && pSlotPartner) {
    if (esp_ota_set_boot_partition(other) == ESP_OK) {
      webServer.send(200, "application/json", "{\"ok\":true}");
      rebootDueMs = millis() + 1200;
    } else {
      webServer.send(500, "application/json", "{\"error\":\"boot flip failed\"}");
    }
    return;
  }
  if (other && otherSlotValid()) {
    if (esp_ota_set_boot_partition(other) == ESP_OK) {
      webServer.send(200, "application/json", "{\"ok\":true}");
      rebootDueMs = millis() + 1200;
    } else {
      webServer.send(500, "application/json", "{\"error\":\"boot flip failed\"}");
    }
    return;
  }
  webServer.send(400, "application/json",
                 "{\"error\":\"no partner firmware in the other slot\"}");
}


// ---- MeshToys marketplace client (MeshToys SPEC v0.1, section 6) -------
// Browses the toys.json catalog from the MeshToys repo and downloads
// a toy DIRECTLY into the idle app slot (rev 0.9.0, the MeshToys
// direct-slot model the toys already use): size + SHA-256 are checked
// before the slot commits, the written slot is read back for the
// structure walk and identity marker, and the boot config is restored
// to the running firmware - Switch performs the real flip.
#include <HTTPClient.h>
#include <WiFiClientSecure.h>
#include "mbedtls/sha256.h"

static const char kToyId[] = "multipass-meshcore";
static const char kManifestUrl[] =
    "https://raw.githubusercontent.com/chadodes/MeshToys/main/toys.json";
static const char kProfileName[] = "tlora-dual-1280";
#define MAX_TOYS 12
#define TOY_TMP_FILE "/toy.tmp"
#define MANIFEST_FILE "/toys.json"

struct ToyEntry {
  String id, name, desc, version, url, sha, marker;
  uint32_t size = 0;
  bool base = false;
};
static ToyEntry gToys[MAX_TOYS];
static int gToyCount = -1;  // -1 = not parsed yet
static String gManifestError;
static String gManifestUpdated;
static String gSlotRev[MAX_TOYS];
static String gStoreToyId, gStoreToyRev;
static uint32_t gToyScanMs = 0;

static bool scanPartitionFor(const esp_partition_t *part, const String &prefix,
                             String &revOut)
{
  const size_t mlen = prefix.length();
  const size_t CH = 4096, KEEP = 64;
  static uint8_t buf[4096 + 64];
  size_t overlap = 0;
  for (uint32_t off = 0; off < part->size; off += CH) {
    size_t want = part->size - off;
    if (want > CH) want = CH;
    if (esp_partition_read(part, off, buf + overlap, want) != ESP_OK)
      return false;
    size_t total = overlap + want;
    size_t limit = (off + want >= part->size) ? total : (total > KEEP ? total - KEEP : 0);
    for (size_t i = 0; i + mlen <= limit; i++) {
      if (memcmp(buf + i, prefix.c_str(), mlen) == 0) {
        char v[20];
        size_t n = 0;
        for (size_t k = i + mlen; k < total && n < 19; k++) {
          char c = (char)buf[k];
          if ((c >= '0' && c <= '9') || c == '.') v[n++] = c; else break;
        }
        v[n] = 0;
        if (n > 0 && strchr(v, '.')) { revOut = v; return true; }
      }
    }
    overlap = total > KEEP ? KEEP : total;
    memmove(buf, buf + total - overlap, overlap);
  }
  return false;
}

static bool scanFileFor(File &f, const String &prefix, String &revOut)
{
  const size_t mlen = prefix.length();
  const size_t CH = 4096, KEEP = 64;
  static uint8_t buf[4096 + 64];
  size_t overlap = 0;
  uint32_t fsize = f.size();
  f.seek(0);
  while (f.position() < fsize) {
    size_t want = fsize - f.position();
    if (want > CH) want = CH;
    size_t got = f.read(buf + overlap, want);
    if (got == 0) return false;
    size_t total = overlap + got;
    size_t limit = (f.position() >= fsize) ? total : (total > KEEP ? total - KEEP : 0);
    for (size_t i = 0; i + mlen <= limit; i++) {
      if (memcmp(buf + i, prefix.c_str(), mlen) == 0) {
        char v[20];
        size_t n = 0;
        for (size_t k = i + mlen; k < total && n < 19; k++) {
          char c = (char)buf[k];
          if ((c >= '0' && c <= '9') || c == '.') v[n++] = c; else break;
        }
        v[n] = 0;
        if (n > 0 && strchr(v, '.')) { revOut = v; return true; }
      }
    }
    overlap = total > KEEP ? KEEP : total;
    memmove(buf, buf + total - overlap, overlap);
  }
  return false;
}

static int verCmp(const String &a, const String &b)
{
  int pa[4] = {0, 0, 0, 0}, pb[4] = {0, 0, 0, 0};
  int n = 0;
  for (size_t i = 0; i <= a.length() && n < 4; i++) {
    if (i == a.length() || a[i] == '.') n++;
    else if (a[i] >= '0' && a[i] <= '9') pa[n] = pa[n] * 10 + (a[i] - '0');
  }
  n = 0;
  for (size_t i = 0; i <= b.length() && n < 4; i++) {
    if (i == b.length() || b[i] == '.') n++;
    else if (b[i] >= '0' && b[i] <= '9') pb[n] = pb[n] * 10 + (b[i] - '0');
  }
  for (int i = 0; i < 4; i++)
    if (pa[i] != pb[i]) return pa[i] > pb[i] ? 1 : -1;
  return 0;
}

static String jsonStr(const String &obj, const char *key)
{
  String pat = String("\"") + key + "\"";
  int p = obj.indexOf(pat);
  if (p < 0) return "";
  int c = obj.indexOf(':', p + pat.length());
  if (c < 0) return "";
  int q1 = obj.indexOf('"', c);
  if (q1 < 0) return "";
  int q2 = obj.indexOf('"', q1 + 1);
  if (q2 < 0) return "";
  return obj.substring(q1 + 1, q2);
}

static long jsonInt(const String &obj, const char *key)
{
  String pat = String("\"") + key + "\"";
  int p = obj.indexOf(pat);
  if (p < 0) return 0;
  int c = obj.indexOf(':', p + pat.length());
  if (c < 0) return 0;
  size_t i = c + 1;
  while (i < obj.length() && obj[i] == ' ') i++;
  long v = 0;
  while (i < obj.length() && obj[i] >= '0' && obj[i] <= '9') {
    v = v * 10 + (obj[i] - '0');
    i++;
  }
  return v;
}

static bool parseManifest()
{
  gToyCount = 0;
  gManifestError = "";
  File f = SPIFFS.open(MANIFEST_FILE, "r");
  if (!f) {
    gManifestError = "no catalog cached yet - Refresh needs internet";
    return false;
  }
  String s = f.readString();
  f.close();
  if (s.indexOf("\"schema\":1") < 0 && s.indexOf("\"schema\": 1") < 0) {
    gManifestError = "unsupported catalog schema";
    return false;
  }
  if (s.indexOf(kProfileName) < 0) {
    gManifestError = "catalog targets a different partition profile";
    return false;
  }
  gManifestUpdated = jsonStr(s, "updated");
  int pos = s.indexOf("\"toys\"");
  if (pos < 0) {
    gManifestError = "catalog has no toys list";
    return false;
  }
  int i = pos;
  while (gToyCount < MAX_TOYS) {
    int open = s.indexOf('{', i);
    if (open < 0) break;
    int depth = 0, close = -1;
    for (int k = open; k < (int)s.length(); k++) {
      if (s[k] == '{') depth++;
      else if (s[k] == '}' && --depth == 0) { close = k; break; }
    }
    if (close < 0) break;
    String obj = s.substring(open, close + 1);
    ToyEntry &t = gToys[gToyCount];
    t.id = jsonStr(obj, "id");
    t.name = jsonStr(obj, "name");
    t.desc = jsonStr(obj, "description");
    t.version = jsonStr(obj, "version");
    t.url = jsonStr(obj, "url");
    t.sha = jsonStr(obj, "sha256");
    t.marker = jsonStr(obj, "marker");
    t.size = (uint32_t)jsonInt(obj, "size");
    t.base = obj.indexOf("\"base\":true") >= 0 || obj.indexOf("\"base\": true") >= 0;
    if (t.id.length() && t.url.length() && t.marker.length()) gToyCount++;
    i = close + 1;
  }
  if (!gToyCount) gManifestError = "catalog parsed but lists no usable toys";
  return gToyCount > 0;
}

static void toysScan(bool force)
{
  if (!force && gToyScanMs && (int32_t)(millis() - gToyScanMs) < 30000) return;
  gToyScanMs = millis();
  const esp_partition_t *other = otherAppPartition();
  for (int i = 0; i < gToyCount; i++) {
    gSlotRev[i] = "";
    if (other && gToys[i].marker.length())
      scanPartitionFor(other, gToys[i].marker + " rev:", gSlotRev[i]);
  }
  gStoreToyId = "";
  gStoreToyRev = "";
  File f = SPIFFS.open(PARTNER_FILE, "r");
  if (f) {
    for (int i = 0; i < gToyCount; i++) {
      f.seek(0);
      String r;
      if (scanFileFor(f, gToys[i].marker + " rev:", r)) {
        gStoreToyId = gToys[i].id;
        gStoreToyRev = r;
        break;
      }
    }
    f.close();
  }
}

enum DlState : uint8_t { DL_IDLE, DL_START, DL_STREAM, DL_DONE, DL_ERROR };
static DlState gDlState = DL_IDLE;
static String gDlId, gDlError;
static uint32_t gDlReceived = 0, gDlTotal = 0, gDlLastMs = 0;
static ToyEntry *gDlToy = nullptr;
static WiFiClientSecure gDlSec;
static HTTPClient gDlHttp;
static WiFiClient *gDlStream = nullptr;
static mbedtls_sha256_context gDlSha;

// ---- credential escrow endpoint (SPEC 6.7, session required) --------------
static void handleEscrow()
{
  if (!settingsAuthed()) {
    webServer.send(403, "application/json", "{\"error\":\"locked\"}");
    return;
  }
  String ssid = webServer.arg("ssid");
  String pass = webServer.arg("pass");
  if (!ssid.length()) {
    webServer.send(400, "application/json", "{\"error\":\"ssid required\"}");
    return;
  }
  escrowWrite(ssid, pass);
  webServer.send(200, "application/json", "{\"ok\":true}");
}

// ---- /flash: manual OTA back door (SPEC 6.8, PIN-gated) ---------------------
static bool gUpOk = false;
static String gUpError;
static uint32_t gUpReceived = 0;
static ImgWalk gUpWalk;
static bool gUpActive = false;

static void flashAbort(const String &why)
{
  if (Update.isRunning()) Update.abort();
  gUpActive = false;
  if (!gUpError.length()) gUpError = why;
}

static void handleFlashUploadData()
{
  HTTPUpload &up = webServer.upload();
  if (up.status == UPLOAD_FILE_START) {
    gUpOk = false;
    gUpError = "";
    gUpReceived = 0;
    gUpWalk = ImgWalk();
    gUpActive = false;
    if (!settingsAuthed()) {
      gUpError = "locked - unlock Settings on the main page first";
      return;
    }
    if (gDlState == DL_START || gDlState == DL_STREAM) {
      gUpError = "a marketplace download is running";
      return;
    }
    const esp_partition_t *other = otherAppPartition();
    const esp_partition_t *upd = esp_ota_get_next_update_partition(nullptr);
    if (!other || !upd || upd != other) {
      gUpError = "no idle slot available";
      return;
    }
    if (!Update.begin(UPDATE_SIZE_UNKNOWN, U_FLASH)) {
      gUpError = "cannot start the slot write";
      return;
    }
    gUpActive = true;
  } else if (up.status == UPLOAD_FILE_WRITE) {
    if (!gUpActive) return;
    const esp_partition_t *other = otherAppPartition();
    if (gUpReceived == 0 && up.currentSize > 0 && up.buf[0] != 0xE9) {
      flashAbort("not an ESP32 app image (bad magic byte)");
      return;
    }
    if (!other || gUpReceived + up.currentSize > other->size) {
      flashAbort("image is larger than the idle slot");
      return;
    }
    gUpWalk.feed(up.buf, up.currentSize);
    if (gUpWalk.bad) {
      flashAbort("image structure check failed");
      return;
    }
    if (Update.write(up.buf, up.currentSize) != up.currentSize) {
      flashAbort("slot write failed");
      return;
    }
    gUpReceived += up.currentSize;
  } else if (up.status == UPLOAD_FILE_END) {
    if (!gUpActive) return;
    gUpActive = false;
    if (!gUpWalk.valid(gUpReceived)) {
      flashAbort("image structure check failed");
      return;
    }
    if (!Update.end(true)) {
      restoreBootToRunning();
      gUpError = "slot commit failed";
      return;
    }
    restoreBootToRunning();  // booting it is /switch's job, not the upload's
    gUpOk = true;
  } else if (up.status == UPLOAD_FILE_ABORTED) {
    flashAbort("upload aborted");
  }
}

static String flashPageHead()
{
  return String(
      "<!DOCTYPE html><html><head><meta charset=\"utf-8\">"
      "<meta name=\"viewport\" content=\"width=device-width, initial-scale=1\">"
      "<title>Manual flash - MeshToys</title><style>"
      "body{margin:0;font-family:system-ui,sans-serif;background:#0A1120;color:#E8EEF7}"
      ".w{max-width:640px;margin:0 auto;padding:18px 14px}"
      ".c{background:#101A30;border:1px solid #24457F;border-radius:14px;padding:14px 16px}"
      "p{color:#8FA3C8;line-height:1.55}"
      ".btn{background:#A9D92B;color:#0A1120;border:0;font-weight:800;padding:8px 16px;border-radius:8px;cursor:pointer}"
      "a{color:#2BB7C6}</style></head><body><div class=\"w\">");
}

static void handleFlashPage()
{
  if (!settingsAuthed()) {
    String h = flashPageHead();
    h += "<section class=\"c\"><h2 style=\"margin-top:0\">Locked</h2>"
         "<p>The manual flash page needs the settings code - unlock "
         "Settings on the <a href=\"/\">main page</a> first, then come "
         "back.</p></section></div></body></html>";
    webServer.send(403, "text/html", h);
    return;
  }
  const esp_partition_t *other = otherAppPartition();
  String slot = other ? String(other->label) : String("?");
  String kb = other ? String(other->size / 1024) : String("0");
  String h = flashPageHead();
  h += "<section class=\"c\"><h2 style=\"margin-top:0\">Manual flash (back door)</h2>"
       "<p>This writes the chosen file <b>directly into the idle app slot (" +
       slot + ", " + kb +
       " KB)</b>, bypassing the marketplace: no catalog, marker or profile "
       "checks - only a structurally valid ESP32 app image that fits the slot. "
       "The running firmware is not touched; afterwards boot the new image "
       "with Switch on the <a href=\"/\">main page</a>.</p>"
       "<form method=\"POST\" action=\"/flash-upload\" enctype=\"multipart/form-data\">"
       "<p><input type=\"file\" name=\"firmware\" accept=\".bin\"></p>"
       "<p><button class=\"btn\" type=\"submit\">Upload &amp; write idle slot</button></p>"
       "</form></section></div></body></html>";
  webServer.send(200, "text/html", h);
}

static void handleFlashUploadDone()
{
  if (!settingsAuthed()) {
    webServer.send(403, "application/json", "{\"error\":\"locked\"}");
    return;
  }
  const esp_partition_t *other = otherAppPartition();
  String slot = other ? String(other->label) : String("?");
  String h = flashPageHead();
  if (gUpOk) {
    h += "<section class=\"c\"><h2 style=\"margin-top:0\">Written to " + slot +
         "</h2><p>" + String(gUpReceived) +
         " bytes written to the idle slot and structure-checked. Boot it with "
         "Switch on the <a href=\"/\">main page</a>.</p></section>";
  } else {
    h += "<section class=\"c\"><h2 style=\"margin-top:0\">Flash failed</h2><p>" +
         jsonEscape(gUpError.length() ? gUpError : String("no file received")) +
         ". The running firmware is untouched.</p>"
         "<p><a href=\"/flash\">Try again</a></p></section>";
  }
  h += "</div></body></html>";
  webServer.send(200, "text/html", h);
}


static void dlFail(const String &why)
{
  if (gDlState == DL_STREAM) {
    mbedtls_sha256_free(&gDlSha);
    if (Update.isRunning()) Update.abort();
  }
  gDlError = why;
  gDlState = DL_ERROR;
  gDlHttp.end();
  gDlStream = nullptr;
}

static void dlFinish()
{
  gDlHttp.end();
  gDlStream = nullptr;
  unsigned char digest[32];
  mbedtls_sha256_finish(&gDlSha, digest);
  mbedtls_sha256_free(&gDlSha);
  char hex[65];
  for (int i = 0; i < 32; i++) sprintf(hex + i * 2, "%02x", digest[i]);
  hex[64] = 0;
  String why;
  if (gDlReceived != gDlToy->size) why = "size mismatch";
  else if (gDlToy->sha != hex) why = "SHA-256 mismatch";
  if (why.length()) {  // never commit a slot write that failed checks
    if (Update.isRunning()) Update.abort();
    gDlState = DL_ERROR;
    gDlError = why;
    return;
  }
  if (!Update.end(true)) {
    restoreBootToRunning();
    gDlState = DL_ERROR;
    gDlError = "slot commit failed";
    return;
  }
  restoreBootToRunning();  // Update.end() armed the new slot; Switch decides
  const esp_partition_t *other = otherAppPartition();
  String rev;
  if (!partitionImageOk(other, gDlToy->size)) why = "image structure check failed";
  else if (!scanPartitionFor(other, gDlToy->marker + " rev:", rev) ||
           rev != gDlToy->version)
    why = "identity marker mismatch";
  if (why.length()) {
    gDlState = DL_ERROR;
    gDlError = why;
    return;
  }
  partnerScan(true);
  gToyScanMs = 0;
  toysScan(true);
  gDlState = DL_DONE;
}


static void dlService()
{
  if (gDlState == DL_START) {
    if (!gDlToy) {
      gDlState = DL_ERROR;
      gDlError = "internal error";
      return;
    }
    gDlSec.setInsecure();
    if (!gDlHttp.begin(gDlSec, gDlToy->url)) {
      gDlState = DL_ERROR;
      gDlError = "bad download URL";
      return;
    }
    gDlHttp.setFollowRedirects(HTTPC_STRICT_FOLLOW_REDIRECTS);
    gDlHttp.addHeader("User-Agent", "MeshToys-Base/1.0");
    int code = gDlHttp.GET();
    if (code != 200) {
      gDlHttp.end();
      gDlState = DL_ERROR;
      gDlError = "HTTP " + String(code);
      return;
    }
    int len = gDlHttp.getSize();
    if (len > 0 && (uint32_t)len != gDlToy->size) {
      gDlHttp.end();
      gDlState = DL_ERROR;
      gDlError = "size mismatch";
      return;
    }
    gDlTotal = gDlToy->size;
    gDlStream = gDlHttp.getStreamPtr();
    const esp_partition_t *other = otherAppPartition();
    const esp_partition_t *upd = esp_ota_get_next_update_partition(nullptr);
    if (!other || !upd || upd != other || gDlToy->size > other->size) {
      gDlHttp.end();
      gDlState = DL_ERROR;
      gDlError = "no idle slot for the install";
      return;
    }
    if (!Update.begin(gDlToy->size, U_FLASH)) {
      gDlHttp.end();
      gDlState = DL_ERROR;
      gDlError = "cannot start the slot write";
      return;
    }
    mbedtls_sha256_init(&gDlSha);
    mbedtls_sha256_starts(&gDlSha, 0);
    gDlReceived = 0;
    gDlLastMs = millis();
    gDlState = DL_STREAM;
    return;
  }
  if (gDlState == DL_STREAM) {
    static uint8_t buf[2048];
    int avail = gDlStream ? gDlStream->available() : 0;
    if (avail > 0) {
      int want = avail > (int)sizeof(buf) ? (int)sizeof(buf) : avail;
      int n = gDlStream->read(buf, want);
      if (n > 0) {
        if (Update.write(buf, (size_t)n) != (size_t)n) {
          dlFail("slot write failed");
          return;
        }
        mbedtls_sha256_update(&gDlSha, buf, n);
        gDlReceived += n;
        gDlLastMs = millis();
      }
    }
    if (gDlReceived >= gDlToy->size) {
      dlFinish();
      return;
    }
    if ((int32_t)(millis() - gDlLastMs) > 20000) {
      dlFail("download stalled");
      return;
    }
    if (!gDlHttp.connected() && (!gDlStream || gDlStream->available() <= 0))
      dlFail("connection lost");
  }
}

static void handleToys()
{
  if (gToyCount < 0) parseManifest();
  toysScan(false);
  String j = "{\"ok\":true";
  if (gManifestError.length())
    j += ",\"error\":\"" + jsonEscape(gManifestError) + "\"";
  j += ",\"updated\":\"" + jsonEscape(gManifestUpdated) + "\"";
  j += ",\"fetched\":";
  j += SPIFFS.exists(MANIFEST_FILE) ? "true" : "false";
  j += ",\"download\":{\"state\":\"";
  switch (gDlState) {
    case DL_START: j += "start"; break;
    case DL_STREAM: j += "stream"; break;
    case DL_DONE: j += "done"; break;
    case DL_ERROR: j += "error"; break;
    default: j += "idle";
  }
  j += "\",\"id\":\"" + jsonEscape(gDlId) + "\",\"received\":" + String(gDlReceived) +
       ",\"total\":" + String(gDlTotal) + ",\"error\":\"" + jsonEscape(gDlError) + "\"}";
  j += ",\"store\":{\"toy\":\"" + jsonEscape(gStoreToyId) + "\",\"rev\":\"" +
       jsonEscape(gStoreToyRev) + "\"}";
  j += ",\"toys\":[";
  for (int i = 0; i < gToyCount; i++) {
    ToyEntry &t = gToys[i];
    if (i) j += ",";
    j += "{\"id\":\"" + jsonEscape(t.id) + "\",\"name\":\"" + jsonEscape(t.name) +
         "\",\"desc\":\"" + jsonEscape(t.desc) + "\",\"version\":\"" + t.version +
         "\",\"size\":" + String(t.size) + ",\"base\":" + (t.base ? "true" : "false");
    String st = "none";
    if (t.id == kToyId) st = "running";
    else if (gSlotRev[i].length()) st = "installed";
    j += ",\"status\":\"" + st + "\",\"installedRev\":\"" + gSlotRev[i] + "\"";
    j += ",\"staged\":";
    j += (gStoreToyId == t.id) ? "true" : "false";
    j += ",\"update\":";
    bool upd = false;
    if (t.id == kToyId) upd = verCmp(t.version, FW_REV) > 0;
    else if (gSlotRev[i].length()) upd = verCmp(t.version, gSlotRev[i]) > 0;
    j += upd ? "true" : "false";
    j += "}";
  }
  j += "]}";
  webServer.send(200, "application/json", j);
}

static void handleToysRefresh()
{
  if (!settingsAuthed()) {
    webServer.send(403, "application/json", "{\"error\":\"locked\"}");
    return;
  }
  if (gDlState == DL_START || gDlState == DL_STREAM) {
    webServer.send(409, "application/json", "{\"error\":\"a download is running\"}");
    return;
  }
  WiFiClientSecure sec;
  sec.setInsecure();
  HTTPClient http;
  if (!http.begin(sec, kManifestUrl)) {
    webServer.send(500, "application/json", "{\"error\":\"bad catalog URL\"}");
    return;
  }
  http.addHeader("User-Agent", "MeshToys-Base/1.0");
  int code = http.GET();
  if (code != 200) {
    http.end();
    webServer.send(502, "application/json",
                   "{\"error\":\"catalog fetch failed, HTTP " + String(code) + "\"}");
    return;
  }
  String body = http.getString();
  http.end();
  File f = SPIFFS.open("/toys.tmp", "w");
  if (!f) {
    webServer.send(500, "application/json", "{\"error\":\"cannot cache the catalog\"}");
    return;
  }
  f.print(body);
  f.close();
  SPIFFS.remove(MANIFEST_FILE);
  SPIFFS.rename("/toys.tmp", MANIFEST_FILE);
  gToyCount = -1;
  gToyScanMs = 0;
  if (parseManifest()) {
    webServer.send(200, "application/json", "{\"ok\":true}");
  } else {
    webServer.send(200, "application/json",
                   "{\"error\":\"" + jsonEscape(gManifestError) + "\"}");
  }
}

static void handleToyDownload()
{
  if (!settingsAuthed()) {
    webServer.send(403, "application/json", "{\"error\":\"locked\"}");
    return;
  }
  if (gToyCount < 0) parseManifest();
  if (gDlState == DL_START || gDlState == DL_STREAM) {
    webServer.send(409, "application/json", "{\"error\":\"a download is already running\"}");
    return;
  }
  String id = webServer.arg("id");
  for (int i = 0; i < gToyCount; i++) {
    if (gToys[i].id == id) {
      gDlToy = &gToys[i];
      gDlId = id;
      gDlError = "";
      gDlReceived = 0;
      gDlTotal = gToys[i].size;
      gDlState = DL_START;
      webServer.send(200, "application/json", "{\"ok\":true}");
      return;
    }
  }
  webServer.send(404, "application/json", "{\"error\":\"unknown toy\"}");
}

static void handleUpdateUpload()
{
  HTTPUpload &up = webServer.upload();
  if (up.status == UPLOAD_FILE_START) {
    otaError = !settingsAuthed();
    if (!otaError && !Update.begin(UPDATE_SIZE_UNKNOWN, U_FLASH))
      otaError = true;
  } else if (up.status == UPLOAD_FILE_WRITE) {
    if (!otaError && Update.write(up.buf, up.currentSize) != up.currentSize)
      otaError = true;
  } else if (up.status == UPLOAD_FILE_END) {
    if (!otaError && !Update.end(true))
      otaError = true;
  } else if (up.status == UPLOAD_FILE_ABORTED) {
    Update.abort();
  }
}

static void handleUpdateDone()
{
  if (!settingsAuthed() || otaError || Update.hasError()) {
    webServer.send(500, "application/json", "{\"error\":\"update failed\"}");
    return;
  }
  webServer.send(200, "application/json", "{\"ok\":true}");
  rebootDueMs = millis() + 1500;
}

static void handleRevert()
{
  if (!settingsAuthed()) {
    webServer.send(403, "application/json", "{\"error\":\"locked\"}");
    return;
  }
  const esp_partition_t *o = otherAppPartition();
  if (!o || !otherSlotValid() ||
      esp_ota_set_boot_partition(o) != ESP_OK) {
    webServer.send(400, "application/json",
                   "{\"error\":\"no valid other slot\"}");
    return;
  }
  webServer.send(200, "application/json", "{\"ok\":true}");
  rebootDueMs = millis() + 1500;
}

static const char PAGE[] PROGMEM = R"HTML(<!DOCTYPE html>
<html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Multipass Relay Station — MeshCore</title>
<style>
:root{--card:#0A1836;--card2:#0D2050;--line:#1E3A6E;--txt:#EDF2FF;--mut:#93A5CC;--lime:#A9D92B;--cyan:#2BB7C6;--term:#020B06;--phos:#46FF7A}
*{box-sizing:border-box}
body{margin:0;font-family:system-ui,'Segoe UI',Roboto,sans-serif;color:var(--txt);background:linear-gradient(155deg,#04081A 0%,#071227 52%,#0A1E46 100%);min-height:100vh}
body::before{content:"";position:fixed;inset:0;background-image:linear-gradient(rgba(90,130,220,.06) 1px,transparent 1px),linear-gradient(90deg,rgba(90,130,220,.06) 1px,transparent 1px);background-size:44px 44px;pointer-events:none}
body::after{content:"";position:fixed;inset:0;background:radial-gradient(900px 480px at 88% -8%,rgba(38,90,200,.35),transparent 60%);pointer-events:none}
.wrap{position:relative;max-width:1180px;margin:0 auto;padding:28px 18px 40px}
header.top{display:flex;flex-wrap:wrap;align-items:flex-end;gap:14px 26px;margin-bottom:18px}
.mark{width:46px;height:46px;border-radius:12px;background:linear-gradient(140deg,var(--lime),#6FA316);display:flex;align-items:center;justify-content:center;font-size:24px;font-weight:900;color:#0A1402;box-shadow:0 6px 22px rgba(169,217,43,.35)}
h1{font-size:1.65rem;margin:0;line-height:1.1;font-weight:800}
h1 .thin{color:var(--lime)}
.tag{color:var(--cyan);font-size:.72rem;letter-spacing:.32em;text-transform:uppercase;margin-top:5px;font-weight:600}
.pills{display:flex;flex-wrap:wrap;gap:8px;margin-left:auto;flex-basis:100%;justify-content:flex-end}
.protos{display:flex;gap:10px;margin-left:auto;align-self:center}
.proto{font-size:.8rem;font-weight:800;letter-spacing:.18em;padding:8px 16px;border-radius:999px;border:1px solid var(--line);white-space:nowrap}
.proto.on{color:var(--lime);border-color:var(--lime);text-shadow:0 0 9px rgba(169,217,43,.95),0 0 26px rgba(169,217,43,.55);box-shadow:0 0 16px rgba(169,217,43,.35),inset 0 0 10px rgba(169,217,43,.14)}
.proto.off{color:var(--mut);opacity:.42}
.proto svg{width:14px;height:14px;vertical-align:-2px;margin-right:7px}
.proto.on svg{filter:drop-shadow(0 0 4px rgba(169,217,43,.9))}
.pill{background:rgba(13,32,80,.65);border:1px solid var(--line);border-radius:99px;padding:7px 13px;font-size:.8rem;color:var(--mut);white-space:nowrap}
.pill b{color:var(--txt);font-weight:700}
.pill.on{border-color:rgba(169,217,43,.55);color:var(--lime);font-weight:700}
.grid{display:grid;grid-template-columns:1fr 1fr;gap:16px}
@media(max-width:820px){.grid{grid-template-columns:1fr}}
.card{background:linear-gradient(180deg,var(--card2),var(--card));border:1px solid var(--line);border-radius:16px;padding:20px 22px;box-shadow:0 12px 32px rgba(0,0,0,.35)}
.cardhead{display:flex;align-items:baseline;gap:12px;flex-wrap:wrap;margin-bottom:14px}
.cardhead h2{margin:0;font-size:1.02rem;letter-spacing:.22em;text-transform:uppercase;color:#fff}
.freq{margin-left:auto;color:var(--cyan);font-weight:700;font-size:1.05rem}
.kpis{display:grid;grid-template-columns:repeat(5,1fr);gap:10px;margin:6px 0 16px}
@media(max-width:520px){.kpis{grid-template-columns:repeat(3,1fr)}}
.kpi{background:rgba(4,10,28,.55);border:1px solid rgba(30,58,110,.7);border-radius:12px;padding:10px 6px 8px;text-align:center}
.num{font-size:2.1rem;font-weight:800;line-height:1.05;color:#fff;font-variant-numeric:tabular-nums}
.num.lime{color:var(--lime)}.num.cyan{color:var(--cyan)}
.lab{font-size:.62rem;letter-spacing:.16em;text-transform:uppercase;color:var(--mut);margin-top:3px}
.meter{margin:10px 0}
.meter .row{display:flex;justify-content:space-between;align-items:baseline}
.meter .name{font-size:.7rem;letter-spacing:.18em;text-transform:uppercase;color:var(--mut)}
.meter .val{font-size:1.25rem;font-weight:800}
.bar{height:9px;background:#050D24;border:1px solid var(--line);border-radius:99px;margin-top:5px;overflow:hidden}
.bar i{display:block;height:100%;width:0;background:linear-gradient(90deg,var(--cyan),var(--lime));border-radius:99px;transition:width .6s}
.last{font-size:.92rem;margin:14px 0 4px}
.ex{font-size:.78rem;color:var(--mut);margin:0}
.termcard{grid-column:1/-1}
.dot{display:inline-block;width:9px;height:9px;border-radius:50%;background:var(--lime);box-shadow:0 0 10px var(--lime);margin-right:9px;animation:pulse 2s infinite}
@keyframes pulse{50%{opacity:.35}}
#term{background:var(--term);border:1px solid #14532D;border-radius:12px;padding:14px 16px;height:330px;overflow-y:auto;font-family:ui-monospace,'Cascadia Mono',Menlo,Consolas,monospace;font-size:.93rem;line-height:1.55;color:var(--phos);text-shadow:0 0 7px rgba(70,255,122,.4);box-shadow:inset 0 0 60px rgba(0,0,0,.75);background-image:repeating-linear-gradient(0deg,rgba(255,255,255,.025) 0 1px,transparent 1px 3px)}
#term .line{white-space:pre-wrap;word-break:break-word}
#termgrip{height:16px;display:flex;align-items:center;justify-content:center;cursor:ns-resize;touch-action:none}
#termgrip span{display:block;width:52px;height:5px;border-radius:3px;background:#14532D}
#termgrip:hover span{background:var(--lime)}
.nfgraph{margin-top:10px}
.nfgraph canvas{width:100%;height:64px;display:block;background:rgba(2,6,17,.55);border:1px solid rgba(143,163,200,.25);border-radius:8px}
.nfbtns{display:flex;gap:6px;margin-top:6px;align-items:center}
.nfbtns .lab2{font-size:.72rem;letter-spacing:.14em;color:#8FA3C8;text-transform:uppercase;margin-right:2px}
.nfbtns button{background:transparent;border:1px solid rgba(143,163,200,.35);color:#8FA3C8;border-radius:20px;padding:2px 10px;font-size:.74rem;cursor:pointer}
.nfbtns button.on{background:var(--lime);color:#0A1428;border-color:var(--lime);font-weight:700}
#upfile{min-width:320px;flex:1 1 auto;max-width:560px}
#term .dimline{color:#2E9E57;text-shadow:none}
#term a.maplink{color:#57B6FF;text-decoration:underline;text-underline-offset:3px;cursor:pointer;text-shadow:0 0 7px rgba(87,182,255,.45)}
#term a.maplink:hover{color:#9AD4FF}
.cursor{display:inline-block;width:9px;height:1.02em;background:var(--phos);vertical-align:text-bottom;animation:blink 1.06s steps(1) infinite;box-shadow:0 0 8px rgba(70,255,122,.6)}
@keyframes blink{50%{opacity:0}}
select{background:#050D24;color:var(--txt);border:1px solid var(--line);border-radius:9px;padding:9px 11px;font-size:1rem;width:100%}
.pinbox{background:#050D24;color:var(--txt);border:1px solid var(--line);border-radius:9px;padding:9px 11px;width:140px;text-align:center;letter-spacing:.4em;font-size:1.15rem}
.btn{background:#12295C;color:var(--txt);border:1px solid var(--line);border-radius:9px;padding:10px 16px;font-size:.95rem;cursor:pointer}
.btn.lime{background:linear-gradient(140deg,var(--lime),#7FB01B);color:#0A1402;font-weight:800;border:none}
.btn.ghost{background:transparent}
.sbtn{width:34px;height:34px;border-radius:8px;background:#12295C;color:var(--txt);border:1px solid var(--line);font-size:1.1rem;cursor:pointer}
.setgrid{display:grid;grid-template-columns:1fr 1fr;gap:22px}
.fwdrow{display:flex;align-items:center;justify-content:space-between;gap:12px;margin-bottom:16px;padding:11px 13px;border:1px solid var(--line);border-radius:12px;background:rgba(13,32,80,.45);font-weight:700}
.fwdsw{border-radius:99px;padding:8px 16px;font:inherit;font-size:.85rem;font-weight:800;cursor:pointer;border:1px solid rgba(255,93,93,.45);background:rgba(255,93,93,.12);color:#FF8A8A}
.fwdsw.on{border-color:rgba(169,217,43,.55);background:rgba(169,217,43,.13);color:var(--lime)}
.msgin{flex:1;letter-spacing:0;text-align:left;font-size:1rem;padding:11px 13px;width:100%}
.idrow{display:grid;grid-template-columns:1fr 132px;gap:14px;margin-bottom:8px}
@media(max-width:820px){.setgrid{grid-template-columns:1fr}}
.setside h3{margin:0 0 6px;font-size:.95rem;letter-spacing:.14em;text-transform:uppercase}
.flab{display:block;font-size:.68rem;letter-spacing:.16em;text-transform:uppercase;color:var(--mut);margin:14px 0 6px}
.chk{display:flex;gap:8px;align-items:center;margin-top:16px;font-size:.95rem}
.knobwrap{display:flex;gap:16px;align-items:center}
.knob{--ang:135deg;width:104px;height:104px;border-radius:50%;background:radial-gradient(circle at 35% 30%,#1B3263,#0A1836 70%);border:2px solid var(--line);position:relative;cursor:ns-resize;touch-action:none;box-shadow:0 8px 20px rgba(0,0,0,.45)}
.knobpointer{position:absolute;inset:0;transform:rotate(var(--ang))}
.knobpointer::before{content:"";position:absolute;left:50%;top:7px;width:4px;height:30px;margin-left:-2px;border-radius:2px;background:var(--lime);box-shadow:0 0 8px rgba(169,217,43,.8)}
.knobcap{position:absolute;inset:34px;border-radius:50%;background:radial-gradient(circle at 40% 32%,#24457F,#0C1E42);border:1px solid var(--line)}
.knobval{font-size:1.5rem;font-weight:800}
.kbtns{display:flex;gap:6px;margin-top:6px}
footer{color:var(--mut);font-size:.78rem;margin-top:18px;text-align:center}
footer a{color:var(--cyan)}
</style></head>
<body><div class="wrap">
<header class="top">
<div class="mark">M</div>
<div><h1>Multipass <span class="thin">Relay Station</span></h1>
<div class="tag">MeshCore Profile Bridge &middot; LilyGO T-LoRa Dual</div></div>
<div class="protos"><span class="proto off" title="Not running"><svg viewBox="0 0 24 24" aria-hidden="true"><polyline points="4,18 8,6 12,14 16,6 20,18" fill="none" stroke="currentColor" stroke-width="2.2" stroke-linecap="round" stroke-linejoin="round"/><circle cx="4" cy="18" r="1.9" fill="currentColor"/><circle cx="8" cy="6" r="1.9" fill="currentColor"/><circle cx="12" cy="14" r="1.9" fill="currentColor"/><circle cx="16" cy="6" r="1.9" fill="currentColor"/><circle cx="20" cy="18" r="1.9" fill="currentColor"/></svg>MESHTASTIC</span><span class="proto on" title="Running protocol"><svg viewBox="0 0 24 24" aria-hidden="true"><g stroke="currentColor" stroke-width="1.6"><line x1="12" y1="12" x2="12" y2="4"/><line x1="12" y1="12" x2="19" y2="8"/><line x1="12" y1="12" x2="19" y2="16"/><line x1="12" y1="12" x2="12" y2="20"/><line x1="12" y1="12" x2="5" y2="16"/><line x1="12" y1="12" x2="5" y2="8"/></g><circle cx="12" cy="4" r="1.9" fill="currentColor"/><circle cx="19" cy="8" r="1.9" fill="currentColor"/><circle cx="19" cy="16" r="1.9" fill="currentColor"/><circle cx="12" cy="20" r="1.9" fill="currentColor"/><circle cx="5" cy="16" r="1.9" fill="currentColor"/><circle cx="5" cy="8" r="1.9" fill="currentColor"/><circle cx="12" cy="12" r="2.4" fill="currentColor"/></svg>MESHCORE</span></div>
<div class="pills">
<span class="pill on" id="fwdPill">Forwarding</span>
<span class="pill" id="wifiPill">WiFi &mdash;</span> <span class="pill" id="mqttPill">MQTT &mdash;</span>
<span class="pill">Uptime <b id="upV">&mdash;</b></span>
<span class="pill">Heap <b id="heapV">&mdash;</b> <b id="heapP"></b></span>
<span class="pill">Seen <b id="seenV">&mdash;</b></span>
</div>
</header>
<div class="grid">
<section class="card">
<div class="cardhead"><h2 id="pn1">Radio 1</h2><span class="freq" id="pf1">&mdash;</span></div>
<div class="kpis">
<div class="kpi"><div class="num" id="rx1">&ndash;</div><div class="lab">Received</div></div>
<div class="kpi"><div class="num lime" id="tx1">&ndash;</div><div class="lab">Transmitted</div></div>
<div class="kpi"><div class="num cyan" id="br1">&ndash;</div><div class="lab">Bridged</div></div>
<div class="kpi"><div class="num" id="nw1">&ndash;</div><div class="lab">New</div></div>
<div class="kpi"><div class="num" id="dp1">&ndash;</div><div class="lab">Duplicates</div></div>
</div>
<div class="meter"><div class="row"><span class="name">Noise floor</span><span class="val" id="nf1">&mdash;</span></div><div class="bar"><i id="nfb1"></i></div></div>
<div class="nfgraph"><canvas id="nfg1"></canvas><div class="nfbtns" id="nfbtns1"><span class="lab2">History</span><button data-h="1">1h</button><button data-h="6">6h</button><button data-h="12">12h</button><button data-h="24" class="on">24h</button></div></div>
<div class="meter"><div class="row"><span class="name">Channel utilisation</span><span class="val" id="ut1">&mdash;</span></div><div class="bar"><i id="utb1"></i></div></div>
<p class="last" id="lp1">Last packet: &mdash;</p>
<p class="ex" id="ex1"></p>
</section>
<section class="card">
<div class="cardhead"><h2 id="pn2">Radio 2</h2><span class="freq" id="pf2">&mdash;</span></div>
<div class="kpis">
<div class="kpi"><div class="num" id="rx2">&ndash;</div><div class="lab">Received</div></div>
<div class="kpi"><div class="num lime" id="tx2">&ndash;</div><div class="lab">Transmitted</div></div>
<div class="kpi"><div class="num cyan" id="br2">&ndash;</div><div class="lab">Bridged</div></div>
<div class="kpi"><div class="num" id="nw2">&ndash;</div><div class="lab">New</div></div>
<div class="kpi"><div class="num" id="dp2">&ndash;</div><div class="lab">Duplicates</div></div>
</div>
<div class="meter"><div class="row"><span class="name">Noise floor</span><span class="val" id="nf2">&mdash;</span></div><div class="bar"><i id="nfb2"></i></div></div>
<div class="nfgraph"><canvas id="nfg2"></canvas><div class="nfbtns" id="nfbtns2"><span class="lab2">History</span><button data-h="1">1h</button><button data-h="6">6h</button><button data-h="12">12h</button><button data-h="24" class="on">24h</button></div></div>
<div class="meter"><div class="row"><span class="name">Channel utilisation</span><span class="val" id="ut2">&mdash;</span></div><div class="bar"><i id="utb2"></i></div></div>
<p class="last" id="lp2">Last packet: &mdash;</p>
<p class="ex" id="ex2"></p>
</section>
<section class="card termcard">
<div class="cardhead"><h2><span class="dot"></span>Live Traffic</h2><span class="freq" style="font-size:.78rem;letter-spacing:.16em">ADVERTS + PUBLIC CHANNEL, DECODED</span><button id="chimbtn" class="btn ghost" style="padding:5px 12px;font-size:.78rem">CHIME: OFF</button></div>
<div id="term"><div id="tlines" class="line"></div><div class="line"><span style="color:#2E9E57">multipassmc@tlora-dual:~$</span> <span class="cursor"></span></div></div>
<div id="termgrip" title="Drag to resize the terminal"><span></span></div>
</section>
<section class="card">
<div class="cardhead"><h2>Messaging</h2><span class="freq" id="msgAs" style="font-size:.78rem;letter-spacing:.16em">BROADCAST &middot; PUBLIC CHANNEL</span></div>
<div id="msglock">
<p class="ex">Unlock Settings to send.</p>
</div>
<div id="msgview" style="display:none">
<div style="display:flex;gap:10px;align-items:center">
<input id="msgtxt" type="text" maxlength="130" placeholder="Type a message for the Public channel&hellip;" class="pinbox msgin">
</div>
<div style="display:flex;gap:14px;align-items:center;flex-wrap:wrap;margin-top:12px">
<button id="msgsend" class="btn lime">Send on both profiles</button>
<button id="advbtn" class="btn ghost">Send advert now</button>
<span id="msgstatus" class="ex"></span>
</div>
<p class="ex" style="margin-top:10px">Public broadcast, both profiles. Max 130 chars.</p>
</div>
</section>
<section class="card termcard">
<div class="cardhead"><h2>Settings</h2><span class="freq" id="lockstate" style="font-size:.78rem;letter-spacing:.16em">LOCKED</span></div>
<div id="lockview">
<p class="ex" style="margin-bottom:12px">Changes need the code.</p>
<div style="display:flex;gap:10px;align-items:center;flex-wrap:wrap">
<input id="pin" type="password" inputmode="numeric" autocomplete="off" maxlength="4" placeholder="&bull;&bull;&bull;&bull;" class="pinbox">
<button id="unlockbtn" class="btn">Unlock settings</button>
<span id="lockmsg" class="ex"></span>
</div>
</div>
<div id="setview" style="display:none">
<div class="fwdrow"><span>Forwarding</span><button type="button" id="fwdBtn" class="fwdsw on">&#9679; Forwarding ON</button></div>
<div class="idrow" style="grid-template-columns:1fr">
<div><label class="flab">Station name</label><input id="lname" type="text" maxlength="39" class="pinbox msgin"></div>
</div>
<p class="ex" style="margin:0 0 14px">Name other nodes see.</p>
<div class="setgrid">
<div class="setside">
<h3 id="settitle1">Radio 1</h3>
<label class="flab">Profile (community)</label>
<select id="sel1"></select>
<p class="ex" id="pd1" style="margin-top:6px"></p>
<label class="flab">TX power (gain)</label><div class="knobwrap"><div class="knob" id="knob1"><div class="knobpointer"></div><div class="knobcap"></div></div><div><div class="knobval" id="kv1">22 dBm</div><div class="kbtns"><button class="sbtn" id="kminus1">&minus;</button><button class="sbtn" id="kplus1">+</button></div><p class="ex" style="margin-top:6px">&minus;9 to +22 dBm (11 on adapter power).</p></div></div>
</div>
<div class="setside">
<h3 id="settitle2">Radio 2</h3>
<label class="flab">Profile (community)</label>
<select id="sel2"></select>
<p class="ex" id="pd2" style="margin-top:6px"></p>
<label class="flab">TX power (gain)</label><div class="knobwrap"><div class="knob" id="knob2"><div class="knobpointer"></div><div class="knobcap"></div></div><div><div class="knobval" id="kv2">22 dBm</div><div class="kbtns"><button class="sbtn" id="kminus2">&minus;</button><button class="sbtn" id="kplus2">+</button></div><p class="ex" style="margin-top:6px">&minus;9 to +22 dBm.</p></div></div>
</div>
</div>
<div style="margin-top:18px;display:flex;gap:10px;align-items:center;flex-wrap:wrap">
<label class="flab" style="margin:0">New code (optional)</label>
<input id="newpin" type="password" inputmode="numeric" autocomplete="off" maxlength="4" placeholder="4 digits" class="pinbox" style="letter-spacing:.2em">
<button id="savebtn" class="btn lime">Save &amp; reboot</button>
<button id="lockbtn" class="btn ghost">Lock</button>
<span id="savemsg" class="ex"></span>
</div>
<p class="ex" style="margin-top:10px">Saves + reboots.</p>
</div>
</section>
<section class="card termcard">
<div class="cardhead"><h2>Firmware Update</h2><span class="freq" style="font-size:.78rem;letter-spacing:.16em">OVER-THE-AIR</span></div>
<div id="uplock"><p class="ex">Unlock to update (-app.bin). Writes idle slot, reboots.</p></div>
<div id="upview" style="display:none">
<p class="ex" style="margin-bottom:10px">Running: <b id="upinfo">&mdash;</b></p>
<div style="display:flex;gap:10px;align-items:center;flex-wrap:wrap">
<input id="upfile" type="file" accept=".bin" class="pinbox" style="letter-spacing:0">
<button id="upbtn" class="btn lime">Upload &amp; reboot</button>
<span id="upmsg" class="ex"></span>
</div>
<div class="bar" style="margin-top:12px;display:none" id="upbarwrap"><i id="upbar"></i></div>
<p class="ex" style="margin-top:10px">Bad uploads change nothing.</p>
<div style="margin-top:8px;display:flex;gap:10px;align-items:center;flex-wrap:wrap" id="revrow">
<button id="revbtn" class="btn ghost">Revert to the other slot</button>
<span id="revmsg" class="ex"></span>
</div>
<div style="margin-top:14px;border-top:1px solid #24457F;padding-top:12px">
<p class="ex" style="margin-bottom:10px">Protocol switch: <b id="swinfo">&mdash;</b></p>
<div style="display:flex;gap:10px;align-items:center;flex-wrap:wrap">
<button id="swbtn" class="btn lime">Switch</button>
<span id="swmsg" class="ex"></span>
</div>
<p class="ex" style="margin-top:10px">Other firmware: other slot. Manual: <a href="/flash" style="color:var(--cyan)">flash directly</a>.</p>
</div>
</div>
</section>
</div>
<section class="card">
<div class="cardhead"><h2>Marketplace</h2><span class="freq" style="font-size:.78rem;letter-spacing:.16em">MESHTOYS</span></div>
<div id="mplock"><p class="ex">Unlock to browse MeshToys.</p></div>
<div id="mpview" style="display:none">
<p class="ex" id="mpinfo">Catalog not loaded.</p>
<div id="mptoys"></div>
<div class="row" style="margin-top:10px"><button id="mprefresh" class="btn">Refresh catalog</button><span id="mpmsg" class="ex"></span></div>
<div id="mpbarwrap" style="display:none;height:8px;background:var(--line);border-radius:4px;margin-top:8px"><div id="mpbar" style="height:100%;width:0%;background:var(--lime);border-radius:4px"></div></div>
</div>
</section>
<footer>Stats open on the LAN &middot; settings code-protected &middot; firmware rev <span id="revV">&mdash;</span> &middot; JSON at <a href="/json">/json</a> &middot; Designed by Chad Ringström 2026</footer>
</div>
<script>
var upBase=0, upSec=0, lastJson=null, chimeOn=localStorage.getItem("chime")==="1", lastLogText="";
function $(i){return document.getElementById(i)}
var knobVal={1:22,2:22};
function knobDraw(n){var v=knobVal[n];$("knob"+n).style.setProperty("--ang",(-135+(v+9)/31*270)+"deg");$("kv"+n).textContent=v+" dBm";}
function knobSet(n,v){knobVal[n]=Math.max(-9,Math.min(22,Math.round(v)));knobDraw(n);}
function knobWire(n){var el=$("knob"+n),dragY=null,dragV=0;
el.addEventListener("pointerdown",function(e){dragY=e.clientY;dragV=knobVal[n];el.setPointerCapture(e.pointerId);});
el.addEventListener("pointermove",function(e){if(dragY!==null)knobSet(n,dragV+(dragY-e.clientY)/3);});
el.addEventListener("pointerup",function(){dragY=null;});
el.addEventListener("wheel",function(e){e.preventDefault();knobSet(n,knobVal[n]+(e.deltaY<0?1:-1));},{passive:false});
$("kminus"+n).onclick=function(){knobSet(n,knobVal[n]-1);};
$("kplus"+n).onclick=function(){knobSet(n,knobVal[n]+1);};}
knobWire(1);knobWire(2);
function fmtUp(s){var d=Math.floor(s/86400),h=Math.floor(s%86400/3600),m=Math.floor(s%3600/60),x=s%60;return d+"d "+("0"+h).slice(-2)+":"+("0"+m).slice(-2)+":"+("0"+x).slice(-2)}
setInterval(function(){ if(upBase){ upSec++; $("upV").textContent=fmtUp(upBase+upSec);} },1000);
function beep(){ try{ var ctx=beep.ctx||(beep.ctx=new (window.AudioContext||window.webkitAudioContext)());
  var t=ctx.currentTime; [1318.5,1760].forEach(function(f,i){ var o=ctx.createOscillator(),g=ctx.createGain();
  o.frequency.value=f; o.type="sine"; g.gain.setValueAtTime(0.0001,t+i*0.13); g.gain.exponentialRampToValueAtTime(0.12,t+i*0.13+0.02);
  g.gain.exponentialRampToValueAtTime(0.0001,t+i*0.13+0.16); o.connect(g); g.connect(ctx.destination); o.start(t+i*0.13); o.stop(t+i*0.13+0.18); }); }catch(e){} }
function setChimeBtn(){ $("chimbtn").textContent="CHIME: "+(chimeOn?"ON":"OFF"); }
$("chimbtn").onclick=function(){ chimeOn=!chimeOn; localStorage.setItem("chime",chimeOn?"1":"0"); setChimeBtn(); if(chimeOn) beep(); };
function fillSide(n,sd){
  $("pn"+n).textContent="Radio "+n+" \u2014 "+sd.profile;
  $("pf"+n).textContent=sd.freq.toFixed(3)+" MHz";
  $("rx"+n).textContent=sd.rx; $("tx"+n).textContent=sd.txRepeat+sd.txBridge+sd.txOrigin;
  $("br"+n).textContent=sd.txBridge; $("nw"+n).textContent=sd.new; $("dp"+n).textContent=sd.dup;
  $("nf"+n).textContent=sd.noise.toFixed(1)+" dBm";
  $("nfb"+n).style.width=Math.max(0,Math.min(100,(sd.noise+130)/70*100))+"%";
  $("ut"+n).textContent=sd.util.toFixed(1)+"%";
  $("utb"+n).style.width=Math.min(100,sd.util)+"%";
  $("lp"+n).textContent="Last packet: "+(sd.last?sd.last:"none yet");
  $("ex"+n).textContent="Parsed "+sd.parsed+" \u00B7 Parse fail "+sd.parseFail+" \u00B7 CRC fail "+sd.crcFail+" \u00B7 Busy "+sd.txBusy+" \u00B7 Guard drops "+sd.txGuard+" \u00B7 Suppressed "+sd.txSuppressed+" \u00B7 Deferred "+sd.txDefer;
  $("settitle"+n).textContent="Radio "+n+" \u2014 "+sd.profile;
}
function applySettings(j){
  var locked=j.settings.locked;
  $("lockstate").textContent=locked?"LOCKED":"UNLOCKED";
  $("lockview").style.display=locked?"":"none";
  $("setview").style.display=locked?"none":"";
  $("msglock").style.display=locked?"":"none";
  $("msgview").style.display=locked?"none":"";
  $("uplock").style.display=locked?"":"none";
  $("upview").style.display=locked?"none":"";
  $("mplock").style.display=locked?"":"none";
  $("mpview").style.display=locked?"none":"";
  $("msgAs").textContent="BROADCAST \u00B7 PUBLIC \u00B7 AS "+j.identity.hash3;
  if(!locked){
    if(document.activeElement!==$("lname")) $("lname").value=j.settings.name;
    var sel1=$("sel1"), sel2=$("sel2");
    if(!sel1.options.length){
      j.settings.profiles.forEach(function(pr,i){ sel1.add(new Option(pr.name,i)); sel2.add(new Option(pr.name,i)); });
      sel1.value=j.settings.prof1; sel2.value=j.settings.prof2;
      knobSet(1,j.settings.t1); knobSet(2,j.settings.t2);
    }
    var note=function(){ var f=function(sel,el){ var pr=j.settings.profiles[sel.value]; $(el).textContent=pr.note+" \u00B7 "+pr.freq.toFixed(3)+" MHz \u00B7 BW "+pr.bw+" \u00B7 SF"+pr.sf+" \u00B7 CR 4/"+pr.cr+(pr.hash?" \u00B7 "+pr.hash+"B path hash":""); }; f(sel1,"pd1"); f(sel2,"pd2"); };
    sel1.onchange=note; sel2.onchange=note; note();
    var fb=$("fwdBtn"); fb.textContent=j.forwarding?"\u25CF Forwarding ON":"\u25CB Forwarding OFF"; fb.className="fwdsw "+(j.forwarding?"on":"off");
    $("upinfo").textContent="rev "+j.rev+" \u00B7 slot "+j.ota.slot+(j.ota.otherValid?" \u00B7 fallback in other slot":" \u00B7 no fallback");
    $("revrow").style.display=j.ota.otherValid?"":"none";
  }
}
function poll(){
  fetch("/json").then(function(r){return r.json()}).then(function(j){
    lastJson=j; upBase=j.uptimeSec; upSec=0; $("upV").textContent=fmtUp(j.uptimeSec);
    $("revV").textContent=j.rev;
    var fp=$("fwdPill"); fp.textContent=j.forwarding?"\u25CF Forwarding ON":"\u25CB Forwarding OFF"; fp.className="pill "+(j.forwarding?"on":"off");
    $("wifiPill").textContent=j.wifi.ip?("WiFi "+j.wifi.ssid+" \u00B7 "+j.wifi.ip+" \u00B7 "+j.wifi.rssi+" dBm"):"WiFi \u2014";
    var mq=$("mqttPill"); if(j.mqtt){ if(!j.mqtt.broker){ mq.textContent="MQTT not set"; mq.className="pill"; mq.style.color=""; } else if(j.mqtt.connected){ mq.textContent="MQTT connected"; mq.className="pill on"; mq.style.color=""; } else { mq.textContent="MQTT offline"; mq.className="pill"; mq.style.color="#e8a33d"; } }
    $("heapV").textContent=Math.round(j.freeHeap/1024)+" KB";
    var pct=j.heapTotal?Math.round(j.freeHeap*100/j.heapTotal):0;
    var hp=$("heapP"); hp.textContent="("+pct+"% free)"; hp.style.color=pct>=40?"var(--lime)":pct>=20?"#ffb02e":"#ff5a5a";
    $("seenV").textContent=j.seen+"/256 \u00B7 Q "+j.txq+"/6";
    fillSide(1,j.sides[0]); fillSide(2,j.sides[1]);
    applySettings(j); renderPartner(j);
  }).catch(function(){});
}
function pollLog(){
  fetch("/log").then(function(r){return r.text()}).then(function(t){
    var el=$("term"); var nearBottom=el.scrollTop+el.clientHeight>=el.scrollHeight-40;
    if(lastLogText && t!==lastLogText && chimeOn){
      var oldLines=lastLogText.split("\n").length, newLines=t.split("\n");
      for(var i=oldLines-1;i<newLines.length;i++){ var L=newLines[i]||"";
        if(L.indexOf("->")<0 && (L.indexOf("PUBLIC:")>=0 || L.indexOf(" ADV ")>=0)){ beep(); break; } }
    }
    lastLogText=t;
    $("tlines").textContent=t.replace(/\n+$/,"");
    if(nearBottom) el.scrollTop=el.scrollHeight;
  }).catch(function(){});
}
let mpTimer=null;
async function mpPost(u,o){ const r=await fetch(u,{method:"POST",headers:{"Content-Type":"application/x-www-form-urlencoded"},body:new URLSearchParams(o).toString()}); return r.json(); }
var mpAutoId=null;
async function loadToys(){ try{ const j=await (await fetch("/toys")).json(); renderToys(j); const dl=j.download||{}; if(mpAutoId && dl.state==="done" && dl.id===mpAutoId){ mpAutoId=null; $("mpmsg").textContent="Update installed - switching..."; doSwitch("mpmsg"); } else if(mpAutoId && dl.state==="error"){ mpAutoId=null; } }catch(e){} }
function renderToys(j){
  const info=$("mpinfo"), box=$("mptoys"); if(!info||!box) return;
  if(j.error) info.textContent="Catalog: "+j.error;
  else if(j.fetched) info.textContent="Catalog from the MeshToys repo"+(j.updated?(" (updated "+j.updated+")"):"")+". Downloads verify and write the idle slot; boot with Switch.";
  else info.textContent="No catalog cached yet - tap Refresh catalog (needs internet).";
  const dl=j.download||{state:"idle"};
  const busy=(dl.state==="start"||dl.state==="stream");
  box.innerHTML="";
  (j.toys||[]).forEach(function(t){
    const d=document.createElement("div");
    d.style.cssText="border:1px solid var(--line);border-radius:10px;padding:10px 12px;margin-top:8px";
    const h=document.createElement("div");
    const nm=document.createElement("b"); nm.textContent=t.name; h.appendChild(nm);
    const vr=document.createElement("span"); vr.className="ex"; vr.textContent=" v"+t.version+" \u00B7 "+(t.size/1024).toFixed(0)+" KB"; h.appendChild(vr);
    const st=document.createElement("span"); st.style.cssText="float:right;font-weight:700";
    if(t.status==="running"){ st.textContent="Running now"; st.style.color="var(--lime)"; if(t.update) st.textContent="Running now \u00B7 update v"+t.version; }
    else if(t.status==="installed"){ st.textContent="Other slot (rev "+t.installedRev+")"+(t.update?" \u00B7 update v"+t.version:""); st.style.color="var(--cyan)"; }
    else { st.textContent="Not installed"; st.style.color="var(--mut)"; }
    h.appendChild(st); d.appendChild(h);
    const ds=document.createElement("p"); ds.className="ex"; ds.textContent=t.desc; d.appendChild(ds);
    const b=document.createElement("button"); b.className="btn"; b.textContent=(t.status==="running"&&t.update)?("Update to v"+t.version):((t.status==="installed"&&t.update)?"Download update":"Download");
    b.disabled=busy;
    b.onclick=function(){ if(t.status==="running"&&t.update) updToy(t.id); else dlToy(t.id); };
    d.appendChild(b);
    if(t.status==="installed"){ const lb=document.createElement("button"); lb.className="btn lime"; lb.textContent="Launch"; lb.style.marginLeft="8px"; lb.disabled=busy; lb.onclick=function(){ if(!confirm("Launch "+t.name+" v"+t.installedRev+"? Board reboots into it; this firmware stays as the way back.")) return; withEscrow().then(function(ok){ if(!ok){ $("mpmsg").textContent="WiFi credentials needed for the launched firmware."; return; } $("mpmsg").textContent="Launching "+t.name+"..."; doSwitch("mpmsg"); }); }; d.appendChild(lb); }
    box.appendChild(d);
  });
  const bw=$("mpbarwrap"), bar=$("mpbar");
  if(busy){ bw.style.display=""; const pct=dl.total?Math.floor(100*dl.received/dl.total):0; bar.style.width=pct+"%"; $("mpmsg").textContent="Downloading "+(dl.id||"")+" \u2026 "+pct+"%"; if(!mpTimer) mpTimer=setInterval(loadToys,2000); }
  else { bw.style.display="none"; if(mpTimer){ clearInterval(mpTimer); mpTimer=null; }
    if(dl.state==="error") $("mpmsg").textContent="Download failed: "+(dl.error||"unknown");
    else if(dl.state==="done") $("mpmsg").textContent="Installed in the other slot - Switch boots it."; }
}
async function dlToy(id){ $("mpmsg").textContent="Starting download\u2026"; try{ const r=await mpPost("/toy-download",{id:id}); if(r.ok){ if(!mpTimer) mpTimer=setInterval(loadToys,2000); loadToys(); } else $("mpmsg").textContent=r.error||"Download failed to start."; }catch(e){ $("mpmsg").textContent="Request failed."; } }
async function updToy(id){ if(!(await withEscrow())){ $("mpmsg").textContent="WiFi credentials needed for the updated firmware."; return; } mpAutoId=id; dlToy(id); }
$("mprefresh").onclick=async function(){ $("mpmsg").textContent="Fetching catalog\u2026"; try{ const r=await mpPost("/toys-refresh",{}); if(r.ok){ $("mpmsg").textContent="Catalog refreshed."; loadToys(); } else $("mpmsg").textContent=r.error||"Refresh failed."; }catch(e){ $("mpmsg").textContent="Request failed. Try again."; } };
loadToys();
poll(); pollLog(); setChimeBtn(); setInterval(poll,5000); setInterval(pollLog,2500);
$("unlockbtn").onclick=function(){
  mpPost("/unlock",{pin:$("pin").value}).then(function(j){
    $("lockmsg").textContent=j.ok?"Unlocked.":(j.error||"wrong code"); if(j.ok) poll();
  });
};
$("pin").onkeydown=function(e){ if(e.key==="Enter") $("unlockbtn").click(); };
$("lockbtn").onclick=function(){ document.cookie="mpauth=; Max-Age=0; Path=/"; poll(); };
$("fwdBtn").onclick=function(){
  if(!lastJson) return; mpPost("/fwd",{state:lastJson.forwarding?"off":"on"}).then(function(){ poll(); });
};
$("savebtn").onclick=function(){
  mpPost("/settings",{name:$("lname").value,prof1:$("sel1").value,prof2:$("sel2").value,t1:knobVal[1],t2:knobVal[2],newpin:$("newpin").value}).then(function(j){
    $("savemsg").textContent=j.ok?"Saved \u2014 rebooting\u2026":(j.error||"save failed");
  }).catch(function(){ $("savemsg").textContent="Saved \u2014 rebooting\u2026"; });
};
$("msgsend").onclick=function(){
  mpPost("/send",{text:$("msgtxt").value}).then(function(j){
    $("msgstatus").textContent=j.ok?"Sent on both profiles.":(j.error||"send failed");
    if(j.ok){ $("msgtxt").value=""; pollLog(); }
  });
};
$("advbtn").onclick=function(){
  fetch("/advert",{method:"POST"}).then(function(r){return r.json()}).then(function(j){
    $("msgstatus").textContent=j.ok?"Advert sent on both profiles.":(j.error||"advert failed");
    if(j.ok) pollLog();
  });
};

var PARTNER_NAME="Meshtastic";
var mpEscrow=false;
async function withEscrow(){ if(mpEscrow) return true; var sd=prompt("WiFi SSID for the other firmware (saved on board):"); if(!sd) return false; var pw=prompt("WiFi password for "+sd+":")||""; try{ const r=await mpPost("/escrow",{ssid:sd,pass:pw}); if(r.ok){ mpEscrow=true; return true; } }catch(e){} return false; }
function renderPartner(j){
  var p=j.partner||{}; var txt;
  if(p.slotPartner) txt=PARTNER_NAME+" rev "+p.slotRev+" is in the other slot \u2014 switching is just a boot flip.";
  else if(p.slotValid) txt="The other slot holds a valid firmware (an older build with no marker) \u2014 switching will boot it.";
  else txt="Nothing bootable in the other slot yet.";
  var si=$("swinfo"); if(si) si.textContent=txt;
  var sb=$("swbtn"); if(sb){ sb.textContent="Switch to Image"; sb.disabled=!(p.slotPartner||p.slotValid); }
  mpEscrow=!!j.escrow;
}
function sigNow(cb){ fetch("/json").then(function(r){ return r.json(); }).then(function(j){ cb(j?((j.toy||j.station||"")+"/"+(j.rev||"")):"", j?(j.uptimeSec||0):-1); }).catch(function(){ cb("",-1); }); }
function verdict(el,sig0,up0){
  var t0=Date.now(), down=false, tries=0;
  var iv=setInterval(function(){
    tries++;
    fetch("/json").then(function(r){ return r.json(); }).then(function(j){
      var sig=(j.toy||j.station||"")+"/"+(j.rev||""), el2=Math.round((Date.now()-t0)/1000);
      if(sig!==sig0 || (up0>=0 && j.uptimeSec<up0) || (down && j.uptimeSec<el2+20)){
        clearInterval(iv);
        var nm=(j.station||j.toy||"the other firmware")+" rev "+(j.rev||"?"), cd=3;
        $(el).textContent="Switched \u2014 now running "+nm+". Reloading in "+cd+"\u2026";
        var iv2=setInterval(function(){ cd--; if(cd<=0){ clearInterval(iv2); location.reload(); } else $(el).textContent="Switched \u2014 now running "+nm+". Reloading in "+cd+"\u2026"; },1000);
      }
      else if(tries>=12){ clearInterval(iv); $(el).textContent="Still on this firmware \u2014 switch did not take."; }
    }).catch(function(){ down=true; if(tries>=16){ clearInterval(iv); $(el).textContent="Device did not come back \u2014 check serial."; } });
  },1500);
}
function doSwitch(el){
  $(el).textContent="Switching...";
  sigNow(function(sig0,up0){
    fetch("/switch",{method:"POST"}).then(function(r){ return r.text().then(function(t){ return {st:r.status,t:t}; }); }).catch(function(){ return {st:0,t:""}; }).then(function(res){
      if(res.st===403){ $(el).textContent="Switch refused - locked. Unlock first."; return; }
      if(res.st>=400){ var m="Switch failed (HTTP "+res.st+")."; try{ m=JSON.parse(res.t).error||m; }catch(e){} $(el).textContent=m; return; }
      $(el).textContent="Switch sent - waiting for the device to come back...";
      verdict(el,sig0,up0);
    });
  });
}
$("swbtn").onclick=function(){
  if(!confirm("Switch to the image in the other slot? It reboots into the other firmware; this one stays in its slot as the way back.")) return;
  withEscrow().then(function(ok){
    if(!ok){ $("swmsg").textContent="WiFi credentials needed for the other firmware."; return; }
    doSwitch("swmsg");
  });
};


$("upbtn").onclick=function(){
  var f=$("upfile").files[0]; if(!f){ $("upmsg").textContent="Choose a .bin first."; return; }
  if(!/-app\.bin$/.test(f.name) && !confirm("That is not an -app.bin image. A factory image wipes identity & settings. Continue?")) return;
  var fd=new FormData(); fd.append("firmware",f);
  var xhr=new XMLHttpRequest(); xhr.open("POST","/update");
  $("upbarwrap").style.display="";
  xhr.upload.onprogress=function(e){ if(e.lengthComputable) $("upbar").style.width=Math.round(e.loaded*100/e.total)+"%"; };
  xhr.onload=function(){ $("upmsg").textContent=xhr.status==200?"Uploaded \u2014 rebooting\u2026":"Upload failed ("+xhr.status+")."; };
  xhr.onerror=function(){ $("upmsg").textContent="Upload error."; };
  xhr.send(fd);
};
$("revbtn").onclick=function(){
  if(!confirm("Reboot into the previous firmware in the other slot?")) return;
  $("revmsg").textContent="Switching slots\u2026";
  sigNow(function(sig0,up0){
    fetch("/revert",{method:"POST"}).then(function(r){ return r.text().then(function(t){ return {st:r.status,t:t}; }); }).catch(function(){ return {st:0,t:""}; }).then(function(res){
      if(res.st>=400){ var m="Revert failed (HTTP "+res.st+")."; try{ m=JSON.parse(res.t).error||m; }catch(e){} $("revmsg").textContent=m; return; }
      $("revmsg").textContent="Switch sent \u2014 waiting for the device to come back\u2026";
      verdict("revmsg",sig0,up0);
    });
  });
};

var nfData=null, nfHours=[24,24];
function drawNoise(){
  if(!nfData) return;
  [["nfg1",nfData.r1,0,"#A9D92B"],["nfg2",nfData.r2,1,"#2BB7C6"]].forEach(function(cfg){
    var cv=$(cfg[0]); var dpr=window.devicePixelRatio||1;
    var W=cv.clientWidth, H=cv.clientHeight||64; if(!W) return;
    cv.width=W*dpr; cv.height=H*dpr;
    var ctx=cv.getContext("2d"); ctx.scale(dpr,dpr); ctx.clearRect(0,0,W,H);
    var data=cfg[1].slice(-nfHours[cfg[2]]*60), lo=-130, hi=-55;
    ctx.strokeStyle="rgba(255,255,255,0.10)"; ctx.beginPath();
    for(var g=0; g<=3; g++){ var y=H*(g/3); ctx.moveTo(0,y); ctx.lineTo(W,y); } ctx.stroke();
    ctx.strokeStyle=cfg[3]; ctx.lineWidth=1.3; ctx.beginPath(); var started=false;
    for(var i=0;i<data.length;i++){ var v=data[i]; if(v<=-128) continue;
      var x=i/(data.length-1)*W, y=H-(v-lo)/(hi-lo)*H;
      if(!started){ ctx.moveTo(x,y); started=true; } else ctx.lineTo(x,y); }
    ctx.stroke();
  });
}
function fetchNoise(){
  fetch("/noise?n=1440").then(function(r){return r.json()}).then(function(j){ nfData=j; drawNoise(); }).catch(function(){});
}
[1,2].forEach(function(n){
  document.querySelectorAll("#nfbtns"+n+" button").forEach(function(b){
    b.onclick=function(){ document.querySelectorAll("#nfbtns"+n+" button").forEach(function(x){x.classList.remove("on")});
      b.classList.add("on"); nfHours[n-1]=parseInt(b.dataset.h); drawNoise(); };
  });
});
fetchNoise(); setInterval(fetchNoise,60000); window.addEventListener("resize",drawNoise);
(function(){
  var term=$("term"), grip=$("termgrip"), h=parseInt(localStorage.getItem("termh")||"0");
  if(h) term.style.height=h+"px";
  var dragY=0, startH=0;
  grip.addEventListener("pointerdown",function(e){ dragY=e.clientY; startH=term.clientHeight; grip.setPointerCapture(e.pointerId); });
  grip.addEventListener("pointermove",function(e){ if(dragY){ var nh=Math.max(140,Math.min(760,startH+e.clientY-dragY)); term.style.height=nh+"px"; localStorage.setItem("termh",nh); }});
  grip.addEventListener("pointerup",function(){ dragY=0; });
})();
</script>

</body></html>)HTML";

static void handleRoot()
{
  webServer.send_P(200, "text/html", PAGE);
}
static void startWeb()
{
  const char *hdrs[] = {"Cookie"};
  webServer.collectHeaders(hdrs, 1);
  webServer.on("/", HTTP_GET, handleRoot);
  webServer.on("/json", HTTP_GET, handleJson);
  webServer.on("/log", HTTP_GET, handleLog);
  webServer.on("/noise", HTTP_GET, handleNoise);
  webServer.on("/unlock", HTTP_POST, handleUnlock);
  webServer.on("/settings", HTTP_POST, handleSettings);
  webServer.on("/fwd", HTTP_POST, handleFwd);
  webServer.on("/send", HTTP_POST, handleSend);
  webServer.on("/advert", HTTP_POST, handleAdvertNow);
  webServer.on("/update", HTTP_POST, handleUpdateDone, handleUpdateUpload);
  webServer.on("/revert", HTTP_POST, handleRevert);
  webServer.on("/escrow", HTTP_POST, handleEscrow);
  webServer.on("/flash", HTTP_GET, handleFlashPage);
  webServer.on("/flash-upload", HTTP_POST, handleFlashUploadDone,
               handleFlashUploadData);
  webServer.on("/switch", HTTP_POST, handleSwitch);
  webServer.on("/toys", handleToys);
  webServer.on("/toys-refresh", HTTP_POST, handleToysRefresh);
  webServer.on("/toy-download", HTTP_POST, handleToyDownload);
  webServer.begin();
  Serial.println(F("web dashboard up: http://multipassmc.local"));
}

// ---- MQTT for Home Assistant (Stage E) ---------------------------------------
static WiFiClient mqttNetClient;
static PubSubClient mqtt(mqttNetClient);
static uint32_t lastMqttTryMs = 0, lastStatePubMs = 0;
static uint32_t lastEventPubMs = 0;
static const char *MQTT_BASE = "multipassmc";
static const char *MQTT_AVAIL = "multipassmc/availability";
static const char *MQTT_STATE = "multipassmc/state";
static const char *MQTT_LAST = "multipassmc/last_message";

static String mqttClientId()
{
  String id = "multipassmc-" + hexPrefix(kPubKey, 3);
  id.toLowerCase();
  return id;
}

static void mqttPublishDiscovery()
{
  struct Ent {
    const char *key, *name, *tpl, *unit, *cls, *icon;
  };
  static const Ent ents[] = {
      {"r1_rx", "MC R1 Received", "{{ value_json.r1_rx }}", "", "total_increasing", "mdi:antenna"},
      {"r1_tx", "MC R1 Transmitted", "{{ value_json.r1_tx }}", "", "total_increasing", "mdi:antenna"},
      {"r1_bridge", "MC R1 Bridged", "{{ value_json.r1_bridge }}", "", "total_increasing", "mdi:swap-horizontal"},
      {"r2_rx", "MC R2 Received", "{{ value_json.r2_rx }}", "", "total_increasing", "mdi:antenna"},
      {"r2_tx", "MC R2 Transmitted", "{{ value_json.r2_tx }}", "", "total_increasing", "mdi:antenna"},
      {"r2_bridge", "MC R2 Bridged", "{{ value_json.r2_bridge }}", "", "total_increasing", "mdi:swap-horizontal"},
      {"noise1", "MC Noise R1", "{{ value_json.noise1 }}", "dBm", "measurement", "mdi:waveform"},
      {"noise2", "MC Noise R2", "{{ value_json.noise2 }}", "dBm", "measurement", "mdi:waveform"},
      {"util1", "MC Util R1", "{{ value_json.util1 }}", "%", "measurement", "mdi:gauge"},
      {"util2", "MC Util R2", "{{ value_json.util2 }}", "%", "measurement", "mdi:gauge"},
      {"heap", "MC Heap Free", "{{ value_json.heap_free }}", "B", "measurement", "mdi:memory"},
      {"seen", "MC Seen Table", "{{ value_json.seen }}", "", "measurement", "mdi:table"},
  };
  String devId = "multipassmc_" + hexPrefix(kPubKey, 3);
  devId.toLowerCase();
  String dev = "\"device\":{\"identifiers\":[\"" + devId +
               "\"],\"name\":\"" + jsonEscape(stationName) +
               " (MeshCore)\",\"model\":\"LilyGO T-LoRa Dual\","
               "\"manufacturer\":\"Chad Ringstrom\",\"sw_version\":\"" FW_REV "\"}";
  for (size_t i = 0; i < sizeof(ents) / sizeof(ents[0]); i++) {
    String topic = "homeassistant/sensor/" + devId + "/" + ents[i].key + "/config";
    String cfg = "{\"name\":\"" + String(ents[i].name) +
                 "\",\"unique_id\":\"" + devId + "_" + ents[i].key +
                 "\",\"state_topic\":\"" + String(MQTT_STATE) +
                 "\",\"value_template\":\"" + String(ents[i].tpl) +
                 "\",\"availability_topic\":\"" + String(MQTT_AVAIL) +
                 "\",\"icon\":\"" + String(ents[i].icon) + "\"";
    if (ents[i].unit[0])
      cfg += ",\"unit_of_measurement\":\"" + String(ents[i].unit) + "\"";
    if (ents[i].cls[0])
      cfg += ",\"state_class\":\"" + String(ents[i].cls) + "\"";
    cfg += "," + dev + "}";
    mqtt.publish(topic.c_str(), cfg.c_str(), true);
  }
  // Last public message as a text sensor
  String topic = "homeassistant/sensor/" + devId + "/last_message/config";
  String cfg = "{\"name\":\"MC Last Public Message\",\"unique_id\":\"" +
               devId + "_last_message\",\"state_topic\":\"" +
               String(MQTT_LAST) +
               "\",\"value_template\":\"{{ value_json.text }}\","
               "\"availability_topic\":\"" +
               String(MQTT_AVAIL) + "\",\"icon\":\"mdi:message-text\"," +
               dev + "}";
  mqtt.publish(topic.c_str(), cfg.c_str(), true);
}

static String forwardingPub() { return forwardOn ? "true" : "false"; }

static void mqttPublishState()
{
  String j = "{";
  j += "\"r1_rx\":" + String(c1.rx) + ",\"r1_tx\":" +
       String(c1.txRepeat + c1.txBridge + c1.txOrigin) + ",\"r1_bridge\":" +
       String(c1.txBridge) + ",\"r2_rx\":" + String(c2.rx) + ",\"r2_tx\":" +
       String(c2.txRepeat + c2.txBridge + c2.txOrigin) + ",\"r2_bridge\":" +
       String(c2.txBridge) + ",\"noise1\":" + String(noiseFloor[0], 1) +
       ",\"noise2\":" + String(noiseFloor[1], 1) + ",\"util1\":" +
       String(utilPercent(1, millis()), 1) + ",\"util2\":" +
       String(utilPercent(2, millis()), 1) + ",\"heap_free\":" +
       String(ESP.getFreeHeap()) + ",\"seen\":" + String(seenStored) +
       ",\"forwarding\":" + String(forwardingPub()) + "}";
  mqtt.publish(MQTT_STATE, j.c_str(), true);
}

static void mqttService()
{
  if (mqttHost.length() == 0 || WiFi.status() != WL_CONNECTED) {
    mqttUp = false;
    return;
  }
  if (mqttDirty) {
    mqtt.disconnect();
    mqttDirty = false;
    lastMqttTryMs = 0;
  }
  if (!mqtt.connected()) {
    mqttUp = false;
    if (millis() - lastMqttTryMs < 15000 && lastMqttTryMs != 0)
      return;
    lastMqttTryMs = millis();
    mqtt.setServer(mqttHost.c_str(), mqttPort);
    mqtt.setBufferSize(2048);
    bool ok;
    if (mqttUser.length())
      ok = mqtt.connect(mqttClientId().c_str(), mqttUser.c_str(),
                        mqttPass.c_str(), MQTT_AVAIL, 1, true, "offline");
    else
      ok = mqtt.connect(mqttClientId().c_str(), nullptr, nullptr, MQTT_AVAIL,
                        1, true, "offline");
    if (ok) {
      mqttUp = true;
      Serial.print(F("MQTT connected to "));
      Serial.println(mqttHost);
      mqtt.publish(MQTT_AVAIL, "online", true);
      mqttPublishDiscovery();
      mqttPublishState();
      lastStatePubMs = millis();
    } else {
      Serial.print(F("MQTT connect failed, state "));
      Serial.println(mqtt.state());
    }
    return;
  }
  mqttUp = true;
  mqtt.loop();
  if (millis() - lastStatePubMs >= 30000) {
    lastStatePubMs = millis();
    mqttPublishState();
  }
  if (lastEventMs != 0 && lastEventMs != lastEventPubMs) {
    lastEventPubMs = lastEventMs;
    String j = "{\"text\":\"" + jsonEscape(lastEventText) + "\"}";
    mqtt.publish(MQTT_LAST, j.c_str(), true);
  }
}

void setup()
{
  Serial.begin(115200);
  Serial.println(kProtoMarker);
  if (SPIFFS.begin(true))
    Serial.println(F("SPIFFS mounted - partner firmware store ready"));
  else
    Serial.println(F("SPIFFS mount FAILED - partner store unavailable"));
  delay(300);
  Serial.println();
  Serial.print(F("MultipassRelayStation-MC stage E (package) v"));
  Serial.println(F(FW_REV));
  Serial.println(F("Bridge + dashboard + MQTT + OTA. App-flash upgrades keep identity/settings."));
  loadSettings();
  adoptWifiCreds();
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

  char lbl1[64], lbl2[64];
  snprintf(lbl1, sizeof(lbl1), "R1 %s (%.3f / %.1f / SF%u)", sideCfg[0].preset,
           sideCfg[0].freqMHz, sideCfg[0].bwKhz, sideCfg[0].sf);
  snprintf(lbl2, sizeof(lbl2), "R2 %s (%.3f / %.1f / SF%u)", sideCfg[1].preset,
           sideCfg[1].freqMHz, sideCfg[1].bwKhz, sideCfg[1].sf);
  bool ok1 = beginRadio(radio1, sideCfg[0], lbl1);
  bool ok2 = beginRadio(radio2, sideCfg[1], lbl2);
  if (ok1) {
    radio1.setPacketReceivedAction(onRx1);
    startRx(radio1, femRx1, "R1");
  }
  if (ok2) {
    radio2.setPacketReceivedAction(onRx2);
    startRx(radio2, femRx2, "R2");
  }
  printHelp();
  if (wifiSsid.length()) {
    Serial.print(F("WiFi: connecting to "));
    Serial.println(wifiSsid);
    wifiStartAttempt();
  } else {
    Serial.println(F("WiFi: not configured - press 'w' to set it up"));
  }
  // Improv: announce the state once Wi-Fi state is known, so a
  // flasher waiting after install (ESP Web Tools allows ~10 s)
  // sees provisioning support. Ready here even with saved creds
  // (the link is not up yet); wifiService announces provisioned
  // the moment the connection lands.
  improvSendState(improvState());
  lastStatsMs = millis();
}

void loop()
{
  ledService();
  dlService();
  wifiService();
  mqttService();
  noiseService();
  advertService();
  serviceQueue();
  if (rebootDueMs && (int32_t)(millis() - rebootDueMs) >= 0)
    ESP.restart();
  if (flag1) {
    flag1 = false;
    if (listen1)
      handleRx(radio1, sideCfg[0], c1, "R1");
    startRx(radio1, femRx1, "R1");
  }
  if (flag2) {
    flag2 = false;
    if (listen2)
      handleRx(radio2, sideCfg[1], c2, "R2");
    startRx(radio2, femRx2, "R2");
  }

  // Drain serial through the Improv parser; non-Improv bytes reach
  // serialChar() (prompts + single-char commands) unchanged. The
  // budget keeps a flooded port from starving the radios; an Improv
  // packet is at most ~140 bytes, well inside one pass.
  for (int budget = 512; budget > 0 && Serial.available(); budget--)
    improvFeed((uint8_t)Serial.read());
  improvService();

  if (millis() - lastStatsMs >= 30000) {
    lastStatsMs = millis();
    printStats();
  }
}
