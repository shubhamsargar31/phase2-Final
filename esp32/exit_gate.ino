/*
 * EXIT GATE ESP8266 FIRMWARE
 * Handles user-specific fingerprint verification at exit gate
 * Uses local fingerprint matching + backend user-specific exit
 * One-time manual enrollment required per user fingerprint
 */

#include <ESP8266WiFi.h>
#include <ESP8266HTTPClient.h>
#include <WiFiClient.h>
#include <ArduinoJson.h>
#include <SoftwareSerial.h>
#include <Adafruit_Fingerprint.h>
#include <Servo.h>
#include <FS.h>
#include <LittleFS.h>

// ====================== CONFIGURATION ======================
const char* WIFI_SSID     = "Samsung A22";  // तुमचा WiFi name update करा
const char* WIFI_PASS     = "987654321";   // तुमचा WiFi password update करा
const char* SERVER_URL    = "http://10.11.61.37:5000";  // तुमचा laptop WiFi IP
const int   GATE_OPEN_MS  = 5000;
const String DEVICE_ID    = "ESP8266-EXIT-01";
const String GATE_TYPE    = "EXIT";  // EXIT gate
// Only a starting/fallback value. The real station is whatever the operator
// selects on the dashboard, fetched by checkHardwareConfig(). This used to be
// 11, which is not a station ID at all (stations.json has 1-8 and 10), so a
// failed config fetch produced a travel record against a nonexistent station.
const int   STATION_ID    = 10;  // Fallback station ID only
// ===========================================================

#define GREEN_LED D1
#define RED_LED   D4
#define BUZZER    D8
#define SERVO_PIN D7

// ---- Gate servo calibration ------------------------------------------------
// GATE_MOVE_MS is how long the arm is given to physically travel one way.
// GATE_HOLD_MS is how long the gate stays open (matches GATE_OPEN_MS above).
// If the gate moves the WRONG way at power-up, swap the two angle values.
// NOTE: only drive the servo from the ESP8266 3V3/5V pin if you have a large
// capacitor across the servo V+/GND. An SG90 stalls at >600mA and browns out
// the ESP8266 (resets, LEDs flicker, servo jerks) - use a separate 5V supply
// with a common ground if the gate behaves erratically.
#define GATE_CLOSED_ANGLE 0
#define GATE_OPEN_ANGLE   90
#define GATE_MOVE_MS      700
#define GATE_HOLD_MS      GATE_OPEN_MS

SoftwareSerial fingerSerial(D5, D6);   // RX, TX
Adafruit_Fingerprint finger = Adafruit_Fingerprint(&fingerSerial);

Servo gateServo;

// Enrollment mode flag
bool enrollmentMode = false;
int currentEnrollId = 1;

// Configuration sync
unsigned long lastConfigCheck = 0;
const unsigned long CONFIG_CHECK_INTERVAL = 5000;  // 5s (also picks up face-gate commands)
int currentStationId = STATION_ID;
String currentStationName = "";

// Automatic fingerprint sync
unsigned long lastSyncCheck = 0;
const unsigned long SYNC_CHECK_INTERVAL = 5000;  // Check every 5 seconds

// ---- Auto-sync state machine (fully automatic, no Serial/manual step) ----
// NOTE ON HARDWARE LIMITS: the R307/AS608 optical sensors used here (via the
// Adafruit_Fingerprint library) do not support transferring the actual
// biometric template wirelessly between two different sensors - only the
// fingerprint ID + owner is synced automatically. The exit gate still needs
// ONE physical touch of the correct finger to build its own local match
// database, but everything around that (detecting the new user, claiming
// the job so no other gate races it, waiting for the finger, retrying on
// failure, confirming back to the server) is now fully automatic - no
// Serial Monitor, no typing an ID, no manual "ENROLL" command required.
bool autoSyncMode = false;
int autoSyncId = 0;
int autoSyncFingerprintId = 0;
String autoSyncUserId = "";
unsigned long autoSyncStartedAt = 0;
const unsigned long AUTO_SYNC_WAIT_MS = 30000;      // give up waiting for the finger after 30s
unsigned long autoSyncCooldownUntil = 0;
const unsigned long AUTO_SYNC_COOLDOWN_MS = 4000;  // short pause so a failing job isn't re-armed instantly
int autoSyncConsecutiveFails = 0;

// The sensor can only hold one person "waiting to be enrolled" at a time, so
// every pending job the server offers has to be treated as a candidate - not
// just the first one. Previously only the head of the queue was ever tried:
// if that one passenger never touched the gate (job for fingerprint 3), the
// gate re-armed it every few seconds forever and the fingerprint queued
// behind it (fingerprint 4) was NEVER enrolled, so the passenger's thumb was
// rejected at the exit. Per-job attempt tracking lets a job that keeps failing
// be parked so the next passenger's fingerprint gets the sensor.
#define SYNC_TRACK_MAX 16
#define SYNC_MAX_ATTEMPTS 3

int syncTrackId[SYNC_TRACK_MAX];
int syncTrackAttempts[SYNC_TRACK_MAX];
int syncTrackCount = 0;

int getSyncAttempts(int syncId)
{
  for (int i = 0; i < syncTrackCount; i++)
    if (syncTrackId[i] == syncId) return syncTrackAttempts[i];
  return 0;
}

void bumpSyncAttempts(int syncId)
{
  for (int i = 0; i < syncTrackCount; i++)
  {
    if (syncTrackId[i] == syncId)
    {
      syncTrackAttempts[i]++;
      return;
    }
  }
  if (syncTrackCount < SYNC_TRACK_MAX)
  {
    syncTrackId[syncTrackCount] = syncId;
    syncTrackAttempts[syncTrackCount] = 1;
    syncTrackCount++;
  }
}

void clearSyncAttempts(int syncId)
{
  for (int i = 0; i < syncTrackCount; i++)
  {
    if (syncTrackId[i] == syncId)
    {
      for (int j = i; j < syncTrackCount - 1; j++)
      {
        syncTrackId[j] = syncTrackId[j + 1];
        syncTrackAttempts[j] = syncTrackAttempts[j + 1];
      }
      syncTrackCount--;
      return;
    }
  }
}

// Set when the pre-enrollment duplicate check matches an existing template, so
// auto-sync can tell "this exact ID is already stored here" (job satisfied)
// apart from "some other finger already lives on this sensor" (job still
// missing - must be retried, not silently marked done).
int lastDuplicateId = 0;

// ================== FINGERPRINT TEMPLATE MATCHING ==================
// The exit and entry gates hold physically different sensors and the sensor's
// own matcher cannot be taught across two devices. So a passenger who is NOT
// enrolled on this gate does not have to be: this gate uploads the template
// of the finger it just scanned and the server works out whose it is, using
// the template captured when they enrolled at the entry gate.
//
// A local match is still tried first - it is instant and needs no network - so
// this only runs for the passengers this gate does not already know.
#define FINGERPRINT_TEMPLATE_BYTES 512

String base64Encode(const uint8_t* data, size_t len)
{
  static const char* table = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
  String out;
  out.reserve(((len + 2) / 3) * 4);

  for (size_t i = 0; i < len; i += 3)
  {
    uint32_t triple = (uint32_t)data[i] << 16;
    if (i + 1 < len) triple |= (uint32_t)data[i + 1] << 8;
    if (i + 2 < len) triple |= (uint32_t)data[i + 2];

    out += table[(triple >> 18) & 0x3F];
    out += table[(triple >> 12) & 0x3F];
    out += (i + 1 < len) ? table[(triple >> 6) & 0x3F] : '=';
    out += (i + 2 < len) ? table[triple & 0x3F] : '=';
  }
  return out;
}

// Reads a single byte from the sensor, giving up after `timeoutMs`.
// Uses unsigned wraparound so millis() rollover is harmless.
bool fingerprintReadByte(uint8_t &out, uint32_t timeoutMs)
{
  uint32_t t0 = millis();
  while ((uint32_t)(millis() - t0) < timeoutMs)
  {
    if (fingerSerial.available())
    {
      out = (uint8_t)fingerSerial.read();
      return true;
    }
    delay(1);
  }
  return false;
}

// Reads one complete packet off the sensor's serial stream and copies up to
// `maxLen` of its payload into `payload`.
//
// The wire format is: 0xEF 0x01, four address bytes, a type byte, a 16-bit
// big-endian length, the payload, then two checksum bytes. Everything is
// consumed - including payload bytes we had no room for, and the checksum -
// so a partial read can never leave the stream misaligned for the next packet.
bool fingerprintReadPacket(uint8_t *payload, uint16_t maxLen, uint16_t &copied, uint32_t timeoutMs)
{
  copied = 0;
  uint8_t b;
  uint32_t t0 = millis();

  // Hunt for the 0xEF 0x01 start code, resynchronising on line noise.
  while ((uint32_t)(millis() - t0) < timeoutMs)
  {
    if (!fingerprintReadByte(b, timeoutMs)) return false;
    if (b != 0xEF) continue;
    if (!fingerprintReadByte(b, 100)) return false;
    if (b != 0x01) continue;   // false start code - keep looking

    for (int i = 0; i < 4; i++)              // address (not used, must be drained)
      if (!fingerprintReadByte(b, 200)) return false;

    uint8_t type;
    if (!fingerprintReadByte(type, 200)) return false;

    uint8_t lenHi, lenLo;
    if (!fingerprintReadByte(lenHi, 200)) return false;
    if (!fingerprintReadByte(lenLo, 200)) return false;
    uint16_t len = ((uint16_t)lenHi << 8) | lenLo;

    if (type != 0x02)                        // not a data packet (e.g. an ACK)
    {
      for (uint16_t i = 0; i < len + 2; i++)
        if (!fingerprintReadByte(b, 200)) return false;
      continue;
    }

    uint16_t n = (len > maxLen) ? maxLen : len;
    for (uint16_t i = 0; i < n; i++)
      if (!fingerprintReadByte(payload[i], 500)) return false;
    copied = n;

    for (uint16_t i = n; i < len; i++)        // payload we had no room for
      if (!fingerprintReadByte(b, 200)) return false;
    for (int i = 0; i < 2; i++)               // 2-byte checksum
      if (!fingerprintReadByte(b, 200)) return false;

    return true;
  }

  return false;
}

// Captures the template of the finger that is on the sensor right now and
// returns it base64-encoded, or "" if the sensor would not hand it over.
//
// A fresh getImage()/image2Tz() is run first so the template is guaranteed to
// belong to the finger currently presented, rather than relying on whatever
// happened to be left in the sensor's buffer.
//
// WHY THIS IS HAND-ROLLED: the installed Adafruit Fingerprint Sensor Library
// is 2.1.4, which has no getTemplate() at all - it was only added in 2.1.6. In
// 2.1.4 getModel() is the command that makes the sensor stream its buffer-1
// template out, and the bytes then have to be read off the serial port by hand.
// The library's getStructuredPacket() cannot be used here: its payload buffer
// is only 64 bytes while the sensor sends 256-byte data packets, so it aborts
// with BADPACKET partway through. Adafruit's own shipped
// show_fingerprint_templates example reads the stream raw for this reason -
// this is a hardened version of that.
String readScannedTemplate()
{
  uint8_t p = finger.getImage();
  if (p != FINGERPRINT_OK)
  {
    Serial.print("Could not capture the finger for server matching (getImage code ");
    Serial.print(p);
    Serial.println(")");
    return "";
  }

  p = finger.image2Tz();
  if (p != FINGERPRINT_OK)
  {
    Serial.print("Could not convert the captured image (image2Tz code ");
    Serial.print(p);
    Serial.println(")");
    return "";
  }

  uint8_t buf[FINGERPRINT_TEMPLATE_BYTES];

  p = finger.getModel();
  if (p != FINGERPRINT_OK)
  {
    Serial.print("WARNING: sensor refused to export the template (code ");
    Serial.print(p);
    Serial.println("). Server-side matching is unavailable on this gate.");
    return "";
  }

  int total = 0;
  while (total < (int)sizeof(buf))
  {
    uint16_t got = 0;
    if (!fingerprintReadPacket(buf + total, (uint16_t)(sizeof(buf) - total), got, 2000))
      break;   // no further packets - whatever arrived is all we will get
    if (got == 0) break;
    total += got;
  }

  if (total < 64)
  {
    Serial.print("WARNING: only ");
    Serial.print(total);
    Serial.println(" template bytes arrived - too few to be usable");
    return "";
  }

  Serial.print("Exported scanned template: ");
  Serial.print(total);
  Serial.println(" bytes");
  return base64Encode(buf, total);
}


// ================== OFFLINE-FIRST SUPPORT ==================
const char* AUTH_CACHE_FILE = "/auth_cache.json";
const char* PENDING_TXN_FILE = "/pending_txn.log";
const unsigned long OFFLINE_SYNC_INTERVAL_MS = 15000;
unsigned long lastOfflineSyncAttempt = 0;
unsigned long offlineEventSeq = 0;
bool serverOnline = false;

struct LocalAuth {
  int fingerprint_id;
  char user_id[24];
  char name[40];
  float balance;
  bool wallet_active;
  bool has_active_travel;
  int active_from_station_id;
  char active_from_station[32];
  char active_entry_time[24];
};
static const int MAX_LOCAL_AUTH = 120;
LocalAuth localAuth[MAX_LOCAL_AUTH];
int localAuthCount = 0;
float localMinBalance = 10.0;
struct FareRule { int from_id; int to_id; float fare; };
static const int MAX_FARES = 120;
FareRule fareRules[MAX_FARES];
int fareRuleCount = 0;
struct StationRec { int id; char name[32]; };
static const int MAX_STATIONS = 40;
StationRec stationRecs[MAX_STATIONS];
int stationRecCount = 0;

String jsonEscape(const String& in) {
  String out; out.reserve(in.length()+8);
  for (size_t i=0;i<in.length();i++){ char c=in[i]; if(c=='\\' || c=='\"'){ out+='\\'; out+=c; } else if(c=='\n'){ out+="\\n"; } else if((uint8_t)c>=32){ out+=c; } }
  return out;
}
String nowTimestamp() { unsigned long ms = millis(); return String("1970-01-01 00:00:00+ms") + String(ms); }
String makeTxnUid(const String& action, int fingerprintId) { offlineEventSeq++; return DEVICE_ID + "-" + action + "-" + String(fingerprintId) + "-" + String(millis()) + "-" + String(offlineEventSeq); }

void saveAuthCacheToFs(const String& payload) { File f = LittleFS.open(AUTH_CACHE_FILE, "w"); if (!f) return; f.print(payload); f.close(); }
String loadAuthCacheFromFs() { if (!LittleFS.exists(AUTH_CACHE_FILE)) return ""; File f = LittleFS.open(AUTH_CACHE_FILE, "r"); if (!f) return ""; String s2=f.readString(); f.close(); return s2; }
const char* stationNameById(int id) { for(int i=0;i<stationRecCount;i++) if(stationRecs[i].id==id) return stationRecs[i].name; return "Unknown"; }
float fareFor(int fromId,int toId){ for(int i=0;i<fareRuleCount;i++) if(fareRules[i].from_id==fromId && fareRules[i].to_id==toId) return fareRules[i].fare; if(fromId==toId) return 10.0; int diff=abs(fromId-toId); if(diff<=0) diff=1; return 10.0 + (diff*10.0); }
LocalAuth* findLocalAuth(int fingerprintId){ for(int i=0;i<localAuthCount;i++) if(localAuth[i].fingerprint_id==fingerprintId) return &localAuth[i]; return NULL; }

void applyBootstrapJson(const String& json) {
  DynamicJsonDocument doc(8192);
  DeserializationError err = deserializeJson(doc, json);
  if (err) { Serial.println("Bootstrap parse failed"); return; }
  localMinBalance = doc["min_balance"] | 10.0;
  localAuthCount = 0;
  JsonArray fps = doc["fingerprints"].as<JsonArray>();
  for (JsonObject fp : fps) {
    if (localAuthCount >= MAX_LOCAL_AUTH) break;
    LocalAuth &a = localAuth[localAuthCount++];
    a.fingerprint_id = fp["fingerprint_id"] | 0;
    String uid = String((const char*)(fp["user_id"] | ""));
    String nm = String((const char*)(fp["name"] | "User"));
    uid.toCharArray(a.user_id, sizeof(a.user_id));
    nm.toCharArray(a.name, sizeof(a.name));
    a.balance = fp["balance"] | 0.0;
    a.wallet_active = fp["wallet_active"] | false;
    a.has_active_travel = fp["has_active_travel"] | false;
    a.active_from_station_id = fp["active_from_station_id"] | 0;
    String fromName = String((const char*)(fp["active_from_station"] | ""));
    String entryTime = String((const char*)(fp["active_entry_time"] | ""));
    fromName.toCharArray(a.active_from_station, sizeof(a.active_from_station));
    entryTime.toCharArray(a.active_entry_time, sizeof(a.active_entry_time));
  }
  fareRuleCount = 0;
  JsonArray fares = doc["fares"].as<JsonArray>();
  for (JsonObject fr : fares) { if (fareRuleCount>=MAX_FARES) break; fareRules[fareRuleCount].from_id=fr["from_station_id"]|0; fareRules[fareRuleCount].to_id=fr["to_station_id"]|0; fareRules[fareRuleCount].fare=fr["fare"]|0.0; fareRuleCount++; }
  stationRecCount = 0;
  JsonArray sts = doc["stations"].as<JsonArray>();
  for (JsonObject st : sts) { if (stationRecCount>=MAX_STATIONS) break; stationRecs[stationRecCount].id=st["id"]|0; String nm=String((const char*)(st["name"]|"")); nm.toCharArray(stationRecs[stationRecCount].name,sizeof(stationRecs[stationRecCount].name)); stationRecCount++; }
  Serial.print("Offline auth cache loaded. users="); Serial.print(localAuthCount); Serial.print(" fares="); Serial.println(fareRuleCount);
}

bool bootstrapFromServer() {
  if (WiFi.status() != WL_CONNECTED) return false;
  HTTPClient http; WiFiClient client;
  String url = String(SERVER_URL) + "/api/gate/bootstrap?device_id=" + DEVICE_ID + "&gate_type=" + GATE_TYPE + "&station_id=" + String(currentStationId);
  http.begin(client, url); http.setTimeout(7000);
  int code = http.GET();
  if (code != 200) { http.end(); return false; }
  String payload = http.getString(); http.end();
  if (payload.length() < 10) return false;
  saveAuthCacheToFs(payload); applyBootstrapJson(payload); serverOnline = true; return true;
}

void queueOfflineEvent(const String& jsonLine) {
  File f = LittleFS.open(PENDING_TXN_FILE, "a"); if (!f) { Serial.println("Failed to open pending txn file"); return; }
  f.println(jsonLine); f.close(); Serial.println("Queued offline event locally: " + jsonLine);
}

bool syncPendingEvents() {
  if (WiFi.status() != WL_CONNECTED) return false;
  if (!LittleFS.exists(PENDING_TXN_FILE)) return bootstrapFromServer();
  File f = LittleFS.open(PENDING_TXN_FILE, "r"); if (!f) return bootstrapFromServer();
  String body = "{\"device_id\":\"" + DEVICE_ID + "\",\"gate_type\":\"" + GATE_TYPE + "\",\"station_id\":" + String(currentStationId) + ",\"events\":[";
  bool first=true; int count=0;
  while (f.available() && count < 30) { String line=f.readStringUntil('\n'); line.trim(); if(line.length()<5) continue; if(!first) body+=","; body+=line; first=false; count++; }
  String rest=""; while(f.available()){ String line=f.readStringUntil('\n'); if(line.length()>2){ rest += line + "\n"; } }
  f.close(); body += "]}";
  if (count==0) { LittleFS.remove(PENDING_TXN_FILE); return bootstrapFromServer(); }
  HTTPClient http; WiFiClient client; String url = String(SERVER_URL) + "/api/gate/sync";
  http.begin(client, url); http.addHeader("Content-Type","application/json"); http.setTimeout(10000);
  int code = http.POST(body); if (code <= 0) { http.end(); serverOnline=false; return false; }
  String resp = http.getString(); http.end();
  DynamicJsonDocument doc(4096); DeserializationError err = deserializeJson(doc, resp);
  if (err || !(doc["success"] | false)) { serverOnline=false; return false; }
  if (rest.length() > 0) { File wf=LittleFS.open(PENDING_TXN_FILE,"w"); if(wf){ wf.print(rest); wf.close(); } } else { LittleFS.remove(PENDING_TXN_FILE); }
  if (!doc["bootstrap"].isNull()) { String boot; serializeJson(doc["bootstrap"], boot); saveAuthCacheToFs(boot); applyBootstrapJson(boot); }
  else { bootstrapFromServer(); }
  serverOnline=true; Serial.print("Offline sync complete. sent="); Serial.println(count); return true;
}

void syncIfOnline(bool force=false) {
  unsigned long nowMs = millis();
  if (!force && (nowMs - lastOfflineSyncAttempt < OFFLINE_SYNC_INTERVAL_MS)) return;
  lastOfflineSyncAttempt = nowMs;
  if (WiFi.status() != WL_CONNECTED) { serverOnline=false; return; }
  if (!syncPendingEvents()) { if (bootstrapFromServer()) serverOnline=true; }
}

bool offlineVerifyExit(int fingerprintId) {
  LocalAuth* a = findLocalAuth(fingerprintId);
  if (!a) { Serial.println("OFFLINE DENY: fingerprint not in local cache"); return false; }
  if (!a->has_active_travel) { Serial.println("OFFLINE DENY: no active travel"); return false; }
  float fare = fareFor(a->active_from_station_id, currentStationId);
  if (a->balance < fare) { Serial.println("OFFLINE DENY: insufficient balance for fare"); return false; }
  String ts = nowTimestamp();
  String txnUid = makeTxnUid("EXIT", fingerprintId);
  String stationName = String(stationNameById(currentStationId));
  String line = "{\"txn_uid\":\"" + txnUid + "\",\"action\":\"EXIT\",\"gate_type\":\"EXIT\",\"gate_id\":\"" + DEVICE_ID + "\",\"device_id\":\"" + DEVICE_ID + "\",\"fingerprint_id\":" + String(fingerprintId) + ",\"user_id\":\"" + String(a->user_id) + "\",\"station_id\":" + String(currentStationId) + ",\"station_name\":\"" + jsonEscape(stationName) + "\",\"timestamp\":\"" + ts + "\",\"fare\":" + String(fare,2) + "}";
  queueOfflineEvent(line);
  a->balance = a->balance - fare;
  a->has_active_travel = false;
  a->active_from_station_id = 0;
  a->active_from_station[0] = 0;
  a->active_entry_time[0] = 0;
  Serial.println("OFFLINE EXIT GRANTED for " + String(a->name) + " fare=" + String(fare,2));
  return true;
}
void setup()
{
  Serial.begin(115200);
  delay(1000);

  pinMode(GREEN_LED, OUTPUT);
  pinMode(RED_LED, OUTPUT);
  pinMode(BUZZER, OUTPUT);

  digitalWrite(GREEN_LED, LOW);
  digitalWrite(RED_LED, LOW);
  digitalWrite(BUZZER, LOW);

  Serial.println("Initializing servo...");
  gateServo.attach(SERVO_PIN);
  delay(50);
  gateServo.write(GATE_CLOSED_ANGLE);
  delay(GATE_MOVE_MS);
  Serial.println("Servo initialized at closed position");

  // Brief calibration sweep so a wrongly-mounted arm is obvious at boot.
  Serial.println("Testing servo movement...");
  gateServo.write(GATE_OPEN_ANGLE);
  delay(GATE_MOVE_MS);
  gateServo.write(GATE_CLOSED_ANGLE);
  delay(GATE_MOVE_MS);
  // De-energize the servo when idle. Leaving it attached holds torque, buzzes
  // and (together with the WiFi current) is the usual cause of a jittering
  // gate and unstable LEDs on ESP8266.
  gateServo.detach();
  Serial.println("Servo test complete - parked at closed");

  Serial.println("Initializing fingerprint sensor...");
  finger.begin(57600);
  
  Serial.println("Verifying fingerprint sensor password...");
  if (finger.verifyPassword())
  {
    Serial.println("==================================");
    Serial.println("Fingerprint Sensor Ready");
    Serial.println("==================================");
    Serial.println("Sensor baud rate: 57600");
    Serial.println("Sensor communication: OK");
  }
  else
  {
    Serial.println("==================================");
    Serial.println("Fingerprint Sensor NOT Found!");
    Serial.println("==================================");
    Serial.println("Check RX/TX pins: D6(RX), D5(TX)");
    Serial.println("Check sensor power connection");
    while (1);
  }

  // Connect to WiFi
  Serial.println("Connecting to WiFi...");
  WiFi.begin(WIFI_SSID, WIFI_PASS);
  
  int attempts = 0;
  while (WiFi.status() != WL_CONNECTED && attempts < 30)
  {
    delay(500);
    Serial.print(".");
    attempts++;
  }
  
  if (WiFi.status() == WL_CONNECTED)
  {
    Serial.println("\nWiFi Connected!");
    Serial.print("IP Address: ");
    Serial.println(WiFi.localIP());
    
    // Register device with backend
    registerDevice();
  }
  else
  {
    Serial.println("\nWiFi Connection Failed!");
  }

  if (LittleFS.begin()) {
    Serial.println("LittleFS mounted");
    String cached = loadAuthCacheFromFs();
    if (cached.length() > 10) { applyBootstrapJson(cached); Serial.println("Loaded offline auth cache from flash"); }
  } else {
    Serial.println("LittleFS mount failed - offline cache unavailable");
  }
  if (WiFi.status() == WL_CONNECTED) { bootstrapFromServer(); syncPendingEvents(); }
  else { Serial.println("OFFLINE MODE: local cache active. New registrations/sync disabled until server online."); }
  Serial.println("EXIT GATE System Ready - User-Specific Automatic Mode");
  Serial.println("Fingerprint sync to this gate is fully automatic - no commands needed");

  // Tell the backend what this sensor already holds. Any outstanding sync job
  // for one of these IDs is closed immediately, so a job that was already
  // satisfied (lost confirm, manual enrollment, sensor left populated from a
  // previous run) cannot re-arm forever and block newer fingerprints.
  if (WiFi.status() == WL_CONNECTED)
  {
    reportLocalFingerprints();
  }
}

// Poll server for face-auth gate command (ESP32-CAM verifies; ESP8266 controls gate)
void checkGateCommand() {
  if (WiFi.status() != WL_CONNECTED) return;
  HTTPClient http; WiFiClient client;
  String url = String(SERVER_URL) + "/api/hardware/gate_command?device_id=" + DEVICE_ID + "&gate_type=" + GATE_TYPE + "&station_id=" + String(currentStationId);
  http.begin(client, url);
  http.setTimeout(5000);
  int code = http.GET();
  if (code > 0) {
    String response = http.getString();
    StaticJsonDocument<384> doc;
    DeserializationError err = deserializeJson(doc, response);
    if (!err && !doc["gate_command"].isNull()) {
      bool openGate = doc["gate_command"]["open_gate"] | false;
      const char* cmdAction = doc["gate_command"]["action"] | "";
      const char* cmdSource = doc["gate_command"]["source"] | "";
      const char* cmdUser = doc["gate_command"]["user_name"] | "";
      Serial.println("GATE COMMAND (server):");
      Serial.print("  source="); Serial.println(cmdSource);
      Serial.print("  action="); Serial.println(cmdAction);
      Serial.print("  user="); Serial.println(cmdUser);
      if (openGate) { Serial.println("  GRANTED -> open gate"); accessGranted(); }
      else { Serial.println("  DENIED -> keep closed"); accessDenied(); }
    }
  }
  http.end();
}

void loop()
{
  // Face-verified users: server queues command, ESP8266 executes servo/buzzer.
  static unsigned long lastGateCmdPoll = 0;
  if (millis() - lastGateCmdPoll > 2000) { lastGateCmdPoll = millis(); checkGateCommand(); }

  // Check for enrollment mode activation via Serial (for operator - one-time setup)
  if (Serial.available())
  {
    String command = Serial.readStringUntil('\n');
    command.trim();
    
    if (command == "ENROLL")
    {
      Serial.println("Enter fingerprint ID to enroll: ");
      while(!Serial.available()) delay(100);
      String idStr = Serial.readStringUntil('\n');
      idStr.trim();
      currentEnrollId = idStr.toInt();
      
      if (currentEnrollId > 0)
      {
        Serial.println("Starting enrollment for ID: " + String(currentEnrollId));
        Serial.println("This is a ONE-TIME setup for automatic exit");
        startEnrollmentMode();
      }
      else
      {
        Serial.println("Invalid fingerprint ID");
      }
    }
    else if (command == "VERIFY")
    {
      enrollmentMode = false;
      Serial.println("Mode: Verification");
    }
    else if (command == "DELETE ALL")
    {
      // Needed because this gate keeps its own local copy of each print, so
      // wiping the server database alone would leave this sensor still
      // recognising thumbs that no longer have an account.
      enrollmentMode = false;
      deleteAllFingerprints();
    }
    else if (command.startsWith("DELETE "))
    {
      enrollmentMode = false;
      String arg = command.substring(6);
      arg.trim();
      int id = arg.toInt();
      if (id > 0)
      {
        deleteFingerprint(id);
      }
      else
      {
        Serial.println("Invalid fingerprint ID. Usage: DELETE <id> or DELETE ALL");
      }
    }
    else if (command == "COUNT")
    {
      countFingerprints();
    }
  }
  
  // Check for pending sync requests every 5 seconds (only when idle - never
  // interrupt a manual enrollment or an auto-sync already in progress)
  if (!enrollmentMode && !autoSyncMode &&
      millis() - lastSyncCheck > SYNC_CHECK_INTERVAL &&
      millis() > autoSyncCooldownUntil)
  {
    lastSyncCheck = millis();
    checkPendingSyncs();
  }
  
  // Check for configuration changes every 10 seconds
  if (millis() - lastConfigCheck > CONFIG_CHECK_INTERVAL)
  {
    lastConfigCheck = millis();
    checkConfiguration();
  }
  
  if (enrollmentMode)
  {
    handleEnrollment();
  }
  else if (autoSyncMode)
  {
    handleAutoSync();
  }
  else
  {
    // Main verification loop
    checkFingerprint();
  }
}

// ================== DEVICE REGISTRATION ==================
void registerDevice()
{
  if (WiFi.status() != WL_CONNECTED)
  {
    Serial.println("WiFi not connected - skipping device registration");
    return;
  }

  HTTPClient http;
  WiFiClient client;
  String url = String(SERVER_URL) + "/api/device/register";
  
  Serial.println("Registering device with backend...");
  Serial.print("URL: ");
  Serial.println(url);
  
  http.begin(client, url);
  http.addHeader("Content-Type", "application/json");
  http.setTimeout(10000);

  StaticJsonDocument<200> doc;
  doc["device_id"] = DEVICE_ID;
  doc["type"] = "GATE";
  doc["gate_type"] = GATE_TYPE;
  doc["station"] = "Exit Station";

  String jsonString;
  serializeJson(doc, jsonString);

  Serial.print("Registration payload: ");
  Serial.println(jsonString);
  
  int httpResponseCode = http.POST(jsonString);
  
  Serial.print("HTTP Response Code: ");
  Serial.println(httpResponseCode);
  
  if (httpResponseCode > 0)
  {
    String response = http.getString();
    Serial.println("Backend Response: " + response);
  }
  else
  {
    Serial.println("HTTP POST Failed: " + String(httpResponseCode));
  }
  
  http.end();
}

// ================== CHECK CONFIGURATION ==================
void checkConfiguration()
{
  if (WiFi.status() != WL_CONNECTED)
  {
    Serial.println("WiFi not connected - skipping configuration check");
    return;
  }

  HTTPClient http;
  WiFiClient client;
  String url = String(SERVER_URL) + "/api/hardware/config?device_id=" + DEVICE_ID + "&gate_type=" + GATE_TYPE;
  
  Serial.println("Checking configuration from backend...");
  Serial.print("URL: ");
  Serial.println(url);
  
  http.begin(client, url);
  http.addHeader("Content-Type", "application/json");
  http.setTimeout(5000);

  int httpResponseCode = http.GET();
  
  Serial.print("HTTP Response Code: ");
  Serial.println(httpResponseCode);
  
  if (httpResponseCode > 0)
  {
    String response = http.getString();
    Serial.println("Backend Response: " + response);
    
    StaticJsonDocument<512> responseDoc;
    DeserializationError error = deserializeJson(responseDoc, response);
    
    if (!error)
    {
      int new_station_id = responseDoc["assigned_station_id"] | STATION_ID;
      String new_station_name = responseDoc["assigned_station_name"] | "";
      
      Serial.println("==================================");
      Serial.println("CONFIGURATION CHECK");
      Serial.println("==================================");
      Serial.print("Current Station ID: ");
      Serial.println(currentStationId);
      Serial.print("New Station ID: ");
      Serial.println(new_station_id);
      Serial.print("Current Station Name: ");
      Serial.println(currentStationName);
      Serial.print("New Station Name: ");
      Serial.println(new_station_name);
      
      if (new_station_id != currentStationId || new_station_name != currentStationName)
      {
        Serial.println("==================================");
        Serial.println("CONFIGURATION CHANGED!");
        Serial.println("==================================");
        Serial.print("Operator changed station to: ");
        Serial.println(new_station_name);
        
        // Update local configuration
        currentStationId = new_station_id;
        currentStationName = new_station_name;
        
        Serial.println("Local configuration updated successfully");
        Serial.println("==================================");
      }
      else
      {
        Serial.println("Configuration unchanged - No operator changes detected");
      }

      // Face verification is done by ESP32-CAM (server-side). Server decides pass/fail.
      // ESP8266 executes gate/LED/buzzer only from this server command.
      if (!responseDoc["gate_command"].isNull()) {
        bool openGate = responseDoc["gate_command"]["open_gate"] | false;
        const char* cmdAction = responseDoc["gate_command"]["action"] | "";
        const char* cmdSource = responseDoc["gate_command"]["source"] | "";
        const char* cmdUser = responseDoc["gate_command"]["user_name"] | "";
        Serial.println("REMOTE GATE COMMAND RECEIVED (server-decided)");
        Serial.print("  source="); Serial.println(cmdSource);
        Serial.print("  action="); Serial.println(cmdAction);
        Serial.print("  user="); Serial.println(cmdUser);
        if (openGate) {
          Serial.println("  result=GRANTED -> opening gate");
          accessGranted();
        } else {
          Serial.println("  result=DENIED -> keeping gate closed");
          accessDenied();
        }
      }
    }
    else
    {
      Serial.println("JSON Parse Error: " + String(error.c_str()));
    }
  }
  else
  {
    Serial.println("HTTP GET Failed: " + String(httpResponseCode));
    Serial.println("Error: " + http.errorToString(httpResponseCode));
  }
  
  http.end();
}

// ================== AUTOMATIC SYNC CHECK ==================
// Polls the backend for fingerprints that were enrolled at the entry gate
// and are waiting to be mirrored onto this exit gate. Every pending job is
// examined (not just the first one) so that a job belonging to a passenger
// who never comes to this gate cannot starve everybody queued behind it. A job
// is CLAIMED before it is armed, so no other exit gate races it, and a job
// that has already failed SYNC_MAX_ATTEMPTS times is DEFERRED server-side
// instead of being retried forever.
void checkPendingSyncs()
{
  if (WiFi.status() != WL_CONNECTED)
  {
    Serial.println("WiFi not connected - skipping sync check");
    return;
  }

  HTTPClient http;
  WiFiClient client;
  String url = String(SERVER_URL) + "/api/sync/pending/" + DEVICE_ID;

  http.begin(client, url);
  http.addHeader("Content-Type", "application/json");
  http.setTimeout(10000);

  int httpResponseCode = http.GET();

  if (httpResponseCode <= 0)
  {
    Serial.println("Sync check HTTP GET failed: " + String(httpResponseCode));
    http.end();
    return;
  }

  String response = http.getString();
  http.end();

  StaticJsonDocument<1024> responseDoc;
  DeserializationError error = deserializeJson(responseDoc, response);

  if (error)
  {
    Serial.println("Sync check JSON parse error: " + String(error.c_str()));
    return;
  }

  bool success = responseDoc["success"] | false;
  if (!success) return;

  JsonArray pendingSyncs = responseDoc["pending_syncs"];
  if (pendingSyncs.size() == 0) return;

  // Walk the whole queue and take the first job we can actually claim. A
  // failed claim must NOT abort the loop - the next job may be perfectly
  // claimable, and it is the one that unlocks the waiting passenger.
  for (int i = 0; i < (int)pendingSyncs.size(); i++)
  {
    JsonObject job = pendingSyncs[i];
    int sync_id = job["id"];
    int fingerprint_id = job["fingerprint_id"];
    const char* user_id = job["user_id"] | "";
    const char* user_name = job["user_name"] | "Unknown";

    int attempts = getSyncAttempts(sync_id);

    if (attempts >= SYNC_MAX_ATTEMPTS)
    {
      Serial.print("Sync job ");
      Serial.print(sync_id);
      Serial.print(" (fingerprint ");
      Serial.print(fingerprint_id);
      Serial.println(") has no luck after several tries - asking server to park it so it stops blocking the queue");
      deferSyncJob(sync_id, "no_finger_after_several_attempts");
      clearSyncAttempts(sync_id);
      continue;
    }

    Serial.println("==================================");
    Serial.println("NEW FINGERPRINT READY TO SYNC");
    Serial.print("Sync job: "); Serial.println(sync_id);
    Serial.print("Fingerprint ID: "); Serial.println(fingerprint_id);
    Serial.print("User: "); Serial.println(user_name);
    Serial.print("Previous failed attempts: "); Serial.println(attempts);
    Serial.println("Claiming this sync job...");
    Serial.println("==================================");

    if (!claimSyncJob(sync_id, fingerprint_id, user_id))
    {
      Serial.println("Could not claim this job (already claimed elsewhere) - trying the next pending job");
      continue;
    }

    // Successfully claimed - arm auto-sync mode. No Serial/manual input needed.
    autoSyncMode = true;
    autoSyncId = sync_id;
    autoSyncFingerprintId = fingerprint_id;
    autoSyncUserId = String(user_id);
    autoSyncStartedAt = millis();

    Serial.println("==================================");
    Serial.print("AUTO-SYNC ARMED for fingerprint ID ");
    Serial.println(fingerprint_id);
    Serial.print("Waiting for ");
    Serial.print(user_name);
    Serial.println(" to place the SAME finger once at this gate to finish setup...");
    Serial.println("(No commands needed - fully automatic)");
    Serial.println("==================================");

    // Slow triple green blink = "waiting for a specific finger"
    for (int b = 0; b < 3; b++)
    {
      digitalWrite(GREEN_LED, HIGH);
      delay(150);
      digitalWrite(GREEN_LED, LOW);
      delay(150);
    }
    return;
  }
}

// Asks the server to park a job that has been attempted too often. The job is
// not lost - it is simply not offered on the poll endpoint any more, so it
// cannot monopolise the sensor.
void deferSyncJob(int sync_id, const char *reason)
{
  if (WiFi.status() != WL_CONNECTED) return;

  HTTPClient http;
  WiFiClient client;
  String url = String(SERVER_URL) + "/api/sync/defer";

  http.begin(client, url);
  http.addHeader("Content-Type", "application/json");
  http.setTimeout(10000);

  StaticJsonDocument<128> doc;
  doc["sync_id"] = sync_id;
  doc["device_id"] = DEVICE_ID;
  doc["reason"] = reason;

  String payload;
  serializeJson(doc, payload);

  int httpResponseCode = http.POST(payload);
  if (httpResponseCode > 0)
  {
    Serial.println("Defer response: " + http.getString());
  }
  else
  {
    Serial.println("Defer HTTP error: " + String(httpResponseCode));
  }
  http.end();
}

// Asks the server to un-park every job it had deferred for this gate. Called
// when a finger is presented that the local sensor cannot match - the person
// standing there is by definition the owner of the parked job, so it is worth
// another attempt immediately.
void nudgeSyncQueue()
{
  if (WiFi.status() != WL_CONNECTED) return;

  HTTPClient http;
  WiFiClient client;
  String url = String(SERVER_URL) + "/api/sync/nudge";

  http.begin(client, url);
  http.addHeader("Content-Type", "application/json");
  http.setTimeout(10000);

  StaticJsonDocument<64> doc;
  doc["device_id"] = DEVICE_ID;

  String payload;
  serializeJson(doc, payload);

  int httpResponseCode = http.POST(payload);
  if (httpResponseCode > 0)
  {
    Serial.println("Nudge response: " + http.getString());
  }
  else
  {
    Serial.println("Nudge HTTP error: " + String(httpResponseCode));
  }
  http.end();
}

// Tells the backend which fingerprint IDs are physically stored in this
// gate's sensor. The server uses that to close any outstanding sync job whose
// fingerprint is already here - without it a job whose confirm response was
// lost (or that was satisfied manually) is re-armed on every poll cycle
// forever and starves every newer fingerprint queued behind it.
void reportLocalFingerprints()
{
  if (WiFi.status() != WL_CONNECTED) return;

  String ids = "";
  for (int i = 1; i <= 127; i++)
  {
    if (finger.loadModel(i))
    {
      if (ids.length() > 0) ids += ",";
      ids += String(i);
    }
  }

  Serial.print("Reporting local fingerprint IDs to backend: [");
  Serial.print(ids);
  Serial.println("]");

  HTTPClient http;
  WiFiClient client;
  String url = String(SERVER_URL) + "/api/sync/report_local";

  http.begin(client, url);
  http.addHeader("Content-Type", "application/json");
  http.setTimeout(10000);

  StaticJsonDocument<512> doc;
  doc["device_id"] = DEVICE_ID;
  doc["fingerprint_ids"] = ids;

  String payload;
  serializeJson(doc, payload);

  int httpResponseCode = http.POST(payload);
  if (httpResponseCode > 0)
  {
    Serial.println("Report local response: " + http.getString());
  }
  else
  {
    Serial.println("Report local HTTP error: " + String(httpResponseCode));
  }
  http.end();
}

bool claimSyncJob(int sync_id, int fingerprint_id, const String &user_id)
{
  if (WiFi.status() != WL_CONNECTED) return false;

  HTTPClient http;
  WiFiClient client;
  String url = String(SERVER_URL) + "/api/sync/claim";

  http.begin(client, url);
  http.addHeader("Content-Type", "application/json");
  http.setTimeout(10000);

  StaticJsonDocument<128> doc;
  doc["sync_id"] = sync_id;
  doc["device_id"] = DEVICE_ID;

  String payload;
  serializeJson(doc, payload);

  int httpResponseCode = http.POST(payload);
  bool ok = (httpResponseCode == 200);

  if (httpResponseCode > 0)
  {
    Serial.println("Claim response: " + http.getString());
  }
  else
  {
    Serial.println("Claim HTTP error: " + String(httpResponseCode));
  }

  http.end();
  return ok;
}

// Reports the outcome of an auto-sync attempt back to the server.
// status = "completed" -> job is done, will never be offered again.
// status = "pending"   -> release the claim so it goes back in the queue
//                         and can be retried (e.g. finger never showed up).
void sendSyncResult(int fingerprint_id, const char *status)
{
  if (WiFi.status() != WL_CONNECTED) return;

  HTTPClient http;
  WiFiClient client;
  String url = String(SERVER_URL) + "/api/sync/confirm";

  http.begin(client, url);
  http.addHeader("Content-Type", "application/json");
  http.setTimeout(10000);

  StaticJsonDocument<128> doc;
  doc["fingerprint_id"] = fingerprint_id;
  doc["device_id"] = DEVICE_ID;
  doc["sync_status"] = status;

  String payload;
  serializeJson(doc, payload);

  int httpResponseCode = http.POST(payload);
  if (httpResponseCode > 0)
  {
    Serial.println("Sync confirm response: " + http.getString());
  }
  else
  {
    Serial.println("Sync confirm HTTP error: " + String(httpResponseCode));
  }
  http.end();
}

// Runs every main-loop pass while autoSyncMode is active. Does a single
// NON-BLOCKING check for a finger so it doesn't freeze normal passenger
// verification while waiting - only when a finger is actually detected
// does it fall into the (proven, unchanged) blocking enrollFingerprintWithId()
// routine already used for manual enrollment.
void handleAutoSync()
{
  uint8_t p = finger.getImage();

  if (p == FINGERPRINT_NOFINGER)
  {
    if (millis() - autoSyncStartedAt > AUTO_SYNC_WAIT_MS)
    {
      Serial.print("Auto-sync: timed out waiting for the finger for fingerprint ID ");
      Serial.print(autoSyncFingerprintId);
      Serial.println(" - releasing the claim, a later poll will try other queued fingerprints first");
      sendSyncResult(autoSyncFingerprintId, "pending");  // release claim
      autoSyncMode = false;
      bumpSyncAttempts(autoSyncId);
      autoSyncCooldownUntil = millis() + AUTO_SYNC_COOLDOWN_MS;
    }
    return;  // don't block - just try again on the next loop() pass
  }

  // A finger is present - run it through the normal (blocking) enrollment
  // flow, storing it at the SAME fingerprint_id the entry gate assigned.
  Serial.println("Auto-sync: finger detected, enrolling to match entry gate ID...");
  lastDuplicateId = 0;
  int id = enrollFingerprintWithId(autoSyncFingerprintId);

  if (id > 0)
  {
    Serial.print("Auto-sync SUCCESS - fingerprint ID ");
    Serial.print(id);
    Serial.println(" is now stored on this exit gate. No re-scan will ever be needed for this user again.");
    sendSyncResult(autoSyncFingerprintId, "completed");
    clearSyncAttempts(autoSyncId);
    autoSyncConsecutiveFails = 0;

    // Tell the server straight away so a lost confirm response can never send
    // this gate back into an endless re-enrollment loop for the same finger.
    reportLocalFingerprints();

    digitalWrite(GREEN_LED, HIGH);
    for (int i = 0; i < 2; i++) { digitalWrite(BUZZER, HIGH); delay(150); digitalWrite(BUZZER, LOW); delay(150); }
    digitalWrite(GREEN_LED, LOW);
  }
  else if (id == -2 && lastDuplicateId == autoSyncFingerprintId)
  {
    // The sensor already holds THIS exact fingerprint under the very ID the
    // entry gate assigned, so the job is genuinely satisfied.
    Serial.print("Auto-sync: fingerprint ID ");
    Serial.print(autoSyncFingerprintId);
    Serial.println(" is already stored on this exit gate - marking synced.");
    sendSyncResult(autoSyncFingerprintId, "completed");
    clearSyncAttempts(autoSyncId);
    autoSyncConsecutiveFails = 0;
  }
  else if (id == -2)
  {
    // A DIFFERENT finger already occupies this sensor, so the fingerprint we
    // actually need is still missing. This must NOT be reported as completed -
    // that was silently stranding the passenger whose exit would then be
    // refused forever. Release and retry later.
    Serial.print("Auto-sync: a different fingerprint is already stored here (local ID ");
    Serial.print(lastDuplicateId);
    Serial.print("), fingerprint ID ");
    Serial.print(autoSyncFingerprintId);
    Serial.println(" is still missing - will retry.");
    sendSyncResult(autoSyncFingerprintId, "pending");
    bumpSyncAttempts(autoSyncId);
    autoSyncConsecutiveFails++;
  }
  else
  {
    Serial.println("Auto-sync FAILED this attempt (bad scan) - will retry");
    sendSyncResult(autoSyncFingerprintId, "pending");
    bumpSyncAttempts(autoSyncId);
    autoSyncConsecutiveFails++;
  }

  autoSyncMode = false;
  autoSyncCooldownUntil = millis() + AUTO_SYNC_COOLDOWN_MS;
}

// ================== FINGERPRINT VERIFICATION ==================
void checkFingerprint()
{
  Serial.println("=== EXIT GATE USER-SPECIFIC AUTOMATIC VERIFICATION ===");
  Serial.println("MODE: Local Fingerprint Matching + Backend User-Specific Exit");
  Serial.println("Same fingerprint = Same user = User-specific exit");
  uint8_t p;

  // Step 1: Get fingerprint image with retries
  int attempts = 0;
  while (attempts < 30) {
    p = finger.getImage();
    
    if (p == FINGERPRINT_NOFINGER) {
      return; // No finger present, continue waiting
    }
    
    if (p == FINGERPRINT_OK) {
      Serial.println("Step 1: Fingerprint image captured");
      break;
    }
    
    // Handle specific error codes
    Serial.print("Step 1: Error code ");
    Serial.println(p);
    
    if (p == FINGERPRINT_PACKETRECIEVEERR) {
      Serial.println("Communication error - retrying");
    } else if (p == FINGERPRINT_IMAGEFAIL) {
      Serial.println("Imaging error - retrying");
    } else {
      Serial.println("Unknown error - retrying");
    }
    
    delay(100);
    attempts++;
  }
  
  if (p != FINGERPRINT_OK) {
    Serial.println("Step 1 Failed: Image capture timeout after 30 attempts");
    return;
  }

  // Step 2: Convert image to feature template
  p = finger.image2Tz();
  if (p != FINGERPRINT_OK)
  {
    Serial.print("Step 2 Failed: Image conversion - Error code ");
    Serial.println(p);
    
    if (p == FINGERPRINT_IMAGEMESS) {
      Serial.println("Image too messy - please place finger properly");
    } else if (p == FINGERPRINT_FEATUREFAIL) {
      Serial.println("Could not extract features - please try again");
    } else if (p == FINGERPRINT_INVALIDIMAGE) {
      Serial.println("Invalid image - please try again");
    }
    
    delay(1000);
    return;
  }
  Serial.println("Step 2: Image converted to feature template successfully");

  // Step 3: Search fingerprint in local database to get fingerprint ID
  Serial.println("Step 3: Searching fingerprint in local database...");
  p = finger.fingerFastSearch();

  if (p == FINGERPRINT_OK)
  {
    Serial.print("Step 3: Fingerprint MATCHED - ID: ");
    Serial.println(finger.fingerID);
    Serial.print("Confidence Score: ");
    Serial.println(finger.confidence);
    
    // Validate confidence score
    if (finger.confidence < 60) {
      Serial.println("WARNING: Low confidence score - may be false match");
    } else {
      Serial.println("Good confidence score - reliable match");
    }

    // Fingerprint found in sensor - send fingerprint ID to backend for user-specific verification
    Serial.println("Registered fingerprint detected - Sending fingerprint ID to backend for user-specific exit...");
    verifyWithBackend(finger.fingerID);
  }
  else if (p == FINGERPRINT_NOTFOUND)
  {
    Serial.println("Step 3: Fingerprint NOT FOUND in local sensor database");
    Serial.println("This passenger is not enrolled on this gate");

    // Offline-first: if server is down, we cannot do server-side template matching.
    // Keep gate functional for locally enrolled fingerprints only.
    if (WiFi.status() != WL_CONNECTED) {
      Serial.println("OFFLINE: cannot identify unknown fingerprint without server. Local enrolled fingerprints still work.");
      accessDenied();
      return;
    }

    // Do not just refuse. The template of the finger that is on the sensor
    // right now is still in the buffer, and the server holds a template for
    // everyone who enrolled at the entry gate. Upload it and let the server
    // identify the passenger - this is what lets a new thumb user board and
    // exit normally without ever being enrolled at this gate.
    if (matchWithBackend())
    {
      // Server matched the passenger and completed their exit.
      return;
    }

    Serial.println("This fingerprint cannot be used for exit");
    // Fallback: if the server has never seen this finger, the passenger simply
    // has not enrolled yet. Ask the server to re-queue so a later press can
    // enrol them, rather than leaving them stuck at a flat denial.
    Serial.println("Requesting an immediate sync retry for this gate...");
    nudgeSyncQueue();
    lastSyncCheck = millis() - SYNC_CHECK_INTERVAL;  // poll again on the next loop pass
    accessDenied();
  }
  else
  {
    Serial.print("Step 3 Failed: Search error - Error code ");
    Serial.println(p);
    
    if (p == FINGERPRINT_PACKETRECIEVEERR) {
      Serial.println("Communication error during search");
    } else if (p == FINGERPRINT_UPLOADFAIL) {
      Serial.println("Database upload failed");
    }
    
    accessDenied();
  }
}

// ================== SERVER-SIDE FINGERPRINT MATCH ==================
// Uploads the template currently sitting in the sensor's buffer (i.e. the
// finger that was just scanned) and asks the server whose finger it is. The
// server compares it against the templates captured when each user enrolled at
// the entry gate, and on a confident match runs the normal user-specific exit
// so travel history, fare and wallet are updated exactly as usual.
//
// Returns true when the server granted the exit (gate already handled).
bool matchWithBackend()
{
  Serial.println("Not known to this gate - asking the server to identify this finger...");

  if (WiFi.status() != WL_CONNECTED)
  {
    Serial.println("WiFi not connected - cannot ask the server to identify this finger");
    return false;
  }

  String templateB64 = readScannedTemplate();
  if (templateB64.length() == 0)
  {
    Serial.println("No template available - cannot identify this passenger");
    return false;
  }

  HTTPClient http;
  WiFiClient client;
  String url = String(SERVER_URL) + "/api/fingerprint/match";

  http.begin(client, url);
  http.addHeader("Content-Type", "application/json");
  http.setTimeout(15000);

  // Heap-allocated: a base64 template plus the rest of the payload is well
  // beyond a safe stack allocation on this module.
  DynamicJsonDocument doc(1600);
  doc["template_data"] = templateB64;
  doc["action"] = "EXIT";
  doc["station_id"] = currentStationId;
  doc["station_name"] = currentStationName;
  doc["device_id"] = DEVICE_ID;

  String payload;
  serializeJson(doc, payload);

  int httpResponseCode = http.POST(payload);

  if (httpResponseCode <= 0)
  {
    Serial.print("Server match request failed: ");
    Serial.println(httpResponseCode);
    http.end();
    return false;
  }

  String response = http.getString();
  http.end();

  Serial.print("Server response: ");
  Serial.println(response);

  DynamicJsonDocument responseDoc(768);
  if (deserializeJson(responseDoc, response))
  {
    Serial.println("Could not parse the server's reply");
    return false;
  }

  // Open only when the backend explicitly reports an authorization grant.
  // Some successful API responses may omit gate_open, so explicit access/status
  // grant signals are accepted as well.
  const char* accessField = responseDoc["access"] | "";
  const char* statusField = responseDoc["status"] | "";
  bool successField = responseDoc["success"] | false;
  bool gateOpen = responseDoc["gate_open"] | false;
  const char* userName = responseDoc["user_name"] | "";
  float score = responseDoc["match_score"] | 0.0;

  bool granted = (strcmp(accessField, "granted") == 0)
                 || (successField && (strcmp(statusField, "success") == 0
                                   || strcmp(statusField, "matched") == 0))
                 || (successField && gateOpen);

  if (granted)
  {
    Serial.print("Server identified this finger as ");
    Serial.print(userName);
    Serial.print(" (match score ");
    Serial.print(score);
    Serial.println(") - Exit granted");
    accessGranted();
    return true;
  }

  Serial.print("Server did not identify this finger (");
  Serial.print(responseDoc["message"] | "no match");
  if (score > 0) {
    Serial.print(", closest score ");
    Serial.print(score);
  }
  Serial.println(")");
  return false;
}

void verifyWithBackend(int fingerprintId)
{
  Serial.println("=== USER-SPECIFIC BACKEND VERIFICATION (offline-first) ===");
  Serial.print("Fingerprint ID: "); Serial.println(fingerprintId);
  Serial.print("Using Station ID: "); Serial.println(currentStationId);
  Serial.print("Station Name: "); Serial.println(currentStationName);

  if (WiFi.status() == WL_CONNECTED)
  {
    HTTPClient http;
    WiFiClient client;
    String url = String(SERVER_URL) + "/api/fingerprint/verify_auto";
    Serial.println("Connecting to backend...");
    Serial.print("URL: "); Serial.println(url);
    http.begin(client, url);
    http.addHeader("Content-Type", "application/json");
    http.setTimeout(6000);

    StaticJsonDocument<256> doc;
    doc["fingerprint_id"] = fingerprintId;
    doc["action"] = "EXIT";
    doc["station_id"] = currentStationId;
    doc["station_name"] = currentStationName;
    doc["device_id"] = DEVICE_ID;
    doc["auto_mode"] = true;
    doc["offline_capable"] = true;

    String jsonString;
    serializeJson(doc, jsonString);
    Serial.print("Request payload: "); Serial.println(jsonString);
    int httpResponseCode = http.POST(jsonString);

    if (httpResponseCode > 0)
    {
      String response = http.getString();
      Serial.println("Backend Response: " + response);
      http.end();
      serverOnline = true;
      StaticJsonDocument<768> responseDoc;
      DeserializationError error = deserializeJson(responseDoc, response);
      if (!error)
      {
        const char* accessField = responseDoc["access"] | "";
        const char* statusField = responseDoc["status"] | "";
        bool successField = responseDoc["success"] | false;
        bool gateOpen = responseDoc["gate_open"] | false;
        bool granted = (strcmp(accessField, "granted") == 0)
                       || (successField && (strcmp(statusField, "success") == 0 || strcmp(statusField, "matched") == 0))
                       || (successField && gateOpen);
        Serial.print("Backend Access: "); Serial.println(accessField);
        Serial.print("Gate Open: "); Serial.println(gateOpen ? "true" : "false");
        if (granted) { Serial.println("Backend: Access Granted"); accessGranted(); return; }
        else { Serial.println("Backend: Access Denied"); accessDenied(); return; }
      } else {
        Serial.println("JSON parse error - falling back to offline verification");
      }
    }
    else
    {
      Serial.print("HTTP Error: "); Serial.println(httpResponseCode);
      http.end();
      serverOnline = false;
      Serial.println("Server unreachable - falling back to offline verification");
    }
  }
  else
  {
    Serial.println("WiFi not connected - offline verification mode");
    serverOnline = false;
  }

  if (offlineVerifyExit(fingerprintId)) { accessGranted(); }
  else { accessDenied(); }
}

// ================== ENROLLMENT MODE (One-Time Setup) ==================
void startEnrollmentMode()
{
  enrollmentMode = true;
  Serial.println("Mode: Enrollment (One-Time Setup)");
  Serial.println("Place finger for enrollment...");
  Serial.print("Target fingerprint ID: ");
  Serial.println(currentEnrollId);
  
  // Ensure LEDs are off before starting
  digitalWrite(GREEN_LED, LOW);
  digitalWrite(RED_LED, LOW);
  
  // Green LED blinks to indicate enrollment mode is active
  digitalWrite(GREEN_LED, HIGH);
  delay(200);
  digitalWrite(GREEN_LED, LOW);
  delay(200);
  digitalWrite(GREEN_LED, HIGH);
  delay(200);
  digitalWrite(GREEN_LED, LOW);
}

void handleEnrollment()
{
  Serial.println("Enrolling fingerprint...");
  Serial.println("==================================");
  
  int id = enrollFingerprintWithId(currentEnrollId);
  
  Serial.println("==================================");
  Serial.print("Enrollment result ID: ");
  Serial.println(id);
  
  if (id > 0)
  {
    Serial.print("Enrollment Success - ID: ");
    Serial.println(id);
    
    // Success indication
    digitalWrite(GREEN_LED, HIGH);
    for(int i=0; i<2; i++)
    {
      digitalWrite(BUZZER, HIGH);
      delay(150);
      digitalWrite(BUZZER, LOW);
      delay(150);
    }
    digitalWrite(GREEN_LED, LOW);
    
    // Exit enrollment mode and return to verification mode
    enrollmentMode = false;
    Serial.println("==================================");
    Serial.println("Mode: Verification");
    Serial.println("One-time setup complete - Automatic exit ready");
    Serial.println("==================================");
  }
  else if (id == -2)
  {
    Serial.println("DUPLICATE FINGERPRINT DETECTED");
    
    // Error indication for duplicate
    digitalWrite(RED_LED, HIGH);
    for(int i=0; i<3; i++)
    {
      digitalWrite(BUZZER, HIGH);
      delay(200);
      digitalWrite(BUZZER, LOW);
      delay(200);
    }
    digitalWrite(RED_LED, LOW);
    
    enrollmentMode = false;
    Serial.println("Mode: Verification");
    Serial.println("Waiting for Finger...");
  }
  else
  {
    Serial.println("Enrollment Failed - Retrying...");
    
    digitalWrite(RED_LED, HIGH);
    for(int i=0; i<2; i++)
    {
      digitalWrite(BUZZER, HIGH);
      delay(250);
      digitalWrite(BUZZER, LOW);
      delay(250);
    }
    digitalWrite(RED_LED, LOW);
    
    // Don't exit enrollment mode on failure, let user retry
    Serial.println("Place finger for enrollment...");
  }
}

int enrollFingerprintWithId(int targetId)
{
  Serial.println("=== FINGERPRINT ENROLLMENT PROCESS ===");
  Serial.println("Step 1: Place finger for duplicate check...");
  Serial.print("Target ID: ");
  Serial.println(targetId);
  
  // First scan for duplicate detection
  int p = -1;
  int attempts = 0;
  while (attempts < 50) {
    p = finger.getImage();
    if (p == FINGERPRINT_OK) {
      Serial.println("Step 1: Image captured for duplicate check");
      break;
    }
    if (p != FINGERPRINT_NOFINGER) {
      Serial.print("Step 1: Error code ");
      Serial.println(p);
      if (p == FINGERPRINT_PACKETRECIEVEERR)
        Serial.println("Communication error - retrying");
      else if (p == FINGERPRINT_IMAGEFAIL)
        Serial.println("Imaging error - retrying");
    }
    delay(200);
    attempts++;
  }
  
  if (p != FINGERPRINT_OK) {
    Serial.println("Step 1 Failed: getImage timeout after 50 attempts");
    return -1;
  }
  
  // Convert image to template for duplicate check
  p = finger.image2Tz();
  if (p != FINGERPRINT_OK) {
    Serial.print("Step 1 Failed: image2Tz - Error code ");
    Serial.println(p);
    if (p == FINGERPRINT_IMAGEMESS)
      Serial.println("Image too messy");
    else if (p == FINGERPRINT_FEATUREFAIL)
      Serial.println("Could not extract features");
    return -1;
  }
  
  // Check if fingerprint already exists in sensor
  Serial.println("Step 1: Checking for duplicate fingerprint...");
  p = finger.fingerFastSearch();
  
  if (p == FINGERPRINT_OK) {
    // Remember WHICH id matched. The caller needs this to tell "this exact
    // fingerprint is already stored under the expected id" (sync satisfied)
    // apart from "some unrelated finger is already on this sensor" (the
    // expected fingerprint is still missing and must be retried).
    lastDuplicateId = finger.fingerID;
    Serial.print("DUPLICATE DETECTED - Fingerprint already registered with ID: ");
    Serial.println(finger.fingerID);
    Serial.println("Registration cancelled - fingerprint already exists");
    return -2;  // Special code for duplicate fingerprint
  }
  
  lastDuplicateId = 0;
  Serial.println("Step 1: No duplicate found - proceeding with enrollment");
  
  // Step 2: First enrollment scan
  Serial.println("Step 2: Place finger for enrollment scan 1...");
  
  p = -1;
  attempts = 0;
  while (attempts < 50) {
    p = finger.getImage();
    if (p == FINGERPRINT_OK) {
      Serial.println("Step 2: Image captured");
      break;
    }
    if (p != FINGERPRINT_NOFINGER) {
      Serial.print("Step 2: Error code ");
      Serial.println(p);
    }
    delay(200);
    attempts++;
  }
  
  if (p != FINGERPRINT_OK) {
    Serial.println("Step 2 Failed: getImage timeout");
    return -1;
  }
  
  p = finger.image2Tz(1);
  if (p != FINGERPRINT_OK) {
    Serial.print("Step 2 Failed: image2Tz(1) - Error code ");
    Serial.println(p);
    return -1;
  }
  
  Serial.println("Step 2: Remove finger");
  
  // Wait for finger removal
  attempts = 0;
  while (attempts < 150) {  // 30 second timeout
    p = finger.getImage();
    if (p == FINGERPRINT_NOFINGER) {
      Serial.println("Step 2: Finger removed");
      break;
    }
    delay(200);
    attempts++;
  }
  
  if (attempts >= 150) {
    Serial.println("Step 2 Failed: Finger removal timeout");
    return -1;
  }
  
  // Step 3: Second enrollment scan
  Serial.println("Step 3: Place same finger for enrollment scan 2...");
  
  p = -1;
  attempts = 0;
  while (attempts < 50) {
    p = finger.getImage();
    if (p == FINGERPRINT_OK) {
      Serial.println("Step 3: Image captured");
      break;
    }
    if (p != FINGERPRINT_NOFINGER) {
      Serial.print("Step 3: Error code ");
      Serial.println(p);
    }
    delay(200);
    attempts++;
  }
  
  if (p != FINGERPRINT_OK) {
    Serial.println("Step 3 Failed: getImage timeout");
    return -1;
  }
  
  p = finger.image2Tz(2);
  if (p != FINGERPRINT_OK) {
    Serial.print("Step 3 Failed: image2Tz(2) - Error code ");
    Serial.println(p);
    return -1;
  }
  
  // Step 4: Create model
  Serial.println("Step 4: Creating fingerprint model...");
  p = finger.createModel();
  if (p != FINGERPRINT_OK) {
    Serial.print("Step 4 Failed: createModel - Error code ");
    Serial.println(p);
    if (p == FINGERPRINT_ENROLLMISMATCH)
      Serial.println("Fingerprints do not match");
    return -1;
  }
  
  Serial.println("Step 4: Model created successfully");
  
  // Step 5: Use target ID
  Serial.println("Step 5: Using target fingerprint ID...");
  int id = targetId;
  
  if (id < 1 || id > 127) {
    Serial.println("Step 5 Failed: Invalid fingerprint ID");
    Serial.print("Target ID: ");
    Serial.println(id);
    return -1;
  }
  
  Serial.print("Step 5: Using fingerprint ID: ");
  Serial.println(id);
  
  // Step 6: Store model
  Serial.println("Step 6: Storing fingerprint model...");
  p = finger.storeModel(id);
  if (p != FINGERPRINT_OK) {
    Serial.print("Step 6 Failed: storeModel - Error code ");
    Serial.println(p);
    return -1;
  }
  
  Serial.print("Step 6: Fingerprint stored successfully with ID: ");
  Serial.println(id);

  // Read it straight back: a template that does not actually verify under its
  // own ID is worse than no template at all, because the passenger would then
  // be silently refused at the exit with no obvious cause.
  p = finger.fingerFastSearch();
  if (p == FINGERPRINT_OK && finger.fingerID == id)
  {
    Serial.print("Step 7: Read-back verification OK - finger matches ID ");
    Serial.print(id);
    Serial.print(" (confidence ");
    Serial.print(finger.confidence);
    Serial.println(")");
  }
  else
  {
    Serial.println("Step 7 Failed: read-back verification did not return the stored ID");
    Serial.print("  search result: ");
    Serial.print(p);
    Serial.print(", matched ID: ");
    Serial.println(finger.fingerID);
    return -1;
  }

  return id;
}

void countFingerprints()
{
  Serial.println("Counting fingerprints in sensor...");
  int count = 0;
  for (int i = 1; i <= 127; i++) {
    if (finger.loadModel(i)) {
      count++;
    }
  }
  Serial.print("Total fingerprints enrolled: ");
  Serial.println(count);
}

void deleteFingerprint(int id)
{
  Serial.print("Deleting fingerprint ID ");
  Serial.print(id);
  Serial.println(" from sensor...");

  uint8_t p = finger.deleteModel(id);
  if (p == FINGERPRINT_OK)
  {
    Serial.println("Fingerprint deleted from sensor.");
  }
  else
  {
    Serial.print("Delete failed (code ");
    Serial.print(p);
    Serial.println(").");
  }
}

// Sweeps every slot. The sensor reports NOTFOUND for empty slots, which is
// ignored so the loop covers the whole 1..127 range without stopping early.
void deleteAllFingerprints()
{
  Serial.println("==================================");
  Serial.println("Deleting ALL fingerprints from sensor");
  Serial.println("==================================");

  int deletedCount = 0;
  for (int id = 1; id <= 127; id++)
  {
    if (finger.deleteModel(id) == FINGERPRINT_OK)
    {
      deletedCount++;
      Serial.print("Deleted fingerprint ID: ");
      Serial.println(id);
    }
  }

  Serial.print("Total deleted: ");
  Serial.println(deletedCount);
  Serial.println("Sensor is now empty.");
}

// Blinks an LED and beeps the buzzer together so the light and the sound stay
// in sync for every grant/deny signal.
void signalWithLed(int ledPin, int count, int onMs, int offMs)
{
  for (int i = 0; i < count; i++)
  {
    digitalWrite(ledPin, HIGH);
    digitalWrite(BUZZER, HIGH);
    delay(onMs);
    digitalWrite(ledPin, LOW);
    digitalWrite(BUZZER, LOW);
    if (i < count - 1) delay(offMs);
  }
}

// Drives the gate through one full open -> hold -> close cycle, then releases
// the servo so it is not left holding torque / buzzing. The servo is attached
// only for the duration of the movement, which keeps WiFi and the LEDs stable.
void cycleGate()
{
  Serial.println("Gate Opening...");
  gateServo.attach(SERVO_PIN);
  delay(50);
  gateServo.write(GATE_OPEN_ANGLE);
  delay(GATE_MOVE_MS);

  Serial.println("Gate held open");
  delay(GATE_HOLD_MS);

  Serial.println("Gate Closing...");
  gateServo.write(GATE_CLOSED_ANGLE);
  delay(GATE_MOVE_MS);
  gateServo.detach();
}

// Forces the gate closed and parks the servo (used on denial and at boot).
void closeGate()
{
  gateServo.attach(SERVO_PIN);
  delay(50);
  gateServo.write(GATE_CLOSED_ANGLE);
  delay(GATE_MOVE_MS);
  gateServo.detach();
}

void accessGranted()
{
  Serial.println("=== ACCESS GRANTED ===");
  // Make sure the denial LED is off before showing success.
  digitalWrite(RED_LED, LOW);

  Serial.println("Green LED blink + buzzer 2 beeps");
  signalWithLed(GREEN_LED, 2, 200, 150);

  cycleGate();

  Serial.println("Turning off green LED");
  digitalWrite(GREEN_LED, LOW);

  Serial.println("Waiting for Finger...");
}

void accessDenied()
{
  Serial.println("=== ACCESS DENIED ===");

  // Ensure green LED is off
  Serial.println("Turning off green LED");
  digitalWrite(GREEN_LED, LOW);

  Serial.println("Red LED blink + buzzer 3 beeps");
  signalWithLed(RED_LED, 3, 250, 250);

  delay(500);
  Serial.println("Turning off red LED");
  digitalWrite(RED_LED, LOW);

  // Gate safety: make sure the gate is genuinely closed and the servo parked.
  Serial.println("Gate safety check - ensuring gate is CLOSED");
  closeGate();

  Serial.println("Waiting for Finger...");
}

