/*
 * ENTRY GATE ESP8266 FIRMWARE - SIMPLIFIED
 * Handles fingerprint enrollment and entry verification only
 * No exit gate sync - focused on entry gate functionality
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
const String DEVICE_ID    = "ESP8266-ENTRY-01";
const String GATE_TYPE    = "ENTRY";  // ENTRY gate
const int   STATION_ID    = 10;  // Station ID
// ===========================================================

#define GREEN_LED D1
#define RED_LED   D4
#define BUZZER    D8
#define SERVO_PIN D7

SoftwareSerial fingerSerial(D6, D5);   // RX, TX
Adafruit_Fingerprint finger = Adafruit_Fingerprint(&fingerSerial);

Servo gateServo;

// Enrollment mode flag
bool enrollmentMode = false;
int nextFingerprintId = 1;
String activeEnrollmentToken = "";
unsigned long lastEnrollCheck = 0;

// Which station this gate currently stands at. STATION_ID is only the starting
// value; the operator sets the real location from the operator dashboard, and
// checkHardwareConfig() pulls that change down. The exit gate already worked
// this way, and it is why a station change used to reach the exit gate but
// never the entry gate.
int currentStationId = STATION_ID;
String currentStationName = "";
unsigned long lastConfigCheck = 0;
const unsigned long CONFIG_CHECK_INTERVAL = 5000; // 5s (also picks up face-gate commands)

// A scan below this confidence is treated as a poor capture rather than an
// existing print, so a messy first placement does not get reported as
// "duplicate" and block registration. Uses the same 0-100 scale already relied
// on by the verification path in this sketch.
const int DUPLICATE_CONFIDENCE_MIN = 60;


// ================== OFFLINE-FIRST SUPPORT ==================
const char* AUTH_CACHE_FILE = "/auth_cache.json";
const char* PENDING_TXN_FILE = "/pending_txn.log";
const unsigned long SYNC_INTERVAL_MS = 15000;
unsigned long lastSyncAttempt = 0;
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

String nowTimestamp() {
  // No RTC on gate; use millis-based monotonic timestamp marker.
  // Server keeps original string; if NTP/RTC absent this still gives unique ordering per boot.
  unsigned long ms = millis();
  return String("1970-01-01 00:00:00+ms") + String(ms);
}

String makeTxnUid(const String& action, int fingerprintId) {
  offlineEventSeq++;
  return DEVICE_ID + "-" + action + "-" + String(fingerprintId) + "-" + String(millis()) + "-" + String(offlineEventSeq);
}

void saveAuthCacheToFs(const String& payload) {
  File f = LittleFS.open(AUTH_CACHE_FILE, "w");
  if (!f) return;
  f.print(payload);
  f.close();
}

String loadAuthCacheFromFs() {
  if (!LittleFS.exists(AUTH_CACHE_FILE)) return "";
  File f = LittleFS.open(AUTH_CACHE_FILE, "r");
  if (!f) return "";
  String s = f.readString();
  f.close();
  return s;
}

const char* stationNameById(int id) {
  for (int i=0;i<stationRecCount;i++) if (stationRecs[i].id==id) return stationRecs[i].name;
  return "Unknown";
}

float fareFor(int fromId, int toId) {
  for (int i=0;i<fareRuleCount;i++) if (fareRules[i].from_id==fromId && fareRules[i].to_id==toId) return fareRules[i].fare;
  // fallback: same as backend rough default
  if (fromId == toId) return 10.0;
  int diff = abs(fromId - toId);
  if (diff <= 0) diff = 1;
  return 10.0 + (diff * 10.0);
}

LocalAuth* findLocalAuth(int fingerprintId) {
  for (int i=0;i<localAuthCount;i++) if (localAuth[i].fingerprint_id == fingerprintId) return &localAuth[i];
  return NULL;
}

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
  for (JsonObject fr : fares) {
    if (fareRuleCount >= MAX_FARES) break;
    fareRules[fareRuleCount].from_id = fr["from_station_id"] | 0;
    fareRules[fareRuleCount].to_id = fr["to_station_id"] | 0;
    fareRules[fareRuleCount].fare = fr["fare"] | 0.0;
    fareRuleCount++;
  }
  stationRecCount = 0;
  JsonArray sts = doc["stations"].as<JsonArray>();
  for (JsonObject st : sts) {
    if (stationRecCount >= MAX_STATIONS) break;
    stationRecs[stationRecCount].id = st["id"] | 0;
    String nm = String((const char*)(st["name"] | ""));
    nm.toCharArray(stationRecs[stationRecCount].name, sizeof(stationRecs[stationRecCount].name));
    stationRecCount++;
  }
  Serial.print("Offline auth cache loaded. users=");
  Serial.print(localAuthCount);
  Serial.print(" fares="); Serial.println(fareRuleCount);
}

bool bootstrapFromServer() {
  if (WiFi.status() != WL_CONNECTED) return false;
  HTTPClient http; WiFiClient client;
  String url = String(SERVER_URL) + "/api/gate/bootstrap?device_id=" + DEVICE_ID + "&gate_type=" + GATE_TYPE + "&station_id=" + String(currentStationId);
  http.begin(client, url);
  http.setTimeout(7000);
  int code = http.GET();
  if (code != 200) { http.end(); return false; }
  String payload = http.getString();
  http.end();
  if (payload.length() < 10) return false;
  saveAuthCacheToFs(payload);
  applyBootstrapJson(payload);
  serverOnline = true;
  return true;
}

void queueOfflineEvent(const String& jsonLine) {
  File f = LittleFS.open(PENDING_TXN_FILE, "a");
  if (!f) { Serial.println("Failed to open pending txn file"); return; }
  f.println(jsonLine);
  f.close();
  Serial.println("Queued offline event locally: " + jsonLine);
}

int countPendingOfflineEvents() {
  if (!LittleFS.exists(PENDING_TXN_FILE)) return 0;
  File f = LittleFS.open(PENDING_TXN_FILE, "r"); if(!f) return 0;
  int n=0; while(f.available()){ if(f.read()=='\n') n++; }
  f.close(); return n;
}

bool syncPendingEvents() {
  if (WiFi.status() != WL_CONNECTED) return false;
  if (!LittleFS.exists(PENDING_TXN_FILE)) return bootstrapFromServer();

  File f = LittleFS.open(PENDING_TXN_FILE, "r");
  if (!f) return bootstrapFromServer();
  String body = "{\"device_id\":\"" + DEVICE_ID + "\",\"gate_type\":\"" + GATE_TYPE + "\",\"station_id\":" + String(currentStationId) + ",\"events\":[";
  bool first = true;
  int count = 0;
  while (f.available() && count < 30) {
    String line = f.readStringUntil('\n'); line.trim();
    if (line.length() < 5) continue;
    if (!first) body += ",";
    body += line;
    first = false;
    count++;
  }
  // keep rest
  String rest = "";
  while (f.available()) { String line=f.readStringUntil('\n'); if(line.length()>2){ rest += line + "\n"; } }
  f.close();
  body += "]}";

  if (count == 0) { LittleFS.remove(PENDING_TXN_FILE); return bootstrapFromServer(); }

  HTTPClient http; WiFiClient client;
  String url = String(SERVER_URL) + "/api/gate/sync";
  http.begin(client, url);
  http.addHeader("Content-Type", "application/json");
  http.setTimeout(10000);
  int code = http.POST(body);
  if (code <= 0) { http.end(); serverOnline = false; return false; }
  String resp = http.getString();
  http.end();

  DynamicJsonDocument doc(4096);
  DeserializationError err = deserializeJson(doc, resp);
  if (err || !(doc["success"] | false)) { serverOnline = false; return false; }

  // remove synced events (we sent first N lines) and keep rest
  if (rest.length() > 0) {
    File wf = LittleFS.open(PENDING_TXN_FILE, "w");
    if (wf) { wf.print(rest); wf.close(); }
  } else {
    LittleFS.remove(PENDING_TXN_FILE);
  }

  // apply returned bootstrap
  if (!doc["bootstrap"].isNull()) {
    String boot; serializeJson(doc["bootstrap"], boot);
    saveAuthCacheToFs(boot);
    applyBootstrapJson(boot);
  } else {
    bootstrapFromServer();
  }
  serverOnline = true;
  Serial.print("Offline sync complete. sent="); Serial.println(count);
  return true;
}

void syncIfOnline(bool force=false) {
  unsigned long now = millis();
  if (!force && (now - lastSyncAttempt < SYNC_INTERVAL_MS)) return;
  lastSyncAttempt = now;
  if (WiFi.status() != WL_CONNECTED) { serverOnline = false; return; }
  if (!syncPendingEvents()) {
    // try bootstrap only
    if (bootstrapFromServer()) serverOnline = true;
  }
}

bool offlineVerifyEntry(int fingerprintId) {
  LocalAuth* a = findLocalAuth(fingerprintId);
  if (!a) { Serial.println("OFFLINE DENY: fingerprint not in local cache"); return false; }
  if (a->has_active_travel) { Serial.println("OFFLINE DENY: active travel exists"); return false; }
  if (!a->wallet_active) { Serial.println("OFFLINE DENY: wallet not active"); return false; }
  if (a->balance < localMinBalance) { Serial.println("OFFLINE DENY: insufficient balance"); return false; }

  String ts = nowTimestamp();
  String txnUid = makeTxnUid("ENTRY", fingerprintId);
  String stationName = String(stationNameById(currentStationId));
  String line = "{\"txn_uid\":\"" + txnUid + "\",\"action\":\"ENTRY\",\"gate_type\":\"ENTRY\",\"gate_id\":\"" + DEVICE_ID + "\",\"device_id\":\"" + DEVICE_ID + "\",\"fingerprint_id\":" + String(fingerprintId) + ",\"user_id\":\"" + String(a->user_id) + "\",\"station_id\":" + String(currentStationId) + ",\"station_name\":\"" + jsonEscape(stationName) + "\",\"timestamp\":\"" + ts + "\"}";
  queueOfflineEvent(line);

  // update local cache optimistically
  a->has_active_travel = true;
  a->active_from_station_id = currentStationId;
  strncpy(a->active_from_station, stationName.c_str(), sizeof(a->active_from_station)-1);
  a->active_from_station[sizeof(a->active_from_station)-1] = 0;
  strncpy(a->active_entry_time, ts.c_str(), sizeof(a->active_entry_time)-1);
  a->active_entry_time[sizeof(a->active_entry_time)-1] = 0;

  Serial.println("OFFLINE ENTRY GRANTED for " + String(a->name));
  return true;
}
// ================== FINGERPRINT TEMPLATE EXPORT ==================
// The entry and exit gates hold physically different sensors, and the sensor's
// own matcher cannot be taught across two devices. So the template captured
// here is uploaded to the server, and the exit gate later uploads whatever
// finger it scans and lets the SERVER work out who it belongs to. Without this
// the exit gate would have to enrol every single passenger by hand.
//
// Uploaded base64 of the most recent successful enrollment ("" if the sensor
// would not hand the template over).
String lastEnrolledTemplateB64 = "";
#define FINGERPRINT_TEMPLATE_BYTES 512

// Self-contained base64 encoder. Written out here rather than pulled from a
// library so this compiles identically across ESP8266 core versions.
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

// Reads the template currently sitting in the sensor's buffer 1 and returns it
// base64-encoded, or "" if the sensor would not hand it over.
//
// WHY THIS IS HAND-ROLLED: the installed Adafruit Fingerprint Sensor Library
// is 2.1.4, which has no getTemplate()/getModel(buf,size) at all - they were
// only added in 2.1.6. In 2.1.4 getModel() is the command that makes the sensor
// stream its buffer-1 template out, and the bytes then have to be read off the
// serial port by hand. The library's own getStructuredPacket() cannot be used
// here: its payload buffer is only 64 bytes, while the sensor sends the
// template as 256-byte data packets, so it aborts with BADPACKET partway
// through. Adafruit's shipped show_fingerprint_templates example reads the
// stream raw for exactly this reason - this is a hardened version of that.
//
// NOTE FOR FUTURE MAINTENANCE: getModel() behaves this way specifically in
// 2.1.4. If you upgrade the library to 2.1.6+ then getTemplate() is available
// and you can delete all of this in favour of it.
String readTemplateFromSensor(int modelId, bool loadStoredModel)
{
  uint8_t buf[FINGERPRINT_TEMPLATE_BYTES];

  if (loadStoredModel)
  {
    if (!finger.loadModel(modelId))
    {
      Serial.print("WARNING: could not load model ID ");
      Serial.print(modelId);
      Serial.println(" for template export");
      return "";
    }
  }

  // Asks the sensor to stream whatever is in buffer 1 back to us.
  uint8_t p = finger.getModel();
  if (p != FINGERPRINT_OK)
  {
    Serial.print("WARNING: sensor refused to export the template (code ");
    Serial.print(p);
    Serial.println("). This user can only be recognised by a gate that has them enrolled locally.");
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

  Serial.print("Exported template: ");
  Serial.print(total);
  Serial.println(" bytes");
  return base64Encode(buf, total);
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
  gateServo.write(0);
  Serial.println("Servo initialized at position 0");
  
  // Test servo movement on startup
  Serial.println("Testing servo movement...");
  gateServo.write(90);
  delay(1000);
  gateServo.write(0);
  delay(1000);
  Serial.println("Servo test complete");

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

    // Learn which station the operator has assigned to this gate
    checkHardwareConfig();
  }
  else
  {
    Serial.println("\nWiFi Connection Failed!");
  }

  // Offline-first local storage
  if (LittleFS.begin()) {
    Serial.println("LittleFS mounted");
    String cached = loadAuthCacheFromFs();
    if (cached.length() > 10) { applyBootstrapJson(cached); Serial.println("Loaded offline auth cache from flash"); }
  } else {
    Serial.println("LittleFS mount failed - offline cache unavailable");
  }

  if (WiFi.status() == WL_CONNECTED) {
    bootstrapFromServer();
    syncPendingEvents();
  } else {
    Serial.println("OFFLINE MODE: using local cache only. New registrations disabled until server is online.");
  }

  Serial.println("ENTRY GATE System Ready - Waiting for Finger...");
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
  // Periodic offline sync / bootstrap
  static unsigned long lastWifiRetry = 0;
  if (WiFi.status() != WL_CONNECTED && millis() - lastWifiRetry > 15000) {
    lastWifiRetry = millis();
    Serial.println("WiFi disconnected - trying reconnect (offline mode remains active)...");
    WiFi.reconnect();
  }
  syncIfOnline(false);

  // Check for enrollment mode activation via Serial (for testing)
  if (Serial.available())
  {
    String command = Serial.readStringUntil('\n');
    command.trim();
    
    if (command == "ENROLL")
    {
      startEnrollmentMode();
    }
    else if (command == "VERIFY")
    {
      enrollmentMode = false;
      Serial.println("Mode: Verification");
    }
    else if (command.startsWith("DELETE"))
    {
      // Format: DELETE <id> or DELETE ALL
      if (command == "DELETE ALL")
      {
        deleteAllFingerprints();
      }
      else
      {
        int spaceIndex = command.indexOf(' ');
        if (spaceIndex > 0)
        {
          String idStr = command.substring(spaceIndex + 1);
          int id = idStr.toInt();
          if (id > 0)
          {
            deleteFingerprint(id);
          }
          else
          {
            Serial.println("Invalid fingerprint ID. Usage: DELETE <id> or DELETE ALL");
          }
        }
        else
        {
          Serial.println("Usage: DELETE <id> or DELETE ALL");
        }
      }
    }
    else if (command == "COUNT")
    {
      countFingerprints();
    }
  }
  
  // Poll backend for enrollment requests every 1 second (more responsive)
  if (millis() - lastEnrollCheck > 1000)
  {
    lastEnrollCheck = millis();
    checkEnrollmentRequest();
    
    // Debug: Print current mode status
    Serial.print("DEBUG: Current mode - enrollmentMode: ");
    Serial.println(enrollmentMode ? "true" : "false");
  }

  // Pick up station changes made by the operator in the dashboard. This is what
  // makes "change the gate location" work for the entry gate too.
  if (millis() - lastConfigCheck > CONFIG_CHECK_INTERVAL)
  {
    lastConfigCheck = millis();
    checkHardwareConfig();
  }
  
  // Face-verified users: server queues command, ESP8266 executes servo/buzzer.
  static unsigned long lastGateCmdPoll = 0;
  if (millis() - lastGateCmdPoll > 2000) { lastGateCmdPoll = millis(); checkGateCommand(); }

  if (enrollmentMode)
  {
    handleEnrollment();
  }
  else
  {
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
  doc["station"] = "Entry Station";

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

// ================== HARDWARE STATION CONFIG ==================
// Pulls the station the operator selected on the dashboard. Until this existed
// the entry gate always reported the hardcoded STATION_ID, so moving the gate
// in the operator UI appeared to do nothing for entry.
void checkHardwareConfig()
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

      if (new_station_id != currentStationId || new_station_name != currentStationName)
      {
        Serial.println("==================================");
        Serial.println("CONFIGURATION CHANGED!");
        Serial.println("==================================");
        Serial.print("Operator moved this gate to: ");
        Serial.print(new_station_name);
        Serial.print(" (ID ");
        Serial.print(new_station_id);
        Serial.println(")");

        currentStationId = new_station_id;
        currentStationName = new_station_name;

        Serial.println("Local configuration updated successfully");
        Serial.println("==================================");
      }
      else
      {
        Serial.print("Configuration unchanged - this gate is at station ID ");
        Serial.println(currentStationId);
        if (currentStationName.length() > 0) {
          Serial.print("  Name: ");
          Serial.println(currentStationName);
        }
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
      Serial.println("Could not parse the configuration reply: ");
      Serial.println(error.c_str());
    }
  }
  else
  {
    Serial.println("Configuration check failed: " + String(httpResponseCode));
  }

  http.end();
}

// ================== CHECK ENROLLMENT REQUEST ==================
void checkEnrollmentRequest()
{
  if (WiFi.status() != WL_CONNECTED)
  {
    Serial.println("OFFLINE: server unreachable - new registrations disabled, verification continues locally");
    enrollmentMode = false;
    return;
  }

  HTTPClient http;
  WiFiClient client;
  String url = String(SERVER_URL) + "/api/hardware/check_enrollment_status";
  
  Serial.println("Checking enrollment status...");
  Serial.print("URL: ");
  Serial.println(url);
  
  http.begin(client, url);
  http.addHeader("Content-Type", "application/json");
  http.setTimeout(5000);  // Faster timeout for quicker response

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
      bool enrollmentActive = responseDoc["enrollment_active"] | false;
      nextFingerprintId = responseDoc["next_fingerprint_id"] | 1;
      activeEnrollmentToken = enrollmentActive ? String((const char*)(responseDoc["enrollment_token"] | "")) : "";

      Serial.println("==================================");
      Serial.println("ENROLLMENT STATUS CHECK");
      Serial.println("==================================");
      Serial.println("Parsed enrollment_active: " + String(enrollmentActive ? "true" : "false"));
      Serial.println("Next fingerprint ID from backend: " + String(nextFingerprintId));
      Serial.println("Current enrollmentMode: " + String(enrollmentMode ? "true" : "false"));
      Serial.println("==================================");
      
      if (enrollmentActive && !enrollmentMode)
      {
        // Backend has pending enrollment request
        Serial.println("==================================");
        Serial.println("ENROLLMENT REQUEST DETECTED!");
        Serial.println("==================================");
        Serial.println("Activating enrollment mode NOW...");
        Serial.println("Will use fingerprint ID: " + String(nextFingerprintId));
        startEnrollmentMode();
      }
      else if (enrollmentActive && enrollmentMode)
      {
        Serial.println("Enrollment already active - continuing...");
      }
      else if (!enrollmentActive && enrollmentMode)
      {
        Serial.println("Enrollment deactivated by backend");
        enrollmentMode = false;
        activeEnrollmentToken = "";
        Serial.println("Mode: Verification");
      }
      else
      {
        Serial.println("No pending enrollment requests");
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

void checkFingerprint()
{
  Serial.println("=== ENTRY GATE VERIFICATION PROCESS ===");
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

  // Step 3: Search fingerprint in database
  Serial.println("Step 3: Searching fingerprint in database...");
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

    // Fingerprint found in sensor - verify with backend
    Serial.println("Registered fingerprint detected - Verifying with backend...");
    verifyWithBackend(finger.fingerID);
  }
  else if (p == FINGERPRINT_NOTFOUND)
  {
    Serial.println("Step 3: Fingerprint NOT FOUND in sensor database");
    Serial.println("ACCESS DENIED - Fingerprint not registered");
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
    
    // Deny access on sensor error
    accessDenied();
  }
}

void accessGranted()
{
  Serial.println("=== ACCESS GRANTED ===");
  Serial.println("Turning on green LED");
  digitalWrite(GREEN_LED, HIGH);

  Serial.println("Buzzer beeping 2 times");
  for(int i=0;i<2;i++)
  {
    digitalWrite(BUZZER,HIGH);
    delay(150);
    digitalWrite(BUZZER,LOW);
    delay(150);
  }

  Serial.println("Gate Opening...");
  Serial.println("Opening gate from 0 to 90 degrees...");
  for(int pos=0; pos<=90; pos++)
  {
    gateServo.write(pos);
    delay(5);
  }

  Serial.println("Gate Open - Waiting 3 seconds");
  delay(3000);

  Serial.println("Gate Closing...");
  for(int pos=90; pos>=0; pos--)
  {
    gateServo.write(pos);
    delay(5);
  }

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
  
  // Turn on red LED
  Serial.println("Turning on red LED");
  digitalWrite(RED_LED, HIGH);

  Serial.println("Buzzer beeping 3 times");
  for(int i=0;i<3;i++)
  {
    Serial.print("Buzzer beep ");
    Serial.println(i+1);
    digitalWrite(BUZZER,HIGH);
    delay(250);
    digitalWrite(BUZZER,LOW);
    delay(250);
  }

  Serial.println("Delaying 1500ms");
  delay(1500);

  Serial.println("Turning off red LED");
  digitalWrite(RED_LED, LOW);

  // Gate safety: Ensure gate stays closed
  Serial.println("Gate safety check - ensuring gate is CLOSED");
  gateServo.write(0);
  delay(100);
  gateServo.write(0);  // Double-check gate is closed

  Serial.println("Waiting for Finger...");
}

// ================== BACKEND VERIFICATION ==================
void verifyWithBackend(int fingerprintId)
{
  Serial.println("=== VERIFYING WITH BACKEND (offline-first) ===");
  Serial.print("Fingerprint ID: ");
  Serial.println(fingerprintId);

  if (WiFi.status() == WL_CONNECTED)
  {
    HTTPClient http;
    WiFiClient client;
    String url = String(SERVER_URL) + "/api/fingerprint/verify";

    Serial.println("Connecting to backend...");
    Serial.print("URL: ");
    Serial.println(url);

    http.begin(client, url);
    http.addHeader("Content-Type", "application/json");
    http.setTimeout(6000);

    StaticJsonDocument<256> doc;
    doc["fingerprint_id"] = fingerprintId;
    doc["action"] = "ENTRY";
    doc["station_id"] = currentStationId;
    doc["device_id"] = DEVICE_ID;
    doc["offline_capable"] = true;
    if (currentStationName.length() > 0) {
      doc["station_name"] = currentStationName;
    }

    String jsonString;
    serializeJson(doc, jsonString);
    Serial.print("Request payload: ");
    Serial.println(jsonString);

    int httpResponseCode = http.POST(jsonString);

    if (httpResponseCode > 0)
    {
      String response = http.getString();
      Serial.println("Backend Response: " + response);
      http.end();
      serverOnline = true;

      StaticJsonDocument<512> responseDoc;
      DeserializationError error = deserializeJson(responseDoc, response);

      if (!error)
      {
        const char* accessField = responseDoc["access"] | "";
        const char* message = responseDoc["message"] | "";
        bool gateOpen = responseDoc["gate_open"] | false;

        Serial.print("Backend Access: "); Serial.println(accessField);
        Serial.print("Gate Open: "); Serial.println(gateOpen ? "true" : "false");
        if (message[0] != '\0') { Serial.print("Reason: "); Serial.println(message); }

        if (strcmp(accessField, "granted") == 0 && gateOpen)
        {
          Serial.println("Backend: Access Granted");
          accessGranted();
          return;
        }
        else
        {
          Serial.println("Backend: Access Denied");
          accessDenied();
          return;
        }
      }
      else
      {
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

  // Offline fallback / offline mode
  if (offlineVerifyEntry(fingerprintId)) {
    accessGranted();
  } else {
    accessDenied();
  }
}

// ================== ENROLLMENT MODE ==================
void startEnrollmentMode()
{
  Serial.println("==================================");
  Serial.println("STARTING ENROLLMENT MODE");
  Serial.println("==================================");
  
  // Verify sensor is ready
  Serial.println("Verifying fingerprint sensor is ready...");
  if (!finger.verifyPassword())
  {
    Serial.println("ERROR: Fingerprint sensor not responding!");
    Serial.println("Cannot start enrollment - check sensor connection");
    digitalWrite(RED_LED, HIGH);
    delay(1000);
    digitalWrite(RED_LED, LOW);
    return;
  }
  Serial.println("Fingerprint sensor verified and ready");
  
  enrollmentMode = true;
  Serial.println("==================================");
  Serial.println("Mode: Enrollment");
  Serial.println("==================================");
  Serial.println("Place finger for enrollment...");
  Serial.println("(Type 'VERIFY' in Serial Monitor to exit enrollment mode)");
  Serial.println("==================================");
  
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
  
  int id = enrollFingerprint();
  
  Serial.println("==================================");
  Serial.print("Enrollment result ID: ");
  Serial.println(id);
  
  if (id > 0)
  {
    Serial.print("Enrollment Success - ID: ");
    Serial.println(id);
    
    // Send to backend
    Serial.println("Sending enrollment to backend...");
    sendEnrollmentToBackend(id);
    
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
    Serial.println("Enrollment complete - Waiting for Finger...");
    Serial.println("==================================");
  }
  else if (id == -2)
  {
    Serial.println("DUPLICATE FINGERPRINT DETECTED");
    
    // Send duplicate error to backend
    sendDuplicateErrorToBackend();
    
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

int enrollFingerprint()
{
  Serial.println("=== FINGERPRINT ENROLLMENT PROCESS ===");
  Serial.println("Step 1: Place finger for duplicate check...");
  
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
    Serial.print("DUPLICATE DETECTED - Fingerprint already registered with ID: ");
    Serial.println(finger.fingerID);
    
    // A low-confidence match is often just a sloppy capture rather than the
    // same finger, and treating it as a hard duplicate is what made
    // registration fail repeatedly. Only reject when the sensor is confident.
    if (finger.confidence < DUPLICATE_CONFIDENCE_MIN) {
      Serial.print("  ...but confidence is only ");
      Serial.print(finger.confidence);
      Serial.println(" - treating as a poor capture, not a duplicate. Continuing enrollment.");
    }
    else {
      Serial.println("Registration cancelled - fingerprint already exists");
      return -2;  // Special code for duplicate fingerprint
    }
  }
  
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
  
  // Step 5: Use next available ID from backend
  Serial.println("Step 5: Using next available fingerprint ID from backend...");
  int id = nextFingerprintId;
  
  Serial.print("Step 5: Received nextFingerprintId: ");
  Serial.println(nextFingerprintId);
  
  if (id < 1 || id > 127) {
    Serial.println("Step 5 Failed: Invalid fingerprint ID from backend");
    Serial.print("Received ID: ");
    Serial.println(id);
    Serial.println("Step 5: Falling back to sensor-based ID search");
    
    // Fallback: find available ID from sensor
    id = 1;
    while (id < 127) {
      if (!finger.loadModel(id)) {
        break;  // Found available ID
      }
      id++;
    }
    
    if (id >= 127) {
      Serial.println("Step 5 Failed: No available fingerprint ID in sensor");
      return -1;
    }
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

  // Read it straight back so a template that does not actually verify is
  // caught here rather than leaving a passenger who can never exit.
  p = finger.fingerFastSearch();
  if (p == FINGERPRINT_OK && finger.fingerID == id)
  {
    Serial.print("Step 7: Read-back verification OK - matches ID ");
    Serial.print(id);
    Serial.print(" (confidence ");
    Serial.print(finger.confidence);
    Serial.println(")");
  }
  else
  {
    Serial.println("Step 7 Failed: read-back verification did not return the stored ID");
    return -1;
  }

  // Hand the template to the server so the exit gate can recognise this
  // passenger without ever enrolling them itself.
  lastEnrolledTemplateB64 = readTemplateFromSensor(id, true);
  if (lastEnrolledTemplateB64.length() > 0)
  {
    Serial.print("Step 8: Template ready for upload (");
    Serial.print(lastEnrolledTemplateB64.length());
    Serial.println(" base64 chars)");
  }
  else
  {
    Serial.println("Step 8: No template available - server-side matching unavailable for this user");
  }

  return id;
}
void sendEnrollmentToBackend(int fingerprintId)
{
  Serial.println("==================================");
  Serial.println("SENDING ENROLLMENT TO BACKEND");
  Serial.println("==================================");
  
  if (WiFi.status() != WL_CONNECTED)
  {
    Serial.println("WiFi not connected - cannot send to backend");
    Serial.println("Attempting to reconnect...");
    WiFi.disconnect();
    delay(1000);
    WiFi.reconnect();
    delay(3000);
    
    if (WiFi.status() != WL_CONNECTED)
    {
      Serial.println("WiFi reconnection failed - enrollment data not sent");
      Serial.println("==================================");
      return;
    }
    
    Serial.println("WiFi reconnected successfully");
  }

  HTTPClient http;
  WiFiClient client;
  String url = String(SERVER_URL) + "/api/hardware/enroll_complete";
  Serial.print("Backend URL: ");
  Serial.println(url);
  
  http.begin(client, url);
  http.addHeader("Content-Type", "application/json");
  http.setTimeout(20000);  // the base64 template makes this a noticeably larger POST

  // Heap-allocated rather than StaticJsonDocument: a base64 template plus the
  // rest of the payload comfortably exceeds a safe stack allocation here.
  DynamicJsonDocument doc(1800);
  doc["fingerprint_id"] = fingerprintId;
  doc["device_id"] = DEVICE_ID;
  if (activeEnrollmentToken.length() > 0) doc["enrollment_token"] = activeEnrollmentToken;
  if (lastEnrolledTemplateB64.length() > 0)
  {
    doc["template_data"] = lastEnrolledTemplateB64;
  }

  String payload;
  serializeJson(doc, payload);

  Serial.println("Payload: " + payload);

  int httpResponseCode = http.POST(payload);
  Serial.print("HTTP Response Code: ");
  Serial.println(httpResponseCode);

  if (httpResponseCode > 0)
  {
    String response = http.getString();
    Serial.println("Backend Response: " + response);
    
    // Check if response indicates success
    if (response.indexOf("success") >= 0 || response.indexOf("Success") >= 0)
    {
      Serial.println("✓ Backend confirmed enrollment success");
    }
    else
    {
      Serial.println("⚠ Backend response unclear - check backend logs");
    }
  }
  else
  {
    Serial.println("Error sending to backend: " + String(httpResponseCode));
    Serial.println("⚠ Enrollment may not be recorded in database");
  }

  http.end();
  Serial.println("==================================");
}

void sendDuplicateErrorToBackend()
{
  if (WiFi.status() != WL_CONNECTED)
  {
    Serial.println("WiFi not connected - cannot send duplicate error to backend");
    return;
  }

  HTTPClient http;
  WiFiClient client;
  String url = String(SERVER_URL) + "/api/hardware/enroll_complete";
  http.begin(client, url);
  http.addHeader("Content-Type", "application/json");

  StaticJsonDocument<512> doc;
  doc["fingerprint_id"] = -1;  // -1 indicates duplicate
  doc["device_id"] = DEVICE_ID;
  if (activeEnrollmentToken.length() > 0) doc["enrollment_token"] = activeEnrollmentToken;
  doc["error"] = "duplicate_fingerprint";
  doc["message"] = "Fingerprint already registered";

  String payload;
  serializeJson(doc, payload);

  Serial.println("Sending duplicate error to backend...");
  Serial.println("Payload: " + payload);

  int httpResponseCode = http.POST(payload);

  if (httpResponseCode > 0)
  {
    String response = http.getString();
    Serial.println("Backend Response: " + response);
  }
  else
  {
    Serial.println("Error sending to backend: " + String(httpResponseCode));
  }

  http.end();
}

void deleteFingerprint(int id)
{
  Serial.println("==================================");
  Serial.print("Deleting fingerprint ID: ");
  Serial.println(id);
  Serial.println("==================================");
  
  uint8_t p = finger.deleteModel(id);
  
  if (p == FINGERPRINT_OK)
  {
    Serial.println("Fingerprint deleted successfully!");
  }
  else if (p == FINGERPRINT_PACKETRECIEVEERR)
  {
    Serial.println("Communication error");
  }
  else if (p == FINGERPRINT_BADLOCATION)
  {
    Serial.println("Could not delete in that location");
  }
  else if (p == FINGERPRINT_FLASHERR)
  {
    Serial.println("Flash error");
  }
  else
  {
    Serial.print("Unknown error: ");
    Serial.println(p);
  }
}

void deleteAllFingerprints()
{
  Serial.println("==================================");
  Serial.println("Deleting ALL fingerprints from sensor");
  Serial.println("==================================");
  
  int deletedCount = 0;
  
  for (int id = 1; id <= 127; id++)
  {
    uint8_t p = finger.deleteModel(id);
    if (p == FINGERPRINT_OK)
    {
      deletedCount++;
      Serial.print("Deleted fingerprint ID: ");
      Serial.println(id);
    }
    delay(50);
  }
  
  Serial.println("==================================");
  Serial.print("Total fingerprints deleted: ");
  Serial.println(deletedCount);
  Serial.println("==================================");
}

void countFingerprints()
{
  Serial.println("==================================");
  Serial.println("Counting stored fingerprints");
  Serial.println("==================================");
  
  int count = 0;
  for (int id = 1; id <= 127; id++)
  {
    uint8_t p = finger.loadModel(id);
    if (p == FINGERPRINT_OK)
    {
      count++;
      Serial.print("Found fingerprint ID: ");
      Serial.println(id);
    }
    delay(10);
  }
  
  Serial.println("==================================");
  Serial.print("Total stored fingerprints: ");
  Serial.println(count);
  Serial.println("==================================");
}
