/*
 * ENTRY GATE ESP32-CAM (AI Thinker, OV2640) - FACE CAPTURE ONLY (no gate control)
 *
 * Fixes applied for:
 *   E (xxxx) camera: JPEG format is not supported on this sensor
 *   CAMERA INITIALIZATION FAILED: 0x106
 *
 * - Initializes camera_config_t safely (zeroed).
 * - Uses AI Thinker ESP32-CAM pin mapping.
 * - Uses PIXFORMAT_RGB565 for sensor compatibility, then converts to JPEG
 *   with frame2jpg() before Base64 upload (server/UI expect JPEG).
 * - Does NOT force JPEG via sensor->set_pixformat() when sensor reports JPEG unsupported.
 * - Preserves Wi-Fi, API endpoints, JSON payloads, face enrollment/verification,
 *   and ESP8266 gate-control separation (this module never controls servo/gate).
 */

#include "esp_camera.h"
#include <WiFi.h>
#include <HTTPClient.h>
#include <WebServer.h>
#include <ArduinoJson.h>
#include "base64.h"
#include "img_converters.h"   // frame2jpg()

// ===================== WIFI / SERVER (PRESERVED) =====================
const char* WIFI_SSID  = "Samsung A22";
const char* WIFI_PASS  = "987654321";
const char* SERVER_URL = "http://10.236.175.37:5000";
const char* DEVICE_ID  = "ESP32CAM-ENTRY-01";
const char* GATE_TYPE  = "ENTRY";
const int   STATION_ID = 1;

// ===================== AI THINKER ESP32-CAM PIN MAP =====================
#define PWDN_GPIO_NUM     32
#define RESET_GPIO_NUM    -1
#define XCLK_GPIO_NUM      0
#define SIOD_GPIO_NUM     26
#define SIOC_GPIO_NUM     27
#define Y9_GPIO_NUM       35
#define Y8_GPIO_NUM       34
#define Y7_GPIO_NUM       39
#define Y6_GPIO_NUM       36
#define Y5_GPIO_NUM       21
#define Y4_GPIO_NUM       19
#define Y3_GPIO_NUM       18
#define Y2_GPIO_NUM        5
#define VSYNC_GPIO_NUM    25
#define HREF_GPIO_NUM     23
#define PCLK_GPIO_NUM     22

bool enrollmentMode = false;
String activeEnrollmentToken = "";
int currentStationId = STATION_ID;
String currentStationName = "";
unsigned long lastEnrollCheck = 0;
unsigned long lastConfigCheck = 0;
unsigned long lastVerify = 0;
const unsigned long CONFIG_CHECK_INTERVAL = 30000;

WebServer camServer(80);
volatile bool streamActive = false;

void connectWiFi() {
  WiFi.mode(WIFI_STA);
  WiFi.begin(WIFI_SSID, WIFI_PASS);
  Serial.print("WiFi connecting");
  int tries = 0;
  while (WiFi.status() != WL_CONNECTED && tries < 40) {
    delay(500);
    Serial.print(".");
    tries++;
  }
  Serial.println();
  if (WiFi.status() == WL_CONNECTED) {
    Serial.print("WiFi connected. IP: ");
    Serial.println(WiFi.localIP());
  } else {
    Serial.println("WiFi failed");
  }
}

bool initCameraWithFormat(pixformat_t format, framesize_t frameSize) {
  camera_config_t config = {};  // zero-initialize all fields

  config.ledc_channel = LEDC_CHANNEL_0;
  config.ledc_timer = LEDC_TIMER_0;
  config.pin_d0 = Y2_GPIO_NUM;
  config.pin_d1 = Y3_GPIO_NUM;
  config.pin_d2 = Y4_GPIO_NUM;
  config.pin_d3 = Y5_GPIO_NUM;
  config.pin_d4 = Y6_GPIO_NUM;
  config.pin_d5 = Y7_GPIO_NUM;
  config.pin_d6 = Y8_GPIO_NUM;
  config.pin_d7 = Y9_GPIO_NUM;
  config.pin_xclk = XCLK_GPIO_NUM;
  config.pin_pclk = PCLK_GPIO_NUM;
  config.pin_vsync = VSYNC_GPIO_NUM;
  config.pin_href = HREF_GPIO_NUM;
  config.pin_sccb_sda = SIOD_GPIO_NUM;
  config.pin_sccb_scl = SIOC_GPIO_NUM;
  config.pin_pwdn = PWDN_GPIO_NUM;
  config.pin_reset = RESET_GPIO_NUM;

  config.xclk_freq_hz = 20000000;
  config.pixel_format = format;      // RGB565 for compatibility; JPEG only if sensor supports
  config.frame_size = frameSize;     // QVGA keeps RGB565 frame manageable
  config.jpeg_quality = 12;          // used when JPEG conversion/output applies
  config.fb_count = 1;
  config.grab_mode = CAMERA_GRAB_WHEN_EMPTY;

  // RGB565 frame buffer is large; prefer PSRAM when available.
  if (psramFound()) {
    config.fb_location = CAMERA_FB_IN_PSRAM;
    config.fb_count = 2;
    config.grab_mode = CAMERA_GRAB_LATEST;
    Serial.println("PSRAM found: using PSRAM frame buffers");
  } else {
    config.fb_location = CAMERA_FB_IN_DRAM;
    config.fb_count = 1;
    Serial.println("PSRAM not found: using DRAM frame buffer");
  }

  esp_err_t err = esp_camera_init(&config);
  if (err != ESP_OK) {
    Serial.printf("Camera init failed: 0x%x\n", (unsigned)err);
    return false;
  }

  sensor_t *s = esp_camera_sensor_get();
  if (!s) {
    Serial.println("Camera sensor handle is null");
    return false;
  }

  // Apply safe defaults without forcing unsupported JPEG mode.
  s->set_framesize(s, frameSize);
  s->set_brightness(s, 1);
  s->set_saturation(s, 0);
  s->set_contrast(s, 0);
  s->set_whitebal(s, 1);
  s->set_awb_gain(s, 1);
  s->set_gain_ctrl(s, 1);
  s->set_exposure_ctrl(s, 1);
  s->set_hmirror(s, 0);
  s->set_vflip(s, 0);

  Serial.println("Camera initialized successfully");
  return true;
}

void setupCamera() {
  // Primary path (sensor-compatible): RGB565 capture + JPEG conversion via frame2jpg().
  if (initCameraWithFormat(PIXFORMAT_RGB565, FRAMESIZE_QVGA)) {
    Serial.println("Camera mode: RGB565 -> JPEG conversion");
    return;
  }

  Serial.println("Retrying camera init with conservative settings...");
  delay(300);

  // Conservative fallback (smaller frame) if first attempt fails.
  if (initCameraWithFormat(PIXFORMAT_RGB565, FRAMESIZE_QQVGA)) {
    Serial.println("Camera mode: RGB565(QQVGA) -> JPEG conversion");
    return;
  }

  Serial.println("CAMERA INITIALIZATION FAILED");
  delay(2000);
  ESP.restart();
}

// Convert a camera frame buffer to JPEG bytes.
// For RGB565 frames this allocates a JPEG buffer that MUST be freed by caller.
bool frameToJpeg(camera_fb_t *fb, uint8_t **jpg_buf, size_t *jpg_len) {
  if (!fb || !jpg_buf || !jpg_len) return false;
  *jpg_buf = NULL;
  *jpg_len = 0;

  if (fb->format == PIXFORMAT_JPEG) {
    // Already JPEG; use buffer directly (do NOT free).
    *jpg_buf = fb->buf;
    *jpg_len = fb->len;
    return (*jpg_len > 0);
  }

  // Convert RGB565/other raw formats to JPEG.
  bool ok = frame2jpg(fb, 80, jpg_buf, jpg_len);
  if (!ok || !*jpg_buf || *jpg_len == 0) {
    Serial.println("frame2jpg conversion failed");
    if (*jpg_buf) {
      free(*jpg_buf);
      *jpg_buf = NULL;
      *jpg_len = 0;
    }
    return false;
  }
  return true;
}

String captureJpegBase64(framesize_t frameSize, uint8_t quality) {
  sensor_t *s = esp_camera_sensor_get();
  if (s) {
    s->set_framesize(s, frameSize);
    // quality affects JPEG encoder settings where applicable
    s->set_quality(s, quality);
  }
  delay(120); // allow sensor to apply frame size / settle

  camera_fb_t *fb = esp_camera_fb_get();
  if (!fb) {
    delay(120);
    fb = esp_camera_fb_get(); // retry once
  }
  if (!fb) {
    Serial.println("Camera capture failed");
    return "";
  }

  uint8_t *jpg_buf = NULL;
  size_t jpg_len = 0;
  String encoded = "";

  bool ok = frameToJpeg(fb, &jpg_buf, &jpg_len);
  if (ok && jpg_buf && jpg_len > 0) {
    Serial.printf("Captured frame bytes=%u jpeg_bytes=%u format=%d w=%u h=%u\n",
                  (unsigned)fb->len, (unsigned)jpg_len, (int)fb->format,
                  (unsigned)fb->width, (unsigned)fb->height);
    encoded = base64::encode(jpg_buf, jpg_len);
    Serial.printf("Base64 length=%u\n", (unsigned)encoded.length());
  } else {
    Serial.println("Capture failed: could not produce JPEG");
  }

  // Free converted JPEG buffer only when conversion allocated it.
  if (fb->format != PIXFORMAT_JPEG && jpg_buf) {
    free(jpg_buf);
    jpg_buf = NULL;
  }

  // Always return the camera frame buffer.
  esp_camera_fb_return(fb);
  return encoded;
}

String captureBase64() {
  // Main capture for enrollment/verification (better detail).
  return captureJpegBase64(FRAMESIZE_QVGA, 12);
}

String capturePreviewBase64() {
  // Smaller/faster frame for live UI preview.
  return captureJpegBase64(FRAMESIZE_QQVGA, 14);
}

void registerDevice() {
  if (WiFi.status() != WL_CONNECTED) return;
  HTTPClient http;
  http.begin(String(SERVER_URL) + "/api/device/register");
  http.addHeader("Content-Type", "application/json");
  http.setTimeout(10000);

  String ip = WiFi.localIP().toString();
  String body = "{";
  body += "\"device_id\":\"" + String(DEVICE_ID) + "\",";
  body += "\"type\":\"FACE_CAM\",";
  body += "\"gate_type\":\"" + String(GATE_TYPE) + "\",";
  body += "\"station\":\"" + currentStationName + "\",";
  body += "\"ip_address\":\"" + ip + "\",";
  body += "\"stream_url\":\"http://" + ip + "/stream\",";
  body += "\"capture_url\":\"http://" + ip + "/capture\"";
  body += ",\"status_url\":\"http://" + ip + "/status\"";
  body += "}";

  int code = http.POST(body);
  if (code > 0) {
    Serial.println("Device registered: " + http.getString());
  } else {
    Serial.printf("Device register failed: %d\n", code);
  }
  http.end();
}

void checkHardwareConfig() {
  if (WiFi.status() != WL_CONNECTED) return;
  HTTPClient http;
  String url = String(SERVER_URL) + "/api/hardware/config?device_id=" + DEVICE_ID + "&gate_type=" + GATE_TYPE;
  http.begin(url);
  int code = http.GET();
  if (code > 0) {
    String resp = http.getString();
    StaticJsonDocument<512> doc;
    if (!deserializeJson(doc, resp)) {
      currentStationId = doc["assigned_station_id"] | currentStationId;
      currentStationName = String((const char*)(doc["assigned_station_name"] | ""));
      Serial.printf("Config station: %d %s\n", currentStationId, currentStationName.c_str());
    }
  }
  http.end();
}

void postVerify(const String& b64) {
  if (WiFi.status() != WL_CONNECTED) {
    connectWiFi();
    if (WiFi.status() != WL_CONNECTED) return;
  }
  if (b64.length() == 0) {
    Serial.println("Skip verify: empty image");
    return;
  }

  HTTPClient http;
  http.begin(String(SERVER_URL) + "/api/face/verify");
  http.addHeader("Content-Type", "application/json");
  http.setTimeout(15000);

  String body = "{\"action\":\"ENTRY\",\"station_id\":" + String(currentStationId) +
                ",\"station_name\":\"" + currentStationName +
                "\",\"device_id\":\"" + String(DEVICE_ID) +
                "\",\"gate_type\":\"ENTRY\",\"image_base64\":\"" + b64 + "\"}";

  int code = http.POST(body);
  if (code > 0) {
    String resp = http.getString();
    Serial.println(resp);
    StaticJsonDocument<512> doc;
    if (!deserializeJson(doc, resp)) {
      const char* access = doc["access"] | "denied";
      const char* msg = doc["message"] | "";
      Serial.printf("FACE VERIFY: %s - %s\n", access, msg);
      // No gate control here. ESP8266 gate controller handles physical gate.
    }
  } else {
    Serial.printf("Verify HTTP error: %d\n", code);
  }
  http.end();
}

void checkFaceEnrollmentStatus() {
  if (WiFi.status() != WL_CONNECTED) return;
  HTTPClient http;
  String url = String(SERVER_URL) + "/api/hardware/face_enrollment_status?device_id=" + DEVICE_ID + "&gate_type=" + GATE_TYPE;
  http.begin(url);
  int code = http.GET();
  if (code > 0) {
    String resp = http.getString();
    StaticJsonDocument<512> doc;
    if (!deserializeJson(doc, resp)) {
      enrollmentMode = doc["enrollment_active"] | false;
      activeEnrollmentToken = enrollmentMode ? String((const char*)(doc["enrollment_token"] | "")) : "";
    }
  }
  http.end();
}

bool postEnrollPreview(const String& b64) {
  if (WiFi.status() != WL_CONNECTED || b64.length() == 0) return false;

  HTTPClient http;
  http.begin(String(SERVER_URL) + "/api/face/enroll_preview");
  http.addHeader("Content-Type", "application/json");
  http.setTimeout(12000);

  String body = "{\"device_id\":\"" + String(DEVICE_ID) + "\",\"gate_type\":\"ENTRY\",\"image_base64\":\"" + b64 + "\"}";
  int code = http.POST(body);
  bool ok = false;
  if (code > 0) {
    String resp = http.getString();
    Serial.println(resp);
    StaticJsonDocument<256> doc;
    if (!deserializeJson(doc, resp)) ok = doc["ok"] | false;
  } else {
    Serial.printf("Preview HTTP error: %d\n", code);
  }
  http.end();
  return ok;
}

// MJPEG live stream for registration UI (served from ESP32-CAM).
// UI does real face detection on this stream; capture is still done by /capture + server validation.
void handleStream() {
  WiFiClient client = camServer.client();
  String response = "HTTP/1.1 200 OK\r\n";
  response += "Content-Type: multipart/x-mixed-replace; boundary=frame\r\n";
  response += "Access-Control-Allow-Origin: *\r\n";
  response += "Cache-Control: no-cache\r\n\r\n";
  camServer.sendContent(response);
  streamActive = true;

  while (client.connected()) {
    camera_fb_t *fb = esp_camera_fb_get();
    if (!fb) { delay(30); continue; }

    uint8_t *jpg_buf = NULL; size_t jpg_len = 0;
    bool ok = frameToJpeg(fb, &jpg_buf, &jpg_len);
    if (ok && jpg_buf && jpg_len > 0) {
      camServer.sendContent("--frame\r\n");
      camServer.sendContent("Content-Type: image/jpeg\r\n");
      camServer.sendContent("Content-Length: " + String((unsigned)jpg_len) + "\r\n\r\n");
      client.write(jpg_buf, jpg_len);
      camServer.sendContent("\r\n");
    }
    if (fb->format != PIXFORMAT_JPEG && jpg_buf) free(jpg_buf);
    esp_camera_fb_return(fb);

    if (!client.connected()) break;
    delay(80); // ~8-12 fps depending on WiFi/light
  }
  streamActive = false;
}

void handleCapture() {
  // Return one high-quality JPEG frame for server-side validation/enrollment.
  String b64 = captureBase64();
  if (b64.length() == 0) {
    camServer.send(500, "application/json", "{\"success\":false,\"message\":\"Camera capture failed\"}");
    return;
  }
  String json = "{\"success\":true,\"device_id\":\"" + String(DEVICE_ID) + "\",\"gate_type\":\"ENTRY\",\"image_base64\":\"" + b64 + "\"}";
  camServer.sendHeader("Access-Control-Allow-Origin", "*");
  camServer.send(200, "application/json", json);
}

void handleStatus() {
  String json = "{\"status\":\"ok\",\"device_id\":\"" + String(DEVICE_ID) + "\",\"gate_type\":\"ENTRY\",\"enrollment_mode\":" + String(enrollmentMode ? "true":"false") + ",\"ip\":\"" + WiFi.localIP().toString() + "\"}";
  camServer.sendHeader("Access-Control-Allow-Origin", "*");
  camServer.send(200, "application/json", json);
}

void startCameraServer() {
  camServer.on("/stream", HTTP_GET, handleStream);
  camServer.on("/capture", HTTP_GET, handleCapture);
  camServer.on("/status", HTTP_GET, handleStatus);
  camServer.onNotFound([]() {
    camServer.sendHeader("Access-Control-Allow-Origin", "*");
    camServer.send(404, "application/json", "{\"error\":\"not found\"}");
  });
  camServer.begin();
  Serial.println("Camera HTTP server started (/stream, /capture, /status)");
}

void doEnrollmentCapture() {
  Serial.println("FACE ENROLLMENT MODE: live preview + capture...");

  // Live preview loop so web UI shows what camera sees (green/red border).
  int okCount = 0;
  int previewTries = 0;
  while (previewTries < 20) { // ~20-30s max
    if (WiFi.status() != WL_CONNECTED) connectWiFi();

    String pb64 = capturePreviewBase64(); // small JPEG (converted from RGB565)
    if (pb64.length() == 0) {
      delay(400);
      previewTries++;
      continue;
    }

    Serial.printf("Preview frame %d (base64_len=%u)\n", previewTries + 1, (unsigned)pb64.length());
    bool ok = postEnrollPreview(pb64);
    if (ok) okCount++; else okCount = 0;
    previewTries++;

    // when face is stable/OK for 2 previews, proceed to capture enrollment frames
    if (okCount >= 2 && previewTries >= 3) break;
    delay(400);
  }

  // Capture enrollment frames (server will validate face count/quality).
  String imagesJson = "[";
  int count = 0;
  for (int i = 0; i < 3; i++) {
    String b64 = captureBase64(); // full-size JPEG (converted from RGB565)
    if (b64.length() > 0) {
      if (count > 0) imagesJson += ",";
      imagesJson += "\"" + b64 + "\"";
      count++;

      // also post a small preview so UI still shows what was captured
      String p = capturePreviewBase64();
      if (p.length() > 0) postEnrollPreview(p);
      else postEnrollPreview(b64); // fallback
    }
    delay(400);
  }
  imagesJson += "]";

  if (count == 0) {
    Serial.println("No frames captured");
    delay(1000);
    return;
  }

  HTTPClient http;
  http.begin(String(SERVER_URL) + "/api/face/enroll_complete");
  http.addHeader("Content-Type", "application/json");
  http.setTimeout(20000);

  String body = "{\"device_id\":\"" + String(DEVICE_ID) +
                "\",\"gate_type\":\"ENTRY\",\"station_id\":" + String(currentStationId) +
                ",\"images\":" + imagesJson;
  if (activeEnrollmentToken.length() > 0) {
    body += ",\"enrollment_token\":\"" + activeEnrollmentToken + "\"";
  }
  body += "}";

  int code = http.POST(body);
  if (code > 0) {
    Serial.println(http.getString());
  } else {
    Serial.printf("Enroll HTTP error: %d\n", code);
  }
  http.end();

  enrollmentMode = false;
  delay(1500);
}

void setup() {
  Serial.begin(115200);
  delay(300);
  Serial.println();
  Serial.println("Booting ENTRY ESP32-CAM...");

  setupCamera();
  connectWiFi();
  startCameraServer();
  registerDevice();
  checkHardwareConfig();

  Serial.println("ENTRY FACE CAM READY (stream + capture, no gate control)");
  Serial.print("Stream URL: http://"); Serial.print(WiFi.localIP()); Serial.println("/stream");
}

void loop() {
  camServer.handleClient();
  if (WiFi.status() != WL_CONNECTED) connectWiFi();

  unsigned long now = millis();
  if (now - lastEnrollCheck > 1500) {
    lastEnrollCheck = now;
    checkFaceEnrollmentStatus();
  }
  if (now - lastConfigCheck > CONFIG_CHECK_INTERVAL) {
    lastConfigCheck = now;
    checkHardwareConfig();
  }

  // Auto-capture enrollment is disabled while live browser stream/detection is active.
  // Browser handles 3-second stable detection and posts selected frames to /api/face/enroll_capture.
  if (enrollmentMode && !streamActive) {
    // keep mode flag available for status endpoint; no automatic random capture.
  }

  if (now - lastVerify > 4000) {
    lastVerify = now;
    // Avoid verification capture contention while browser is streaming for registration.
    if (streamActive) return;
    Serial.println("Capturing frame for verification...");
    String b64 = captureBase64();
    if (b64.length() > 0) postVerify(b64);
    else Serial.println("No JPEG frame to send (check camera init/power)");
  }
}
