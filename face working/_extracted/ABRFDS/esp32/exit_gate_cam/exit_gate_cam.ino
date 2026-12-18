/*
 * EXIT GATE ESP32-CAM (AI Thinker, OV2640) - FACE CAPTURE ONLY (no gate control)
 * - Captures face image and sends to Flask server for recognition.
 * - Verification mode only. New face enrollment is done only at entry gate.
 * - Gate/servo control remains on ESP8266 gate controller. This module only captures and sends.
 *
 * Camera fix: zeroed config, RGB565 capture + frame2jpg() conversion (no forced JPEG sensor mode).
 */

#include "esp_camera.h"
#include <WiFi.h>
#include <HTTPClient.h>
#include <ArduinoJson.h>
#include "base64.h"
#include "img_converters.h"

const char* WIFI_SSID  = "Samsung A22";
const char* WIFI_PASS  = "987654321";
const char* SERVER_URL = "http://10.41.141.37:5000";
const char* DEVICE_ID  = "ESP32CAM-EXIT-01";
const char* GATE_TYPE  = "EXIT";
const int   STATION_ID = 3;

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

int currentStationId = STATION_ID;
String currentStationName = "";
unsigned long lastConfigCheck = 0;
unsigned long lastVerify = 0;
const unsigned long CONFIG_CHECK_INTERVAL = 30000;

bool initCameraWithFormat(pixformat_t format, framesize_t frameSize) {
  camera_config_t config = {};
  config.ledc_channel = LEDC_CHANNEL_0;
  config.ledc_timer = LEDC_TIMER_0;
  config.pin_d0 = Y2_GPIO_NUM; config.pin_d1 = Y3_GPIO_NUM; config.pin_d2 = Y4_GPIO_NUM; config.pin_d3 = Y5_GPIO_NUM;
  config.pin_d4 = Y6_GPIO_NUM; config.pin_d5 = Y7_GPIO_NUM; config.pin_d6 = Y8_GPIO_NUM; config.pin_d7 = Y9_GPIO_NUM;
  config.pin_xclk = XCLK_GPIO_NUM; config.pin_pclk = PCLK_GPIO_NUM; config.pin_vsync = VSYNC_GPIO_NUM; config.pin_href = HREF_GPIO_NUM;
  config.pin_sccb_sda = SIOD_GPIO_NUM; config.pin_sccb_scl = SIOC_GPIO_NUM; config.pin_pwdn = PWDN_GPIO_NUM; config.pin_reset = RESET_GPIO_NUM;
  config.xclk_freq_hz = 20000000;
  config.pixel_format = format;
  config.frame_size = frameSize;
  config.jpeg_quality = 12;
  config.fb_count = 1;
  config.grab_mode = CAMERA_GRAB_WHEN_EMPTY;
  if (psramFound()) { config.fb_location = CAMERA_FB_IN_PSRAM; config.fb_count = 2; config.grab_mode = CAMERA_GRAB_LATEST; }
  else { config.fb_location = CAMERA_FB_IN_DRAM; }

  esp_err_t err = esp_camera_init(&config);
  if (err != ESP_OK) { Serial.printf("Camera init failed: 0x%x\n", (unsigned)err); return false; }
  sensor_t *s = esp_camera_sensor_get();
  if (s) {
    s->set_framesize(s, frameSize);
    s->set_brightness(s, 1);
    s->set_saturation(s, 0);
    s->set_whitebal(s, 1);
    s->set_awb_gain(s, 1);
    s->set_exposure_ctrl(s, 1);
  }
  Serial.println("Camera initialized successfully");
  return true;
}

void setupCamera() {
  if (initCameraWithFormat(PIXFORMAT_RGB565, FRAMESIZE_QVGA)) { Serial.println("Camera mode: RGB565 -> JPEG conversion"); return; }
  delay(300);
  if (initCameraWithFormat(PIXFORMAT_RGB565, FRAMESIZE_QQVGA)) { Serial.println("Camera mode: RGB565(QQVGA) -> JPEG conversion"); return; }
  Serial.println("CAMERA INITIALIZATION FAILED"); delay(2000); ESP.restart();
}

void connectWiFi() {
  WiFi.mode(WIFI_STA); WiFi.begin(WIFI_SSID, WIFI_PASS);
  int tries=0; while (WiFi.status() != WL_CONNECTED && tries < 40) { delay(500); tries++; }
  Serial.println(WiFi.status() == WL_CONNECTED ? WiFi.localIP().toString() : "WiFi failed");
}

bool frameToJpeg(camera_fb_t *fb, uint8_t **jpg_buf, size_t *jpg_len) {
  if (!fb || !jpg_buf || !jpg_len) return false;
  *jpg_buf = NULL; *jpg_len = 0;
  if (fb->format == PIXFORMAT_JPEG) { *jpg_buf = fb->buf; *jpg_len = fb->len; return (*jpg_len > 0); }
  bool ok = frame2jpg(fb, 80, jpg_buf, jpg_len);
  if (!ok || !*jpg_buf || *jpg_len == 0) {
    Serial.println("frame2jpg conversion failed");
    if (*jpg_buf) { free(*jpg_buf); *jpg_buf = NULL; *jpg_len = 0; }
    return false;
  }
  return true;
}

String captureJpegBase64(framesize_t frameSize, uint8_t quality) {
  sensor_t *s = esp_camera_sensor_get();
  if (s) { s->set_framesize(s, frameSize); s->set_quality(s, quality); }
  delay(120);
  camera_fb_t * fb = esp_camera_fb_get();
  if (!fb) { delay(120); fb = esp_camera_fb_get(); }
  if (!fb) { Serial.println("Camera capture failed"); return ""; }

  uint8_t *jpg_buf = NULL; size_t jpg_len = 0;
  String encoded = "";
  bool ok = frameToJpeg(fb, &jpg_buf, &jpg_len);
  if (ok && jpg_buf && jpg_len > 0) {
    Serial.printf("Captured frame bytes=%u jpeg_bytes=%u format=%d\n", (unsigned)fb->len, (unsigned)jpg_len, (int)fb->format);
    encoded = base64::encode(jpg_buf, jpg_len);
  } else {
    Serial.println("Capture failed: could not produce JPEG");
  }
  if (fb->format != PIXFORMAT_JPEG && jpg_buf) free(jpg_buf);
  esp_camera_fb_return(fb);
  return encoded;
}

String captureBase64() { return captureJpegBase64(FRAMESIZE_QVGA, 12); }

void registerDevice() {
  if (WiFi.status() != WL_CONNECTED) return;
  HTTPClient http; http.begin(String(SERVER_URL) + "/api/device/register");
  http.addHeader("Content-Type", "application/json");
  String body = "{\"device_id\":\"" + String(DEVICE_ID) + "\",\"type\":\"FACE_CAM\",\"gate_type\":\"EXIT\",\"station\":\"Gate\",\"capability\":\"face_camera\"}";
  http.POST(body); http.end();
}

void checkHardwareConfig() {
  if (WiFi.status() != WL_CONNECTED) return;
  HTTPClient http; http.begin(String(SERVER_URL) + "/api/hardware/config?device_id=" + DEVICE_ID + "&gate_type=EXIT");
  int code = http.GET();
  if (code > 0) {
    String resp = http.getString(); StaticJsonDocument<512> doc;
    if (!deserializeJson(doc, resp)) { currentStationId = doc["assigned_station_id"] | currentStationId; currentStationName = String((const char*)(doc["assigned_station_name"] | "")); }
  }
  http.end();
}

void postVerify(const String& b64) {
  if (WiFi.status() != WL_CONNECTED) { connectWiFi(); if (WiFi.status()!=WL_CONNECTED) return; }
  if (b64.length() == 0) { Serial.println("Skip verify: empty image"); return; }
  HTTPClient http; http.begin(String(SERVER_URL) + "/api/face/verify");
  http.addHeader("Content-Type", "application/json"); http.setTimeout(15000);
  String body = "{\"action\":\"EXIT\",\"station_id\":" + String(currentStationId) + ",\"station_name\":\"" + currentStationName + "\",\"device_id\":\"" + String(DEVICE_ID) + "\",\"gate_type\":\"EXIT\",\"image_base64\":\"" + b64 + "\"}";
  int code = http.POST(body);
  if (code > 0) {
    String resp = http.getString(); Serial.println(resp);
    StaticJsonDocument<512> doc;
    if (!deserializeJson(doc, resp)) {
      const char* access = doc["access"] | "denied";
      const char* msg = doc["message"] | "";
      Serial.printf("FACE VERIFY: %s - %s\n", access, msg);
      // No gate control here. ESP8266 gate controller handles physical gate.
    }
  } else { Serial.printf("Verify HTTP error: %d\n", code); }
  http.end();
}

void setup() {
  Serial.begin(115200);
  delay(300);
  setupCamera(); connectWiFi(); registerDevice(); checkHardwareConfig();
  Serial.println("EXIT FACE CAM READY (capture-only, verification only)");
}

void loop() {
  if (WiFi.status() != WL_CONNECTED) connectWiFi();
  unsigned long now = millis();
  if (now - lastConfigCheck > CONFIG_CHECK_INTERVAL) { lastConfigCheck = now; checkHardwareConfig(); }
  if (now - lastVerify > 4000) {
    lastVerify = now;
    String b64 = captureBase64();
    if (b64.length() > 0) postVerify(b64);
    else Serial.println("No JPEG frame to send (check camera init/power)");
  }
}
