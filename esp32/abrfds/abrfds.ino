
#include <ESP8266WiFi.h>
#include <ESP8266HTTPClient.h>
#include <WiFiClient.h>
#include <ArduinoJson.h>
#include <SoftwareSerial.h>
#include <Adafruit_Fingerprint.h>
#include <Servo.h>

// ====================== CONFIGURATION ======================
const char* WIFI_SSID     = "YOUR_WIFI_SSID";  // तुमचा WiFi name update करा
const char* WIFI_PASS     = "YOUR_WIFI_PASSWORD";   // तुमचा WiFi password update करा
const char* SERVER_URL    = "http://10.11.61.37:5000";  // तुमचा laptop WiFi IP
const int   GATE_OPEN_MS  = 5000;
const String DEVICE_ID    = "ESP8266-GATE-01";
const int   STATION_ID    = 10;  // 10 = Kharghar, 11 = Nerul
const String GATE_TYPE    = "AUTO";  // "AUTO" = First scan ENTRY, Second scan EXIT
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
int currentEnrollId = 1;
int nextFingerprintId = 1;  // Next available ID from backend
unsigned long lastEnrollCheck = 0;

int getStoredFingerprintCount(bool logEachMatch = false)
{
  int count = 0;
  for (int id = 1; id <= 127; id++)
  {
    uint8_t p = finger.loadModel(id);
    if (p == FINGERPRINT_OK)
    {
      count++;
      if (logEachMatch)
      {
        Serial.print("Found fingerprint ID: ");
        Serial.println(id);
      }
    }
    delay(10);
  }
  return count;
}

int fetchBackendNextFingerprintId()
{
  if (WiFi.status() != WL_CONNECTED)
  {
    return -1;
  }

  HTTPClient http;
  WiFiClient client;
  String url = String(SERVER_URL) + "/api/hardware/check_enrollment_status";

  http.begin(client, url);
  http.addHeader("Content-Type", "application/json");
  http.setTimeout(10000);

  int httpResponseCode = http.GET();
  int nextId = -1;

  if (httpResponseCode > 0)
  {
    String response = http.getString();
    StaticJsonDocument<256> responseDoc;
    DeserializationError error = deserializeJson(responseDoc, response);

    if (!error)
    {
      nextId = responseDoc["next_fingerprint_id"] | -1;
    }
  }

  http.end();
  return nextId;
}

void syncSensorWithBackendState()
{
  Serial.println("Checking if old fingerprints need cleanup...");

  int backendNextId = fetchBackendNextFingerprintId();
  if (backendNextId < 0)
  {
    Serial.println("Could not read backend fingerprint state - skipping cleanup");
    return;
  }

  Serial.print("Backend next fingerprint ID: ");
  Serial.println(backendNextId);

  if (backendNextId != 1)
  {
    Serial.println("Backend already has fingerprint records - keeping sensor data");
    return;
  }

  int storedCount = getStoredFingerprintCount(false);
  Serial.print("Fingerprints currently stored in sensor: ");
  Serial.println(storedCount);

  if (storedCount > 0)
  {
    Serial.println("Backend is clean, so deleting old sensor fingerprints now...");
    deleteAllFingerprints();
  }
  else
  {
    Serial.println("Sensor is already clean");
  }
}

void waitForFingerRelease(unsigned long timeoutMs = 8000)
{
  unsigned long start = millis();
  while (millis() - start < timeoutMs)
  {
    if (finger.getImage() == FINGERPRINT_NOFINGER)
    {
      Serial.println("Finger removed - system ready for next scan");
      return;
    }
    delay(150);
  }

  Serial.println("Finger release timeout - continuing anyway");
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

    syncSensorWithBackendState();
  }
  else
  {
    Serial.println("\nWiFi Connection Failed!");
  }

  Serial.println("System Ready - Waiting for Finger...");
}

// ================== CHECK ENROLLMENT REQUEST ==================
void checkEnrollmentRequest()
{
  if (WiFi.status() != WL_CONNECTED)
  {
    Serial.println("WiFi not connected - skipping enrollment check");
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
  http.setTimeout(10000);  // 10 second timeout

  int httpResponseCode = http.GET();
  
  Serial.print("HTTP Response Code: ");
  Serial.println(httpResponseCode);
  
  if (httpResponseCode > 0)
  {
    String response = http.getString();
    Serial.println("Backend Response: " + response);
    
    StaticJsonDocument<256> responseDoc;
    DeserializationError error = deserializeJson(responseDoc, response);
    
    if (!error)
    {
      bool enrollmentActive = responseDoc["enrollment_active"] | false;
      nextFingerprintId = responseDoc["next_fingerprint_id"] | 1;
      
      Serial.println("Parsed enrollment_active: " + String(enrollmentActive ? "true" : "false"));
      Serial.println("Next fingerprint ID from backend: " + String(nextFingerprintId));
      Serial.println("Current enrollmentMode: " + String(enrollmentMode ? "true" : "false"));
      
      if (enrollmentActive && !enrollmentMode)
      {
        // Backend has pending enrollment request
        Serial.println("==================================");
        Serial.println("ENROLLMENT REQUEST DETECTED");
        Serial.println("==================================");
        Serial.println("Activating enrollment mode...");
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
        Serial.println("Mode: Verification");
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

void loop()
{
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
  
  // Poll backend for enrollment requests every 2 seconds
  if (millis() - lastEnrollCheck > 2000)
  {
    lastEnrollCheck = millis();
    checkEnrollmentRequest();
    
    // Debug: Print current mode status
    Serial.print("DEBUG: Current mode - enrollmentMode: ");
    Serial.println(enrollmentMode ? "true" : "false");
  }
  
  if (enrollmentMode)
  {
    handleEnrollment();
  }
  else
  {
    checkFingerprint();
  }
}

void checkFingerprint()
{
  Serial.println("=== STRONG VERIFICATION PROCESS ===");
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

    // Fingerprint found in sensor - verify with backend first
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
  Serial.println("=== VERIFYING WITH BACKEND ===");
  Serial.print("Fingerprint ID: ");
  Serial.println(fingerprintId);
  
  // Check WiFi connection
  if (WiFi.status() != WL_CONNECTED)
  {
    Serial.println("WiFi not connected - attempting to reconnect...");
    WiFi.disconnect();
    delay(1000);
    WiFi.reconnect();
    delay(3000);
    
    if (WiFi.status() != WL_CONNECTED)
    {
      Serial.println("WiFi reconnection failed - denying access");
      Serial.println("Please check WiFi connection");
      accessDenied();
      return;
    }
    Serial.println("WiFi reconnected successfully");
    Serial.print("IP Address: ");
    Serial.println(WiFi.localIP());
  }

  HTTPClient http;
  WiFiClient client;
  String url = String(SERVER_URL) + "/api/fingerprint/verify";
  
  Serial.println("Connecting to backend...");
  Serial.print("URL: ");
  Serial.println(url);
  
  http.begin(client, url);
  http.addHeader("Content-Type", "application/json");
  http.setTimeout(10000);  // 10 second timeout

  // Create JSON payload
  StaticJsonDocument<200> doc;
  doc["fingerprint_id"] = fingerprintId;
  doc["action"] = GATE_TYPE;
  doc["station_id"] = STATION_ID;
  doc["device_id"] = DEVICE_ID;
  
  String jsonString;
  serializeJson(doc, jsonString);

  Serial.print("Request payload: ");
  Serial.println(jsonString);
  
  int httpResponseCode = http.POST(jsonString);
  
  if (httpResponseCode > 0)
  {
    String response = http.getString();
    Serial.println("Backend Response: " + response);
    
    // Parse response
    StaticJsonDocument<512> responseDoc;
    DeserializationError error = deserializeJson(responseDoc, response);
    
    if (!error)
    {
      const char* status = responseDoc["status"];
      bool gateOpen = responseDoc["gate_open"] | false;
      
      Serial.print("Backend Status: ");
      Serial.println(status);
      Serial.print("Gate Open: ");
      Serial.println(gateOpen ? "true" : "false");
      
      if (strcmp(status, "success") == 0 && gateOpen)
      {
        Serial.println("Backend: Access Granted (Registered User)");
        accessGranted();
      }
      else if (strcmp(status, "auto_registered") == 0 && gateOpen)
      {
        Serial.println("Backend: Auto-Registered New User - Access Granted");
        accessGranted();
      }
      else
      {
        Serial.println("Backend: Access Denied (Unregistered Fingerprint)");
        accessDenied();
      }
    }
    else
    {
      Serial.println("JSON Parse Error - denying access");
      Serial.println(error.c_str());
      accessDenied();
    }
  }
  else
  {
    Serial.print("HTTP Error: ");
    Serial.println(httpResponseCode);
    Serial.println("Denying access");
    accessDenied();
  }
  
  http.end();
}

// ================== ENROLLMENT MODE ==================
void startEnrollmentMode()
{
  enrollmentMode = true;
  Serial.println("Mode: Enrollment");
  Serial.println("Place finger for enrollment...");
  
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

bool sendEnrollmentToBackend(int fingerprintId)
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
      return false;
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
  http.setTimeout(10000);

  StaticJsonDocument<256> doc;
  doc["fingerprint_id"] = fingerprintId;
  doc["device_id"] = DEVICE_ID;

  String payload;
  serializeJson(doc, payload);

  Serial.println("Payload: " + payload);

  int httpResponseCode = http.POST(payload);
  Serial.print("HTTP Response Code: ");
  Serial.println(httpResponseCode);

  bool backendConfirmed = false;

  if (httpResponseCode > 0)
  {
    String response = http.getString();
    Serial.println("Backend Response: " + response);

    StaticJsonDocument<256> responseDoc;
    DeserializationError error = deserializeJson(responseDoc, response);

    if (!error)
    {
      backendConfirmed = responseDoc["success"] | false;
    }
    else if (response.indexOf("\"success\":true") >= 0)
    {
      backendConfirmed = true;
    }

    if (backendConfirmed)
    {
      Serial.println("✓ Backend confirmed enrollment success");
    }
    else
    {
      Serial.println("✗ Backend did not confirm enrollment success");
    }
  }
  else
  {
    Serial.println("Error sending to backend: " + String(httpResponseCode));
    Serial.println("⚠ Enrollment may not be recorded in database");
  }

  http.end();
  Serial.println("==================================");
  return backendConfirmed;
}

void rollbackEnrollmentFromSensor(int fingerprintId)
{
  Serial.println("Rolling back sensor enrollment because backend confirmation failed...");
  deleteFingerprint(fingerprintId);

  digitalWrite(RED_LED, HIGH);
  for (int i = 0; i < 2; i++)
  {
    digitalWrite(BUZZER, HIGH);
    delay(250);
    digitalWrite(BUZZER, LOW);
    delay(250);
  }
  digitalWrite(RED_LED, LOW);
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
    bool backendConfirmed = sendEnrollmentToBackend(id);

    if (!backendConfirmed)
    {
      rollbackEnrollmentFromSensor(id);
      enrollmentMode = false;
      Serial.println("Mode: Verification");
      Serial.println("Enrollment rolled back - waiting for backend retry...");
      return;
    }
    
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
    Serial.println("Enrollment complete - opening gate for newly registered fingerprint...");
    Serial.println("==================================");
    accessGranted();
    waitForFingerRelease();
    Serial.println("Enrollment complete - Waiting for Finger...");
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
    Serial.println("Registration cancelled - fingerprint already exists");
    return -2;  // Special code for duplicate fingerprint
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
  
  return id;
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

  StaticJsonDocument<256> doc;
  doc["fingerprint_id"] = -1;  // -1 indicates duplicate
  doc["device_id"] = DEVICE_ID;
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
  
  int count = getStoredFingerprintCount(true);
  
  Serial.println("==================================");
  Serial.print("Total stored fingerprints: ");
  Serial.println(count);
  Serial.println("==================================");
}
