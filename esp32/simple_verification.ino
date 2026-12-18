#include <ESP8266WiFi.h>
#include <ESP8266HTTPClient.h>
#include <WiFiClient.h>
#include <ArduinoJson.h>
#include <SoftwareSerial.h>
#include <Adafruit_Fingerprint.h>
#include <Servo.h>

// ====================== CONFIGURATION ======================
const char* WIFI_SSID     = "YOUR_WIFI_SSID";
const char* WIFI_PASS     = "YOUR_WIFI_PASSWORD";
const char* SERVER_URL    = "http://10.11.61.37:5000";  // PC's Wi-Fi IP
const int   GATE_OPEN_MS  = 5000;
const String DEVICE_ID    = "ESP8266-GATE-01";
// ===========================================================

#define GREEN_LED D1
#define RED_LED   D4
#define BUZZER    D8
#define SERVO_PIN D7

SoftwareSerial fingerSerial(D6, D5);   // RX, TX
Adafruit_Fingerprint finger = Adafruit_Fingerprint(&fingerSerial);

Servo gateServo;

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

  gateServo.attach(SERVO_PIN);
  gateServo.write(0);

  finger.begin(57600);

  if (finger.verifyPassword())
  {
    Serial.println("==================================");
    Serial.println("Fingerprint Sensor Ready");
    Serial.println("==================================");
  }
  else
  {
    Serial.println("Fingerprint Sensor NOT Found!");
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
  }
  else
  {
    Serial.println("\nWiFi Connection Failed!");
  }

  Serial.println("Waiting for Finger...");
}

void loop()
{
  checkFingerprint();
  delay(100);
}

void checkFingerprint()
{
  uint8_t p;

  p = finger.getImage();

  if (p == FINGERPRINT_NOFINGER)
    return;

  if (p != FINGERPRINT_OK)
  {
    Serial.println("Image Error");
    return;
  }

  p = finger.image2Tz();

  if (p != FINGERPRINT_OK)
  {
    Serial.println("Image Conversion Failed");
    return;
  }

  p = finger.fingerFastSearch();

  if (p == FINGERPRINT_OK)
  {
    Serial.print("Fingerprint ID found: ");
    Serial.println(finger.fingerID);

    // Verify with backend
    verifyWithBackend(finger.fingerID);
  }
  else
  {
    Serial.println("Fingerprint not found in sensor database");
    accessDenied();
  }

  delay(1000);
}

void verifyWithBackend(int fingerprintId)
{
  if (WiFi.status() != WL_CONNECTED)
  {
    Serial.println("WiFi not connected - local verification only");
    accessGranted();
    return;
  }

  HTTPClient http;
  WiFiClient client;
  String url = String(SERVER_URL) + "/api/fingerprint/verify";
  http.begin(client, url);
  http.addHeader("Content-Type", "application/json");

  // Create JSON payload
  StaticJsonDocument<200> doc;
  doc["fingerprint_id"] = fingerprintId;
  doc["action"] = "AUTO";
  doc["device_id"] = DEVICE_ID;
  
  String jsonString;
  serializeJson(doc, jsonString);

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
      else
      {
        Serial.println("Backend: Access Denied (Unregistered Fingerprint)");
        Serial.println("Calling accessDenied() function...");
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

void accessGranted()
{
  digitalWrite(GREEN_LED, HIGH);

  for(int i=0;i<2;i++)
  {
    digitalWrite(BUZZER,HIGH);
    delay(150);
    digitalWrite(BUZZER,LOW);
    delay(150);
  }

  Serial.println("Gate Opening...");

  for(int pos=0; pos<=90; pos++)
  {
    gateServo.write(pos);
    delay(15);
  }

  delay(5000);

  Serial.println("Gate Closing...");

  for(int pos=90; pos>=0; pos--)
  {
    gateServo.write(pos);
    delay(15);
  }

  digitalWrite(GREEN_LED, LOW);

  Serial.println("Waiting for Finger...");
}

void accessDenied()
{
  Serial.println("accessDenied() function started");
  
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

  Serial.println("Waiting for Finger...");
}
