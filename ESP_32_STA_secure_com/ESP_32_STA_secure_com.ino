#include <WiFi.h>
#include <AESLib.h>

// =========================
// WiFi / Server Settings
// =========================
const char* ssid = "ESP32_AP";
const char* password = "12345678";

const char* serverIP = "192.168.4.1";
const uint16_t serverPort = 3333;

WiFiClient client;

// =========================
// AES Library Object
// =========================
AESLib aesLib;

// =========================
// Diffie-Hellman Parameters
// لازم يطابقوا السيرفر
// =========================
const uint32_t DH_P = 2147483647UL;
const uint32_t DH_G = 5;

// =========================
// Buffer Settings
// =========================
const size_t MAX_PLAINTEXT_LEN = 96;
const size_t MAX_CIPHER_BUF_LEN = 256;

// =========================
// Session State
// =========================
bool helloSent = false;
bool dhSent = false;
bool dhReceived = false;
bool sessionReady = false;

uint32_t clientPrivateKey = 0;
uint32_t clientPublicKey = 0;
uint32_t serverPublicKey = 0;
uint32_t sharedSecret = 0;

// =========================
// Directional AES Material
// CLIENT -> SERVER
// SERVER -> CLIENT
// =========================
byte keyClientToServer[16];
byte keyServerToClient[16];
byte ivClientToServer[16];
byte ivServerToClient[16];

// =========================
// Utility: Modular Exponentiation
// fast (base^exp) mod mod
// =========================
uint32_t modExp(uint32_t base, uint32_t exp, uint32_t mod) {
  uint64_t result = 1;
  uint64_t b = base % mod;

  while (exp > 0) {
    if (exp & 1) {
      result = (result * b) % mod;
    }
    b = (b * b) % mod;
    exp >>= 1;
  }

  return (uint32_t)result;
}

// =========================
// Utility: Print 16-byte array as HEX
// =========================
void printBytesHex(const char* label, const byte* data, size_t len) {
  Serial.print(label);
  for (size_t i = 0; i < len; i++) {
    if (data[i] < 16) Serial.print("0");
    Serial.print(data[i], HEX);
    if (i < len - 1) Serial.print(" ");
  }
  Serial.println();
}

// =========================
// Utility: Hex helpers
// =========================
char nibbleToHex(uint8_t nibble) {
  if (nibble < 10) return '0' + nibble;
  return 'A' + (nibble - 10);
}

int hexCharToNibble(char c) {
  if (c >= '0' && c <= '9') return c - '0';
  if (c >= 'A' && c <= 'F') return c - 'A' + 10;
  if (c >= 'a' && c <= 'f') return c - 'a' + 10;
  return -1;
}

String bytesToHexString(const byte* data, size_t len) {
  String out = "";
  out.reserve(len * 2);

  for (size_t i = 0; i < len; i++) {
    out += nibbleToHex((data[i] >> 4) & 0x0F);
    out += nibbleToHex(data[i] & 0x0F);
  }

  return out;
}

bool hexStringToBytes(const String& hex, byte* out, size_t& outLen) {
  if (hex.length() % 2 != 0) return false;

  outLen = hex.length() / 2;
  for (size_t i = 0; i < outLen; i++) {
    int hi = hexCharToNibble(hex[2 * i]);
    int lo = hexCharToNibble(hex[2 * i + 1]);

    if (hi < 0 || lo < 0) return false;
    out[i] = (byte)((hi << 4) | lo);
  }

  return true;
}

// =========================
// Utility: Reset Session State
// =========================
void resetSessionState() {
  helloSent = false;
  dhSent = false;
  dhReceived = false;
  sessionReady = false;

  clientPrivateKey = 0;
  clientPublicKey = 0;
  serverPublicKey = 0;
  sharedSecret = 0;

  memset(keyClientToServer, 0, sizeof(keyClientToServer));
  memset(keyServerToClient, 0, sizeof(keyServerToClient));
  memset(ivClientToServer, 0, sizeof(ivClientToServer));
  memset(ivServerToClient, 0, sizeof(ivServerToClient));
}

// =========================
// Utility: Random private key
// =========================
uint32_t generatePrivateKey() {
  return (uint32_t)random(10000, 60000);
}

// =========================
// Utility: Derive 2 keys + 2 IVs
// لازم يطابق السيرفر حرفيًا
// =========================
void deriveDirectionalMaterial(uint32_t secret) {
  byte s[4];
  s[0] = (byte)((secret >> 24) & 0xFF);
  s[1] = (byte)((secret >> 16) & 0xFF);
  s[2] = (byte)((secret >> 8) & 0xFF);
  s[3] = (byte)(secret & 0xFF);

  for (int i = 0; i < 16; i++) {
    keyClientToServer[i] = (byte)(s[i % 4] ^ (0x21 + i * 7) ^ 0xC2);
    keyServerToClient[i] = (byte)(s[(i + 1) % 4] ^ (0x42 + i * 5) ^ 0x5A);

    ivClientToServer[i]  = (byte)(s[(i + 2) % 4] ^ (0x11 + i * 3) ^ 0x9C);
    ivServerToClient[i]  = (byte)(s[(i + 3) % 4] ^ (0x33 + i * 9) ^ 0x6D);
  }
}

// =========================
// Utility: Send one line
// =========================
void sendLineToServer(const String& line) {
  if (client && client.connected()) {
    client.println(line);
  }
}

// =========================
// AES: Encrypt plaintext -> hex ciphertext
// =========================
bool encryptTextToHex(const String& plainText, const byte* key, const byte* ivBase, String& outHex) {
  if (plainText.length() + 1 > MAX_PLAINTEXT_LEN) {
    return false;
  }

  byte plainBuf[MAX_PLAINTEXT_LEN];
  memset(plainBuf, 0, sizeof(plainBuf));
  plainText.getBytes(plainBuf, plainText.length() + 1);

  byte cipherBuf[MAX_CIPHER_BUF_LEN];
  memset(cipherBuf, 0, sizeof(cipherBuf));

  byte ivWork[16];
  memcpy(ivWork, ivBase, 16);

  aesLib.set_paddingmode((paddingMode)0);

  uint16_t cipherLen = aesLib.encrypt(
    plainBuf,
    plainText.length() + 1,
    cipherBuf,
    (byte*)key,
    16,
    ivWork
  );

  outHex = bytesToHexString(cipherBuf, cipherLen);
  return true;
}

// =========================
// AES: hex ciphertext -> plaintext
// =========================
bool decryptHexToText(const String& cipherHex, const byte* key, const byte* ivBase, String& outText) {
  byte cipherBuf[MAX_CIPHER_BUF_LEN];
  memset(cipherBuf, 0, sizeof(cipherBuf));

  size_t cipherLen = 0;
  if (!hexStringToBytes(cipherHex, cipherBuf, cipherLen)) {
    return false;
  }

  byte plainBuf[MAX_CIPHER_BUF_LEN];
  memset(plainBuf, 0, sizeof(plainBuf));

  byte ivWork[16];
  memcpy(ivWork, ivBase, 16);

  aesLib.set_paddingmode((paddingMode)0);

  uint16_t decLen = aesLib.decrypt(
    cipherBuf,
    cipherLen,
    plainBuf,
    (byte*)key,
    16,
    ivWork
  );

  if (decLen == 0) {
    return false;
  }

  outText = String((char*)plainBuf);
  return true;
}

// =========================
// WiFi Connection
// =========================
void connectToWiFi() {
  Serial.println("[CLIENT] Connecting to AP...");
  WiFi.mode(WIFI_STA);
  WiFi.begin(ssid, password);

  while (WiFi.status() != WL_CONNECTED) {
    delay(500);
    Serial.print(".");
  }

  Serial.println();
  Serial.println("[CLIENT] WiFi connected!");
  Serial.print("[CLIENT] My IP: ");
  Serial.println(WiFi.localIP());
}

// =========================
// TCP Connection
// =========================
void connectToServer() {
  Serial.println("[CLIENT] Connecting to server...");

  while (!client.connect(serverIP, serverPort)) {
    Serial.println("[CLIENT] Server connection failed. Retrying...");
    delay(1000);
  }

  Serial.println("[CLIENT] Connected to server!");

  resetSessionState();

  sendLineToServer("HELLO:ESP32_STA_1");
  helloSent = true;

  Serial.println("[CLIENT] HELLO sent.");
}

// =========================
// Start DH response after receiving server public key
// =========================
void respondWithClientDHPublic() {
  clientPrivateKey = generatePrivateKey();
  clientPublicKey = modExp(DH_G, clientPrivateKey, DH_P);

  Serial.println("[CLIENT] Preparing DH response...");
  Serial.print("[CLIENT] Private key: ");
  Serial.println(clientPrivateKey);
  Serial.print("[CLIENT] Public key: ");
  Serial.println(clientPublicKey);

  sendLineToServer("DH_PUB:" + String(clientPublicKey));
  dhSent = true;
}

// =========================
// Complete DH handshake if possible
// =========================
void tryCompleteHandshake() {
  if (dhSent && dhReceived && !sessionReady) {
    sharedSecret = modExp(serverPublicKey, clientPrivateKey, DH_P);

    deriveDirectionalMaterial(sharedSecret);
    sessionReady = true;

    Serial.println("[CLIENT] DH handshake complete.");
    Serial.print("[CLIENT] Shared secret: ");
    Serial.println(sharedSecret);

    printBytesHex("[CLIENT] Key CLIENT -> SERVER: ", keyClientToServer, 16);
    printBytesHex("[CLIENT] Key SERVER -> CLIENT: ", keyServerToClient, 16);
    printBytesHex("[CLIENT] IV  CLIENT -> SERVER: ", ivClientToServer, 16);
    printBytesHex("[CLIENT] IV  SERVER -> CLIENT: ", ivServerToClient, 16);

    sendLineToServer("READY");
  }
}

// =========================
// Handle one full incoming line
// =========================
void handleIncomingLine(String line) {
  line.trim();
  if (line.length() == 0) return;

  Serial.print("[RAW FROM SERVER] ");
  Serial.println(line);

  // -------- INFO --------
  if (line.startsWith("INFO:")) {
    Serial.print("[CLIENT] Info from server: ");
    Serial.println(line.substring(5));
    return;
  }

  // -------- DH PUBLIC KEY --------
  if (line.startsWith("DH_PUB:")) {
    String valueStr = line.substring(7);
    serverPublicKey = (uint32_t)valueStr.toInt();
    dhReceived = true;

    Serial.print("[CLIENT] Received server public key: ");
    Serial.println(serverPublicKey);

    if (!dhSent) {
      respondWithClientDHPublic();
    }

    tryCompleteHandshake();
    return;
  }

  // -------- READY --------
  if (line == "READY") {
    Serial.println("[CLIENT] Server says session is ready.");
    return;
  }

  // -------- Encrypted Message --------
  if (line.startsWith("ENC:")) {
    if (!sessionReady) {
      Serial.println("[CLIENT] Rejected ENC message because session is not ready.");
      return;
    }

    String cipherHex = line.substring(4);
    String plainText = "";

    Serial.print("[CLIENT] Encrypted payload received: ");
    Serial.println(cipherHex);

    if (decryptHexToText(cipherHex, keyServerToClient, ivServerToClient, plainText)) {
      Serial.print("[CLIENT] Decrypted text: ");
      Serial.println(plainText);
    } else {
      Serial.println("[CLIENT] Failed to decrypt incoming message.");
    }

    return;
  }

  // -------- Error --------
  if (line.startsWith("ERROR:")) {
    Serial.print("[CLIENT] Server error: ");
    Serial.println(line.substring(6));
    return;
  }

  // -------- Unknown --------
  Serial.println("[CLIENT] Unknown message format received.");
}

// =========================
// Setup
// =========================
void setup() {
  Serial.begin(115200);
  delay(500);

  randomSeed(micros());

  connectToWiFi();
  connectToServer();
}

// =========================
// Loop
// =========================
void loop() {
  // =========================
  // Reconnect WiFi if needed
  // =========================
  if (WiFi.status() != WL_CONNECTED) {
    Serial.println("[CLIENT] WiFi disconnected. Reconnecting...");
    connectToWiFi();
  }

  // =========================
  // Reconnect TCP if needed
  // =========================
  if (!client.connected()) {
    Serial.println("[CLIENT] Server disconnected. Reconnecting...");
    client.stop();
    connectToServer();
  }

  // =========================
  // Receive from server
  // =========================
  if (client.available()) {
    String msg = client.readStringUntil('\n');
    handleIncomingLine(msg);
  }

  // =========================
  // Send from Serial Monitor
  // بعد نجاح الجلسة:
  // plaintext -> AES -> HEX -> ENC:...
  // =========================
  if (Serial.available()) {
    String serialMsg = Serial.readStringUntil('\n');
    serialMsg.trim();

    if (serialMsg.length() > 0) {
      Serial.print("[CLIENT] Plaintext to send: ");
      Serial.println(serialMsg);

      if (!client.connected()) {
        Serial.println("[CLIENT] Not connected to server.");
      } else if (!sessionReady) {
        Serial.println("[CLIENT] Session not ready yet. Waiting for DH handshake.");
      } else {
        String cipherHex = "";

        if (encryptTextToHex(serialMsg, keyClientToServer, ivClientToServer, cipherHex)) {
          Serial.print("[CLIENT] Ciphertext (HEX): ");
          Serial.println(cipherHex);

          sendLineToServer("ENC:" + cipherHex);
        } else {
          Serial.println("[CLIENT] Encryption failed or message too long.");
        }
      }
    }
  }

  delay(10);
}