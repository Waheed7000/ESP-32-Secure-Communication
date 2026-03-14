#include <WiFi.h>
#include <AESLib.h>

// =========================
// WiFi / Server Settings
// =========================
const char* ssid = "Learnova2_ESP32_AP";
const char* password = "12345678";

WiFiServer server(3333);
WiFiClient activeClient;

// =========================
// AES Library Object
// =========================
AESLib aesLib;

// =========================
// Diffie-Hellman Parameters
// تعليمية وثابتة
// =========================
const uint32_t DH_P = 2147483647UL;
const uint32_t DH_G = 5;

// =========================
// Buffer Settings
// =========================
const size_t MAX_PLAINTEXT_LEN = 96;     // طول الرسالة الأصلية
const size_t MAX_CIPHER_BUF_LEN = 256;   // كفاية لرسائلنا بعد padding

// =========================
// Session State
// =========================
bool clientIdentified = false;
bool dhSent = false;
bool dhReceived = false;
bool sessionReady = false;

String clientName = "UNKNOWN";

uint32_t serverPrivateKey = 0;
uint32_t serverPublicKey = 0;
uint32_t clientPublicKey = 0;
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
  clientIdentified = false;
  dhSent = false;
  dhReceived = false;
  sessionReady = false;

  clientName = "UNKNOWN";

  serverPrivateKey = 0;
  serverPublicKey = 0;
  clientPublicKey = 0;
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
// تبسيط مناسب للتاسك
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
// Utility: send line
// =========================
void sendLineToClient(const String& line) {
  if (activeClient && activeClient.connected()) {
    activeClient.println(line);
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

  // مهم جدًا: AESLib تعدّل الـ IV، لذلك نستخدم نسخة محلية كل مرة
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

  // مهم جدًا: AESLib تعدّل الـ IV، لذلك نستخدم نسخة محلية كل مرة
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
// Start new DH handshake
// =========================
void startDHHandshake() {
  serverPrivateKey = generatePrivateKey();
  serverPublicKey = modExp(DH_G, serverPrivateKey, DH_P);

  Serial.println("[SERVER] Starting DH handshake...");
  Serial.print("[SERVER] Private key: ");
  Serial.println(serverPrivateKey);
  Serial.print("[SERVER] Public key: ");
  Serial.println(serverPublicKey);

  sendLineToClient("DH_PUB:" + String(serverPublicKey));
  dhSent = true;
}

// =========================
// Complete DH handshake if possible
// =========================
void tryCompleteHandshake() {
  if (dhSent && dhReceived && !sessionReady) {
    sharedSecret = modExp(clientPublicKey, serverPrivateKey, DH_P);

    deriveDirectionalMaterial(sharedSecret);
    sessionReady = true;

    Serial.println("[SERVER] DH handshake complete.");
    Serial.print("[SERVER] Shared secret: ");
    Serial.println(sharedSecret);

    printBytesHex("[SERVER] Key CLIENT -> SERVER: ", keyClientToServer, 16);
    printBytesHex("[SERVER] Key SERVER -> CLIENT: ", keyServerToClient, 16);
    printBytesHex("[SERVER] IV  CLIENT -> SERVER: ", ivClientToServer, 16);
    printBytesHex("[SERVER] IV  SERVER -> CLIENT: ", ivServerToClient, 16);

    sendLineToClient("READY");
  }
}

// =========================
// Handle one full incoming line
// =========================
void handleIncomingLine(String line) {
  line.trim();
  if (line.length() == 0) return;

  Serial.print("[RAW FROM CLIENT] ");
  Serial.println(line);

  // -------- HELLO --------
  if (line.startsWith("HELLO:")) {
    clientName = line.substring(6);
    clientIdentified = true;

    Serial.print("[SERVER] Client identified as: ");
    Serial.println(clientName);

    if (!dhSent) {
      startDHHandshake();
    }
    return;
  }

  // -------- DH PUBLIC KEY --------
  if (line.startsWith("DH_PUB:")) {
    String valueStr = line.substring(7);
    clientPublicKey = (uint32_t)valueStr.toInt();
    dhReceived = true;

    Serial.print("[SERVER] Received client public key: ");
    Serial.println(clientPublicKey);

    tryCompleteHandshake();
    return;
  }

  // -------- READY ACK --------
  if (line == "READY") {
    Serial.println("[SERVER] Client says session is ready.");
    return;
  }

  // -------- Encrypted Message --------
  if (line.startsWith("ENC:")) {
    if (!sessionReady) {
      Serial.println("[SERVER] Rejected ENC message because session is not ready.");
      sendLineToClient("ERROR:SESSION_NOT_READY");
      return;
    }

    String cipherHex = line.substring(4);
    String plainText = "";

    Serial.print("[SERVER] Encrypted payload received: ");
    Serial.println(cipherHex);

    if (decryptHexToText(cipherHex, keyClientToServer, ivClientToServer, plainText)) {
      Serial.print("[SERVER] Decrypted text: ");
      Serial.println(plainText);
    } else {
      Serial.println("[SERVER] Failed to decrypt incoming message.");
      sendLineToClient("ERROR:DECRYPT_FAILED");
    }

    return;
  }

  // -------- Plain text not allowed after protocol setup --------
  Serial.println("[SERVER] Unknown or insecure message format rejected.");
  sendLineToClient("ERROR:BAD_FORMAT");
}

// =========================
// Setup
// =========================
void setup() {
  Serial.begin(115200);
  delay(500);

  Serial.println("\n[SERVER] Starting AP...");
  WiFi.mode(WIFI_AP);
  WiFi.softAP(ssid, password);

  Serial.print("[SERVER] AP IP address: ");
  Serial.println(WiFi.softAPIP());

  randomSeed(micros());

  server.begin();
  Serial.println("[SERVER] TCP Server started on port 3333");
  Serial.println("[SERVER] Waiting for client...");
}

// =========================
// Loop
// =========================
void loop() {
  // =========================
  // Accept new client if needed
  // =========================
  if (!activeClient || !activeClient.connected()) {
    if (activeClient) {
      activeClient.stop();
      Serial.println("[SERVER] Previous client disconnected.");
    }

    resetSessionState();

    activeClient = server.available();

    if (activeClient) {
      Serial.println("[SERVER] New client connected!");
      Serial.print("[SERVER] Client IP: ");
      Serial.println(activeClient.remoteIP());
      Serial.print("[SERVER] Client Port: ");
      Serial.println(activeClient.remotePort());

      sendLineToClient("INFO:WELCOME_SECURE_SERVER");
      sendLineToClient("INFO:SEND_HELLO_FIRST");
    }
  }

  // =========================
  // Receive from client
  // =========================
  if (activeClient && activeClient.connected() && activeClient.available()) {
    String msg = activeClient.readStringUntil('\n');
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
      Serial.print("[SERVER] Plaintext to send: ");
      Serial.println(serialMsg);

      if (!activeClient || !activeClient.connected()) {
        Serial.println("[SERVER] No client connected right now.");
      } else if (!sessionReady) {
        Serial.println("[SERVER] Session not ready yet. Waiting for DH handshake.");
      } else {
        String cipherHex = "";

        if (encryptTextToHex(serialMsg, keyServerToClient, ivServerToClient, cipherHex)) {
          Serial.print("[SERVER] Ciphertext (HEX): ");
          Serial.println(cipherHex);

          sendLineToClient("ENC:" + cipherHex);
        } else {
          Serial.println("[SERVER] Encryption failed or message too long.");
        }
      }
    }
  }

  delay(10);
}