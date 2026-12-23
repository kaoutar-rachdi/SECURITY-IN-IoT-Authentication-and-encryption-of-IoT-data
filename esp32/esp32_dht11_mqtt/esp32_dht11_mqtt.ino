// ============================================================================
// ESP32 + DHT11 -> MQTT -> Mosquitto (laptop)      MODE CLAIR (1883) ou TLS (8883)
//
// Meme ESP32, meme capteur, meme payload JSON toutes les 5 secondes :
//     {"temperature":17.4,"humidity":65.0}
// Seul le transport change :
//     CLAIR : WiFiClient        + PubSubClient -> port 1883 (lisible dans Wireshark)
//     TLS   : WiFiClientSecure  + PubSubClient -> port 8883 (chiffre, CA verifiee)
//
// COMMENT CHOISIR LE MODE
//   1) Sans recompiler (recommande pour la demo) :
//        - appui LONG (2 s) sur le bouton BOOT de la carte : le mode bascule,
//          il est memorise en memoire flash (NVS), l'ESP32 redemarre ;
//        - ou, dans le moniteur serie (115200), envoyer la lettre  c  (clair)
//          ou  t  (TLS) ;  m  affiche le mode courant.
//   2) Par le sketch : MODE_PAR_DEFAUT ci-dessous = mode du tout premier demarrage.
//      Si tu veux que le sketch IMPOSE son mode (et ignore le bouton),
//      mets FORCER_MODE_DU_SKETCH a true puis re-uploade.
//
// BIBLIOTHEQUES (Library Manager) : "DHT sensor library" (Adafruit),
//   "Adafruit Unified Sensor" (demandee par DHT), "PubSubClient" (Nick O'Leary).
//   WiFi, WiFiClientSecure et Preferences viennent avec le paquet ESP32.
//
// CABLAGE : DHT11  VCC -> 3V3 | GND -> GND | DATA -> GPIO14
// ============================================================================

#include <WiFi.h>
#include <WiFiClientSecure.h>
#include <PubSubClient.h>
#include <DHT.h>
#include <Preferences.h>
#include <time.h>
#include <sys/time.h>

#define MODE_CLAIR 0
#define MODE_TLS   1

// ------------------------- A REMPLIR (placeholders) -------------------------
const char* WIFI_SSID     = "demowifi";
const char* WIFI_PASSWORD = "********";

// IP du laptop (Mosquitto). Doit etre la meme que "broker_ip" dans config.json
// ET la meme que celle du certificat serveur (mode TLS).
const char* MQTT_BROKER = "192.168.137.1";

const uint8_t MODE_PAR_DEFAUT       = MODE_CLAIR;  // MODE_CLAIR ou MODE_TLS
const bool    FORCER_MODE_DU_SKETCH = false;       // true = ignore bouton BOOT / serie / memoire
// -----------------------------------------------------------------------------

const int   PORT_CLAIR  = 1883;
const int   PORT_TLS    = 8883;
const char* MQTT_TOPIC  = "iot/gateway01/telemetry";
const char* MQTT_CLIENT = "esp32-gateway01";

#define DHT_PIN   14
#define DHT_TYPE  DHT11
#define BTN_PIN   0          // bouton BOOT de la carte DOIT DEVKIT V1
#define PUBLISH_EVERY_MS 5000UL

// ------------------- MODE TLS : certificat de la CA (PUBLIC) -----------------
// Colle ici le contenu COMPLET de ton fichier ca.crt (lignes BEGIN/END comprises),
// a la place de la ligne COLLE_ICI.... C'est un certificat PUBLIC : pas de cle privee.
// Astuce : le bouton "Copier ca.crt" du panneau le met dans le presse-papiers.
const char* CA_CERT = R"EOF(
-----BEGIN CERTIFICATE-----
COLLE_ICI_LE_CONTENU_DE_ca.crt
-----END CERTIFICATE-----
)EOF";
// -----------------------------------------------------------------------------

// Heure de secours si le reseau n'a pas Internet (NTP indisponible).
// TLS verifie les dates du certificat : sans heure correcte, la connexion echoue.
// Valeur = un instant APRES la creation de ton certificat et AVANT son expiration
// (secondes depuis 1970). 1797724800 = 20/12/2026 00:00 UTC.
const uint32_t HEURE_SECOURS = 1797724800UL;

DHT dht(DHT_PIN, DHT_TYPE);
WiFiClient       clientClair;
WiFiClientSecure clientTls;
PubSubClient     mqtt;
Preferences      prefs;
uint8_t          modeCourant = MODE_PAR_DEFAUT;

bool caEstPlaceholder() { return strstr(CA_CERT, "COLLE_ICI") != nullptr; }

// ----------------------------------------------------------------------------
void chargerMode() {
  prefs.begin("iot", false);
  uint8_t sauve = prefs.getUChar("mode", 255);
  if (FORCER_MODE_DU_SKETCH || sauve == 255) modeCourant = MODE_PAR_DEFAUT;
  else modeCourant = (sauve == MODE_TLS) ? MODE_TLS : MODE_CLAIR;
}

void afficherMode() {
  Serial.println();
  Serial.println("=====================================================");
  if (modeCourant == MODE_TLS) {
    Serial.printf(" MODE TLS    -> %s:%d  (chiffre, WiFiClientSecure)\n", MQTT_BROKER, PORT_TLS);
  } else {
    Serial.printf(" MODE CLAIR  -> %s:%d  (non chiffre, WiFiClient)\n", MQTT_BROKER, PORT_CLAIR);
  }
  if (FORCER_MODE_DU_SKETCH) Serial.println(" (mode impose par le sketch : bouton BOOT et serie desactives)");
  else Serial.println(" Changer de mode : BOOT 2 s, ou lettre c / t dans ce moniteur.");
  Serial.println("=====================================================");
}

void changerMode(uint8_t nouveau) {
  if (FORCER_MODE_DU_SKETCH) {
    Serial.println("Mode impose par le sketch (FORCER_MODE_DU_SKETCH = true) : changement ignore.");
    return;
  }
  if (nouveau == modeCourant) {
    Serial.println("Deja dans ce mode.");
    return;
  }
  prefs.putUChar("mode", nouveau);
  Serial.printf("Bascule vers le mode %s ... redemarrage.\n", nouveau == MODE_TLS ? "TLS" : "CLAIR");
  // Ne redemarre pas tant que BOOT est maintenu : au reset, GPIO0 a LOW = mode flash !
  while (digitalRead(BTN_PIN) == LOW) delay(20);
  delay(300);
  ESP.restart();
}

void verifierBoutonEtSerie() {
  static unsigned long appuiDepuis = 0;
  if (digitalRead(BTN_PIN) == LOW) {
    if (appuiDepuis == 0) appuiDepuis = millis();
    else if (millis() - appuiDepuis > 2000) {
      appuiDepuis = 0;
      changerMode(modeCourant == MODE_TLS ? MODE_CLAIR : MODE_TLS);
    }
  } else {
    appuiDepuis = 0;
  }
  while (Serial.available()) {
    char c = Serial.read();
    if (c == 'c' || c == 'C') changerMode(MODE_CLAIR);
    else if (c == 't' || c == 'T') changerMode(MODE_TLS);
    else if (c == 'm' || c == 'M') afficherMode();
  }
}

// ----------------------------------------------------------------------------
void connecterWiFi() {
  Serial.print("Connexion WiFi");
  WiFi.mode(WIFI_STA);
  WiFi.begin(WIFI_SSID, WIFI_PASSWORD);
  while (WiFi.status() != WL_CONNECTED) {
    delay(500);
    Serial.print(".");
    verifierBoutonEtSerie();
  }
  Serial.println();
  Serial.print("WiFi OK, IP ESP32 : ");
  Serial.println(WiFi.localIP());
}

// TLS verifie les dates du certificat : il faut une heure correcte.
void synchroniserHeure() {
  configTime(0, 0, "pool.ntp.org", "time.google.com");
  Serial.print("Synchronisation de l'heure (NTP)");
  unsigned long t0 = millis();
  while (time(nullptr) < 1700000000L && millis() - t0 < 15000UL) {
    delay(300);
    Serial.print(".");
  }
  Serial.println();
  if (time(nullptr) >= 1700000000L) {
    Serial.print("Heure OK (NTP) : ");
    time_t t = time(nullptr);
    Serial.print(ctime(&t));
  } else {
    struct timeval tv = { (time_t)HEURE_SECOURS, 0 };
    settimeofday(&tv, nullptr);
    Serial.println("NTP indisponible : heure de secours utilisee (HEURE_SECOURS).");
  }
}

void connecterMQTT() {
  while (!mqtt.connected()) {
    verifierBoutonEtSerie();
    Serial.print("Connexion MQTT...");
    if (mqtt.connect(MQTT_CLIENT)) {
      Serial.println(" OK");
    } else {
      Serial.print(" echec, rc=");
      Serial.print(mqtt.state());
      if (modeCourant == MODE_TLS) {
        char err[100];
        int code = clientTls.lastError(err, sizeof(err));
        if (code != 0) {
          Serial.print(" | TLS : ");
          Serial.print(err);
        }
      }
      Serial.println(" - nouvel essai dans 3 s");
      unsigned long t0 = millis();
      while (millis() - t0 < 3000UL) { verifierBoutonEtSerie(); delay(20); }
    }
  }
}

// ----------------------------------------------------------------------------
void setup() {
  Serial.begin(115200);
  pinMode(BTN_PIN, INPUT_PULLUP);
  dht.begin();
  chargerMode();
  afficherMode();

  connecterWiFi();

  if (modeCourant == MODE_TLS) {
    if (caEstPlaceholder()) {
      Serial.println("ERREUR : colle ton ca.crt dans CA_CERT (en haut du sketch), puis re-uploade.");
      Serial.println("En attendant, envoie la lettre c pour repasser en mode clair.");
      while (true) { verifierBoutonEtSerie(); delay(50); }
    }
    synchroniserHeure();
    clientTls.setCACert(CA_CERT);          // verification complete : chaine + dates + nom/IP
    clientTls.setHandshakeTimeout(20);
    mqtt.setClient(clientTls);
    mqtt.setServer(MQTT_BROKER, PORT_TLS);
  } else {
    mqtt.setClient(clientClair);
    mqtt.setServer(MQTT_BROKER, PORT_CLAIR);
  }
}

void loop() {
  verifierBoutonEtSerie();
  if (WiFi.status() != WL_CONNECTED) connecterWiFi();
  if (!mqtt.connected()) connecterMQTT();
  mqtt.loop();

  static bool premier = true;
  static unsigned long dernier = 0;
  if (premier || millis() - dernier >= PUBLISH_EVERY_MS) {
    premier = false;
    dernier = millis();

    float humidity    = dht.readHumidity();
    float temperature = dht.readTemperature();

    if (isnan(humidity) || isnan(temperature)) {
      Serial.println("Erreur lecture DHT11");
    } else {
      char payload[96];
      snprintf(payload, sizeof(payload),
               "{\"temperature\":%.1f,\"humidity\":%.1f}", temperature, humidity);
      bool ok = mqtt.publish(MQTT_TOPIC, payload);
      Serial.print(modeCourant == MODE_TLS ? "[TLS]   " : "[CLAIR] ");
      Serial.print(ok ? "Publie sur " : "ECHEC publication sur ");
      Serial.print(MQTT_TOPIC);
      Serial.print(" : ");
      Serial.println(payload);
    }
  }
  delay(20);
}
