# Projet IoT — Démo MQTT clair vs sécurisé (TLS), même ESP32

Panneau de démonstration : services Mosquitto pilotés depuis le
navigateur, mode clair (1883) et mode sécurisé TLS (8883) avec le même
ESP32, Wireshark préfiltré, valeurs réelles du DHT11.

## Chaîne

```
ESP32 (DHT11 GPIO14) ── WiFi ──► Mosquitto clair 1883  ─┐
                     └─ TLS ──► Mosquitto TLS 8883    ─┤
                                                         ▼
                              Backend Python → SQLite → Panneau web
                              http://localhost:8001
Topic : iot/gateway01/telemetry · payload toutes les 5 s
        {"temperature":17.4,"humidity":65.0}
```

Réglages dans `config.json` (racine) : IP du broker, dossier des
certificats, chemin Wireshark, interface de capture. Le panneau peut
aussi modifier l'IP et l'interface, et il signale si l'IP configurée
n'est plus celle du laptop ou si le certificat ne la contient pas.

## Préparation (une seule fois)

1. **Certificats TLS** : `certificats\generer-certificats.bat` — il lit
   l'IP et le dossier de sortie dans `config.json` (par défaut ton
   `mosquitto-data`), génère CA + certificat serveur avec SAN = IP du
   laptop, et garde les anciens fichiers en `.old`. Aucune clé dans ce
   zip : tout va dans ton dossier.
2. **ESP32** : ouvre `esp32/esp32_dht11_mqtt.ino`.
   - Remplis SSID/mot de passe WiFi et l'IP du broker.
   - Colle le contenu de `ca.crt` dans `CA_CERT` (le panneau a un
     bouton « Copier ca.crt »).
   - Bibliothèques : **DHT sensor library** (Adafruit) + **PubSubClient**.
   - Upload. Câblage : VCC → 3V3, GND → GND, DATA → GPIO14.
   - **Bascule clair ↔ TLS : appui long (2 s) sur BOOT**, ou lettre
     `c` / `t` dans le moniteur série. Mode mémorisé après redémarrage.
3. **Python** : `pip install -r requirements.txt` (paho-mqtt seulement).
4. **Pare-feu Windows** : autorise Mosquitto sur le réseau privé.
   Si le service Windows Mosquitto occupe déjà le 1883, le panneau le
   détecte et te dit de l'arrêter (`net stop mosquitto`, admin).

## Lancement

Double-clic `Lancer-IoT.bat` → panneau http://localhost:8001.
Depuis le panneau : Démarrer/Arrêter chaque Mosquitto, choix du mode
clair/TLS, boutons Wireshark préfiltrés, journaux par service,
diagnostics affichés (IP changée, certificat sans la bonne IP, échec
TLS récent, ESP32 silencieux…).

## Script de démo devant le professeur

1. **Mode clair** : panneau « Mode CLAIR », ESP32 en clair. Cartes
   température/humidité réelles, mesures toutes les 5 s.
2. **Wireshark · clair** (filtre `mqtt`, interface **Wi-Fi**) : les
   Publish `iot/gateway01/telemetry` montrent le payload
   `{"temperature":…,"humidity":…}` **lisible par n'importe qui** sur
   le réseau. C'est le problème.
3. **Bascule** : panneau « Mode SÉCURISÉ TLS », puis **BOOT 2 s** sur
   l'ESP32. Mêmes valeurs, mêmes cartes — mais chiffré.
4. **Wireshark · sécurisé** (filtre `tcp.port == 8883`, Wi-Fi) : seul
   du **TLS** — handshake, puis Application Data illisible. Impossible
   de lire la température. C'est la solution.
5. Conclusion : « Même capteur, même topic, mêmes valeurs — en clair
   tout le réseau lit les données ; avec TLS sur 8883, seul le broker
   peut les déchiffrer. »

Attention capture : le trafic ESP32 → laptop passe par l'interface
**Wi-Fi**, pas le loopback (le loopback ne montre que le backend local).

## Dépannage

- **8883 vide dans Wireshark** : ESP32 pas encore en TLS (BOOT 2 s) ou
  Mosquitto TLS pas démarré dans le panneau.
- **Échec TLS** : le panneau affiche l'erreur OpenSSL du broker.
  Causes : `ca.crt` pas collé dans le sketch, certificat sans l'IP
  actuelle du laptop (régénère), heure ESP32 non synchronisée (le
  sketch fait NTP au démarrage, avec heure de secours).
- **IP changée** : le panneau le détecte et propose de corriger
  `config.json` ; pense aussi au sketch ESP32 et au certificat.
- **Port déjà pris** : service Mosquitto de Windows — `net stop
  mosquitto` en administrateur, puis démarre depuis le panneau.
- **ESP32 silencieux** : WiFi, IP du broker, pare-feu, même réseau.

## Test

Testé de bout en bout avec un vrai Mosquitto (session de construction) :
bascule clair → TLS → clair depuis le panneau, publication clair et TLS
avec vérification complète du certificat (SAN = IP), rejet avec mauvaise
CA, port clair fermé en mode TLS, lancement Wireshark préfiltré
(arguments vérifiés), interface testée en navigateur simulé sans erreur,
capture réseau prouvant payload lisible en clair et illisible en TLS,
cas d'erreur (certificats manquants, IP sans SAN, Mosquitto externe sur
le port). 
<br>
Montage: 

<br>
<img width="260" height="195" alt="image" src="https://github.com/user-attachments/assets/2bfc3d4d-e333-43fa-98ea-792f4a5ef2aa" />

 <br>
Interface 

<br>
<img width="465" height="219" alt="image" src="https://github.com/user-attachments/assets/31c34105-c25c-4b24-8d61-a50d110e72fb" />

