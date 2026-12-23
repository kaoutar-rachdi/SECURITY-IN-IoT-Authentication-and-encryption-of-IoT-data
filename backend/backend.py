#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Backend du panneau IoT (ESP32 + DHT11 -> MQTT clair / TLS).

Ce programme fait tout, avec la bibliotheque standard + paho-mqtt :
  - sert le panneau web          http://localhost:8001
  - s'abonne au topic MQTT (port 1883 en mode clair, 8883 en mode TLS)
  - stocke les mesures dans SQLite (backend/data/measurements.db)
  - demarre / arrete les deux Mosquitto (clair et TLS) a la demande
  - lance Wireshark avec le bon filtre

Reglages : tout est dans config.json (a la racine du projet).
Le backend n'ecoute que sur 127.0.0.1 : le panneau n'est pas expose au WiFi.
"""
import atexit
import collections
import ipaddress
import json
import os
import re
import shutil
import signal
import socket
import sqlite3
import ssl
import subprocess
import sys
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import paho.mqtt.client as mqtt

try:  # console Windows : ne jamais planter sur un accent
    sys.stdout.reconfigure(errors="replace")
except Exception:
    pass

# --------------------------------------------------------------------------
# Chemins et configuration
# --------------------------------------------------------------------------
BASE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(BASE)
CONFIG_PATH = os.path.join(ROOT, "config.json")
INDEX_PATH = os.path.join(ROOT, "interface", "index.html")
MOSQ_DIR = os.path.join(ROOT, "mosquitto")
DATA_DIR = os.path.join(BASE, "data")
RUNTIME_DIR = os.path.join(DATA_DIR, "runtime")
DB_PATH = os.path.join(DATA_DIR, "measurements.db")

PORT_CLAIR = 1883
PORT_TLS = 8883
FRESH_S = 15  # une mesure plus vieille que 15 s : ESP32 considere muet

DEFAULT_CONFIG = {
    "broker_ip": "10.225.93.235",
    "mode": "clair",
    "topic": "iot/gateway01/telemetry",
    "http_port": 8001,
    "mosquitto_exe": "",
    "cert_dir": "C:/Users/samou/mosquitto_projects/esp32_mqtt_tls/mosquitto-data",
    "wireshark_exe": r"C:\Program Files\Wireshark\Wireshark.exe",
    "capture_interface": "Wi-Fi",
}

os.makedirs(RUNTIME_DIR, exist_ok=True)
cfg_lock = threading.Lock()


def load_config():
    cfg = dict(DEFAULT_CONFIG)
    try:
        with open(CONFIG_PATH, encoding="utf-8") as f:
            cfg.update(json.load(f))
    except FileNotFoundError:
        pass
    except Exception as e:  # JSON mal forme : on garde les valeurs par defaut
        print(f"[CONFIG] config.json illisible ({e}), valeurs par defaut.")
    if cfg.get("mode") not in ("clair", "tls"):
        cfg["mode"] = "clair"
    return cfg


CONFIG = load_config()


def save_config():
    with cfg_lock:
        tmp = CONFIG_PATH + ".tmp"
        with open(tmp, "w", encoding="utf-8") as f:
            json.dump(CONFIG, f, indent=2, ensure_ascii=False)
        os.replace(tmp, CONFIG_PATH)


def cert_dir():
    return str(CONFIG["cert_dir"]).strip()


# --------------------------------------------------------------------------
# Journaux en memoire (affiches dans le panneau)
# --------------------------------------------------------------------------
LOGS = {
    "backend": collections.deque(maxlen=300),
    "mesures": collections.deque(maxlen=300),
}


def blog(msg):
    line = time.strftime("%H:%M:%S") + "  " + msg
    LOGS["backend"].append(line)
    print(line, flush=True)


# --------------------------------------------------------------------------
# Base SQLite (mesures reelles uniquement, base neuve)
# --------------------------------------------------------------------------
def db():
    conn = sqlite3.connect(DB_PATH)
    conn.execute(
        "CREATE TABLE IF NOT EXISTS measurements ("
        "id INTEGER PRIMARY KEY AUTOINCREMENT, ts REAL, "
        "temperature REAL, humidity REAL, mode TEXT)"
    )
    return conn


# --------------------------------------------------------------------------
# Utilitaires reseau
# --------------------------------------------------------------------------
def port_probe(port, host="127.0.0.1", timeout=0.4):
    try:
        with socket.create_connection((host, port), timeout=timeout):
            return True
    except OSError:
        return False


_ips = {"list": [], "primary": None}


def _detect_ips_once():
    found, primary = set(), None
    try:  # IP de la carte qui sert de route par defaut (aucun paquet envoye)
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        s.connect(("10.255.255.255", 1))
        primary = s.getsockname()[0]
        s.close()
        found.add(primary)
    except Exception:
        pass
    try:
        for info in socket.getaddrinfo(socket.gethostname(), None, socket.AF_INET):
            found.add(info[4][0])
    except Exception:
        pass
    found = {i for i in found if not i.startswith("127.") and not i.startswith("169.254.")}
    if primary and (primary.startswith("127.") or primary.startswith("169.254.")):
        primary = None
    _ips["list"], _ips["primary"] = sorted(found), primary


def _ip_loop():
    while True:
        try:
            _detect_ips_once()
        except Exception:
            pass
        time.sleep(15)


# --------------------------------------------------------------------------
# Certificats : verification (lecture de la partie publique seulement)
# --------------------------------------------------------------------------
_cert_cache = {"t": 0, "v": None}


def cert_info():
    """Etat des certificats TLS. Ne lit JAMAIS le contenu de server.key
    (on teste seulement qu'il existe)."""
    now = time.time()
    if _cert_cache["v"] is not None and now - _cert_cache["t"] < 5:
        return _cert_cache["v"]
    d = cert_dir()
    info = {
        "dir": d,
        "ca_present": os.path.isfile(os.path.join(d, "ca.crt")),
        "cert_present": os.path.isfile(os.path.join(d, "server.crt")),
        "key_present": os.path.isfile(os.path.join(d, "server.key")),
        "checked": False, "ip_ok": None, "expired": None,
        "not_after": None, "days_left": None, "san": [],
    }
    if info["cert_present"]:
        try:
            decoded = ssl._ssl._test_decode_cert(os.path.join(d, "server.crt"))
            san = [(k, v) for k, v in decoded.get("subjectAltName", ())]
            info["san"] = [f"{k}:{v}" for k, v in san]
            wanted = str(CONFIG["broker_ip"])
            info["ip_ok"] = any(v == wanted for k, v in san)
            end = ssl.cert_time_to_seconds(decoded["notAfter"])
            info["not_after"] = time.strftime("%d/%m/%Y", time.localtime(end))
            info["days_left"] = int((end - now) // 86400)
            info["expired"] = end < now
            info["checked"] = True
        except Exception as e:
            info["error"] = f"verification impossible ({type(e).__name__})"
    _cert_cache.update(t=now, v=info)
    return info


# --------------------------------------------------------------------------
# Services Mosquitto (clair 1883 / TLS 8883)
# --------------------------------------------------------------------------
RE_TS = re.compile(r"^(\d{9,11}): (.*)$")
RE_CONN = re.compile(r"New connection from (.+):(\d+) on port (\d+)")
RE_CLIENT = re.compile(r"New client connected from (.+):(\d+) as (\S+)")
TLS_ERR_WORDS = ("OpenSSL Error", "tlsv1 alert", "certificate unknown",
                 "unknown ca", "bad certificate", "handshake failure",
                 "certificate verify failed", "wrong version number")


class Mosquitto:
    def __init__(self, key, label, port, conf_name, tls):
        self.key, self.label, self.port = key, label, port
        self.conf_name, self.tls = conf_name, tls
        self.proc = None
        self.listening = False
        self.lines = collections.deque(maxlen=400)
        self.last_conn = None      # derniere connexion TCP d'un client distant
        self.last_client = None    # dernier client MQTT connecte (distant)
        self.last_tls_error = None
        self.lock = threading.Lock()
        self._probe = (0, False)

    # --- etat -------------------------------------------------------------
    def owned(self):
        return self.proc is not None and self.proc.poll() is None

    def up(self):
        if self.owned():
            return self.listening
        now = time.time()
        if now - self._probe[0] > 3:  # sonde du port, pas plus d'une fois/3 s
            self._probe = (now, port_probe(self.port))
        return self._probe[1]

    def status(self):
        now = time.time()
        owned = self.owned()
        up = self.up()

        def age(rec):
            return None if rec is None else round(now - rec["ts"], 1)

        return {
            "up": up,
            "owned": owned,
            "external": up and not owned,
            "pid": self.proc.pid if owned else None,
            "port": self.port,
            "conn": None if not self.last_conn else
            {"ip": self.last_conn["ip"], "age_s": age(self.last_conn)},
            "client": None if not self.last_client else
            {"ip": self.last_client["ip"], "id": self.last_client["id"],
             "age_s": age(self.last_client)},
            "tls_error": None if not self.last_tls_error else
            {"text": self.last_tls_error["text"], "age_s": age(self.last_tls_error)},
        }

    # --- outils -----------------------------------------------------------
    def find_exe(self):
        explicit = str(CONFIG.get("mosquitto_exe") or "").strip()
        if explicit:
            return explicit if os.path.isfile(explicit) else None
        found = shutil.which("mosquitto")
        if found:
            return found
        for p in (r"C:\Program Files\mosquitto\mosquitto.exe",
                  r"C:\Program Files (x86)\mosquitto\mosquitto.exe"):
            if os.path.isfile(p):
                return p
        return None

    def build_conf(self):
        """Retourne (chemin_conf, erreur)."""
        src = os.path.join(MOSQ_DIR, self.conf_name)
        if not os.path.isfile(src):
            return None, f"fichier introuvable : {src}"
        if not self.tls:
            return src, None
        d = cert_dir()
        missing = [n for n in ("ca.crt", "server.crt", "server.key")
                   if not os.path.isfile(os.path.join(d, n))]
        if missing:
            return None, ("certificats manquants dans " + d + " : "
                          + ", ".join(missing) + " (voir README, section Certificats)")
        with open(src, encoding="utf-8") as f:
            text = f.read().replace("__CERT_DIR__", d.replace("\\", "/").rstrip("/"))
        out = os.path.join(RUNTIME_DIR, "mosquitto_tls.generated.conf")
        with open(out, "w", encoding="utf-8") as f:
            f.write(text)
        return out, None

    # --- lecture de la sortie de mosquitto -------------------------------
    def _reader(self, proc):
        try:
            for raw in iter(proc.stdout.readline, b""):
                text = raw.decode("utf-8", errors="replace").rstrip()
                if not text:
                    continue
                m = RE_TS.match(text)
                if m:
                    text = time.strftime("%H:%M:%S", time.localtime(int(m.group(1)))) \
                        + "  " + m.group(2)
                self.lines.append(text)
                self._analyse(text)
        finally:
            code = proc.wait()
            self.listening = False
            self.lines.append(time.strftime("%H:%M:%S") + f"  [processus arrete, code {code}]")

    def _analyse(self, text):
        now = time.time()
        if "listen socket on port %d" % self.port in text or " running" in text:
            self.listening = True
        m = RE_CONN.search(text)
        if m and m.group(1) not in ("127.0.0.1", "::1"):
            self.last_conn = {"ts": now, "ip": m.group(1)}
        m = RE_CLIENT.search(text)
        if m and m.group(1) not in ("127.0.0.1", "::1"):
            self.last_client = {"ts": now, "ip": m.group(1), "id": m.group(3)}
        if any(w in text for w in TLS_ERR_WORDS):
            self.last_tls_error = {"ts": now, "text": text[:160]}

    # --- actions ----------------------------------------------------------
    def start(self):
        with self.lock:
            if self.owned():
                return {"ok": True, "msg": f"{self.label} deja demarre"}
            if port_probe(self.port):
                return {"ok": False, "msg": (
                    f"le port {self.port} est deja utilise par un autre programme "
                    "(service Mosquitto de Windows ?). Arrete-le : "
                    "net stop mosquitto (invite de commandes administrateur).")}
            exe = self.find_exe()
            if not exe:
                return {"ok": False, "msg": (
                    "mosquitto.exe introuvable. Installe Mosquitto ou renseigne "
                    "\"mosquitto_exe\" dans config.json.")}
            conf, err = self.build_conf()
            if err:
                return {"ok": False, "msg": err}
            flags = getattr(subprocess, "CREATE_NO_WINDOW", 0) if os.name == "nt" else 0
            self.listening = False
            self.lines.clear()
            self.last_conn = self.last_client = self.last_tls_error = None
            try:
                self.proc = subprocess.Popen(
                    [exe, "-c", conf, "-v"],
                    stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                    stderr=subprocess.STDOUT, creationflags=flags)
            except OSError as e:
                self.proc = None
                return {"ok": False, "msg": f"lancement impossible : {e}"}
            threading.Thread(target=self._reader, args=(self.proc,), daemon=True).start()
            proc = self.proc
        # attente : on verifie l'etat par le port
        for i in range(60):
            if proc.poll() is not None:
                break
            # etat verifie par le port (si la sortie de mosquitto est muette,
            # on sonde le port directement apres 1,5 s)
            if (self.listening or (i >= 15 and i % 5 == 0)) and port_probe(self.port):
                self.listening = True
                self._probe = (time.time(), True)
                blog(f"{self.label} demarre (port {self.port}, pid {proc.pid})")
                return {"ok": True, "msg": f"{self.label} demarre (port {self.port})"}
            time.sleep(0.1)
        tail = " | ".join(list(self.lines)[-3:])
        blog(f"{self.label} : echec du demarrage. {tail}")
        return {"ok": False, "msg": f"{self.label} n'a pas demarre. {tail}"}

    def stop(self):
        with self.lock:
            if not self.owned():
                if self.up():
                    return {"ok": False, "msg": (
                        f"{self.label} tourne mais n'a pas ete lance par le panneau : "
                        "arrete-le a la main (services Windows ou taskkill).")}
                return {"ok": True, "msg": f"{self.label} deja arrete"}
            p = self.proc
            p.terminate()
            try:
                p.wait(3)
            except subprocess.TimeoutExpired:
                p.kill()
                try:
                    p.wait(2)
                except subprocess.TimeoutExpired:
                    pass
            self.listening = False
            self._probe = (0, False)
        blog(f"{self.label} arrete")
        return {"ok": True, "msg": f"{self.label} arrete"}


SERVICES = {
    "mosq_clair": Mosquitto("mosq_clair", "Mosquitto clair", PORT_CLAIR,
                            "mosquitto_clair.conf", False),
    "mosq_tls": Mosquitto("mosq_tls", "Mosquitto TLS", PORT_TLS,
                          "mosquitto_tls.conf", True),
}


def stop_all():
    for s in SERVICES.values():
        try:
            if s.owned():
                s.stop()
        except Exception:
            pass


atexit.register(stop_all)


# --------------------------------------------------------------------------
# Liaison MQTT du backend (1883 ou 8883 selon le mode)
# --------------------------------------------------------------------------
def make_client():
    try:
        return mqtt.Client(mqtt.CallbackAPIVersion.VERSION2, client_id="iot-backend")
    except AttributeError:  # paho 1.x
        return mqtt.Client(client_id="iot-backend")


class MqttLink:
    def __init__(self):
        self.client = None
        self.mode = None
        self.connected = False
        self.error = None
        self.lock = threading.RLock()

    def _close(self):
        c, self.client = self.client, None
        self.connected = False
        if c is not None:
            try:
                c.loop_stop()
                c.disconnect()
            except Exception:
                pass

    def switch(self, mode):
        with self.lock:
            self._close()
            self.mode, self.error = mode, None
            port = PORT_TLS if mode == "tls" else PORT_CLAIR
            client = make_client()
            if mode == "tls":
                ca = os.path.join(cert_dir(), "ca.crt")
                if not os.path.isfile(ca):
                    self.error = "ca.crt introuvable dans " + cert_dir()
                    blog("[MQTT] " + self.error)
                    return
                try:
                    client.tls_set(ca_certs=ca)
                    # Le backend se connecte en local (127.0.0.1) : on verifie
                    # la chaine de confiance (CA) mais pas le nom, car le
                    # certificat est fait pour l'IP WiFi. L'ESP32, lui, verifie tout.
                    client.tls_insecure_set(True)
                except Exception as e:
                    self.error = f"TLS impossible : {e}"
                    blog("[MQTT] " + self.error)
                    return
            client.user_data_set(mode)
            client.on_connect = self._on_connect
            client.on_disconnect = self._on_disconnect
            client.on_message = self._on_message
            client.reconnect_delay_set(min_delay=1, max_delay=8)
            client.connect_async("127.0.0.1", port, keepalive=30)
            client.loop_start()
            self.client = client
            blog(f"[MQTT] backend -> 127.0.0.1:{port} ({'TLS' if mode == 'tls' else 'clair'})")

    def _on_connect(self, client, mode, flags, rc, properties=None):
        ok = (not rc.is_failure) if hasattr(rc, "is_failure") else rc == 0
        self.connected = ok
        if ok:
            client.subscribe(CONFIG["topic"])
            blog(f"[MQTT] abonne a {CONFIG['topic']}")
        else:
            blog(f"[MQTT] connexion refusee ({rc})")

    def _on_disconnect(self, client, mode, *args, **kwargs):
        self.connected = False

    def _on_message(self, client, mode, msg):
        try:
            data = json.loads(msg.payload.decode())
            temp, hum = float(data["temperature"]), float(data["humidity"])
        except Exception as e:
            blog(f"[MQTT] message ignore ({e}) : {msg.payload[:60]!r}")
            return
        ts = time.time()
        conn = db()
        conn.execute("INSERT INTO measurements (ts, temperature, humidity, mode) "
                     "VALUES (?, ?, ?, ?)", (ts, temp, hum, mode))
        conn.commit()
        conn.close()
        label = "TLS  " if mode == "tls" else "clair"
        LOGS["mesures"].append(
            f"{time.strftime('%H:%M:%S')}  {temp:5.1f} C  {hum:5.1f} %   [{label}]")


MQTT = MqttLink()


# --------------------------------------------------------------------------
# Wireshark
# --------------------------------------------------------------------------
def find_wireshark():
    p = str(CONFIG.get("wireshark_exe") or "").strip()
    if p and os.path.isfile(p):
        return p
    for name in ("Wireshark", "Wireshark.exe", "wireshark"):
        w = shutil.which(name)
        if w:
            return w
    return None


def _wireshark_tool(name):
    ws = find_wireshark()
    if ws:
        cand = os.path.join(os.path.dirname(ws), name + (".exe" if os.name == "nt" else ""))
        if os.path.isfile(cand):
            return cand
    return shutil.which(name)


RE_IF = re.compile(r"^(\d+)\.\s+(\S+)(?:\s+\((.*)\))?\s*$")


def list_interfaces():
    """Interfaces de capture (dumpcap -D). Retourne une liste de dicts."""
    tool = _wireshark_tool("dumpcap") or _wireshark_tool("tshark")
    if not tool:
        return []
    try:
        flags = getattr(subprocess, "CREATE_NO_WINDOW", 0) if os.name == "nt" else 0
        out = subprocess.run([tool, "-D"], capture_output=True, timeout=8,
                             creationflags=flags).stdout.decode("utf-8", "replace")
    except Exception:
        return []
    res = []
    for line in out.splitlines():
        m = RE_IF.match(line.strip())
        if m:
            idx, dev, friendly = m.group(1), m.group(2), m.group(3)
            res.append({"index": idx, "device": dev, "name": friendly or idx,
                        "loopback": "loopback" in (friendly or dev).lower()})
    return res


def launch_wireshark(mode, iface):
    ws = find_wireshark()
    if not ws:
        return {"ok": False, "msg": (
            "Wireshark introuvable. Installe-le (avec Npcap) ou corrige "
            "\"wireshark_exe\" dans config.json.")}
    iface = (iface or "").strip() or str(CONFIG["capture_interface"])
    if (not iface or len(iface) > 200 or iface.startswith("-")
            or any(ord(c) < 32 for c in iface)):
        return {"ok": False, "msg": "nom d'interface invalide"}
    filt = "mqtt" if mode == "clair" else "tcp.port == 8883"
    args = [ws, "-i", iface, "-k", "-Y", filt]
    flags = 0
    if os.name == "nt":  # processus independant : survit a l'arret du backend
        flags = (getattr(subprocess, "DETACHED_PROCESS", 0)
                 | getattr(subprocess, "CREATE_NEW_PROCESS_GROUP", 0))
    try:
        subprocess.Popen(args, stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
                         stderr=subprocess.DEVNULL, creationflags=flags,
                         close_fds=True)
    except OSError as e:
        return {"ok": False, "msg": f"lancement de Wireshark impossible : {e}"}
    CONFIG["capture_interface"] = iface
    save_config()
    blog(f"Wireshark lance : interface \"{iface}\", filtre \"{filt}\"")
    return {"ok": True, "msg": f"Wireshark lance sur \"{iface}\" avec le filtre : {filt}",
            "filter": filt}


# --------------------------------------------------------------------------
# Actions de haut niveau
# --------------------------------------------------------------------------
ACTION_LOCK = threading.Lock()


def do_service(key, action):
    svc = SERVICES.get(key)
    if svc is None or action not in ("start", "stop"):
        return {"ok": False, "msg": "requete invalide"}
    if not ACTION_LOCK.acquire(timeout=20):
        return {"ok": False, "msg": "une autre action est en cours, reessaie"}
    try:
        return svc.start() if action == "start" else svc.stop()
    finally:
        ACTION_LOCK.release()


def do_set_mode(mode):
    if mode not in ("clair", "tls"):
        return {"ok": False, "msg": "mode invalide"}
    if not ACTION_LOCK.acquire(timeout=20):
        return {"ok": False, "msg": "une autre action est en cours, reessaie"}
    try:
        new = SERVICES["mosq_tls" if mode == "tls" else "mosq_clair"]
        old = SERVICES["mosq_clair" if mode == "tls" else "mosq_tls"]
        steps = []
        if not new.up():
            r = new.start()
            steps.append(r["msg"])
            if not r["ok"]:  # on garde l'ancien mode intact
                return {"ok": False, "msg": "bascule annulee : " + r["msg"]}
        if old.owned():
            steps.append(old.stop()["msg"])
        MQTT.switch(mode)
        CONFIG["mode"] = mode
        save_config()
        label = "SECURISE TLS (8883)" if mode == "tls" else "CLAIR (1883)"
        blog(f"Mode de demo : {label}")
        return {"ok": True, "msg": f"Mode {label} actif. " + " ; ".join(steps)}
    finally:
        ACTION_LOCK.release()


def do_set_config(body):
    changed = []
    if "broker_ip" in body:
        try:
            ip = str(ipaddress.IPv4Address(str(body["broker_ip"]).strip()))
        except ValueError:
            return {"ok": False, "msg": "adresse IP invalide"}
        CONFIG["broker_ip"] = ip
        changed.append("IP du broker = " + ip)
        _cert_cache["v"] = None
    if "capture_interface" in body:
        v = str(body["capture_interface"]).strip()
        if v and len(v) < 200 and not v.startswith("-"):
            CONFIG["capture_interface"] = v
            changed.append("interface de capture")
    save_config()
    if changed:
        blog("config.json mis a jour : " + ", ".join(changed))
    return {"ok": True, "msg": "Enregistre dans config.json : " + ", ".join(changed)}


def do_reset_db():
    conn = db()
    conn.execute("DELETE FROM measurements")
    conn.commit()
    conn.close()
    LOGS["mesures"].clear()
    blog("base de mesures videe")
    return {"ok": True, "msg": "Base de mesures videe"}


# --------------------------------------------------------------------------
# Donnees pour le panneau
# --------------------------------------------------------------------------
def api_history(limit=120):
    conn = db()
    rows = conn.execute("SELECT ts, temperature, humidity FROM measurements "
                        "ORDER BY id DESC LIMIT ?", (limit,)).fetchall()
    conn.close()
    rows.reverse()
    return [{"ts": r[0], "temperature": r[1], "humidity": r[2]} for r in rows]


def build_hints(st):
    mode = st["mode"]
    svc = st["mosq_tls" if mode == "tls" else "mosq_clair"]
    esp, hints = st["esp32"], []
    if not svc["up"]:
        hints.append(["warn", "Mosquitto " + ("TLS" if mode == "tls" else "clair")
                      + " est arrete : clique sur Demarrer (ou re-choisis le mode)."])
    if mode == "tls":
        c = st["tls_cert"]
        if not (c["ca_present"] and c["cert_present"] and c["key_present"]):
            hints.append(["bad", "Certificats incomplets dans " + c["dir"]
                          + " (il faut ca.crt, server.crt, server.key) : voir README."])
        elif c["checked"]:
            if c["expired"]:
                hints.append(["bad", "Le certificat serveur est EXPIRE : regenere-le (README)."])
            elif c["ip_ok"] is False:
                hints.append(["bad", "Le certificat serveur ne contient pas l'IP "
                              + st["broker_ip"] + " (SAN) : l'ESP32 le refusera. "
                              "Regenere-le (README)."])
        te = svc["tls_error"]
        if te and te["age_s"] is not None and te["age_s"] < 90:
            hints.append(["bad", f"Echec TLS il y a {int(te['age_s'])} s : verifie ca.crt "
                          "dans le sketch, l'IP dans le certificat et l'heure de l'ESP32."])
        elif (svc["conn"] and (not svc["client"] or svc["client"]["age_s"] > svc["conn"]["age_s"] + 1)
              and svc["conn"]["age_s"] < 60 and not esp["up"]):
            hints.append(["bad", f"{svc['conn']['ip']} se connecte mais aucun client MQTT "
                          "n'est accepte : handshake TLS refuse (CA, IP du certificat, heure)."])
    if not st["ip_ok"] and st["detected_ips"]:
        hints.append(["warn", "IP configuree " + st["broker_ip"] + " absente des IP du laptop ("
                      + ", ".join(st["detected_ips"]) + ") : l'IP a change ?"])
    if svc["up"] and not esp["up"] and not any(h[0] == "bad" for h in hints):
        if not svc["conn"]:
            hints.append(["info", "Aucun client distant connecte : l'ESP32 est-il en mode "
                          + ("TLS" if mode == "tls" else "clair")
                          + " (bouton BOOT 2 s pour changer) ? IP du broker et pare-feu OK ?"])
        else:
            hints.append(["info", "ESP32 connecte mais pas de mesure recente."])
    if esp["up"] and st["latest"] and st["latest"].get("mode") not in (None, mode):
        hints.append(["warn", "Les mesures arrivent encore par l'autre mode."])
    return hints


def api_state():
    now = time.time()
    conn = db()
    row = conn.execute("SELECT ts, temperature, humidity, mode FROM measurements "
                       "ORDER BY id DESC LIMIT 1").fetchone()
    total = conn.execute("SELECT COUNT(*) FROM measurements").fetchone()[0]
    conn.close()
    age = None if row is None else round(now - row[0], 1)
    ips = _ips["list"]
    st = {
        "now": now,
        "mode": CONFIG["mode"],
        "broker_ip": CONFIG["broker_ip"],
        "topic": CONFIG["topic"],
        "ports": {"clair": PORT_CLAIR, "tls": PORT_TLS},
        "detected_ips": ips,
        "primary_ip": _ips["primary"],
        "ip_ok": (not ips) or CONFIG["broker_ip"] in ips,
        "esp32": {"up": age is not None and age < FRESH_S, "age_s": age},
        "mosq_clair": SERVICES["mosq_clair"].status(),
        "mosq_tls": SERVICES["mosq_tls"].status(),
        "backend": {"up": True, "mqtt_connected": MQTT.connected,
                    "mqtt_mode": MQTT.mode, "mqtt_error": MQTT.error,
                    "http_port": CONFIG["http_port"]},
        "latest": None if row is None else
        {"ts": row[0], "temperature": row[1], "humidity": row[2], "mode": row[3]},
        "count": total,
        "tls_cert": cert_info(),
        "wireshark": {"found": find_wireshark() is not None,
                      "interface": CONFIG["capture_interface"]},
        "logs": {
            "mosq_clair": list(SERVICES["mosq_clair"].lines)[-80:],
            "mosq_tls": list(SERVICES["mosq_tls"].lines)[-80:],
            "backend": list(LOGS["backend"])[-80:],
            "mesures": list(LOGS["mesures"])[-80:],
        },
    }
    st["hints"] = build_hints(st)
    return st


# --------------------------------------------------------------------------
# Serveur HTTP (127.0.0.1 uniquement)
# --------------------------------------------------------------------------
class Handler(BaseHTTPRequestHandler):
    server_version = "IoTPanel/1.0"

    def log_message(self, *args):
        pass

    # --- helpers ---
    def _host_ok(self):
        host = (self.headers.get("Host") or "").split(":")[0].lower()
        return host in ("localhost", "127.0.0.1", "[::1]")

    def _send(self, code, body, ctype):
        self.send_response(code)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        self.end_headers()
        self.wfile.write(body)

    def send_json(self, obj, code=200):
        self._send(code, json.dumps(obj).encode("utf-8"), "application/json; charset=utf-8")

    # --- GET ---
    def do_GET(self):
        if not self._host_ok():
            return self.send_error(403)
        path, _, query = self.path.partition("?")
        if path in ("/", "/index.html"):
            try:
                with open(INDEX_PATH, "rb") as f:
                    body = f.read()
            except FileNotFoundError:
                return self.send_error(404, "interface/index.html introuvable")
            return self._send(200, body, "text/html; charset=utf-8")
        if path == "/api/state":
            return self.send_json(api_state())
        if path == "/api/history":
            limit = 120
            m = re.search(r"limit=(\d+)", query)
            if m:
                limit = max(2, min(1000, int(m.group(1))))
            return self.send_json(api_history(limit))
        if path == "/api/interfaces":
            return self.send_json({"interfaces": list_interfaces(),
                                   "current": CONFIG["capture_interface"]})
        if path == "/api/ca":  # certificat PUBLIC de la CA, pour le coller dans le sketch
            p = os.path.join(cert_dir(), "ca.crt")
            try:
                with open(p, "rb") as f:
                    data = f.read()
            except OSError:
                return self.send_error(404, "ca.crt introuvable")
            if b"PRIVATE KEY" in data or len(data) > 20000:
                return self.send_error(500, "fichier inattendu")
            return self._send(200, data, "text/plain; charset=utf-8")
        if path == "/favicon.ico":
            return self._send(204, b"", "image/x-icon")
        self.send_error(404)

    # --- POST ---
    def do_POST(self):
        # garde-fous : hote local + en-tete personnalise (bloque les appels
        # venant d'une autre page web)
        if not self._host_ok() or self.headers.get("X-IoT-Panel") != "1":
            return self.send_error(403)
        try:
            n = int(self.headers.get("Content-Length") or 0)
            if n > 10000:
                return self.send_error(413)
            body = json.loads(self.rfile.read(n) or b"{}")
            if not isinstance(body, dict):
                raise ValueError
        except Exception:
            return self.send_json({"ok": False, "msg": "requete invalide"}, 400)
        path = self.path.partition("?")[0]
        try:
            if path == "/api/service":
                r = do_service(body.get("service"), body.get("action"))
            elif path == "/api/mode":
                r = do_set_mode(body.get("mode"))
            elif path == "/api/wireshark":
                m = body.get("mode")
                if m not in ("clair", "tls"):
                    r = {"ok": False, "msg": "mode invalide"}
                else:
                    r = launch_wireshark(m, body.get("interface"))
            elif path == "/api/config":
                r = do_set_config(body)
            elif path == "/api/reset-db":
                r = do_reset_db()
            elif path == "/api/stop-all":
                stop_all()
                blog("Tous les services Mosquitto desactives depuis le panneau.")
                r = {"ok": True, "msg": "Tous les services desactives (panneau toujours actif)."}
            elif path == "/api/shutdown":
                self.send_json({"ok": True, "msg": "Arret en cours..."})
                threading.Thread(target=_shutdown, daemon=True).start()
                return
            else:
                return self.send_error(404)
        except Exception as e:  # ne jamais laisser une exception couper le panneau
            blog(f"[ERREUR] {path} : {type(e).__name__}: {e}")
            r = {"ok": False, "msg": f"erreur interne : {e}"}
        self.send_json(r)


def _shutdown():
    time.sleep(0.4)
    stop_all()
    blog("Arret du backend.")
    os._exit(0)


def _install_windows_handler():
    """Fermeture de la fenetre / Ctrl+C : on arrete les Mosquitto lances."""
    if os.name != "nt":
        return
    try:
        import ctypes
        proto = ctypes.WINFUNCTYPE(ctypes.c_int, ctypes.c_uint)

        def handler(event):
            if event in (0, 1, 2, 5, 6):
                stop_all()
            return 0

        global _win_handler
        _win_handler = proto(handler)
        ctypes.windll.kernel32.SetConsoleCtrlHandler(_win_handler, True)
    except Exception:
        pass


def _on_signal(signum, frame):
    raise KeyboardInterrupt  # remonte jusqu'au "finally" de main() -> stop_all()


def main():
    for name in ("SIGTERM", "SIGBREAK"):
        if hasattr(signal, name):
            try:
                signal.signal(getattr(signal, name), _on_signal)
            except (ValueError, OSError):
                pass
    db().close()
    threading.Thread(target=_ip_loop, daemon=True).start()
    _install_windows_handler()
    MQTT.switch(CONFIG["mode"])
    port = int(CONFIG["http_port"])
    try:
        server = ThreadingHTTPServer(("127.0.0.1", port), Handler)
    except OSError as e:
        print(f"[ERREUR] port {port} indisponible ({e}). Le panneau tourne peut-etre deja : "
              f"ouvre http://localhost:{port}")
        time.sleep(5)
        return
    blog(f"Panneau : http://localhost:{port}  (mode {CONFIG['mode']}, IP broker {CONFIG['broker_ip']})")
    print("Ctrl+C ou le bouton \"Tout arreter\" du panneau pour quitter.", flush=True)
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        print("\nArret.")
    finally:
        stop_all()


if __name__ == "__main__":
    main()
