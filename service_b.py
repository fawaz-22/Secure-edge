import json
import ssl
import time
import os
import hashlib
from datetime import datetime

import psutil
import paho.mqtt.client as mqtt
from paho.mqtt.enums import CallbackAPIVersion
from watchdog.observers import Observer
from watchdog.events import FileSystemEventHandler

import smtplib
from email.mime.text import MIMEText

def send_email_alert(message):
    sender = "ishoowspeed22@gmail.com"
    password = "jofjxwvrsogunidh"
    receiver = "ansarifawaz02@gmail.com"

    msg = MIMEText(message)
    msg["Subject"] = "Secure Edge Alert"
    msg["From"] = sender
    msg["To"] = receiver

    try:
        server = smtplib.SMTP("smtp.gmail.com", 587)
        server.starttls()
        server.login(sender, password)
        server.sendmail(sender, receiver, msg.as_string())
        server.quit()
        print("EMAIL ALERT SENT")
    except Exception as e:
        print("EMAIL FAILED:", e)

CONFIG_FILE = "/opt/secure_edge/config/device_config.json"
CA = "/opt/secure_edge/certs/ca.crt"
CERT = "/opt/secure_edge/certs/client.crt"
KEY = "/opt/secure_edge/certs/client.key"

LOG_FILE = "/opt/secure_edge/logs/service_b.log"
ALERT_LOG = "/opt/secure_edge/logs/alerts.log"
FILE_LOG = "/opt/secure_edge/logs/file_changes.log"
STATUS_FILE = "/opt/secure_edge/logs/device_status.json"
BASELINE_FILE = "/opt/secure_edge/logs/baseline_hashes.json"

with open(CONFIG_FILE) as f:
    config = json.load(f)

DEVICE_ID = config["device_id"]
ENDPOINT = config["aws_endpoint"]
PORT = config["port"]
ALERT_TOPIC = config["alert_topic"]
STATUS_TOPIC = config["status_topic"]
HEARTBEAT_TOPIC = config["heartbeat_topic"]
WATCH_FOLDER = config["watch_folder"]

client = mqtt.Client(
    callback_api_version=CallbackAPIVersion.VERSION2,
    client_id=DEVICE_ID + "-watchdog",
    protocol=mqtt.MQTTv311
)

last_heartbeat_ts = 0

def log(msg):
    line = f"{datetime.now().isoformat()} | {msg}"
    print(line)
    with open(LOG_FILE, "a") as f:
        f.write(line + "\n")

def log_file_change(msg):
    line = f"{datetime.now().isoformat()} | {msg}"
    print(line)
    with open(FILE_LOG, "a") as f:
        f.write(line + "\n")

def publish_alert(msg):
    payload = {
        "device_id": DEVICE_ID,
        "alert": msg,
        "timestamp": int(time.time())
    }
    client.publish(ALERT_TOPIC, json.dumps(payload), qos=1)
    with open(ALERT_LOG, "a") as f:
        f.write(json.dumps(payload) + "\n")

def publish_status(service_a, heartbeat_ok):
    payload = {
        "device_id": DEVICE_ID,
        "service_a_running": service_a,
        "heartbeat_ok": heartbeat_ok,
        "last_heartbeat_ts": last_heartbeat_ts,
        "timestamp": int(time.time())
    }
    client.publish(STATUS_TOPIC, json.dumps(payload), qos=1)
    with open(STATUS_FILE, "w") as f:
        json.dump(payload, f, indent=2)

def sha256_file(path):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(4096), b""):
            h.update(chunk)
    return h.hexdigest()

def build_hash_map(folder):
    result = {}
    for root, dirs, files in os.walk(folder):
        for name in files:
            full = os.path.join(root, name)
            try:
                result[full] = sha256_file(full)
            except Exception:
                pass
    return result

def load_baseline():
    if not os.path.exists(BASELINE_FILE):
        return {}
    try:
        with open(BASELINE_FILE, "r") as f:
            return json.load(f)
    except Exception:
        return {}

def save_baseline(data):
    with open(BASELINE_FILE, "w") as f:
        json.dump(data, f, indent=2)

def check_hash_changes():
    baseline = load_baseline()
    current = build_hash_map(WATCH_FOLDER)

    for path, h in current.items():
        if path not in baseline:
            publish_alert(f"hash baseline added {path}")
            send_email_alert(f"hash baseline added {path}")
        elif baseline[path] != h:
            publish_alert(f"hash changed {path}")
            send_email_alert(f"hash changed {path}")

    for path in baseline:
        if path not in current:
            publish_alert(f"hash baseline missing {path}")
            send_email_alert(f"hash baseline missing {path}")

    save_baseline(current)

class WatchHandler(FileSystemEventHandler):
    def on_created(self, event):
        if not event.is_directory:
            msg = f"file created {event.src_path}"
            log_file_change(msg)
            publish_alert(msg)
            send_email_alert(msg)

    def on_deleted(self, event):
        if not event.is_directory:
            msg = f"file deleted {event.src_path}"
            log_file_change(msg)
            publish_alert(msg)
            send_email_alert(msg)

    def on_modified(self, event):
        if not event.is_directory:
            msg = f"file modified {event.src_path}"
            log_file_change(msg)
            publish_alert(msg)
            send_email_alert(msg)

    def on_moved(self, event):
        if not event.is_directory:
            msg = f"file moved {event.src_path} -> {event.dest_path}"
            log_file_change(msg)
            publish_alert(msg)
            send_email_alert(msg)

def service_a_running():
    for p in psutil.process_iter(["cmdline"]):
        try:
            cmd = " ".join(p.info["cmdline"] or [])
            if "service_a.py" in cmd:
                return True
        except Exception:
            pass
    return False

def on_connect(client, userdata, flags, reason_code, properties):
    log(f"CONNECTED RC={reason_code}")
    client.subscribe(HEARTBEAT_TOPIC, qos=1)

def on_disconnect(client, userdata, disconnect_flags, reason_code, properties):
    log(f"DISCONNECTED RC={reason_code}")

def on_message(client, userdata, msg):
    global last_heartbeat_ts
    try:
        payload = json.loads(msg.payload.decode())
        if msg.topic == HEARTBEAT_TOPIC:
            last_heartbeat_ts = payload.get("timestamp", int(time.time()))
            log(f"HEARTBEAT RECEIVED {payload}")
    except Exception as e:
        log(f"HEARTBEAT PARSE ERROR {e}")

client.on_connect = on_connect
client.on_disconnect = on_disconnect
client.on_message = on_message

def main():
    global last_heartbeat_ts

    client.tls_set(
        ca_certs=CA,
        certfile=CERT,
        keyfile=KEY,
        tls_version=ssl.PROTOCOL_TLSv1_2
    )

    client.connect(ENDPOINT, PORT, 60)
    client.loop_start()

    os.makedirs(WATCH_FOLDER, exist_ok=True)

    save_baseline(build_hash_map(WATCH_FOLDER))

    observer = Observer()
    observer.schedule(WatchHandler(), WATCH_FOLDER, recursive=True)
    observer.start()

    log("watchdog started")

    last_state = None
    heartbeat_alerted = False

    try:
        while True:
            running = service_a_running()

            if last_state is None:
                last_state = running

            if last_state and not running:
                publish_alert("service_a stopped")
                send_email_alert("service_a stopped")
                log("service_a stopped")

            if (not last_state) and running:
                publish_alert("service_a started")
                send_email_alert("service_a started")
                log("service_a started")

            now = int(time.time())
            heartbeat_ok = False

            if last_heartbeat_ts != 0 and (now - last_heartbeat_ts) <= 20:
                heartbeat_ok = True
                heartbeat_alerted = False
            else:
                if running and not heartbeat_alerted:
                    publish_alert("heartbeat missing from service_a")
                    send_email_alert("heartbeat missing from service_a")
                    log("heartbeat missing from service_a")
                    heartbeat_alerted = True

            check_hash_changes()
            publish_status(running, heartbeat_ok)
            log(f"service_a_running={running} heartbeat_ok={heartbeat_ok}")

            last_state = running
            time.sleep(5)

    except KeyboardInterrupt:
        log("watchdog stopped by user")
    finally:
        observer.stop()
        observer.join()
        client.loop_stop()
        client.disconnect()

if __name__ == "__main__":
    main()
