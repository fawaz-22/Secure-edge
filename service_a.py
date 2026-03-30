import json
import ssl
import time
import random
from datetime import datetime

import paho.mqtt.client as mqtt
from paho.mqtt.enums import CallbackAPIVersion

CONFIG_FILE = "/opt/secure_edge/config/device_config.json"
CA = "/opt/secure_edge/certs/ca.crt"
CERT = "/opt/secure_edge/certs/client.crt"
KEY = "/opt/secure_edge/certs/client.key"
LOG_FILE = "/opt/secure_edge/logs/service_a.log"

with open(CONFIG_FILE, "r") as f:
    config = json.load(f)

DEVICE_ID = config["device_id"]
ENDPOINT = config["aws_endpoint"]
PORT = config["port"]
PUB_TOPIC = config["pub_topic"]
STATUS_TOPIC = config["status_topic"]
HEARTBEAT_TOPIC = config["heartbeat_topic"]

def log(msg):
    line = f"{datetime.now().isoformat()} | {msg}"
    print(line)
    with open(LOG_FILE, "a") as f:
        f.write(line + "\n")

def on_connect(client, userdata, flags, reason_code, properties):
    log(f"CONNECTED RC={reason_code}")
    client.publish(
        STATUS_TOPIC,
        json.dumps({
            "device_id": DEVICE_ID,
            "service": "service_a",
            "status": "online",
            "timestamp": int(time.time())
        }),
        qos=1
    )

def on_disconnect(client, userdata, disconnect_flags, reason_code, properties):
    log(f"DISCONNECTED RC={reason_code}")

client = mqtt.Client(
    callback_api_version=CallbackAPIVersion.VERSION2,
    client_id=DEVICE_ID + "-worker",
    protocol=mqtt.MQTTv311
)

client.on_connect = on_connect
client.on_disconnect = on_disconnect

client.tls_set(
    ca_certs=CA,
    certfile=CERT,
    keyfile=KEY,
    tls_version=ssl.PROTOCOL_TLSv1_2
)

client.connect(ENDPOINT, PORT, 60)
client.loop_start()

last_heartbeat = 0

try:
    while True:
        now = int(time.time())

        payload = {
            "device_id": DEVICE_ID,
            "temperature": random.randint(20, 40),
            "humidity": random.randint(40, 80),
            "service": "service_a",
            "timestamp": now
        }
        client.publish(PUB_TOPIC, json.dumps(payload), qos=1)
        log(f"SENT {payload}")

        if now - last_heartbeat >= 10:
            hb = {
                "device_id": DEVICE_ID,
                "service": "service_a",
                "heartbeat": "alive",
                "timestamp": now
            }
            client.publish(HEARTBEAT_TOPIC, json.dumps(hb), qos=1)
            log(f"HEARTBEAT {hb}")
            last_heartbeat = now

        time.sleep(5)
except KeyboardInterrupt:
    pass
finally:
    client.loop_stop()
    client.disconnect()
