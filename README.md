# 🔐 Secure Edge Deployment Framework

## 📌 Overview

This project implements a **Secure Edge Deployment Framework** focused on **Cyber Security + IoT**.
It ensures secure communication, device integrity, real-time monitoring, and protection against tampering for edge devices deployed in customer environments.

---

## 🎯 Objectives

* Secure edge device from tampering
* Authenticate device with cloud (AWS IoT)
* Monitor device status (online/offline/tampered)
* Provide real-time alerts and logging
* Protect hardware interfaces (USB security)

---

## ⚙️ Architecture

### 🔹 Service A (Worker Service)

* Performs client-side operations
* Sends telemetry data (temperature, humidity)
* Publishes heartbeat to cloud via MQTT
* Uses **Mutual TLS authentication**

### 🔹 Service B (Watchdog / Anti-Theft)

* Monitors Service A status
* Detects abnormal behavior
* Tracks file system changes (create/modify/delete)
* Generates alerts
* Updates device status

### 🔹 Dashboard (Flask UI)

* Real-time monitoring interface
* Displays:

  * Service status
  * Heartbeat status
  * Alerts & logs
  * File changes
  * Telemetry charts
  * USBGuard status

---

## 🔐 Security Features

* ✅ Mutual TLS authentication (AWS IoT)
* ✅ Secure device identity
* ✅ File integrity monitoring
* ✅ Real-time alert system
* ✅ USB access control (USBGuard)
* ✅ Linux hardening

---

## 🧰 Technologies Used

* Python
* Flask
* AWS IoT Core (MQTT)
* TLS Certificates
* systemd (service management)
* USBGuard
* Linux (Ubuntu)

---

## 📁 Project Structure

```
/opt/secure_edge/
├── service_a.py
├── service_b.py
├── dashboard.py
├── config/
│   └── device_config.json
├── certs/
├── logs/
├── watch/
└── venv/
```

---

## 🚀 How It Works

1. Service A sends telemetry & heartbeat
2. Service B monitors system and detects issues
3. Logs and status are updated continuously
4. Dashboard reads logs and displays real-time data

---

## 📊 Dashboard Features

* Live device monitoring
* Service health status
* Real-time alerts
* File change tracking
* Telemetry visualization
* USB security status
* Timestamp tracking (raw + formatted)

---

## 🧪 Testing

* Service failure detection
* File tampering alerts
* USB device control
* Real-time dashboard updates

---

## 🔗 Live Dashboard

(Use ngrok or local access)

```
http://localhost:5001
```

---

## ⚠️ Important Notes

* Certificates and sensitive data are excluded from repository
* Logs are not tracked in Git
* Designed for secure production-like environments

---

## 👨‍💻 Author

**Fawaz**
Intern – Cyber Security & IoT

---

## 📌 Status

✅ Completed
✅ Fully Functional
✅ Production Ready

---
