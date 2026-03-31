import os
import json
import ast
import subprocess
import sys
from datetime import datetime
from flask import Flask, render_template_string, send_file

sys.path.append("/opt/secure_edge")

from report_generator import build_report, save_report_to_file

app = Flask(__name__)

STATUS_FILE = "/opt/secure_edge/logs/device_status.json"
ALERT_LOG = "/opt/secure_edge/logs/alerts.log"
FILE_LOG = "/opt/secure_edge/logs/file_changes.log"
SERVICE_A_LOG = "/opt/secure_edge/logs/service_a.log"
SERVICE_B_LOG = "/opt/secure_edge/logs/service_b.log"
BASELINE_FILE = "/opt/secure_edge/logs/baseline_hashes.json"

HOME_HTML = """
<!DOCTYPE html>
<html>
<head>
    <meta charset="UTF-8">
    <title>Secure Edge Dashboard</title>
    <meta http-equiv="refresh" content="1">
    <script src="https://cdn.jsdelivr.net/npm/chart.js"></script>
    <style>
        * {
            box-sizing: border-box;
        }

        body {
            font-family: Arial, sans-serif;
            background: linear-gradient(135deg, #0f172a, #1e293b, #334155);
            margin: 0;
            padding: 20px;
            color: #e5e7eb;
            min-height: 100vh;
        }

        .card {
            background: linear-gradient(135deg, #dce3e6, #b8c7ce);
            border-radius: 18px;
            padding: 22px;
            box-shadow: 0 10px 30px rgba(0,0,0,0.22);
            margin-bottom: 20px;
            color: #111827;
            border: 1px solid rgba(255,255,255,0.25);
        }

        .hero {
            background: linear-gradient(135deg, #1f2937, #334155);
            color: #f9fafb;
            text-align: center;
        }

        .hero h1 {
            margin: 0;
            font-size: 34px;
        }

        .subtitle {
            color: #d1d5db;
            margin-top: 10px;
            font-weight: 600;
            font-size: 16px;
        }

        .nav-buttons {
            display: flex;
            justify-content: center;
            gap: 12px;
            flex-wrap: wrap;
            margin: 18px 0 20px 0;
        }

        .nav-buttons a {
            text-decoration: none;
        }

        .nav-buttons button {
            border: none;
            border-radius: 12px;
            padding: 12px 18px;
            font-size: 15px;
            font-weight: 800;
            cursor: pointer;
            color: white;
            box-shadow: 0 8px 20px rgba(0,0,0,0.18);
        }

        .daily-btn {
            background: linear-gradient(135deg, #2563eb, #1d4ed8);
        }

        .weekly-btn {
            background: linear-gradient(135deg, #7c3aed, #6d28d9);
        }

        .top-bar {
            display: flex;
            justify-content: center;
            margin-top: -6px;
            margin-bottom: 20px;
        }

        .datetime-box {
            background: linear-gradient(135deg, #334155, #475569);
            color: #ffffff;
            padding: 10px 18px;
            border-radius: 12px;
            min-width: 240px;
            text-align: center;
            border: 1px solid rgba(255,255,255,0.15);
            box-shadow: 0 6px 18px rgba(0,0,0,0.18);
        }

        .datetime-box .date {
            font-size: 14px;
            font-weight: 700;
            text-align: center;
        }

        .datetime-box .time {
            font-size: 24px;
            font-weight: 800;
            margin-top: 4px;
            text-align: center;
        }

        .grid {
            display: grid;
            grid-template-columns: repeat(auto-fit, minmax(165px, 1fr));
            gap: 10px;
        }

        .metric {
            font-size: 30px;
            font-weight: 800;
            margin-top: 10px;
        }

        .ok {
            color: #15803d;
            font-weight: 800;
        }

        .bad {
            color: #dc2626;
            font-weight: 800;
        }

        .section-title {
            font-size: 23px;
            font-weight: 800;
            margin-bottom: 12px;
            color: #0f172a;
        }

        .row {
            display: flex;
            justify-content: space-between;
            align-items: flex-start;
            gap: 20px;
            padding: 14px 4px;
            border-bottom: 2px solid rgba(15, 23, 42, 0.18);
            font-size: 17px;
        }

        .row:last-child {
            border-bottom: none;
        }

        .row .label {
            font-weight: 700;
            color: #1f2937;
        }

        .row .value {
            font-weight: 700;
            color: #111827;
            text-align: right;
        }

        .timestamp-block {
            display: flex;
            flex-direction: column;
            align-items: flex-end;
            gap: 4px;
        }

        .timestamp-raw {
            font-size: 13px;
            font-weight: 700;
            color: #475569;
            background: rgba(15, 23, 42, 0.08);
            padding: 4px 10px;
            border-radius: 999px;
            letter-spacing: 0.3px;
        }

        .timestamp-human {
            font-size: 17px;
            font-weight: 700;
            color: #111827;
        }

        .log-card {
            width: 100%;
        }

        .big-log, .small-log {
            width: 100%;
            background: #0b1220;
            color: #f9fafb;
            padding: 18px;
            border-radius: 12px;
            overflow-x: auto;
            white-space: pre-wrap;
            word-break: break-word;
            margin: 0;
            font-size: 18px;
            line-height: 1.7;
            border: 1px solid rgba(255,255,255,0.08);
        }

        .big-log {
            min-height: 320px;
        }

        .small-log {
            min-height: 220px;
        }

        .chart-wrap {
            background: #f8fafc;
            border-radius: 12px;
            padding: 14px;
            border: 1px solid rgba(15, 23, 42, 0.08);
        }

        .red-title {
            color: red;
            font-size: 24px;
            font-weight: 800;
            margin-top: 0;
        }

        .normal-title {
            color: #0f172a;
            font-size: 22px;
            font-weight: 800;
            margin-top: 0;
        }

        @media (max-width: 768px) {
            body {
                padding: 14px;
                background: linear-gradient(135deg, #0f172a, #1e293b, #334155);
            }

            .card {
                background: linear-gradient(135deg, #dce3e6, #b8c7ce);
            }

            .chart-wrap {
                background: #f8fafc;
            }

            .hero h1 {
                font-size: 28px;
            }

            .metric {
                font-size: 24px;
            }

            .row {
                flex-direction: column;
                align-items: flex-start;
                gap: 8px;
            }

            .row .value {
                text-align: left;
            }

            .timestamp-block {
                align-items: flex-start;
            }

            .big-log, .small-log {
                font-size: 16px;
            }

            .top-bar {
                justify-content: center;
            }

            .datetime-box {
                min-width: 100%;
            }

            .datetime-box .date,
            .datetime-box .time {
                text-align: center;
            }
        }
    </style>
</head>
<body>

    <div class="card hero">
        <h1>Secure Edge Dashboard</h1>
        <div class="subtitle">Professional monitoring interface for edge device health, telemetry, security events, and AI reporting</div>
    </div>

    <div class="nav-buttons">
        <a href="/report/daily"><button class="daily-btn">Daily Report</button></a>
        <a href="/report/weekly"><button class="weekly-btn">Weekly Report</button></a>
    </div>

    <div class="top-bar">
        <div class="datetime-box">
            <div class="date">{{ current_date }}</div>
            <div class="time">{{ current_time }}</div>
        </div>
    </div>

    <div class="grid">
        <div class="card">
            <h3>Device ID</h3>
            <div class="metric">{{ status.device_id if status else 'N/A' }}</div>
        </div>

        <div class="card">
            <h3>Service A Status</h3>
            {% if status and status.service_a_running %}
                <div class="metric ok">RUNNING</div>
            {% else %}
                <div class="metric bad">STOPPED</div>
            {% endif %}
        </div>

        <div class="card">
            <h3>Heartbeat</h3>
            {% if status and status.heartbeat_ok %}
                <div class="metric ok">OK</div>
            {% else %}
                <div class="metric bad">MISSING</div>
            {% endif %}
        </div>

        <div class="card">
            <h3>USBGuard</h3>
            {% if usbguard_active %}
                <div class="metric ok">ACTIVE</div>
            {% else %}
                <div class="metric bad">INACTIVE</div>
            {% endif %}
        </div>

        <div class="card">
            <h3>Total Alerts</h3>
            <div class="metric">{{ total_alerts }}</div>
        </div>

        <div class="card">
            <h3>File Changes</h3>
            <div class="metric">{{ total_file_changes }}</div>
        </div>

        <div class="card">
            <h3>Tracked Files</h3>
            <div class="metric">{{ total_hash_files }}</div>
        </div>
    </div>

    <div class="card">
        <div class="section-title">Device Status Details</div>

        <div class="row">
            <div class="label">Device ID</div>
            <div class="value">{{ status.device_id if status else 'N/A' }}</div>
        </div>

        <div class="row">
            <div class="label">Service A Running</div>
            <div class="value">
                {% if status and status.service_a_running %}
                    <span class="ok">YES</span>
                {% else %}
                    <span class="bad">NO</span>
                {% endif %}
            </div>
        </div>

        <div class="row">
            <div class="label">Heartbeat Status</div>
            <div class="value">
                {% if status and status.heartbeat_ok %}
                    <span class="ok">OK</span>
                {% else %}
                    <span class="bad">MISSING</span>
                {% endif %}
            </div>
        </div>

        <div class="row">
            <div class="label">USBGuard Status</div>
            <div class="value">
                {% if usbguard_active %}
                    <span class="ok">ACTIVE</span>
                {% else %}
                    <span class="bad">INACTIVE</span>
                {% endif %}
            </div>
        </div>

        <div class="row">
            <div class="label">Last Heartbeat Timestamp</div>
            <div class="value">
                <div class="timestamp-block">
                    <div class="timestamp-raw">{{ heartbeat_raw }}</div>
                    <div class="timestamp-human">{{ heartbeat_display }}</div>
                </div>
            </div>
        </div>

        <div class="row">
            <div class="label">Last Status Update</div>
            <div class="value">
                <div class="timestamp-block">
                    <div class="timestamp-raw">{{ status_raw }}</div>
                    <div class="timestamp-human">{{ status_display }}</div>
                </div>
            </div>
        </div>
    </div>

    <div class="card">
        <div class="section-title">Monitored Folder</div>
        <div style="font-size:18px; font-weight:700;">/opt/secure_edge/watch/test_folder</div>
    </div>

    <div class="card">
        <div class="section-title">Telemetry</div>
        <div class="chart-wrap">
            <canvas id="telemetryChart"></canvas>
        </div>
    </div>

    <div class="card log-card">
        <h3 class="red-title">Recent Alerts</h3>
        <pre class="big-log">{{ alerts }}</pre>
    </div>

    <div class="card log-card">
        <h3 class="red-title">Recent File Changes</h3>
        <pre class="big-log">{{ file_changes }}</pre>
    </div>

    <div class="card log-card">
        <h3 class="normal-title">Service A Log</h3>
        <pre class="small-log">{{ service_a }}</pre>
    </div>

    <div class="card log-card">
        <h3 class="normal-title">Service B Log</h3>
        <pre class="small-log">{{ service_b }}</pre>
    </div>

<script>
const labels = {{ chart_labels | safe }};
const temps = {{ chart_temps | safe }};
const hums = {{ chart_humids | safe }};

new Chart(document.getElementById("telemetryChart"), {
    type: "line",
    data: {
        labels: labels,
        datasets: [
            {
                label: "Temperature",
                data: temps,
                borderColor: "#2563eb",
                backgroundColor: "rgba(37, 99, 235, 0.12)",
                borderWidth: 3,
                fill: true,
                tension: 0.35,
                pointRadius: 3
            },
            {
                label: "Humidity",
                data: hums,
                borderColor: "#0f766e",
                backgroundColor: "rgba(15, 118, 110, 0.12)",
                borderWidth: 3,
                fill: true,
                tension: 0.35,
                pointRadius: 3
            }
        ]
    },
    options: {
        responsive: true,
        plugins: {
            legend: {
                labels: {
                    color: "#111827",
                    font: {
                        size: 14,
                        weight: "700"
                    }
                }
            }
        },
        scales: {
            x: {
                ticks: { color: "#111827" },
                grid: { color: "rgba(15, 23, 42, 0.08)" }
            },
            y: {
                ticks: { color: "#111827" },
                grid: { color: "rgba(15, 23, 42, 0.08)" }
            }
        }
    }
});
</script>

</body>
</html>
"""


def read_json_file(path):
    if not os.path.exists(path):
        return None
    try:
        with open(path, "r", encoding="utf-8") as f:
            content = f.read().strip()
            if not content:
                return None
            return json.loads(content)
    except Exception:
        return None


def read_last_lines(path, n=20, newest_first=False):
    if not os.path.exists(path):
        return "No data recorded yet."
    try:
        with open(path, "r", encoding="utf-8", errors="ignore") as f:
            lines = f.readlines()
        selected = lines[-n:] if lines else []
        if newest_first:
            selected = selected[::-1]
        return "".join(selected) if selected else "No data recorded yet."
    except Exception as e:
        return f"Error reading file: {e}"


def count_lines(path):
    if not os.path.exists(path):
        return 0
    try:
        with open(path, "r", encoding="utf-8", errors="ignore") as f:
            return len(f.readlines())
    except Exception:
        return 0


def load_hash_count():
    data = read_json_file(BASELINE_FILE)
    if isinstance(data, dict):
        return len(data)
    return 0


def parse_telemetry():
    labels = []
    temps = []
    humids = []

    if not os.path.exists(SERVICE_A_LOG):
        return labels, temps, humids

    try:
        with open(SERVICE_A_LOG, "r", encoding="utf-8", errors="ignore") as f:
            lines = f.readlines()[-50:]

        for line in lines:
            if "SENT {" in line:
                try:
                    payload_text = line.split("SENT ", 1)[1].strip()
                    payload = ast.literal_eval(payload_text)
                    ts = payload.get("timestamp", 0)
                    if isinstance(ts, int) and ts > 0:
                        labels.append(datetime.fromtimestamp(ts).strftime("%H:%M:%S"))
                    else:
                        labels.append("")
                    temps.append(payload.get("temperature", 0))
                    humids.append(payload.get("humidity", 0))
                except Exception:
                    pass
    except Exception:
        pass

    return labels, temps, humids


def format_iso_to_display(ts_text):
    try:
        return datetime.fromisoformat(ts_text).strftime("%d-%m-%Y %I:%M:%S %p")
    except Exception:
        return ts_text


def format_file_mtime(path):
    try:
        return datetime.fromtimestamp(os.path.getmtime(path)).strftime("%d-%m-%Y %I:%M:%S %p")
    except Exception:
        return "N/A"


def get_last_heartbeat_details():
    if not os.path.exists(SERVICE_A_LOG):
        return "N/A", "N/A"
    try:
        with open(SERVICE_A_LOG, "r", encoding="utf-8", errors="ignore") as f:
            lines = f.readlines()
        for line in reversed(lines):
            if "HEARTBEAT {" in line:
                ts_text = line.split("|", 1)[0].strip()
                raw_unix = "N/A"
                try:
                    payload_text = line.split("HEARTBEAT ", 1)[1].strip()
                    payload = ast.literal_eval(payload_text)
                    raw_unix = str(payload.get("timestamp", "N/A"))
                except Exception:
                    pass
                return raw_unix, format_iso_to_display(ts_text)
    except Exception:
        pass
    return "N/A", "N/A"


def get_last_status_update_details():
    status = read_json_file(STATUS_FILE)
    human = "N/A"
    raw = "N/A"

    if isinstance(status, dict):
        raw_value = status.get("timestamp")
        if raw_value is not None:
            raw = str(raw_value)

    if os.path.exists(STATUS_FILE):
        human = format_file_mtime(STATUS_FILE)

    return raw, human


def get_usbguard_status():
    try:
        result = subprocess.run(
            ["systemctl", "is-active", "usbguard"],
            capture_output=True,
            text=True,
            timeout=3
        )
        return result.stdout.strip() == "active"
    except Exception:
        return False


def build_report_page(report, mode="daily"):
    switch_link = "/report/weekly" if mode == "daily" else "/report/daily"
    switch_label = "Weekly Report" if mode == "daily" else "Daily Report"
    download_link = "/report/download/daily" if mode == "daily" else "/report/download/weekly"
    page_title = "Daily Report" if mode == "daily" else "Weekly Report"

    severity_color = {
        "Low": "#16a34a",
        "Medium": "#d97706",
        "High": "#dc2626"
    }.get(report["severity"], "#2563eb")

    insights_html = "".join(f"<li>{item}</li>" for item in report["insights"]) or "<li>No insights found.</li>"
    anomalies_html = "".join(f"<li>{item}</li>" for item in report["anomalies"]) or "<li>No anomalies found.</li>"
    recommendations_html = "".join(f"<li>{item}</li>" for item in report["recommendations"]) or "<li>No recommendations found.</li>"
    events_html = "".join(f"<li>{item}</li>" for item in report["recent_events"]) or "<li>No recent file events recorded.</li>"
    alerts_html = "".join(f"<li>{item}</li>" for item in report["recent_alerts"]) or "<li>No recent alerts recorded.</li>"

    return f"""
<!DOCTYPE html>
<html>
<head>
    <meta charset="UTF-8">
    <title>{page_title}</title>
    <meta http-equiv="refresh" content="10">
    <script src="https://cdn.jsdelivr.net/npm/chart.js"></script>
    <style>
        body {{
            font-family: Arial, sans-serif;
            background: linear-gradient(135deg, #0f172a, #1e293b, #334155);
            margin: 0;
            padding: 20px;
            color: #e5e7eb;
            min-height: 100vh;
        }}

        .container {{
            max-width: 1100px;
            margin: auto;
        }}

        .card {{
            background: linear-gradient(135deg, #dce3e6, #b8c7ce);
            border-radius: 18px;
            padding: 22px;
            box-shadow: 0 10px 30px rgba(0,0,0,0.22);
            margin-bottom: 20px;
            color: #111827;
            border: 1px solid rgba(255,255,255,0.25);
        }}

        .hero {{
            background: linear-gradient(135deg, #1f2937, #334155);
            color: #f9fafb;
            text-align: center;
        }}

        .hero h1 {{
            margin: 0;
            font-size: 34px;
        }}

        .subtitle {{
            color: #d1d5db;
            margin-top: 10px;
            font-weight: 600;
            font-size: 16px;
        }}

        .nav-buttons {{
            display: flex;
            justify-content: center;
            gap: 12px;
            flex-wrap: wrap;
            margin: 18px 0 20px 0;
        }}

        .nav-buttons a {{
            text-decoration: none;
        }}

        .nav-buttons button {{
            border: none;
            border-radius: 12px;
            padding: 12px 18px;
            font-size: 15px;
            font-weight: 800;
            cursor: pointer;
            color: white;
            box-shadow: 0 8px 20px rgba(0,0,0,0.18);
        }}

        .home-btn {{
            background: linear-gradient(135deg, #475569, #334155);
        }}

        .switch-btn {{
            background: linear-gradient(135deg, #2563eb, #1d4ed8);
        }}

        .download-btn {{
            background: linear-gradient(135deg, #16a34a, #15803d);
        }}

        .summary-grid {{
            display: grid;
            grid-template-columns: repeat(auto-fit, minmax(180px, 1fr));
            gap: 12px;
        }}

        .mini-card {{
            background: rgba(255,255,255,0.55);
            border-radius: 14px;
            padding: 16px;
            text-align: center;
            border: 1px solid rgba(255,255,255,0.45);
        }}

        .mini-card h3 {{
            margin: 0;
            font-size: 16px;
        }}

        .metric {{
            font-size: 28px;
            font-weight: 800;
            margin-top: 10px;
        }}

        .section-title {{
            font-size: 24px;
            font-weight: 800;
            margin-top: 0;
            color: #0f172a;
        }}

        .chart-wrap {{
            background: #f8fafc;
            border-radius: 12px;
            padding: 14px;
            border: 1px solid rgba(15, 23, 42, 0.08);
        }}

        .risk-card {{
            border-left: 8px solid {severity_color};
        }}

        .risk-badge {{
            display: inline-block;
            background: {severity_color};
            color: white;
            padding: 8px 14px;
            border-radius: 999px;
            font-weight: 800;
            font-size: 14px;
            margin-top: 8px;
        }}

        ul {{
            padding-left: 22px;
            margin-bottom: 0;
        }}

        li {{
            margin-bottom: 10px;
            font-size: 17px;
            line-height: 1.5;
            word-break: break-word;
        }}

        @media (max-width: 768px) {{
            body {{
                padding: 14px;
            }}

            .hero h1 {{
                font-size: 28px;
            }}

            .metric {{
                font-size: 24px;
            }}
        }}
    </style>
</head>
<body>
    <div class="container">
        <div class="card hero">
            <h1>{report["title"]}</h1>
            <div class="subtitle">Consumable report with AI insights, anomaly detection, and export support</div>
        </div>

        <div class="nav-buttons">
            <a href="/"><button class="home-btn">Dashboard</button></a>
            <a href="{switch_link}"><button class="switch-btn">{switch_label}</button></a>
            <a href="{download_link}"><button class="download-btn">Download Report</button></a>
        </div>

        <div class="card risk-card">
            <h2 class="section-title">Top Risk Summary</h2>
            <p style="font-size:19px; font-weight:700; margin:0 0 10px 0;">{report["top_risk_summary"]}</p>
            <div class="risk-badge">Severity: {report["severity"]}</div>
        </div>

        <div class="card">
            <h2 class="section-title">Report Details</h2>
            <p style="font-size:18px; font-weight:700; margin:0 0 10px 0;"><b>Period:</b> {report["period"]}</p>
            <p style="font-size:18px; font-weight:700; margin:0 0 10px 0;"><b>Generated At:</b> {report["generated_at"]}</p>
            <p style="font-size:18px; font-weight:700; margin:0;"><b>Comparison Note:</b> {report["comparison_note"]}</p>
        </div>

        <div class="card">
            <h2 class="section-title">Summary</h2>
            <div class="summary-grid">
                <div class="mini-card">
                    <h3>Total Events</h3>
                    <div class="metric">{report["total_events"]}</div>
                </div>
                <div class="mini-card">
                    <h3>Created</h3>
                    <div class="metric">{report["created"]}</div>
                </div>
                <div class="mini-card">
                    <h3>Modified</h3>
                    <div class="metric">{report["modified"]}</div>
                </div>
                <div class="mini-card">
                    <h3>Deleted</h3>
                    <div class="metric">{report["deleted"]}</div>
                </div>
                <div class="mini-card">
                    <h3>Other</h3>
                    <div class="metric">{report["other"]}</div>
                </div>
                <div class="mini-card">
                    <h3>Alerts</h3>
                    <div class="metric">{report["alerts"]}</div>
                </div>
            </div>
        </div>

        <div class="card">
            <h2 class="section-title">Activity Chart</h2>
            <div class="chart-wrap">
                <canvas id="activityChart"></canvas>
            </div>
        </div>

        <div class="card">
            <h2 class="section-title">AI Insights</h2>
            <ul>{insights_html}</ul>
        </div>

        <div class="card">
            <h2 class="section-title">Anomaly Detection</h2>
            <ul>{anomalies_html}</ul>
        </div>

        <div class="card">
            <h2 class="section-title">Recommendations</h2>
            <ul>{recommendations_html}</ul>
        </div>

        <div class="card">
            <h2 class="section-title">Recent Alerts</h2>
            <ul>{alerts_html}</ul>
        </div>

        <div class="card">
            <h2 class="section-title">Recent File Events</h2>
            <ul>{events_html}</ul>
        </div>
    </div>

<script>
new Chart(document.getElementById("activityChart"), {{
    type: "bar",
    data: {{
        labels: ["Created", "Modified", "Deleted", "Alerts"],
        datasets: [{{
            label: "Activity Count",
            data: [{report["created"]}, {report["modified"]}, {report["deleted"]}, {report["alerts"]}],
            backgroundColor: [
                "rgba(37, 99, 235, 0.75)",
                "rgba(245, 158, 11, 0.75)",
                "rgba(220, 38, 38, 0.75)",
                "rgba(22, 163, 74, 0.75)"
            ],
            borderColor: [
                "rgba(37, 99, 235, 1)",
                "rgba(245, 158, 11, 1)",
                "rgba(220, 38, 38, 1)",
                "rgba(22, 163, 74, 1)"
            ],
            borderWidth: 2,
            borderRadius: 8
        }}]
    }},
    options: {{
        responsive: true,
        plugins: {{
            legend: {{
                display: false
            }}
        }},
        scales: {{
            x: {{
                ticks: {{
                    color: "#111827",
                    font: {{
                        size: 14,
                        weight: "700"
                    }}
                }},
                grid: {{
                    color: "rgba(15, 23, 42, 0.08)"
                }}
            }},
            y: {{
                beginAtZero: true,
                ticks: {{
                    precision: 0,
                    color: "#111827"
                }},
                grid: {{
                    color: "rgba(15, 23, 42, 0.08)"
                }}
            }}
        }}
    }}
}});
</script>

</body>
</html>
"""

def read_json_file(path):
    if not os.path.exists(path):
        return None
    try:
        with open(path, "r", encoding="utf-8") as f:
            content = f.read().strip()
            if not content:
                return None
            return json.loads(content)
    except Exception:
        return None


def read_last_lines(path, n=20, newest_first=False):
    if not os.path.exists(path):
        return "No data recorded yet."
    try:
        with open(path, "r", encoding="utf-8", errors="ignore") as f:
            lines = f.readlines()
        selected = lines[-n:] if lines else []
        if newest_first:
            selected = selected[::-1]
        return "".join(selected) if selected else "No data recorded yet."
    except Exception as e:
        return f"Error reading file: {e}"


def count_lines(path):
    if not os.path.exists(path):
        return 0
    try:
        with open(path, "r", encoding="utf-8", errors="ignore") as f:
            return len(f.readlines())
    except Exception:
        return 0


def load_hash_count():
    data = read_json_file(BASELINE_FILE)
    if isinstance(data, dict):
        return len(data)
    return 0


def parse_telemetry():
    labels = []
    temps = []
    humids = []

    if not os.path.exists(SERVICE_A_LOG):
        return labels, temps, humids

    try:
        with open(SERVICE_A_LOG, "r", encoding="utf-8", errors="ignore") as f:
            lines = f.readlines()[-50:]

        for line in lines:
            if "SENT {" in line:
                try:
                    payload_text = line.split("SENT ", 1)[1].strip()
                    payload = ast.literal_eval(payload_text)
                    ts = payload.get("timestamp", 0)
                    if isinstance(ts, int) and ts > 0:
                        labels.append(datetime.fromtimestamp(ts).strftime("%H:%M:%S"))
                    else:
                        labels.append("")
                    temps.append(payload.get("temperature", 0))
                    humids.append(payload.get("humidity", 0))
                except Exception:
                    pass
    except Exception:
        pass

    return labels, temps, humids


def format_iso_to_display(ts_text):
    try:
        return datetime.fromisoformat(ts_text).strftime("%d-%m-%Y %I:%M:%S %p")
    except Exception:
        return ts_text


def format_file_mtime(path):
    try:
        return datetime.fromtimestamp(os.path.getmtime(path)).strftime("%d-%m-%Y %I:%M:%S %p")
    except Exception:
        return "N/A"


def get_last_heartbeat_details():
    if not os.path.exists(SERVICE_A_LOG):
        return "N/A", "N/A"
    try:
        with open(SERVICE_A_LOG, "r", encoding="utf-8", errors="ignore") as f:
            lines = f.readlines()
        for line in reversed(lines):
            if "HEARTBEAT {" in line:
                ts_text = line.split("|", 1)[0].strip()
                raw_unix = "N/A"
                try:
                    payload_text = line.split("HEARTBEAT ", 1)[1].strip()
                    payload = ast.literal_eval(payload_text)
                    raw_unix = str(payload.get("timestamp", "N/A"))
                except Exception:
                    pass
                return raw_unix, format_iso_to_display(ts_text)
    except Exception:
        pass
    return "N/A", "N/A"


def get_last_status_update_details():
    status = read_json_file(STATUS_FILE)
    human = "N/A"
    raw = "N/A"

    if isinstance(status, dict):
        raw_value = status.get("timestamp")
        if raw_value is not None:
            raw = str(raw_value)

    if os.path.exists(STATUS_FILE):
        human = format_file_mtime(STATUS_FILE)

    return raw, human


def get_usbguard_status():
    try:
        result = subprocess.run(
            ["systemctl", "is-active", "usbguard"],
            capture_output=True,
            text=True,
            timeout=3
        )
        return result.stdout.strip() == "active"
    except Exception:
        return False


@app.route("/")
def home():
    status = read_json_file(STATUS_FILE)
    alerts = read_last_lines(ALERT_LOG, 15, newest_first=True)
    file_changes = read_last_lines(FILE_LOG, 20, newest_first=True)
    service_a = read_last_lines(SERVICE_A_LOG, 10)
    service_b = read_last_lines(SERVICE_B_LOG, 10)
    chart_labels, chart_temps, chart_humids = parse_telemetry()

    now = datetime.now()
    heartbeat_raw, heartbeat_display = get_last_heartbeat_details()
    status_raw, status_display = get_last_status_update_details()
    usbguard_active = get_usbguard_status()

    return render_template_string(
        HOME_HTML,
        status=status,
        alerts=alerts,
        file_changes=file_changes,
        service_a=service_a,
        service_b=service_b,
        total_alerts=count_lines(ALERT_LOG),
        total_file_changes=count_lines(FILE_LOG),
        total_hash_files=load_hash_count(),
        chart_labels=json.dumps(chart_labels),
        chart_temps=json.dumps(chart_temps),
        chart_humids=json.dumps(chart_humids),
        current_date=now.strftime("%d-%m-%Y"),
        current_time=now.strftime("%I:%M:%S %p"),
        heartbeat_raw=heartbeat_raw,
        heartbeat_display=heartbeat_display,
        status_raw=status_raw,
        status_display=status_display,
        usbguard_active=usbguard_active
    )


@app.route("/report/daily")
def daily_report():
    report = build_report(days=1)
    return build_report_page(report, mode="daily")


@app.route("/report/weekly")
def weekly_report():
    report = build_report(days=7)
    return build_report_page(report, mode="weekly")


@app.route("/report/download/daily")
def download_daily():
    file_path = save_report_to_file(days=1)
    return send_file(file_path, as_attachment=True, download_name="daily_report.txt")


@app.route("/report/download/weekly")
def download_weekly():
    file_path = save_report_to_file(days=7)
    return send_file(file_path, as_attachment=True, download_name="weekly_report.txt")


if __name__ == "__main__":
    app.run(host="0.0.0.0", port=5001, debug=False)
