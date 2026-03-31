from datetime import datetime, timedelta
from collections import Counter
import os
import re
import json

FILE_CHANGES_LOG = "/opt/secure_edge/logs/file_changes.log"
ALERTS_LOG = "/opt/secure_edge/logs/alerts.log"


def parse_timestamp(line):
    # First: try JSON line with unix timestamp
    try:
        data = json.loads(line)
        ts = data.get("timestamp")
        if isinstance(ts, (int, float)):
            return datetime.fromtimestamp(ts)
        if isinstance(ts, str) and ts.isdigit():
            return datetime.fromtimestamp(int(ts))
    except Exception:
        pass

    # Fallback: try normal text timestamps
    patterns = [
        r"(\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2})",
        r"(\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2})",
        r"(\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2},\d+)",
        r"(\d{2}-\d{2}-\d{4} \d{2}:\d{2}:\d{2})",
        r"(\d{2}-\d{2}-\d{4} \d{2}:\d{2}:\d{2} [APMapm]{2})",
    ]

    formats = [
        "%Y-%m-%d %H:%M:%S",
        "%Y-%m-%dT%H:%M:%S",
        "%Y-%m-%d %H:%M:%S,%f",
        "%d-%m-%Y %H:%M:%S",
        "%d-%m-%Y %I:%M:%S %p",
    ]

    for pattern in patterns:
        match = re.search(pattern, line)
        if match:
            ts = match.group(1)
            for fmt in formats:
                try:
                    return datetime.strptime(ts, fmt)
                except ValueError:
                    pass
    return None


def detect_event_type(line):
    text = line.lower()

    if "created" in text or "create" in text:
        return "created"
    if "modified" in text or "modify" in text:
        return "modified"
    if "deleted" in text or "delete" in text:
        return "deleted"
    return "other"


def read_lines(path):
    if not os.path.exists(path):
        return []
    with open(path, "r", encoding="utf-8", errors="ignore") as f:
        return [line.strip() for line in f if line.strip()]


def filter_by_days(lines, days):
    now = datetime.now()
    start_time = now - timedelta(days=days)
    filtered = []

    for line in lines:
        ts = parse_timestamp(line)
        if ts is None:
            continue
        if ts >= start_time:
            filtered.append((ts, line))

    return filtered


def count_hour_clusters(events):
    hourly = Counter()
    for ts, _ in events:
        hour_key = ts.strftime("%Y-%m-%d %H:00")
        hourly[hour_key] += 1
    return hourly


def extract_alert_message(line):
    try:
        data = json.loads(line)
        alert = data.get("alert", "Unknown alert")
        device_id = data.get("device_id", "unknown-device")
        human_ts = datetime.fromtimestamp(ts).strftime(...)
        return f"{human_ts} - {alert} ({device_id})"
    except Exception:
        return line


def detect_anomalies(event_counts, alert_count, total_events, hourly_clusters, recent_events):
    anomalies = []

    deleted = event_counts.get("deleted", 0)
    modified = event_counts.get("modified", 0)

    if total_events == 0 and alert_count == 0:
        anomalies.append("No activity detected in this reporting period.")
        return anomalies

    if deleted >= 3:
        anomalies.append("High delete activity detected.")

    if alert_count >= 3:
        anomalies.append("Multiple alerts detected in the same reporting window.")

    if modified >= 10:
        anomalies.append("High modification volume detected.")

    if total_events >= 20:
        anomalies.append("Overall file activity is unusually high.")

    if hourly_clusters:
        busiest_hour, busiest_count = hourly_clusters.most_common(1)[0]
        if busiest_count >= 5:
            anomalies.append(f"Activity spike detected around {busiest_hour}.")

    repeated_targets = {}
    for _, line in recent_events:
        parts = line.split(" - ")
        target = parts[-1].strip() if parts else line.strip()
        repeated_targets[target] = repeated_targets.get(target, 0) + 1

    noisy_targets = [k for k, v in repeated_targets.items() if v >= 3]
    if noisy_targets:
        anomalies.append("Repeated activity detected on the same file/path.")

    if not anomalies:
        anomalies.append("No major anomalies detected.")

    return anomalies


def generate_ai_insights(event_counts, alert_count, total_events, hourly_clusters):
    insights = []
    recommendations = []

    created = event_counts.get("created", 0)
    modified = event_counts.get("modified", 0)
    deleted = event_counts.get("deleted", 0)

    if total_events == 0 and alert_count == 0:
        insights.append("No significant activity was observed during this period.")
        recommendations.append("Continue monitoring to establish a normal activity baseline.")
        return insights, recommendations

    if modified >= created and modified >= deleted and modified > 0:
        insights.append("Most activity was modification-based, suggesting active testing or file updates.")

    if deleted > 0:
        insights.append("Delete operations were observed and should be verified to ensure they were expected.")
        recommendations.append("Review delete actions to confirm they were intentional.")

    if deleted >= 3:
        insights.append("Delete activity appears relatively high and may indicate cleanup behavior or possible tampering.")
        recommendations.append("Track repeated delete attempts and compare them with normal usage patterns.")

    if alert_count > 0:
        insights.append("Alert-triggering activity was detected and should be reviewed for security relevance.")
        recommendations.append("Review alert logs alongside file activity to identify cause and timing.")

    if alert_count >= 5:
        insights.append("Multiple alerts in the same reporting window may indicate unstable or suspicious behavior.")

    if hourly_clusters:
        busiest_hour, busiest_count = hourly_clusters.most_common(1)[0]
        if busiest_count >= 3:
            insights.append(f"Activity was clustered around {busiest_hour}, which may indicate focused manual testing or burst behavior.")

    if created > 0 and modified > 0 and deleted == 0:
        insights.append("The event pattern suggests normal create-and-update workflow with no delete activity observed.")

    if alert_count > 0 and total_events == 0:
        insights.append("Security alerts were present even though no file activity was captured in the same period.")

    if not recommendations:
        recommendations.append("Continue monitoring activity trends across multiple days for anomaly detection.")

    return insights, recommendations


def get_severity(event_counts, alert_count, total_events):
    deleted = event_counts.get("deleted", 0)
    modified = event_counts.get("modified", 0)

    if alert_count >= 5 or deleted >= 3 or total_events >= 25:
        return "High"
    if alert_count >= 2 or modified >= 8 or total_events >= 10:
        return "Medium"
    return "Low"


def get_top_risk_summary(event_counts, alert_count, anomalies):
    deleted = event_counts.get("deleted", 0)
    modified = event_counts.get("modified", 0)

    if alert_count >= 5:
        return "Multiple security alerts detected and require immediate review."
    if deleted >= 3:
        return "High delete activity observed and should be investigated."
    if modified >= 10:
        return "Unusually high modification volume detected."
    if anomalies and anomalies[0] != "No major anomalies detected.":
        return anomalies[0]
    if alert_count > 0:
        return "Some alert activity was detected and should be reviewed."
    return "No major anomalies detected in the selected period."


def get_comparison_note(event_counts, alert_count):
    created = event_counts.get("created", 0)
    modified = event_counts.get("modified", 0)
    deleted = event_counts.get("deleted", 0)

    values = {
        "creation": created,
        "modification": modified,
        "deletion": deleted,
        "alerts": alert_count,
    }

    dominant = max(values, key=values.get)
    if values[dominant] == 0:
        return "No dominant activity pattern was observed."
    return f"{dominant.capitalize()} activity was dominant in this reporting window."


def build_report(days=1):
    file_change_lines = read_lines(FILE_CHANGES_LOG)
    alert_lines = read_lines(ALERTS_LOG)

    filtered_file_events = filter_by_days(file_change_lines, days)
    filtered_alerts = filter_by_days(alert_lines, days)

    event_counts = Counter()
    recent_events = []

    for ts, line in filtered_file_events:
        event_type = detect_event_type(line)
        event_counts[event_type] += 1
        recent_events.append((ts, line))

    recent_events.sort(reverse=True, key=lambda x: x[0])

    total_events = sum(event_counts.values())
    alert_count = len(filtered_alerts)
    hourly_clusters = count_hour_clusters(filtered_file_events)

    anomalies = detect_anomalies(
        event_counts,
        alert_count,
        total_events,
        hourly_clusters,
        recent_events
    )

    insights, recommendations = generate_ai_insights(
        event_counts, alert_count, total_events, hourly_clusters
    )

    severity = get_severity(event_counts, alert_count, total_events)
    top_risk_summary = get_top_risk_summary(event_counts, alert_count, anomalies)
    comparison_note = get_comparison_note(event_counts, alert_count)

    period_name = "Daily" if days == 1 else "Weekly"
    period_value = datetime.now().strftime("%Y-%m-%d") if days == 1 else f"Last {days} days"

    recent_alerts = [extract_alert_message(line) for _, line in filtered_alerts[-10:]]
    recent_alerts.reverse()

    report = {
        "title": f"{period_name} Security Activity Report",
        "period": period_value,
        "generated_at": datetime.now().strftime("%d-%m-%Y %I:%M:%S %p"),
        "total_events": total_events,
        "created": event_counts.get("created", 0),
        "modified": event_counts.get("modified", 0),
        "deleted": event_counts.get("deleted", 0),
        "other": event_counts.get("other", 0),
        "alerts": alert_count,
        "insights": insights,
        "recommendations": recommendations,
        "recent_events": [line for _, line in recent_events[:10]],
        "recent_alerts": recent_alerts,
        "anomalies": anomalies,
        "severity": severity,
        "top_risk_summary": top_risk_summary,
        "comparison_note": comparison_note,
    }

    return report


def format_report_text(report):
    lines = []
    lines.append(report["title"])
    lines.append(f"Period: {report['period']}")
    lines.append(f"Generated At: {report['generated_at']}")
    lines.append(f"Severity Level: {report['severity']}")
    lines.append(f"Top Risk Summary: {report['top_risk_summary']}")
    lines.append(f"Comparison Note: {report['comparison_note']}")
    lines.append("")
    lines.append("Summary")
    lines.append(f"- Total file events: {report['total_events']}")
    lines.append(f"- Files created: {report['created']}")
    lines.append(f"- Files modified: {report['modified']}")
    lines.append(f"- Files deleted: {report['deleted']}")
    lines.append(f"- Other events: {report['other']}")
    lines.append(f"- Total alerts: {report['alerts']}")
    lines.append("")
    lines.append("AI Insights")
    for item in report["insights"]:
        lines.append(f"- {item}")
    lines.append("")
    lines.append("Anomaly Detection")
    for item in report["anomalies"]:
        lines.append(f"- {item}")
    lines.append("")
    lines.append("Recommendations")
    for item in report["recommendations"]:
        lines.append(f"- {item}")
    lines.append("")
    lines.append("Recent Alerts")
    if report["recent_alerts"]:
        for item in report["recent_alerts"]:
            lines.append(f"- {item}")
    else:
        lines.append("- No recent alerts recorded.")
    lines.append("")
    lines.append("Recent File Events")
    if report["recent_events"]:
        for item in report["recent_events"]:
            lines.append(f"- {item}")
    else:
        lines.append("- No recent file events recorded.")

    return "\n".join(lines)


def save_report_to_file(days=1):
    report = build_report(days)
    text = format_report_text(report)

    date_str = datetime.now().strftime("%Y-%m-%d")
    report_type = "daily" if days == 1 else "weekly"

    file_path = f"/opt/secure_edge/logs/{report_type}_report_{date_str}.txt"

    with open(file_path, "w", encoding="utf-8") as f:
        f.write(text)

    return file_path


if __name__ == "__main__":
    daily_report = build_report(days=1)
    print(format_report_text(daily_report))
