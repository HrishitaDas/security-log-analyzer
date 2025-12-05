import re
from datetime import datetime

# This function turns one line of text from the log file into a Python dictionary
def parse_log(line):
    line = line.strip()
    if line == "":
        return None

    # Example:
    # 2025-12-04 10:15:23 INFO Failed login for user 'root' from 192.168.0.1
    parts = line.split(" ", 3)
    if len(parts) < 4:
        return None

    timestamp_str = parts[0] + " " + parts[1]
    level = parts[2]
    message = parts[3]

    try:
        timestamp = datetime.strptime(timestamp_str, "%Y-%m-%d %H:%M:%S")
    except ValueError:
        # If the date/time format is wrong, just skip this line
        return None

    # extract useful info
    ip_match = re.search(r"(\d+\.\d+\.\d+\.\d+)", message)
    user_match = re.search(r"user '?([\w-]+)'?", message)
    port_match = re.search(r"port (\d+)", message)

    return {
        "timestamp": timestamp,
        "level": level,
        "message": message,
        "ip": ip_match.group(1) if ip_match else None,
        "user": user_match.group(1) if user_match else None,
        "port": int(port_match.group(1)) if port_match else None,
    }


# Load all log entries from the file
def load_logs(path):
    entries = []
    with open(path, "r", encoding="utf-8") as f:
        for line in f:
            log = parse_log(line)
            if log:
                entries.append(log)
    return entries


# -------------------------- DETECTIONS ------------------------------------

def detect_bruteforce(logs, threshold=3):
    """
    Very simple rule:
    If there are at least `threshold` failed logins from the same IP,
    we flag it as a brute-force attempt.
    """
    incidents = []
    attempts = {}

    # group failed logins by IP
    for log in logs:
        if "Failed login" in log["message"]:
            ip = log["ip"] or "unknown"
            attempts.setdefault(ip, []).append(log)

    # check count for each IP
    for ip, events in attempts.items():
        if len(events) >= threshold:
            incidents.append({
                "type": "bruteforce",
                "severity": "HIGH",
                "description": f"{len(events)} failed logins from {ip}",
                "events": events,
            })

    return incidents


def detect_privilege_escalation(logs):
    incidents = []

    for log in logs:
        msg = log["message"]
        if "added to 'sudoers'" in msg or "added to 'admin'" in msg:
            incidents.append({
                "type": "privilege_escalation",
                "severity": "CRITICAL",
                "description": "A user was added to a high-privilege group.",
                "events": [log],
            })

    return incidents


def detect_port_scan(logs, threshold=8):
    """
    Simple rule:
    If one IP has connection attempts to at least `threshold` different ports,
    we call it a port scan.
    """
    incidents = []
    scan_attempts = {}

    for log in logs:
        if "Connection attempt" in log["message"] and log["ip"] and log["port"]:
            ip = log["ip"]
            scan_attempts.setdefault(ip, []).append(log)

    for ip, events in scan_attempts.items():
        ports_seen = set()
        for ev in events:
            ports_seen.add(ev["port"])

        if len(ports_seen) >= threshold:
            incidents.append({
                "type": "port_scan",
                "severity": "MEDIUM",
                "description": f"Port scan detected from {ip}. {len(ports_seen)} ports scanned.",
                "events": events,
            })

    return incidents


# ----------------------- OVERALL ANALYSIS -----------------------------

def analyze_logs(path):
    logs = load_logs(path)

    incidents = []
    incidents += detect_bruteforce(logs)
    incidents += detect_privilege_escalation(logs)
    incidents += detect_port_scan(logs)

    # Simple risk scoring
    score = 0
    for inc in incidents:
        if inc["severity"] == "CRITICAL":
            score += 10
        elif inc["severity"] == "HIGH":
            score += 5
        elif inc["severity"] == "MEDIUM":
            score += 3

    if score >= 15:
        level = "HIGH"
    elif score >= 7:
        level = "MEDIUM"
        # below 7
    else:
        level = "LOW"

    return {
        "total_logs": len(logs),
        "incidents": incidents,
        "risk_score": score,
        "risk_level": level,
    }
