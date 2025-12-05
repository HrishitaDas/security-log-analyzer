import json
from datetime import datetime


def print_report(result):
    """
    Show a clear, human-friendly report in the terminal.
    """
    print("=" * 60)
    print(" SECURITY LOG ANALYZER REPORT")
    print("=" * 60)

    print(f"Total log entries: {result['total_logs']}")
    print(f"Risk score      : {result['risk_score']}")
    print(f"Risk level      : {result['risk_level']}")
    print("-" * 60)

    incidents = result["incidents"]

    if not incidents:
        print("No suspicious activity found. ✅")
        return

    print(f"Total incidents : {len(incidents)}")
    print()

    for i, inc in enumerate(incidents, start=1):
        print(f"[{i}] Type: {inc['type']}")
        print(f"    Severity   : {inc['severity']}")
        print(f"    Description: {inc['description']}")
        print("    Events:")
        for ev in inc["events"]:
            ts = ev["timestamp"].strftime("%Y-%m-%d %H:%M:%S")
            print(f"      - {ts} | {ev['message']}")
        print("-" * 60)


def save_json_report(result, path):
    """
    Save the report as JSON so it can be used by other tools or shown on a website later.
    """
    # We need to convert datetime objects into strings
    json_ready = {
        "total_logs": result["total_logs"],
        "risk_score": result["risk_score"],
        "risk_level": result["risk_level"],
        "incidents": [],
    }

    for inc in result["incidents"]:
        inc_copy = {
            "type": inc["type"],
            "severity": inc["severity"],
            "description": inc["description"],
            "events": [],
        }
        for ev in inc["events"]:
            inc_copy["events"].append({
                "timestamp": ev["timestamp"].strftime("%Y-%m-%d %H:%M:%S"),
                "level": ev["level"],
                "message": ev["message"],
                "ip": ev["ip"],
                "user": ev["user"],
                "port": ev["port"],
            })
        json_ready["incidents"].append(inc_copy)

    with open(path, "w", encoding="utf-8") as f:
        json.dump(json_ready, f, indent=2)

    print(f"JSON report saved to {path}")
