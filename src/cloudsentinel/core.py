import hashlib
import json
from datetime import datetime, timedelta, timezone
from pathlib import Path

CONFIG = json.loads(Path(__file__).with_name("config.json").read_text())
FMT = "%Y-%m-%dT%H:%M:%SZ"
REASONS = {
    "failed_login": "Console sign-in failed",
    "root": "The root account was used",
    "trail": "CloudTrail logging configuration was changed or targeted",
    "iam": "IAM permissions or credentials were changed or targeted",
    "network": "Security group change was made or attempted",
    "sensitive": "Sensitive API operation was called",
}


def normalise(raw):
    """Turn an EventBridge or CloudTrail event into one flat record."""
    if not isinstance(raw, dict):
        raise ValueError("event must be an object")
    d = raw.get("detail", raw)
    if not isinstance(d, dict):
        raise ValueError("detail must be an object")
    for key in ("eventID", "eventName", "eventTime", "eventSource"):
        if not isinstance(d.get(key), str) or not d[key]:
            raise ValueError(f"missing {key}")
    when = datetime.fromisoformat(d["eventTime"].replace("Z", "+00:00"))
    if when.tzinfo is None:
        raise ValueError("eventTime needs a timezone")
    who = d.get("userIdentity") or {}
    name = who.get("userName") or who.get("arn") or who.get("principalId") or who.get("type") or "unknown"
    ip = d.get("sourceIPAddress") or "unknown"
    return {
        "incident_id": hashlib.sha256(d["eventID"].encode()).hexdigest()[:32],
        "event_name": d["eventName"],
        "event_time": when.astimezone(timezone.utc).strftime(FMT),
        "event_source": d["eventSource"],
        "actor": f"{name}@{ip}",
        "identity_type": who.get("type") or "unknown",
        "source_ip": ip,
        "region": d.get("awsRegion") or "unknown",
        "origin": "simulated" if d.get("simulated") else "aws",
        "login_failed": d["eventName"] == "ConsoleLogin"
        and (d.get("responseElements") or {}).get("ConsoleLogin") == "Failure",
        "error_code": d.get("errorCode") or "",
    }


def window_start(event):
    when = datetime.strptime(event["event_time"], FMT)
    return (when - timedelta(minutes=CONFIG["repeat"]["window_minutes"])).strftime(FMT)


def assess(event, earlier_failures=0):
    hits = []
    if event["login_failed"]:
        hits.append(("failed_login", CONFIG["scores"]["failed_login"], REASONS["failed_login"]))
        if earlier_failures + 1 >= CONFIG["repeat"]["threshold"]:
            hits.append(("repeated", CONFIG["repeat"]["score"],
                         f"{earlier_failures + 1} failed sign-ins within {CONFIG['repeat']['window_minutes']} minutes"))
    if event["identity_type"] == "Root":
        hits.append(("root", CONFIG["scores"]["root"], REASONS["root"]))
    for rule, names in CONFIG["events"].items():
        if event["event_name"] in names:
            hits.append((rule, CONFIG["scores"][rule], REASONS[rule]))
    score = min(100, max(h[1] for h in hits) + 5 * (len(hits) - 1)) if hits else 0
    severity = next((k for k, v in sorted(CONFIG["severity"].items(), key=lambda i: -i[1]) if score >= v), "None")
    reasons = "; ".join(h[2] for h in hits) or "No rule matched"
    if event["error_code"]:
        reasons += f" (call returned {event['error_code']})"
    return {"score": score, "severity": severity, "rules": [h[0] for h in hits], "reasons": reasons}


def process(raw, store, notify):
    event = normalise(raw)
    earlier = 0
    if event["login_failed"]:
        earlier = store.failures(event["actor"], window_start(event), event["event_time"], event["incident_id"])
    item = {**event, **assess(event, earlier), "status": "Open", "notified": False}
    store.put_new(item)
    item = store.get(item["incident_id"])  # a retry keeps the first assessment
    if item["score"] >= CONFIG["notify_min_score"] and not item["notified"]:
        notify(item)  # raises on failure, so Lambda retries
        store.update(item["incident_id"], notified=True)
        item["notified"] = True
    return item
