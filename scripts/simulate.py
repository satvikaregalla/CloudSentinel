"""Generate fake events. Default: local file. Use --function NAME to send to your Lambda."""
import argparse
import json
import sys
import uuid
from datetime import datetime, timedelta, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))


def event(name, source, minutes_ago=0, user="demo-user", kind="IAMUser", **extra):
    when = datetime.now(timezone.utc) - timedelta(minutes=minutes_ago)
    detail = {"eventID": str(uuid.uuid4()), "eventName": name, "eventSource": f"{source}.amazonaws.com",
              "eventTime": when.strftime("%Y-%m-%dT%H:%M:%SZ"), "sourceIPAddress": "203.0.113.10",
              "awsRegion": "us-east-1", "userIdentity": {"type": kind, "userName": user},
              "simulated": True, **extra}
    return {"detail": detail}


def scenarios():
    fail = {"responseElements": {"ConsoleLogin": "Failure"}}
    return [
        event("ConsoleLogin", "signin", 30, responseElements={"ConsoleLogin": "Success"}),
        *[event("ConsoleLogin", "signin", m, **fail) for m in (5, 4, 3)],
        event("ConsoleLogin", "signin", 20, user="root", kind="Root", responseElements={"ConsoleLogin": "Success"}),
        event("AttachUserPolicy", "iam", 15),
        event("AuthorizeSecurityGroupIngress", "ec2", 10),
        event("StopLogging", "cloudtrail", 1),
    ]


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--function")
    args = parser.parse_args()
    if args.function:
        import boto3
        client = boto3.client("lambda")
        for e in scenarios():
            r = client.invoke(FunctionName=args.function, Payload=json.dumps(e))
            print(r["Payload"].read().decode(), r.get("FunctionError", ""))
    else:
        from cloudsentinel.core import process
        from cloudsentinel.store import LocalStore
        store = LocalStore(ROOT / "sample_data" / "local.json")
        for e in scenarios():
            i = process(e, store, lambda item: print("  [local alert, no email sent]", item["event_name"]))
            print(f"{i['event_name']:32} {i['severity']:8} {i['score']}")
