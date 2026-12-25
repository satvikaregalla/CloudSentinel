import json
import logging
import os

from cloudsentinel.core import process
from cloudsentinel.store import DynamoStore

log = logging.getLogger()
log.setLevel(logging.INFO)


def publish(item):
    import boto3
    label = "SIMULATED " if item["origin"] == "simulated" else ""
    body = "\n".join(f"{k}: {item[k]}" for k in ("event_name", "severity", "score", "event_time", "reasons", "incident_id"))
    boto3.client("sns").publish(
        TopicArn=os.environ["TOPIC_ARN"],
        Subject=f"{label}CloudSentinel {item['severity']} alert"[:100],
        Message=body + "\n\nThis is an indicator to investigate, not proof of malicious activity.",
    )


def lambda_handler(event, context):
    try:
        item = process(event, DynamoStore(os.environ["TABLE_NAME"]), publish)
    except ValueError as error:
        log.warning("Rejected invalid event: %s", error)
        return {"status": "rejected"}
    log.info(json.dumps({"id": item["incident_id"], "severity": item["severity"]}))
    return {"status": "processed", "incident_id": item["incident_id"]}
