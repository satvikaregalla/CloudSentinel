import json
from pathlib import Path


class LocalStore:
    def __init__(self, path):
        self.path = Path(path)

    def _load(self):
        return json.loads(self.path.read_text()) if self.path.exists() else {}

    def _save(self, data):
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self.path.write_text(json.dumps(data, indent=1))

    def put_new(self, item):
        data = self._load()
        if item["incident_id"] in data:
            return False
        data[item["incident_id"]] = item
        self._save(data)
        return True

    def get(self, key):
        return self._load()[key]

    def update(self, key, **fields):
        data = self._load()
        data[key].update(fields)
        self._save(data)

    def all(self):
        return list(self._load().values())

    def failures(self, actor, since, until, exclude):
        return sum(1 for i in self.all() if i["actor"] == actor and i["login_failed"]
                   and since <= i["event_time"] <= until and i["incident_id"] != exclude)


class DynamoStore:
    def __init__(self, table_name):
        import boto3
        self.table = boto3.resource("dynamodb").Table(table_name)

    def put_new(self, item):
        try:
            self.table.put_item(Item=item, ConditionExpression="attribute_not_exists(incident_id)")
            return True
        except self.table.meta.client.exceptions.ConditionalCheckFailedException:
            return False

    def get(self, key):
        return self.table.get_item(Key={"incident_id": key}, ConsistentRead=True)["Item"]

    def update(self, key, **fields):
        self.table.update_item(
            Key={"incident_id": key},
            UpdateExpression="SET " + ", ".join(f"#{k} = :{k}" for k in fields),
            ExpressionAttributeNames={f"#{k}": k for k in fields},
            ExpressionAttributeValues={f":{k}": v for k, v in fields.items()},
        )

    def _pages(self, operation, **kwargs):
        while True:
            page = operation(**kwargs)
            yield from page["Items"]
            if "LastEvaluatedKey" not in page:
                return
            kwargs["ExclusiveStartKey"] = page["LastEvaluatedKey"]

    def all(self):
        return list(self._pages(self.table.scan))

    def failures(self, actor, since, until, exclude):
        from boto3.dynamodb.conditions import Key
        items = self._pages(self.table.query, IndexName="actor-time",
                            KeyConditionExpression=Key("actor").eq(actor) & Key("event_time").between(since, until))
        return sum(1 for i in items if i["login_failed"] and i["incident_id"] != exclude)
