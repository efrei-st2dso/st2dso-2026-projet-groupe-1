import time
from functools import cached_property

import boto3
from boto3.dynamodb.conditions import Key
from botocore.config import Config

CONFIG = Config(
    connect_timeout=3,
    read_timeout=10,
    retries={"mode": "standard", "total_max_attempts": 3},
)


class Storage:
    def __init__(self, table_name: str, bucket: str):
        self.table_name = table_name
        self.bucket = bucket

    @cached_property
    def s3(self):
        return boto3.client("s3", config=CONFIG)

    def table(self):
        # boto3 resources are scoped to the calling thread.
        return (
            boto3.session.Session()
            .resource("dynamodb", config=CONFIG)
            .Table(self.table_name)
        )

    def get(self, case_id):
        return (
            self.table()
            .get_item(Key={"case_id": case_id}, ConsistentRead=True)
            .get("Item")
        )

    def query(self, index, condition):
        table = self.table()
        params = {"IndexName": index, "KeyConditionExpression": condition}
        while True:
            page = table.query(**params)
            yield from page["Items"]
            if "LastEvaluatedKey" not in page:
                return
            params["ExclusiveStartKey"] = page["LastEvaluatedKey"]

    def list_cases(self, owner):
        return self.query("by-owner", Key("owner").eq(owner))

    def create(self, case):
        self.table().put_item(
            Item=case, ConditionExpression="attribute_not_exists(case_id)"
        )

    def attach(self, case_id, token_hash, document):
        table = self.table()
        try:
            table.update_item(
                Key={"case_id": case_id},
                ConditionExpression=(
                    "attribute_not_exists(decided_at) AND token_hash = :hash "
                    "AND expires_at > :now AND size(documents) < :limit"
                ),
                UpdateExpression="SET documents = list_append(documents, :document)",
                ExpressionAttributeValues={
                    ":hash": token_hash,
                    ":now": int(time.time()),
                    ":limit": 10,
                    ":document": [document],
                },
            )
        except table.meta.client.exceptions.ConditionalCheckFailedException:
            return False
        return True

    def decide(self, case_id, owner, decision, now):
        table = self.table()
        try:
            table.update_item(
                Key={"case_id": case_id},
                ConditionExpression=(
                    "#owner = :owner AND attribute_not_exists(#decided_at)"
                ),
                UpdateExpression=(
                    "SET #decision = :decision, "
                    "#decided_at = :now, "
                    "#purge_at = :purge_at, "
                    "#purge_partition = :queue "
                    "REMOVE #token_hash"
                ),
                ExpressionAttributeNames={
                    "#owner": "owner",
                    "#decision": "decision",
                    "#decided_at": "decided_at",
                    "#purge_at": "purge_at",
                    "#purge_partition": "purge_partition",
                    "#token_hash": "token_hash",
                },
                ExpressionAttributeValues={
                    ":owner": owner,
                    ":decision": decision,
                    ":now": now,
                    ":purge_at": now + 30 * 24 * 3600,
                    ":queue": "pending",
                },
            )
        except table.meta.client.exceptions.ConditionalCheckFailedException:
            return False
        return True

    def due(self, now):
        return self.query(
            "by-purge",
            Key("purge_partition").eq("pending") & Key("purge_at").lte(now),
        )

    def purge(self, case_id, now):
        prefix = f"cases/{case_id}/"
        versioned = self.s3.get_bucket_versioning(Bucket=self.bucket).get("Status") in (
            "Enabled",
            "Suspended",
        )
        operation = "list_object_versions" if versioned else "list_objects_v2"
        for page in self.s3.get_paginator(operation).paginate(
            Bucket=self.bucket, Prefix=prefix
        ):
            if versioned:
                objects = [
                    {"Key": item["Key"], "VersionId": item["VersionId"]}
                    for field in ("Versions", "DeleteMarkers")
                    for item in page.get(field, [])
                ]
            else:
                objects = [{"Key": item["Key"]} for item in page.get("Contents", [])]
            if not objects:
                continue
            result = self.s3.delete_objects(
                Bucket=self.bucket, Delete={"Objects": objects, "Quiet": True}
            )
            if result.get("Errors"):
                raise RuntimeError("Suppression S3 incomplète")
        self.table().update_item(
            Key={"case_id": case_id},
            ConditionExpression="attribute_exists(decided_at) AND purge_at <= :now",
            UpdateExpression=(
                "SET documents = :empty, purged_at = if_not_exists(purged_at, :now) "
                "REMOVE purge_partition"
            ),
            ExpressionAttributeValues={":empty": [], ":now": now},
        )
