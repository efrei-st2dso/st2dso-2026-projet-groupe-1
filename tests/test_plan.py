import json
import runpy

import pytest

check = runpy.run_path("scripts/check-plan.py")["inspect"]
BUCKET = "portelune-documents-000000000001-eu-west-3"
ARN = f"arn:aws:s3:::{BUCKET}"


@pytest.fixture
def document_plan():
    settings = {
        "aws_s3_bucket": {"force_destroy": False},
        "aws_s3_bucket_public_access_block": {
            "block_public_acls": True,
            "ignore_public_acls": True,
            "block_public_policy": True,
            "restrict_public_buckets": True,
        },
        "aws_s3_bucket_ownership_controls": {
            "rule": [{"object_ownership": "BucketOwnerEnforced"}],
        },
        "aws_s3_bucket_server_side_encryption_configuration": {
            "rule": [
                {
                    "apply_server_side_encryption_by_default": [
                        {"sse_algorithm": "AES256"}
                    ]
                }
            ],
        },
        "aws_s3_bucket_policy": {
            "policy": json.dumps(
                {
                    "Version": "2012-10-17",
                    "Statement": [
                        {
                            "Sid": "DenyInsecureTransport",
                            "Effect": "Deny",
                            "Principal": "*",
                            "Action": "s3:*",
                            "Resource": [ARN, f"{ARN}/*"],
                            "Condition": {"Bool": {"aws:SecureTransport": "false"}},
                        }
                    ],
                }
            ),
        },
    }
    resources = [
        {
            "address": f"{kind}.documents",
            "type": kind,
            "mode": "managed",
            "values": {"bucket": BUCKET, **values},
        }
        for kind, values in settings.items()
    ]
    return {"planned_values": {"root_module": {"resources": resources}}}, resources


def test_safe_plan(document_plan):
    plan, _ = document_plan
    check(plan, BUCKET)


@pytest.mark.parametrize(
    "key",
    [
        "block_public_acls",
        "ignore_public_acls",
        "block_public_policy",
        "restrict_public_buckets",
    ],
)
def test_refuses_removed_or_unknown_public_protection(document_plan, key):
    plan, resources = document_plan
    del resources[1]["values"][key]
    with pytest.raises(ValueError, match="blocage"):
        check(plan, BUCKET)


def test_refuses_missing_encryption_and_public_grant(document_plan):
    plan, resources = document_plan
    policy = json.loads(resources[-1]["values"]["policy"])
    policy["Statement"].append(
        {"Effect": "Allow", "Principal": "*", "Action": "s3:GetObject"}
    )
    resources[-1]["values"]["policy"] = json.dumps(policy)
    with pytest.raises(ValueError, match="politique"):
        check(plan, BUCKET)
    resources.pop(3)
    with pytest.raises(ValueError, match="obligatoires"):
        check(plan, BUCKET)


def test_refuses_bucket_replacement(document_plan):
    plan, _ = document_plan
    plan["resource_changes"] = [
        {
            "address": "aws_s3_bucket.documents",
            "change": {"actions": ["delete", "create"]},
        }
    ]
    with pytest.raises(ValueError, match="remplacement"):
        check(plan, BUCKET)
