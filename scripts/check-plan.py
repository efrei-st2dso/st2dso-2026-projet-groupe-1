"""Contrôle bloquant sur la représentation JSON du plan binaire à appliquer."""

import argparse
import json
import sys
from pathlib import Path

BLOCKS = (
    "block_public_acls",
    "ignore_public_acls",
    "block_public_policy",
    "restrict_public_buckets",
)

CONTROLS = {
    "aws_s3_bucket",
    "aws_s3_bucket_public_access_block",
    "aws_s3_bucket_ownership_controls",
    "aws_s3_bucket_server_side_encryption_configuration",
    "aws_s3_bucket_policy",
}


def resources(module):
    yield from module.get("resources", [])
    for child in module.get("child_modules", []):
        yield from resources(child)


def inspect(plan, bucket):
    root = plan["planned_values"]["root_module"]
    docs = {}
    for resource in resources(root):
        if resource.get("mode") != "managed":
            continue
        kind = resource["type"]
        if not kind.startswith(("aws_s3_", "aws_s3control_")):
            continue
        if kind not in CONTROLS or resource["address"] != f"{kind}.documents":
            raise ValueError(f"Configuration S3 non autorisée ({resource['address']})")
        docs[kind] = resource["values"]
    if set(docs) != CONTROLS:
        raise ValueError(
            "Le bucket documentaire et ses quatre protections sont obligatoires"
        )
    if any(entry.get("bucket") != bucket for entry in docs.values()):
        raise ValueError("Les contrôles doivent viser le bucket documentaire attendu")
    if docs["aws_s3_bucket"].get("force_destroy") is not False:
        raise ValueError("La destruction forcée du bucket est interdite")
    for change in plan.get("resource_changes", []):
        if (
            change["address"] == "aws_s3_bucket.documents"
            and "delete" in change["change"]["actions"]
        ):
            raise ValueError("La suppression ou le remplacement du bucket est interdit")
    if any(
        docs["aws_s3_bucket_public_access_block"].get(key) is not True for key in BLOCKS
    ):
        raise ValueError(
            "Les quatre options de blocage de l’accès public sont obligatoires"
        )
    if docs["aws_s3_bucket_ownership_controls"].get("rule") != [
        {"object_ownership": "BucketOwnerEnforced"}
    ]:
        raise ValueError("Les ACL doivent être désactivées")
    rules = docs["aws_s3_bucket_server_side_encryption_configuration"].get("rule") or []
    encryption = (
        rules[0].get("apply_server_side_encryption_by_default")
        if len(rules) == 1
        else None
    )
    if (
        not encryption
        or len(encryption) != 1
        or encryption[0].get("sse_algorithm") != "AES256"
    ):
        raise ValueError("Le chiffrement documentaire SSE-S3 est obligatoire")
    arn = f"arn:aws:s3:::{bucket}"
    expected = {
        "Version": "2012-10-17",
        "Statement": [
            {
                "Sid": "DenyInsecureTransport",
                "Effect": "Deny",
                "Principal": "*",
                "Action": "s3:*",
                "Resource": [arn, f"{arn}/*"],
                "Condition": {"Bool": {"aws:SecureTransport": "false"}},
            }
        ],
    }
    policy = docs["aws_s3_bucket_policy"].get("policy")
    if not policy or json.loads(policy) != expected:
        raise ValueError(
            "La politique doit refuser tout accès HTTP et ne contenir aucun octroi"
        )


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("plan", type=Path)
    parser.add_argument("bucket")
    args = parser.parse_args()
    try:
        inspect(json.loads(args.plan.read_text()), args.bucket)
    except (OSError, KeyError, TypeError, ValueError) as error:
        print(f"Plan refusé · {error}", file=sys.stderr)
        return 1
    print("Plan accepté · bucket documentaire privé, chiffré, HTTPS et ACL désactivées")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
